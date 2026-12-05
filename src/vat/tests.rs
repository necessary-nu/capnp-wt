use super::*;
use capnp_rpc::VatNetwork as _;
use futures::io::AsyncReadExt as _;

/// What the network asked of its write half.
#[derive(Default)]
struct Recorded {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
}

#[derive(Clone, Default)]
struct Recording(Rc<RefCell<Recorded>>);

impl AsyncWrite for Recording {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut r = self.0.borrow_mut();
        r.writes += 1;
        r.bytes.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.borrow_mut().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct NeverRead;

impl AsyncRead for NeverRead {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// Gives one chunk per read, each read waiting once first, then EOF.
struct Chunked {
    chunks: VecDeque<Vec<u8>>,
    waited: bool,
}

impl Chunked {
    fn inbound(chunks: VecDeque<Vec<u8>>) -> Inbound<Self> {
        Inbound {
            stream: Self {
                chunks,
                waited: false,
            },
            buffer: BytesMut::new(),
            outbound: None,
        }
    }
}

impl AsyncRead for Chunked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !std::mem::replace(&mut self.waited, true) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.waited = false;
        if let Some(mut chunk) = self.chunks.pop_front() {
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            if n < chunk.len() {
                self.chunks.push_front(chunk.split_off(n));
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn network(writer: Recording) -> VatNetwork<NeverRead> {
    VatNetwork::new(NeverRead, writer, Side::Server, ReaderOptions::new(), None)
}

fn send(connection: &mut Box<dyn capnp_rpc::Connection<Side>>, text: &str) {
    let mut message = connection.new_outgoing_message(0);
    message
        .get_body()
        .expect("outgoing body")
        .set_as::<capnp::text::Owned>(text)
        .expect("set text");
    let _ = message.send();
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn text_of<S: capnp::message::ReaderSegments>(message: &capnp::message::Reader<S>) -> String {
    let text: capnp::text::Reader = message.get_root().expect("a text root");
    text.to_string().expect("utf-8")
}

fn texts_in(bytes: &[u8]) -> Vec<String> {
    let mut rest = bytes;
    let mut texts = Vec::new();
    while !rest.is_empty() {
        let message =
            capnp::serialize::read_message_from_flat_slice(&mut rest, ReaderOptions::new())
                .expect("whole messages");
        texts.push(text_of(&message));
    }
    texts
}

fn framed(text: &str) -> Vec<u8> {
    let mut message = Builder::new_default();
    message.set_root(text).expect("set root text");
    capnp::serialize::write_message_to_words(&message)
}

#[tokio::test]
async fn one_flush_per_burst_and_none_held_back() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let recording = Recording::default();
            let mut network = network(recording.clone());
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");

            for i in 0..200 {
                send(&mut connection, &format!("message {i}"));
            }
            settle().await;
            {
                let r = recording.0.borrow();
                assert_eq!(texts_in(&r.bytes).len(), 200);
                assert_eq!(r.flushes, 1, "one flush for the whole burst");
                assert_eq!(r.writes, 1, "the burst fits one buffer, so one write");
            }

            send(&mut connection, "alone");
            settle().await;
            {
                let r = recording.0.borrow();
                assert_eq!(texts_in(&r.bytes).len(), 201);
                assert_eq!(r.flushes, 2, "a lone message is flushed without waiting");
            }
            drop(connection);
            driver.abort();
        })
        .await;
}

#[tokio::test]
async fn a_large_message_keeps_its_place() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let recording = Recording::default();
            let mut network = network(recording.clone());
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");

            let large = "x".repeat(3 * BUFFER_BYTES);
            send(&mut connection, "before");
            send(&mut connection, &large);
            send(&mut connection, "after");
            settle().await;
            {
                let r = recording.0.borrow();
                assert_eq!(texts_in(&r.bytes), ["before", large.as_str(), "after"]);
                assert_eq!(r.flushes, 1);
            }
            drop(connection);
            driver.abort();
        })
        .await;
}

#[tokio::test]
async fn reads_reassemble_messages_across_chunks() {
    let large = "y".repeat(2 * BUFFER_BYTES);
    let mut bytes = framed("first");
    bytes.extend(framed(&large));
    bytes.extend(framed("last"));
    let mut input = Chunked::inbound(bytes.chunks(1000).map(<[u8]>::to_vec).collect());
    let mut texts = Vec::new();
    while let Some(message) =
        capnp_futures::serialize::try_read_message(&mut input, ReaderOptions::new())
            .await
            .expect("read message")
    {
        texts.push(text_of(&message));
    }
    assert_eq!(texts, ["first", large.as_str(), "last"]);
}

#[tokio::test]
async fn an_idle_read_holds_no_buffer() {
    let mut input = Chunked::inbound(VecDeque::from([vec![1, 2, 3]]));
    let mut one = [0u8; 1];
    input.read_exact(&mut one).await.expect("read one");
    assert!(input.buffer.capacity() > 0, "two bytes are still buffered");
    let mut two = [0u8; 2];
    input.read_exact(&mut two).await.expect("read two");
    assert_eq!(two, [2, 3]);
    assert!(futures::poll!(input.read(&mut one)).is_pending());
    assert_eq!(input.buffer.capacity(), 0);
}

#[test]
fn max_message_matches_the_reader_limit() {
    assert_eq!(
        crate::default_reader_options().traversal_limit_in_words,
        Some(MAX_MESSAGE_BYTES / 8)
    );
}

/// A write half that accepts nothing until opened.
#[derive(Clone, Default)]
struct Gate(Rc<RefCell<(bool, Option<Waker>)>>);

impl Gate {
    fn open(&self) {
        let mut gate = self.0.borrow_mut();
        gate.0 = true;
        if let Some(waker) = gate.1.take() {
            waker.wake();
        }
    }

    fn poll_open(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut gate = self.0.borrow_mut();
        if gate.0 {
            return Poll::Ready(());
        }
        gate.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_open(cx));
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_open(cx));
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_open(cx));
        Poll::Ready(Ok(()))
    }
}

fn bounded<R: AsyncRead + Unpin + 'static>(
    reader: R,
    writer: Gate,
    bounds: SendBounds,
) -> VatNetwork<R> {
    VatNetwork::new(
        reader,
        writer,
        Side::Server,
        ReaderOptions::new(),
        Some(bounds),
    )
}

#[tokio::test]
async fn answers_past_the_pause_mark_still_queue() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let bounds = SendBounds {
                pause_reading_at: 4 * 1024,
                stall_deadline: Duration::from_secs(3600),
            };
            let gate = Gate::default();
            let mut network = bounded(NeverRead, gate.clone(), bounds);
            let watch = network.watch();
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");
            let text = "x".repeat(1000);
            for _ in 0..64 {
                send(&mut connection, &text);
                settle().await;
            }
            assert_eq!(
                watch.overrun(),
                None,
                "a peer owed answers is not given up on"
            );
            assert!(watch.peak_queued() >= 64 * 1000, "{}", watch.peak_queued());
            gate.open();
            settle().await;
            assert_eq!(watch.overrun(), None);
            drop(connection);
            driver.abort();
        })
        .await;
}

#[tokio::test]
async fn reading_pauses_at_the_mark_until_it_drains() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let bounds = SendBounds {
                pause_reading_at: 4 * 1024,
                stall_deadline: Duration::from_secs(3600),
            };
            let gate = Gate::default();
            let calls = Chunked {
                chunks: VecDeque::from([framed("a call")]),
                waited: false,
            };
            let mut network = bounded(calls, gate.clone(), bounds);
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");
            let text = "x".repeat(1000);
            for _ in 0..8 {
                send(&mut connection, &text);
            }
            settle().await;
            let mut reading = connection.receive_incoming_message();
            settle().await;
            assert!(
                futures::poll!(&mut reading).is_pending(),
                "a call waiting while the answers are queued past the mark is not read"
            );
            gate.open();
            let call = reading
                .await
                .expect("read call")
                .expect("the call, once the queue drains");
            let text: capnp::text::Reader =
                call.get_body().expect("body").get_as().expect("text root");
            assert_eq!(text.to_str().expect("utf8"), "a call");
            drop(connection);
            driver.abort();
        })
        .await;
}

#[tokio::test]
async fn a_stalled_stream_is_abandoned_at_its_deadline() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let bounds = SendBounds {
                pause_reading_at: 1024 * 1024,
                stall_deadline: Duration::from_millis(100),
            };
            let mut network = bounded(NeverRead, Gate::default(), bounds);
            let watch = network.watch();
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");
            send(&mut connection, "unread");
            settle().await;
            assert_eq!(watch.overrun(), None, "not before the deadline");
            let reading = connection.receive_incoming_message();
            let read = tokio::time::timeout(Duration::from_secs(5), reading)
                .await
                .expect("the read ends with the connection");
            assert!(matches!(watch.overrun(), Some(Overrun::Stalled { .. })));
            assert_eq!(
                read.err().map(|e| e.kind),
                Some(capnp::ErrorKind::Overloaded)
            );
            drop(connection);
            let ended = driver.await.expect("driver join");
            assert_eq!(
                ended.expect_err("driver returns overload").kind,
                capnp::ErrorKind::Overloaded
            );
        })
        .await;
}

#[tokio::test]
async fn charged_what_it_holds_and_windows_it_fills() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let bounds = SendBounds {
                pause_reading_at: 4 * 1024,
                stall_deadline: Duration::from_secs(3600),
            };
            let windows = TransportWindows {
                send: 1000,
                stream_receive: 500,
            };
            let budget = crate::budget::PeerBudget::new(1 << 30);
            let gate = Gate::default();
            let mut network = bounded(NeverRead, gate.clone(), bounds)
                .charged_to(Rc::new(budget.join()), windows);
            let watch = network.watch();
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");
            let text = "x".repeat(1000);
            for _ in 0..8 {
                send(&mut connection, &text);
            }
            settle().await;
            let queued = watch.peak_queued();
            assert!(queued >= bounds.pause_reading_at);
            assert_eq!(
                watch.charged(),
                queued + windows.send + windows.stream_receive,
                "the queue, and both windows while the stream takes nothing and reading is paused"
            );
            assert_eq!(budget.charged(), watch.charged());
            gate.open();
            settle().await;
            assert_eq!(watch.charged(), 0, "a drained connection holds nothing");
            assert_eq!(budget.charged(), 0);
            drop(connection);
            driver.abort();
        })
        .await;
}

#[tokio::test]
async fn budget_shedding_abandons_network_with_shed_overrun() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let bounds = SendBounds {
                pause_reading_at: 1024 * 1024,
                stall_deadline: Duration::from_secs(3600),
            };
            let windows = TransportWindows {
                send: 0,
                stream_receive: 0,
            };
            let budget = crate::budget::PeerBudget::new(2048);
            let gate = Gate::default();
            let mut network =
                bounded(NeverRead, gate, bounds).charged_to(Rc::new(budget.join()), windows);
            let watch = network.watch();
            let driver = tokio::task::spawn_local(network.drive_until_shutdown());
            let mut connection = network.accept().await.expect("accept");

            let text = "z".repeat(4096);
            send(&mut connection, &text);
            settle().await;

            assert!(matches!(watch.overrun(), Some(Overrun::Shed(_))));
            let read = connection.receive_incoming_message().await;
            assert_eq!(
                read.err().map(|e| e.kind),
                Some(capnp::ErrorKind::Overloaded)
            );
            drop(connection);
            let ended = driver.await.expect("driver join");
            assert_eq!(
                ended.expect_err("driver returns overload").kind,
                capnp::ErrorKind::Overloaded
            );
            assert_eq!(budget.charged(), 0);
        })
        .await;
}
