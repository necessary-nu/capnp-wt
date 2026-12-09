//! Two-party `capnp_rpc::VatNetwork` over a single bidirectional stream
//! (WebTransport, iroh, or any `tokio::io` pair).
//!
//! Speaks `capnp-rpc`'s exact two-party wire protocol (interoperable with
//! `capnp_rpc::twoparty::VatNetwork` used by browser `wasm32` clients) while
//! optimizing byte movement for QUIC streams:
//!
//! - Buffers small reads and writes and flushes only when no further message is
//!   queued: messages queued while the stream is busy share one write/flush,
//!   while a lone message goes out immediately.
//! - Neither buffer outlives the burst it serves, so an idle connection holds
//!   zero buffer allocation.
//! - On servers, bounds slow or stalled readers ([`SendBounds`]): pauses
//!   reading incoming calls once outbound queued bytes hit
//!   [`SendBounds::pause_reading_at`], and abandons the connection if the
//!   stream takes no bytes for [`SendBounds::stall_deadline`].
//! - Inspects RPC message headers just far enough to count unfinished answers
//!   and abandons peers exceeding [`AnswerBounds`].
//! - When charged to a process-wide [`PeerBudget`](crate::budget::PeerBudget),
//!   keeps the connection's memory charge current (including QUIC send/receive
//!   windows) and abandons the connection when shed.

mod answers;

pub use answers::{AnswerBounds, MEASURED_BYTES_PER_UNFINISHED, Unfinished};

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use capnp::capability::Promise;
use capnp::message::{Builder, HeapAllocator, ReaderOptions};
use capnp_rpc::rpc_capnp::message as rpc_message;
use capnp_rpc::rpc_twoparty_capnp::Side;
use futures::channel::oneshot;
use futures::{FutureExt, TryFutureExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::compat::TokioAsyncWriteCompatExt;

use crate::budget::{Member, Shed};

/// The most either half buffers. A message this large is written straight
/// through, and a read this large goes straight into its message.
const BUFFER_BYTES: usize = 64 * 1024;

type Message = Rc<Builder<HeapAllocator>>;

/// The largest message `capnp-wt` reads by default ([`crate::default_reader_options`]'s
/// 8 MiB traversal limit), and therefore the largest answer a peer can take.
pub const MAX_MESSAGE_BYTES: usize = crate::TRAVERSAL_LIMIT_WORDS * 8;

/// How one connection holds back, and gives up on, a peer that does not
/// read its responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendBounds {
    /// Queued bytes at which the peer's next message is not read until the
    /// queue drains back below this threshold.
    pub pause_reading_at: usize,
    /// How long bytes may wait while the stream takes none before the
    /// connection is abandoned.
    pub stall_deadline: Duration,
}

impl SendBounds {
    /// Default server bounds (1 MiB read-pause watermark, 10 s stall deadline).
    ///
    /// The outbound queue grows only once the peer's own QUIC flow-control
    /// window fills, so a reading peer seldom leaves a megabyte queued.
    /// Answers to calls already read before pausing continue to queue, while
    /// the process [`PeerBudget`](crate::budget::PeerBudget) sheds the
    /// costliest connection if aggregate memory exceeds the server budget.
    pub const SERVER: Self = Self {
        pause_reading_at: 1024 * 1024,
        stall_deadline: Duration::from_secs(10),
    };
}

/// QUIC transport windows the QUIC stack (quinn under `wtransport`, noq under
/// iroh) may fill for a connection with bytes `capnp-wt` cannot count
/// directly, charged while those windows may be full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportWindows {
    /// The connection's send window, charged while its stream takes nothing.
    pub send: usize,
    /// One stream's receive window, charged for the RPC stream while reading
    /// from the peer is paused.
    pub stream_receive: usize,
}

/// Why a connection was abandoned by [`VatNetwork`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Overrun {
    /// The stream took no bytes for [`SendBounds::stall_deadline`].
    Stalled {
        /// Bytes queued when the stall deadline expired.
        queued: usize,
        /// The stall deadline that elapsed.
        deadline: Duration,
    },
    /// One more answer would have exceeded [`AnswerBounds`].
    Unfinished(Unfinished),
    /// The process [`PeerBudget`](crate::budget::PeerBudget) shed this
    /// connection as among its costliest.
    Shed(Shed),
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Overrun::Stalled { queued, deadline } => write!(
                f,
                "the peer is not reading: {queued} bytes queued for it and none taken for {}s",
                deadline.as_secs()
            ),
            Overrun::Unfinished(unfinished) => unfinished.fmt(f),
            Overrun::Shed(shed) => write!(
                f,
                "the server is over the {}-byte budget for what its peers make it hold, and this \
                 peer was among the costliest, at {} bytes",
                shed.budget, shed.charged
            ),
        }
    }
}

/// Read-only observer for a [`VatNetwork`] connection's queue depth, budget
/// charge, and abandonment reason.
#[derive(Clone)]
pub struct Watch(Rc<RefCell<Outbound>>);

impl Watch {
    /// Why the connection was abandoned, if it was abandoned due to bounds or
    /// budget shedding.
    #[must_use]
    pub fn overrun(&self) -> Option<Overrun> {
        self.0.borrow().overrun.clone()
    }

    /// Peak number of outbound bytes queued at once during the connection's life.
    #[must_use]
    pub fn peak_queued(&self) -> usize {
        self.0.borrow().peak
    }

    /// Current bytes charged to this connection's [`PeerBudget`](crate::budget::PeerBudget).
    #[must_use]
    pub fn charged(&self) -> usize {
        self.0.borrow().charging.as_ref().map_or(0, |c| c.published)
    }
}

/// A connection's membership of its process's budget, and what it last
/// published to that budget.
struct Charging {
    member: Rc<Member>,
    windows: TransportWindows,
    published: usize,
}

/// Messages waiting for the writer, with their serialized sizes, and the
/// wake-ups of the writer and of a paused reader.
#[derive(Default)]
struct Outbound {
    queue: VecDeque<(Message, usize, oneshot::Sender<()>)>,
    queued: usize,
    peak: usize,
    bounds: Option<SendBounds>,
    overrun: Option<Overrun>,
    shutdown: Option<(capnp::Result<()>, oneshot::Sender<()>)>,
    writer: Option<Waker>,
    reader: Option<Waker>,
    closed: bool,
    answer_bounds: Option<AnswerBounds>,
    answers: Option<answers::Answers>,
    charging: Option<Charging>,
    /// Bytes read off the stream that are not yet part of a whole message.
    reading: usize,
    /// Whether the stream has refused bytes and taken none since.
    stalled: bool,
}

impl Outbound {
    /// The writer has stopped: release queued state and unblock any pending
    /// `capnp-rpc` shutdown promise.
    fn close(&mut self) {
        self.closed = true;
        self.queue.clear();
        self.queued = 0;
        if let Some(answers) = &mut self.answers {
            answers.clear();
        }
        self.reading = 0;
        self.stalled = false;
        self.recharge();
        if let Some((_, done)) = self.shutdown.take() {
            let _ = done.send(());
        }
    }

    /// Update the process budget with everything this connection currently
    /// holds plus any QUIC transport windows it may be filling.
    fn recharge(&mut self) {
        let paused = self.reading_paused();
        let held =
            self.queued + self.answers.as_ref().map_or(0, answers::Answers::bytes) + self.reading;
        let Some(charging) = &mut self.charging else {
            return;
        };
        let windows = charging.windows;
        let charge = held
            + if paused { windows.stream_receive } else { 0 }
            + if self.stalled { windows.send } else { 0 };
        if charge > charging.published {
            charging.member.charge(charge - charging.published);
        } else {
            charging.member.release(charging.published - charge);
        }
        charging.published = charge;
        if let Some(shed) = charging.member.is_shed() {
            self.abandon(Overrun::Shed(shed));
        }
    }

    /// Abandons the connection if its budget has shed it, registering `cx` to
    /// be woken if it is shed later.
    fn poll_shed(&mut self, cx: &Context<'_>) {
        let shed = self
            .charging
            .as_ref()
            .and_then(|c| c.member.shed(cx.waker()));
        if let Some(shed) = shed {
            self.abandon(Overrun::Shed(shed));
        }
    }

    fn wake_writer(&mut self) {
        if let Some(waker) = self.writer.take() {
            waker.wake();
        }
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }

    fn abandon(&mut self, overrun: Overrun) {
        self.overrun.get_or_insert(overrun);
        self.wake_writer();
        self.wake_reader();
    }

    fn reading_paused(&self) -> bool {
        self.bounds
            .is_some_and(|b| self.queued >= b.pause_reading_at && self.overrun.is_none())
    }

    fn written(&mut self, size: usize) {
        let paused = self.reading_paused();
        self.queued -= size;
        if paused && !self.reading_paused() {
            self.wake_reader();
        }
        self.recharge();
    }

    /// The stream has refused bytes (`true`) or accepted them again (`false`).
    fn set_stalled(&mut self, stalled: bool) {
        if self.stalled != stalled {
            self.stalled = stalled;
            self.recharge();
        }
    }

    /// `message` of `size` bytes has been read from the peer.
    fn received(&mut self, message: &dyn capnp_rpc::IncomingMessage, size: usize, left: usize) {
        self.reading = left;
        if let Some(answers) = &mut self.answers
            && let Ok(root) = message
                .get_body()
                .and_then(|b| b.get_as::<rpc_message::Reader>())
        {
            answers.received(root, size);
        }
        self.recharge();
    }

    /// Queues `message` of `size` bytes for the writer, unless the connection
    /// is already closed or abandoned.
    fn enqueue(
        &mut self,
        message: Builder<HeapAllocator>,
        size: usize,
        done: oneshot::Sender<()>,
    ) -> Message {
        if !self.closed && self.overrun.is_none() {
            self.sending(&message, size);
        }
        let message = Rc::new(message);
        if self.closed || self.overrun.is_some() {
            return message;
        }
        self.queued += size;
        self.peak = self.peak.max(self.queued);
        self.queue.push_back((message.clone(), size, done));
        self.wake_writer();
        self.recharge();
        message
    }

    /// `message` of `size` bytes is being sent to the peer.
    fn sending(&mut self, message: &Builder<HeapAllocator>, size: usize) {
        let bounds = self.answer_bounds;
        let Some(answers) = &mut self.answers else {
            return;
        };
        let Ok(root) = message.get_root_as_reader::<rpc_message::Reader>() else {
            return;
        };
        if let Some(unfinished) = answers.sent(root, size, bounds) {
            self.abandon(Overrun::Unfinished(unfinished));
        }
    }

    fn overrun_error(&self) -> Option<io::Error> {
        self.overrun
            .as_ref()
            .map(|o| io::Error::new(io::ErrorKind::TimedOut, o.to_string()))
    }
}

/// The write half, abandoning the connection once it has taken no bytes for
/// the stall deadline while bytes wait, and giving up immediately if the
/// connection is abandoned for any reason.
struct Watched<W> {
    inner: W,
    outbound: Rc<RefCell<Outbound>>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<W> Watched<W> {
    fn after<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            if self.timer.take().is_some() {
                self.outbound.borrow_mut().set_stalled(false);
            }
            return poll;
        }
        let mut out = self.outbound.borrow_mut();
        let Some(deadline) = out.bounds.map(|b| b.stall_deadline) else {
            return Poll::Pending;
        };
        if let Some(e) = out.overrun_error() {
            return Poll::Ready(Err(e));
        }
        out.writer = Some(cx.waker().clone());
        out.set_stalled(true);
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(deadline)));
        if timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        let overrun = Overrun::Stalled {
            queued: out.queued,
            deadline,
        };
        let err = io::Error::new(io::ErrorKind::TimedOut, overrun.to_string());
        out.abandon(overrun);
        Poll::Ready(Err(err))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Watched<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.after(cx, poll)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.after(cx, poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.after(cx, poll)
    }
}

enum Next {
    Write(Message, usize, oneshot::Sender<()>),
    Flush,
    Shutdown(capnp::Result<()>, oneshot::Sender<()>),
    Abandon,
}

async fn write_loop<W: AsyncWrite + Unpin>(
    outbound: Rc<RefCell<Outbound>>,
    stream: W,
) -> capnp::Result<()> {
    let mut stream = Watched {
        inner: stream,
        outbound: outbound.clone(),
        timer: None,
    };
    let mut batch = Vec::new();
    let mut dirty = false;
    let result = loop {
        let next = futures::future::poll_fn(|cx| {
            let mut out = outbound.borrow_mut();
            if out.overrun.is_some() {
                return Poll::Ready(Next::Abandon);
            }
            if let Some((message, size, done)) = out.queue.pop_front() {
                return Poll::Ready(Next::Write(message, size, done));
            }
            if dirty {
                return Poll::Ready(Next::Flush);
            }
            if let Some((result, done)) = out.shutdown.take() {
                return Poll::Ready(Next::Shutdown(result, done));
            }
            out.writer = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        match next {
            Next::Write(message, size, done) => {
                if let Err(e) = write(&mut stream, &mut batch, &message, size, &outbound).await {
                    break Err(e);
                }
                dirty = true;
                let _ = done.send(());
            }
            // Flushed only once the queue is empty, so every message queued
            // while the stream was busy shares one write.
            Next::Flush => {
                let flushed = flush(&mut stream, &mut batch, &outbound).await;
                batch = Vec::new();
                if let Err(e) = flushed {
                    break Err(e.into());
                }
                dirty = false;
            }
            Next::Shutdown(result, done) => {
                let closed = stream.shutdown().await;
                let _ = done.send(());
                break result.and(closed.map_err(capnp::Error::from));
            }
            Next::Abandon => break Ok(()),
        }
    };
    let mut out = outbound.borrow_mut();
    out.close();
    match &out.overrun {
        Some(overrun) => Err(capnp::Error::overloaded(overrun.to_string())),
        None => result,
    }
}

/// Adds `message` to the burst's batch, which goes to the stream whenever it
/// fills. A message as large as the buffer is never copied: the batch goes
/// first, then the message straight from its segments.
async fn write<W: AsyncWrite + Unpin>(
    stream: &mut W,
    batch: &mut Vec<u8>,
    message: &Builder<HeapAllocator>,
    size: usize,
    outbound: &RefCell<Outbound>,
) -> capnp::Result<()> {
    if size >= BUFFER_BYTES {
        send_batch(stream, batch, outbound).await?;
        capnp_futures::serialize::write_message((&mut *stream).compat_write(), message).await?;
        outbound.borrow_mut().written(size);
        return Ok(());
    }
    if batch.capacity() == 0 {
        batch.reserve(BUFFER_BYTES);
    }
    capnp::serialize::write_message(&mut *batch, message)?;
    if batch.len() >= BUFFER_BYTES {
        send_batch(stream, batch, outbound).await?;
    }
    Ok(())
}

/// Hands the batch to the stream. Its messages count as queued until the
/// stream has taken them, so the batch stays inside the bounds.
async fn send_batch<W: AsyncWrite + Unpin>(
    stream: &mut W,
    batch: &mut Vec<u8>,
    outbound: &RefCell<Outbound>,
) -> io::Result<()> {
    stream.write_all(batch).await?;
    outbound.borrow_mut().written(batch.len());
    batch.clear();
    Ok(())
}

async fn flush<W: AsyncWrite + Unpin>(
    stream: &mut W,
    batch: &mut Vec<u8>,
    outbound: &RefCell<Outbound>,
) -> io::Result<()> {
    send_batch(stream, batch, outbound).await?;
    stream.flush().await
}

/// The read half, through a buffer that is released whenever the stream has
/// nothing more to give. What it takes from the stream counts as held for
/// the peer until it forms a whole message.
struct Inbound<R> {
    stream: R,
    buffer: BytesMut,
    outbound: Option<Rc<RefCell<Outbound>>>,
}

impl<R> Inbound<R> {
    fn taken(&self, bytes: usize) {
        if let Some(outbound) = &self.outbound
            && bytes > 0
        {
            let mut out = outbound.borrow_mut();
            out.reading += bytes;
            out.recharge();
        }
    }
}

impl<R: AsyncRead + Unpin> futures::io::AsyncRead for Inbound<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.buffer.is_empty() {
            if out.len() >= BUFFER_BYTES {
                let mut direct = ReadBuf::new(out);
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut direct))?;
                this.taken(direct.filled().len());
                return Poll::Ready(Ok(direct.filled().len()));
            }
            this.buffer.reserve(BUFFER_BYTES);
            match tokio_util::io::poll_read_buf(Pin::new(&mut this.stream), cx, &mut this.buffer) {
                Poll::Ready(Ok(n)) => this.taken(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.buffer = BytesMut::new();
                    return Poll::Pending;
                }
            }
        }
        let n = out.len().min(this.buffer.len());
        out[..n].copy_from_slice(&this.buffer[..n]);
        this.buffer.advance(n);
        Poll::Ready(Ok(n))
    }
}

struct OutgoingMessage {
    message: Builder<HeapAllocator>,
    outbound: Rc<RefCell<Outbound>>,
}

impl capnp_rpc::OutgoingMessage for OutgoingMessage {
    fn get_body(&mut self) -> capnp::Result<capnp::any_pointer::Builder<'_>> {
        self.message.get_root()
    }

    fn get_body_as_reader(&self) -> capnp::Result<capnp::any_pointer::Reader<'_>> {
        self.message.get_root_as_reader()
    }

    fn send(self: Box<Self>) -> (Promise<(), capnp::Error>, Message) {
        let Self { message, outbound } = *self;
        let size = capnp::serialize::compute_serialized_size_in_words(&message) * 8;
        let (done, written) = oneshot::channel();
        let message = outbound.borrow_mut().enqueue(message, size, done);
        let written =
            written.map_err(|_| capnp::Error::disconnected("the stream has closed".into()));
        (Promise::from_future(written), message)
    }

    fn take(self: Box<Self>) -> Builder<HeapAllocator> {
        self.message
    }

    fn size_in_words(&self) -> usize {
        self.message.size_in_words()
    }
}

struct IncomingMessage(capnp::message::Reader<capnp::serialize::OwnedSegments>);

impl capnp_rpc::IncomingMessage for IncomingMessage {
    fn get_body(&self) -> capnp::Result<capnp::any_pointer::Reader<'_>> {
        self.0.get_root()
    }
}

struct ConnectionInner<R> {
    input: Rc<RefCell<Option<Inbound<R>>>>,
    outbound: Rc<RefCell<Outbound>>,
    side: Side,
    options: ReaderOptions,
    on_disconnect: Option<oneshot::Sender<()>>,
}

impl<R> Drop for ConnectionInner<R> {
    fn drop(&mut self) {
        if let Some(fulfiller) = self.on_disconnect.take() {
            let _ = fulfiller.send(());
        }
    }
}

struct Connection<R> {
    inner: Rc<RefCell<ConnectionInner<R>>>,
}

/// Resolves once reading may proceed: immediately unless the peer's answers
/// have queued up to the pause watermark, and then once they drain below it.
async fn reading_allowed(outbound: &RefCell<Outbound>) {
    futures::future::poll_fn(|cx| {
        let mut out = outbound.borrow_mut();
        out.poll_shed(cx);
        if out.reading_paused() {
            out.reader = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

async fn abandoned(outbound: &RefCell<Outbound>) -> Overrun {
    futures::future::poll_fn(|cx| {
        let mut out = outbound.borrow_mut();
        out.poll_shed(cx);
        if let Some(overrun) = &out.overrun {
            Poll::Ready(overrun.clone())
        } else {
            out.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    })
    .await
}

impl<R: AsyncRead + Unpin + 'static> capnp_rpc::Connection<Side> for Connection<R> {
    fn get_peer_vat_id(&self) -> Side {
        self.inner.borrow().side
    }

    fn new_outgoing_message(
        &mut self,
        first_segment_word_size: u32,
    ) -> Box<dyn capnp_rpc::OutgoingMessage> {
        Box::new(OutgoingMessage {
            message: Builder::new(
                HeapAllocator::new().first_segment_words(first_segment_word_size),
            ),
            outbound: self.inner.borrow().outbound.clone(),
        })
    }

    fn receive_incoming_message(
        &mut self,
    ) -> Promise<Option<Box<dyn capnp_rpc::IncomingMessage>>, capnp::Error> {
        let inner = self.inner.borrow();
        let options = inner.options;
        let slot = inner.input.clone();
        let outbound = inner.outbound.clone();
        let Some(mut input) = slot.borrow_mut().take() else {
            return Promise::err(capnp::Error::failed(
                "a second read was started before the first finished".into(),
            ));
        };
        Promise::from_future(async move {
            // A peer that keeps calling without reading answers is held back
            // here, by its own flow control, until the queue drains.
            reading_allowed(&outbound).await;
            // An abandoned connection reads nothing more, so capnp-rpc ends
            // it even while the peer sends nothing. The abandonment is polled
            // first: calls already buffered would otherwise keep being read.
            let reading = capnp_futures::serialize::try_read_message(&mut input, options);
            let message =
                match futures::future::select(Box::pin(abandoned(&outbound)), Box::pin(reading))
                    .await
                {
                    futures::future::Either::Left((overrun, _)) => {
                        return Err(capnp::Error::overloaded(overrun.to_string()));
                    }
                    futures::future::Either::Right((read, _)) => read?,
                };
            let message = message.map(IncomingMessage);
            if let Some(message) = &message {
                let size = message.0.size_in_words() * 8;
                outbound
                    .borrow_mut()
                    .received(message, size, input.buffer.len());
            }
            *slot.borrow_mut() = Some(input);
            Ok(message.map(|m| Box::new(m) as Box<dyn capnp_rpc::IncomingMessage>))
        })
    }

    fn shutdown(&mut self, result: capnp::Result<()>) -> Promise<(), capnp::Error> {
        let (done, shut) = oneshot::channel();
        {
            let outbound = self.inner.borrow().outbound.clone();
            let mut out = outbound.borrow_mut();
            if out.closed {
                return Promise::ok(());
            }
            out.shutdown = Some((result, done));
            out.wake_writer();
        }
        Promise::from_future(
            shut.map_err(|_| capnp::Error::disconnected("the stream has closed".into())),
        )
    }
}

/// `capnp-rpc` two-party `VatNetwork` over a `tokio::io` read half and write half.
pub struct VatNetwork<R: AsyncRead + Unpin + 'static> {
    connection: Option<Connection<R>>,
    weak: Weak<RefCell<ConnectionInner<R>>>,
    driver: futures::future::Shared<Promise<(), capnp::Error>>,
    side: Side,
}

impl<R: AsyncRead + Unpin + 'static> VatNetwork<R> {
    /// Create a network over `input` and `output`.
    ///
    /// Pass `bounds: None` for a peer trusted to read (such as a client talking
    /// to its server), or `Some(SendBounds::SERVER)` on a server.
    #[must_use]
    pub fn new<W: AsyncWrite + Unpin + 'static>(
        input: R,
        output: W,
        side: Side,
        options: ReaderOptions,
        bounds: Option<SendBounds>,
    ) -> Self {
        let outbound = Rc::new(RefCell::new(Outbound {
            bounds,
            ..Outbound::default()
        }));
        let (on_disconnect, disconnected) = oneshot::channel::<()>();
        let writing = write_loop(outbound.clone(), output);
        // The driver ends with the writer's result once the connection is
        // also gone, matching capnp-rpc's built-in twoparty network.
        let driver = Promise::from_future(
            writing.then(move |result| disconnected.then(move |_| futures::future::ready(result))),
        )
        .shared();
        let inner = Rc::new(RefCell::new(ConnectionInner {
            input: Rc::new(RefCell::new(Some(Inbound {
                stream: input,
                buffer: BytesMut::new(),
                outbound: None,
            }))),
            outbound,
            side,
            options,
            on_disconnect: Some(on_disconnect),
        }));
        Self {
            weak: Rc::downgrade(&inner),
            connection: Some(Connection { inner }),
            driver,
            side,
        }
    }

    /// Return a [`Watch`] observer for inspecting queue depth, budget charge,
    /// and abandonment reason during or after the RPC session.
    #[must_use]
    pub fn watch(&self) -> Watch {
        Watch(self.outbound())
    }

    /// Return the same network, abandoning its connection if the peer leaves
    /// more answered calls unfinished than `bounds` allow.
    #[must_use]
    pub fn with_answer_bounds(self, bounds: AnswerBounds) -> Self {
        {
            let outbound = self.outbound();
            let mut out = outbound.borrow_mut();
            out.answer_bounds = Some(bounds);
            out.answers.get_or_insert_with(Default::default);
        }
        self
    }

    /// Return the same network, charging everything it holds for its peer to
    /// `member` of a process-wide [`PeerBudget`](crate::budget::PeerBudget),
    /// with `windows` accounting for QUIC transport buffers.
    #[must_use]
    pub fn charged_to(self, member: Rc<Member>, windows: TransportWindows) -> Self {
        {
            let outbound = self.outbound();
            let mut out = outbound.borrow_mut();
            out.answers.get_or_insert_with(Default::default);
            out.charging = Some(Charging {
                member,
                windows,
                published: 0,
            });
        }
        let input = self.inner().borrow().input.clone();
        if let Some(inbound) = &mut *input.borrow_mut() {
            inbound.outbound = Some(self.outbound());
        }
        self
    }

    fn outbound(&self) -> Rc<RefCell<Outbound>> {
        self.inner().borrow().outbound.clone()
    }

    fn inner(&self) -> Rc<RefCell<ConnectionInner<R>>> {
        self.weak
            .upgrade()
            .expect("the connection lives while the network does")
    }
}

impl<R: AsyncRead + Unpin + 'static> capnp_rpc::VatNetwork<Side> for VatNetwork<R> {
    fn connect(&mut self, host_id: Side) -> Option<Box<dyn capnp_rpc::Connection<Side>>> {
        if host_id == self.side {
            return None;
        }
        let inner = self
            .weak
            .upgrade()
            .expect("tried to reconnect a disconnected two-party vat network");
        Some(Box::new(Connection { inner }))
    }

    fn accept(&mut self) -> Promise<Box<dyn capnp_rpc::Connection<Side>>, capnp::Error> {
        match self.connection.take() {
            Some(c) => Promise::ok(Box::new(c) as Box<dyn capnp_rpc::Connection<Side>>),
            None => Promise::from_future(futures::future::pending()),
        }
    }

    fn drive_until_shutdown(&mut self) -> Promise<(), capnp::Error> {
        Promise::from_future(self.driver.clone())
    }
}

#[cfg(test)]
mod tests;
