//! Thread-per-core serving pool for `!Send` Cap'n Proto `RpcSystem`s.
//!
//! `capnp-rpc`'s `RpcSystem` and every capability it hands out are `!Send`, so
//! a connection's whole RPC world has to live on one thread. Rather than
//! serve every connection on one such thread, [`ServingThreads`] runs one
//! single-threaded Tokio runtime with a `LocalSet` per serving thread, and
//! pins each connection handed to it to one of them for the connection's
//! whole life: its capability table, its `Rc`s, and its tasks never move.
//!
//! The accept loop and the QUIC/TLS handshake run elsewhere, on the shared
//! multi-thread runtime that drives the QUIC endpoint. Only an established
//! connection (of either backend, see [`crate::transport`]) crosses to a
//! serving thread, as a `Send` value, through [`ServingThreads::hand_off`],
//! which picks the thread serving the fewest connections at that moment.

use std::future::{Future, IntoFuture};
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::Poll;

use tokio::sync::mpsc;
use wtransport::endpoint::{IncomingSession, SessionRequest};
use wtransport::error::ConnectionError;

/// Name prefix of every serving thread, followed by its zero-based index.
pub const THREAD_NAME_PREFIX: &str = "capnp-wt-serving-";

/// Default serving thread count: the CPUs this process may run on, honoring
/// container CPU quotas when available.
#[must_use]
pub fn default_thread_count() -> NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

/// Begin a WebTransport `incoming` session's handshake on the calling task
/// and return the rest of it to run anywhere.
///
/// noq answers a client's first flight, the TLS signature included, inside
/// the first poll of the incoming session and holding its endpoint's lock,
/// once the whole flight has arrived: a `ClientHello` with an `X25519MLKEM768`
/// key share spans two Initial packets, and the second, sent with the first,
/// is buffered for the session until it is polled. An accept loop that polls
/// each session once itself, before handing the rest to a task of its own,
/// takes that lock for one handshake at a time, where tasks on every worker
/// would contend for it, and with the endpoint's driver, while each one
/// signs. A second Initial that arrives only after the first poll is
/// answered by the connection's own driver instead.
///
/// An iroh accept loop needs no such help: `iroh::endpoint::Incoming::accept`
/// does that first step synchronously, so the loop calls it itself and awaits
/// the `Accepting` it returns on a task of its own.
pub async fn begin_handshake(
    incoming: IncomingSession,
) -> impl Future<Output = Result<SessionRequest, ConnectionError>> + Send + 'static {
    let mut session = incoming.into_future();
    let first = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut session).poll(cx))).await;
    async move {
        match first {
            Poll::Ready(request) => request,
            Poll::Pending => session.await,
        }
    }
}

/// A set of serving threads, each a single-threaded Tokio runtime with a
/// `LocalSet` that serves the connections pinned to it.
///
/// Dropping the last handle closes every thread's queue; each thread then
/// drops the connections it serves and exits.
pub struct ServingThreads<T> {
    shared: Arc<Shared<T>>,
}

/// A weak handle that hands connections to [`ServingThreads`] without keeping
/// them alive: a handshake still in flight when the server stops finds the
/// threads gone and drops its connection.
pub struct HandOff<T> {
    shared: Weak<Shared<T>>,
}

impl<T> Clone for HandOff<T> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

struct Shared<T> {
    lanes: Vec<Lane<T>>,
    rotor: AtomicUsize,
}

struct Lane<T> {
    queue: mpsc::UnboundedSender<(T, Pinned)>,
    pinned: Arc<AtomicUsize>,
}

/// One connection's place on its thread, counted until the connection's
/// task ends.
struct Pinned(Arc<AtomicUsize>);

impl Pinned {
    fn on(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count.clone())
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<T: Send + 'static> ServingThreads<T> {
    /// Start `threads` serving threads. `serve` runs on the thread a
    /// connection is handed to, once per connection, and the future it
    /// returns is that connection's task there; it need not be `Send`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if building a Tokio current-thread runtime or
    /// spawning an OS thread fails.
    pub fn start<F, Fut>(threads: NonZeroUsize, serve: F) -> io::Result<Self>
    where
        F: Fn(T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + 'static,
    {
        let serve = Arc::new(serve);
        let mut lanes = Vec::with_capacity(threads.get());
        for index in 0..threads.get() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let (queue, incoming) = mpsc::unbounded_channel();
            let serve = serve.clone();
            std::thread::Builder::new()
                .name(format!("{THREAD_NAME_PREFIX}{index}"))
                .spawn(move || run_thread(&runtime, incoming, &serve))?;
            lanes.push(Lane {
                queue,
                pinned: Arc::new(AtomicUsize::new(0)),
            });
        }
        Ok(Self {
            shared: Arc::new(Shared {
                lanes,
                rotor: AtomicUsize::new(0),
            }),
        })
    }

    /// Return a weak [`HandOff`] handle for tasks that establish connections.
    #[must_use]
    pub fn hand_off_handle(&self) -> HandOff<T> {
        HandOff {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Pin `connection` to the least-loaded serving thread.
    ///
    /// Returns the chosen thread's index, or `Err(connection)` if no thread
    /// is running.
    ///
    /// # Errors
    ///
    /// Returns the original `connection` if every serving thread has exited.
    pub fn hand_off(&self, connection: T) -> Result<usize, T> {
        self.shared.hand_off(connection)
    }

    /// Number of serving threads in this pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared.lanes.len()
    }

    /// Always `false`: [`ServingThreads::start`] takes a [`NonZeroUsize`].
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shared.lanes.is_empty()
    }

    /// Current number of pinned connections on each serving thread, indexed by
    /// thread index.
    #[must_use]
    pub fn loads(&self) -> Vec<usize> {
        self.shared
            .lanes
            .iter()
            .map(|lane| lane.pinned.load(Ordering::Relaxed))
            .collect()
    }
}

impl<T> HandOff<T> {
    /// Delegates to [`ServingThreads::hand_off`], returning `Err(connection)`
    /// when the serving threads have stopped.
    ///
    /// # Errors
    ///
    /// Returns the original `connection` if the serving pool has been dropped
    /// or every serving thread has exited.
    pub fn hand_off(&self, connection: T) -> Result<usize, T> {
        match self.shared.upgrade() {
            Some(shared) => shared.hand_off(connection),
            None => Err(connection),
        }
    }
}

impl<T> Shared<T> {
    fn hand_off(&self, mut connection: T) -> Result<usize, T> {
        let count = self.lanes.len();
        // Ties go to the next thread in turn, so equally loaded threads
        // fill evenly instead of the first absorbing every burst.
        let start = self.rotor.fetch_add(1, Ordering::Relaxed);
        let mut order: Vec<usize> = (0..count).map(|i| (start + i) % count).collect();
        order.sort_by_key(|&i| self.lanes[i].pinned.load(Ordering::Relaxed));
        for index in order {
            let lane = &self.lanes[index];
            let pinned = Pinned::on(&lane.pinned);
            match lane.queue.send((connection, pinned)) {
                Ok(()) => return Ok(index),
                Err(mpsc::error::SendError((back, _))) => connection = back,
            }
        }
        Err(connection)
    }
}

fn run_thread<T, F, Fut>(
    runtime: &tokio::runtime::Runtime,
    mut incoming: mpsc::UnboundedReceiver<(T, Pinned)>,
    serve: &Arc<F>,
) where
    T: 'static,
    F: Fn(T) -> Fut + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let local = tokio::task::LocalSet::new();
    local.block_on(runtime, async {
        while let Some((connection, pinned)) = incoming.recv().await {
            let task = serve(connection);
            tokio::task::spawn_local(async move {
                let _pinned = pinned;
                task.await;
            });
        }
    });
    // A connection's drop may reach for the runtime (a timer, a spawn), so
    // the thread's connections are dropped inside it.
    let _entered = runtime.enter();
    drop(local);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc as std_mpsc;
    use std::time::Duration;

    fn two() -> NonZeroUsize {
        NonZeroUsize::new(2).expect("2 is non-zero")
    }

    #[test]
    fn a_connection_stays_on_its_serving_thread() {
        let (seen, saw) = std_mpsc::channel();
        let threads = ServingThreads::start(two(), move |reply: std_mpsc::Sender<String>| {
            let seen = seen.clone();
            async move {
                let before = std::thread::current().name().map(str::to_owned);
                // A !Send value held across an await: the task is pinned.
                let local = std::rc::Rc::new(());
                tokio::time::sleep(Duration::from_millis(5)).await;
                let after = std::thread::current().name().map(str::to_owned);
                drop(local);
                let _ = seen.send((before.clone(), after));
                let _ = reply.send(before.unwrap_or_default());
            }
        })
        .expect("start serving threads");
        let (reply, answer) = std_mpsc::channel();
        threads.hand_off(reply).expect("hand off");
        let name = answer
            .recv_timeout(Duration::from_secs(5))
            .expect("thread name");
        assert!(name.starts_with(THREAD_NAME_PREFIX), "{name}");
        let (before, after) = saw.recv_timeout(Duration::from_secs(5)).expect("saw");
        assert_eq!(before, after);
    }

    #[test]
    fn connections_go_to_the_least_loaded_thread() {
        let (release, released) = tokio::sync::watch::channel(false);
        let threads = ServingThreads::start(
            NonZeroUsize::new(3).expect("3 is non-zero"),
            move |(): ()| {
                let mut released = released.clone();
                async move {
                    let _ = released.wait_for(|r| *r).await;
                }
            },
        )
        .expect("start serving threads");
        // A thread's count rises at hand-off, before it runs the task, so
        // back-to-back hand-offs already see each other.
        let placed: Vec<usize> = (0..6)
            .map(|_| threads.hand_off(()).expect("hand off"))
            .collect();
        let mut per_thread = [0usize; 3];
        for index in placed {
            per_thread[index] += 1;
        }
        assert_eq!(per_thread, [2, 2, 2]);
        assert_eq!(threads.loads(), vec![2, 2, 2]);
        release.send_replace(true);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while threads.loads().iter().sum::<usize>() > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "{:?}",
                threads.loads()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_busy_thread_is_passed_over() {
        let (release, released) = tokio::sync::watch::channel(false);
        let threads = ServingThreads::start(two(), move |hold: bool| {
            let mut released = released.clone();
            async move {
                if hold {
                    let _ = released.wait_for(|r| *r).await;
                }
            }
        })
        .expect("start serving threads");
        let busy = threads.hand_off(true).expect("hand off");
        for _ in 0..3 {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while threads.loads()[1 - busy] > 0 {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(threads.hand_off(false).expect("hand off"), 1 - busy);
        }
        release.send_replace(true);
    }

    #[test]
    fn dropping_the_threads_ends_their_connections() {
        struct Ended(std_mpsc::Sender<()>);
        impl Drop for Ended {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let (ended_tx, ended) = std_mpsc::channel::<()>();
        let threads = ServingThreads::start(two(), move |ended: Ended| async move {
            let _ended = ended;
            std::future::pending::<()>().await;
        })
        .expect("start serving threads");
        let handle = threads.hand_off_handle();
        assert!(threads.hand_off(Ended(ended_tx.clone())).is_ok());
        drop(threads);
        ended
            .recv_timeout(Duration::from_secs(5))
            .expect("connection dropped");
        assert!(handle.hand_off(Ended(ended_tx)).is_err());
    }
}
