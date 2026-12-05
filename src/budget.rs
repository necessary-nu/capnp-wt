//! One process-wide budget of the bytes the server holds for or from its
//! peers, and what each connection is charged to it.
//!
//! A connection joins the budget once ([`PeerBudget::join`]) and keeps its
//! charge current as it changes. When a charge would take the process past
//! the budget, the connections charged the most are shed, costliest first,
//! until what remains fits, whichever thread serves them and whichever
//! connection's charge passed the budget. A shed connection stops counting
//! at once; its network sees the shed on its own serving thread and
//! abandons the connection ([`crate::vat`]).
//!
//! Charges are kept per connection in one atomic word, its top bit marking
//! the connection shed, so that every change made while the connection is
//! being shed is counted exactly once: on the budget before the shed, or on
//! what the shed is releasing after it.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

use futures::task::AtomicWaker;

const SHED: usize = 1 << (usize::BITS - 1);

/// The bytes all of a process's peers together may make it hold.
pub struct PeerBudget {
    limit: usize,
    charged: AtomicIsize,
    releasing: AtomicIsize,
    peak: AtomicUsize,
    shed: AtomicUsize,
    next_id: AtomicU64,
    members: Mutex<HashMap<u64, Arc<Shared>>>,
}

struct Shared {
    charge: AtomicUsize,
    waker: AtomicWaker,
}

impl Shared {
    fn charge(&self) -> usize {
        self.charge.load(Ordering::Acquire) & !SHED
    }
}

/// Why a connection was shed from its [`PeerBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shed {
    /// What the connection was charged when it was shed.
    pub charged: usize,
    /// The limit of the budget it was shed from.
    pub budget: usize,
}

fn to_isize_saturating(bytes: usize) -> isize {
    isize::try_from(bytes).unwrap_or(isize::MAX)
}

impl PeerBudget {
    /// Create a process-wide peer memory budget allowing up to `limit` bytes
    /// across all active connections.
    #[must_use]
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            charged: AtomicIsize::new(0),
            releasing: AtomicIsize::new(0),
            peak: AtomicUsize::new(0),
            shed: AtomicUsize::new(0),
            next_id: AtomicU64::new(0),
            members: Mutex::new(HashMap::new()),
        })
    }

    /// The configured byte limit of this budget.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The bytes charged to connections that are not being shed.
    #[must_use]
    pub fn charged(&self) -> usize {
        usize::try_from(self.counted()).unwrap_or(0)
    }

    /// The most [`Self::charged`] has ever been.
    #[must_use]
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    /// Total number of connections shed by this budget.
    #[must_use]
    pub fn shed_count(&self) -> usize {
        self.shed.load(Ordering::Relaxed)
    }

    /// Register a new connection's membership, initially charged zero bytes.
    #[must_use]
    pub fn join(self: &Arc<Self>) -> Member {
        let shared = Arc::new(Shared {
            charge: AtomicUsize::new(0),
            waker: AtomicWaker::new(),
        });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(id, shared.clone());
        Member {
            budget: self.clone(),
            shared,
            id,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Shared>>> {
        self.members
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn counted(&self) -> isize {
        self.charged.load(Ordering::Acquire) - self.releasing.load(Ordering::Acquire)
    }

    fn over(&self) -> bool {
        self.counted() > to_isize_saturating(self.limit)
    }

    fn shed_costliest(&self) {
        let members = self.lock();
        while self.over() {
            let Some(costliest) = members
                .values()
                .filter(|m| m.charge.load(Ordering::Acquire) & SHED == 0)
                .max_by_key(|m| m.charge())
            else {
                return;
            };
            let charged = costliest.charge.fetch_or(SHED, Ordering::AcqRel);
            if charged & SHED == 0 {
                self.releasing
                    .fetch_add(to_isize_saturating(charged), Ordering::AcqRel);
                self.shed.fetch_add(1, Ordering::Relaxed);
                costliest.waker.wake();
            }
        }
    }
}

/// One connection's share of a [`PeerBudget`]. It is shared by whatever
/// holds bytes for the connection on its serving thread, so it is `!Send`
/// behind an `Rc`; the budget it charges is process-wide.
pub struct Member {
    budget: Arc<PeerBudget>,
    shared: Arc<Shared>,
    id: u64,
}

impl Member {
    /// Adds `bytes` to the connection's charge, shedding the costliest
    /// connections if that takes the process past its budget.
    pub fn charge(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let delta = to_isize_saturating(bytes);
        let before = self.shared.charge.fetch_add(bytes, Ordering::AcqRel);
        let budget = &self.budget;
        let charged = budget.charged.fetch_add(delta, Ordering::AcqRel) + delta;
        if before & SHED != 0 {
            budget.releasing.fetch_add(delta, Ordering::AcqRel);
            return;
        }
        let counted =
            usize::try_from(charged - budget.releasing.load(Ordering::Acquire)).unwrap_or(0);
        if counted > budget.peak.load(Ordering::Relaxed) {
            budget.peak.fetch_max(counted, Ordering::Relaxed);
        }
        if counted > budget.limit {
            budget.shed_costliest();
        }
    }

    /// Releases `bytes` previously charged to this connection.
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let delta = to_isize_saturating(bytes);
        let before = self.shared.charge.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(before & !SHED >= bytes, "released more than was charged");
        self.budget.charged.fetch_sub(delta, Ordering::AcqRel);
        if before & SHED != 0 {
            self.budget.releasing.fetch_sub(delta, Ordering::AcqRel);
        }
    }

    /// Bytes currently charged to this connection.
    #[must_use]
    pub fn charged(&self) -> usize {
        self.shared.charge()
    }

    /// Charges `bytes` until the returned [`Reservation`] is dropped.
    #[must_use]
    pub fn reserve(self: &Rc<Self>, bytes: usize) -> Reservation {
        self.charge(bytes);
        Reservation {
            member: self.clone(),
            bytes,
        }
    }

    /// Returns whether the connection has been shed, registering `waker` to be
    /// woken when it is shed if it has not been yet.
    #[must_use]
    pub fn shed(&self, waker: &Waker) -> Option<Shed> {
        self.shared.waker.register(waker);
        self.is_shed()
    }

    /// Returns whether the connection has been shed, and what it was charged then.
    #[must_use]
    pub fn is_shed(&self) -> Option<Shed> {
        let charge = self.shared.charge.load(Ordering::Acquire);
        (charge & SHED != 0).then(|| Shed {
            charged: charge & !SHED,
            budget: self.budget.limit,
        })
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.budget.lock().remove(&self.id);
        let left = self.shared.charge.swap(0, Ordering::AcqRel);
        let bytes = to_isize_saturating(left & !SHED);
        self.budget.charged.fetch_sub(bytes, Ordering::AcqRel);
        if left & SHED != 0 {
            self.budget.releasing.fetch_sub(bytes, Ordering::AcqRel);
        }
    }
}

/// Bytes charged to a connection for as long as this reservation lives.
pub struct Reservation {
    member: Rc<Member>,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.member.release(self.bytes);
    }
}

#[cfg(test)]
mod tests;
