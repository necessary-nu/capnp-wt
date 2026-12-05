use std::sync::atomic::AtomicBool;
use std::task::Wake;

use super::*;

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn flag() -> (Arc<Flag>, Waker) {
    let flag = Arc::new(Flag(AtomicBool::new(false)));
    (flag.clone(), Waker::from(flag))
}

#[test]
fn the_costliest_is_shed_not_the_last_charged() {
    let budget = PeerBudget::new(100);
    let (a, b, c) = (budget.join(), budget.join(), budget.join());
    a.charge(60);
    b.charge(30);
    c.charge(20);
    assert!(a.is_shed().is_some(), "the costliest goes");
    assert_eq!(b.is_shed(), None);
    assert_eq!(c.is_shed(), None);
    assert_eq!(budget.charged(), 50, "a stops counting at once");
    assert_eq!(budget.shed_count(), 1);
    assert_eq!(
        a.is_shed(),
        Some(Shed {
            charged: 60,
            budget: 100,
        })
    );
}

#[test]
fn each_pass_of_the_budget_sheds_the_costliest() {
    let budget = PeerBudget::new(100);
    let (a, b, c) = (budget.join(), budget.join(), budget.join());
    a.charge(50);
    b.charge(40);
    c.charge(30);
    assert!(a.is_shed().is_some() && b.is_shed().is_none());
    b.charge(40);
    assert!(b.is_shed().is_some(), "80 is now the costliest");
    assert_eq!(c.is_shed(), None);
    assert_eq!(budget.charged(), 30);
    assert_eq!(budget.shed_count(), 2);
    assert!(
        budget.peak() <= 120,
        "never past the budget by more than one charge"
    );
}

#[test]
fn what_a_shed_connection_holds_is_counted_once() {
    let budget = PeerBudget::new(100);
    let (a, b) = (budget.join(), budget.join());
    a.charge(90);
    b.charge(20);
    assert!(a.is_shed().is_some());
    a.charge(500);
    a.release(300);
    assert_eq!(
        budget.charged(),
        20,
        "a shed connection's changes never count"
    );
    drop(a);
    assert_eq!(budget.charged(), 20);
    assert_eq!(budget.counted(), 20);
    assert_eq!(budget.releasing.load(Ordering::SeqCst), 0);
    b.release(20);
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

#[test]
fn a_reservation_is_charged_until_it_is_dropped() {
    let budget = PeerBudget::new(1000);
    let member = Rc::new(budget.join());
    let held = member.reserve(400);
    assert_eq!(budget.charged(), 400);
    drop(held);
    assert_eq!(budget.charged(), 0);
    drop(member);
    assert!(
        budget.lock().is_empty(),
        "a dropped member leaves the budget"
    );
}

#[test]
fn a_shed_connection_elsewhere_is_woken() {
    let budget = PeerBudget::new(100);
    let (woken, waker) = flag();
    let costly = budget.join();
    costly.charge(80);
    assert_eq!(costly.shed(&waker), None);
    let other = budget.clone();
    let cheaper = std::thread::spawn(move || {
        let member = other.join();
        member.charge(40);
        member
    })
    .join()
    .expect("worker thread joined");
    assert_eq!(
        cheaper.is_shed(),
        None,
        "the costlier one on the other thread goes"
    );
    assert!(woken.0.load(Ordering::SeqCst));
    assert!(costly.is_shed().is_some());
    assert_eq!(budget.charged(), 40);
}

#[test]
fn charges_from_many_threads_balance_to_nothing() {
    let budget = PeerBudget::new(usize::MAX >> 2);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let member = budget.join();
                for i in 0..10_000 {
                    member.charge(i % 97 + 1);
                    member.release(i % 97 + 1);
                }
                member.charge(7);
            })
        })
        .collect();
    for t in threads {
        t.join().expect("worker thread joined");
    }
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
    assert_eq!(budget.releasing.load(Ordering::SeqCst), 0);
}
