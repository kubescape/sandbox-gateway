//! One module thread that fires deadlines through each connection's scheduler; the SDK has no timers.

use envoy_proxy_dynamic_modules_rust_sdk::EnvoyNetworkFilterScheduler;
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

struct Entry {
    at: Instant,
    seq: u64,
    event: u64,
    scheduler: Box<dyn EnvoyNetworkFilterScheduler>,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Entry {}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}

#[derive(Default)]
struct Queue {
    heap: BinaryHeap<Reverse<Entry>>,
    seq: u64,
}

struct Timer {
    queue: Mutex<Queue>,
    wake: Condvar,
    // The thread stopped (a panic): nothing queued fires, so nothing more is queued.
    dead: AtomicBool,
}

impl Timer {
    fn new() -> Self {
        Self {
            queue: Mutex::default(),
            wake: Condvar::new(),
            dead: AtomicBool::new(false),
        }
    }
}

/// Runs the thread's body; a panic marks the timer dead instead of vanishing.
fn guarded(t: &Timer, body: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(body)).is_err() {
        t.dead.store(true, AtomicOrdering::Relaxed);
    }
}

fn timer() -> Option<&'static Timer> {
    static TIMER: OnceLock<Option<&'static Timer>> = OnceLock::new();
    *TIMER.get_or_init(|| {
        let t: &'static Timer = Box::leak(Box::new(Timer::new()));
        std::thread::Builder::new()
            .name("lb-timer".into())
            .spawn(move || guarded(t, || run(t)))
            .ok()
            .map(|_| t)
    })
}

fn run(t: &Timer) {
    let mut q = t.queue.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let now = Instant::now();
        let next = q.heap.peek().map(|Reverse(e)| e.at);
        match next {
            None => q = t.wake.wait(q).unwrap_or_else(PoisonError::into_inner),
            Some(at) if at <= now => {
                if let Some(Reverse(e)) = q.heap.pop() {
                    drop(q);
                    // A connection already gone makes this a no-op.
                    e.scheduler.commit(e.event);
                    drop(e);
                    q = t.queue.lock().unwrap_or_else(PoisonError::into_inner);
                }
            }
            Some(at) => {
                q = t
                    .wake
                    .wait_timeout(q, at.saturating_duration_since(now))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
    }
}

/// Commits `event` through `scheduler` once `delay` has passed; false when the timer thread is not running.
pub fn after(delay: Duration, event: u64, scheduler: Box<dyn EnvoyNetworkFilterScheduler>) -> bool {
    timer().is_some_and(|t| push(t, delay, event, scheduler))
}

fn push(
    t: &Timer,
    delay: Duration,
    event: u64,
    scheduler: Box<dyn EnvoyNetworkFilterScheduler>,
) -> bool {
    if t.dead.load(AtomicOrdering::Relaxed) {
        return false;
    }
    let at = Instant::now()
        .checked_add(delay)
        .unwrap_or_else(Instant::now);
    let mut q = t.queue.lock().unwrap_or_else(PoisonError::into_inner);
    q.seq = q.seq.wrapping_add(1);
    let seq = q.seq;
    q.heap.push(Reverse(Entry {
        at,
        seq,
        event,
        scheduler,
    }));
    drop(q);
    t.wake.notify_one();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_proxy_dynamic_modules_rust_sdk::network::MockEnvoyNetworkFilterScheduler;

    fn scheduler() -> Box<dyn EnvoyNetworkFilterScheduler> {
        Box::new(MockEnvoyNetworkFilterScheduler::new())
    }

    #[test]
    fn a_panic_in_the_thread_marks_the_timer_dead_and_stops_queueing() {
        let t = Timer::new();
        assert!(push(&t, Duration::from_secs(60), 1, scheduler()));
        guarded(&t, || panic!("timer: test panic"));
        assert!(t.dead.load(AtomicOrdering::Relaxed));
        assert!(!push(&t, Duration::from_secs(60), 1, scheduler()));
        assert_eq!(t.queue.lock().unwrap().heap.len(), 1);
    }

    #[test]
    fn a_body_that_returns_leaves_the_timer_alive() {
        let t = Timer::new();
        guarded(&t, || ());
        assert!(!t.dead.load(AtomicOrdering::Relaxed));
    }
}
