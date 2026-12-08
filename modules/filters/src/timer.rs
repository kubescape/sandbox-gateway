//! One module thread that fires deadlines through each connection's scheduler; the SDK has no timers.

use envoy_proxy_dynamic_modules_rust_sdk::EnvoyNetworkFilterScheduler;
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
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
}

fn timer() -> Option<&'static Timer> {
    static TIMER: OnceLock<Option<&'static Timer>> = OnceLock::new();
    *TIMER.get_or_init(|| {
        let t: &'static Timer = Box::leak(Box::new(Timer {
            queue: Mutex::default(),
            wake: Condvar::new(),
        }));
        std::thread::Builder::new()
            .name("late-bytes-timer".into())
            .spawn(move || run(t))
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

/// Commits `event` through `scheduler` once `delay` has passed; false when the timer thread could not start.
pub fn after(delay: Duration, event: u64, scheduler: Box<dyn EnvoyNetworkFilterScheduler>) -> bool {
    let Some(t) = timer() else {
        return false;
    };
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
