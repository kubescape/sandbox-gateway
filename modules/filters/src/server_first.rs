//! (pod, destination) pairs whose server spoke first, so `sniff` can skip its wait for the client's bytes.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// How long a pair is remembered after it was last learned.
pub const TTL: Duration = Duration::from_secs(600);

/// Most pairs kept for the whole Envoy process.
pub const CAP: usize = 4096;

/// Most pairs one pod can hold, so no pod can fill the cache.
pub const PER_POD: usize = 64;

/// A pod's source address and the destination it connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pod: IpAddr,
    dst: SocketAddr,
}

impl Key {
    /// From Envoy's address strings; None for an address that is not an IP.
    pub fn new(pod: &str, dst: &str, port: u32) -> Option<Self> {
        let pod: IpAddr = pod.parse().ok()?;
        let dst: IpAddr = dst.parse().ok()?;
        Some(Self {
            pod: pod.to_canonical(),
            dst: SocketAddr::new(dst.to_canonical(), u16::try_from(port).ok()?),
        })
    }
}

/// A bounded map of pairs to when they expire, at most `per_pod` for each pod.
#[derive(Debug)]
pub struct Cache {
    pods: HashMap<IpAddr, Vec<(SocketAddr, Instant)>>,
    // Pairs in the order they were learned; an entry whose expiry no longer matches is stale and skipped.
    order: VecDeque<(Key, Instant)>,
    len: usize,
    cap: usize,
    per_pod: usize,
    ttl: Duration,
}

impl Cache {
    pub fn new(cap: usize, per_pod: usize, ttl: Duration) -> Self {
        Self {
            pods: HashMap::new(),
            order: VecDeque::new(),
            len: 0,
            cap,
            per_pod,
            ttl,
        }
    }

    fn expiry(&self, key: &Key) -> Option<Instant> {
        let pod = self.pods.get(&key.pod)?;
        pod.iter().find(|(d, _)| *d == key.dst).map(|&(_, e)| e)
    }

    /// Whether `key` was learned and has not expired at `now`.
    pub fn contains(&self, key: &Key, now: Instant) -> bool {
        self.expiry(key).is_some_and(|e| now < e)
    }

    /// Whether `key` has more than half its TTL left at `now`, so learning it again can wait.
    pub fn fresh(&self, key: &Key, now: Instant) -> bool {
        self.expiry(key)
            .is_some_and(|e| Some(e.saturating_duration_since(now)) > self.ttl.checked_div(2))
    }

    /// Learns `key` at `now`. A pod at its quota loses its oldest pair; a full cache, the pair learned longest ago.
    pub fn insert(&mut self, key: Key, now: Instant) {
        if self.cap == 0 || self.per_pod == 0 {
            return;
        }
        let exp = now.checked_add(self.ttl).unwrap_or(now);
        if self.expiry(&key).is_none() {
            if self
                .pods
                .get(&key.pod)
                .is_some_and(|p| p.len() >= self.per_pod)
            {
                self.drop_oldest_of(key.pod);
            }
            while self.len >= self.cap && self.drop_front() {}
        }
        let pod = self.pods.entry(key.pod).or_default();
        match pod.iter_mut().find(|(d, _)| *d == key.dst) {
            Some(entry) => entry.1 = exp,
            None => {
                pod.push((key.dst, exp));
                self.len = self.len.saturating_add(1);
            }
        }
        self.order.push_back((key, exp));
        // Refreshes leave stale entries behind; rebuild once the queue is four times the cap.
        if self.order.len() > self.cap.saturating_mul(4) {
            self.compact();
        }
    }

    /// Forgets `key`, if it is known.
    pub fn remove(&mut self, key: &Key) {
        let Some(pod) = self.pods.get_mut(&key.pod) else {
            return;
        };
        let before = pod.len();
        pod.retain(|(d, _)| *d != key.dst);
        if pod.len() < before {
            self.len = self.len.saturating_sub(1);
        }
        if pod.is_empty() {
            self.pods.remove(&key.pod);
        }
    }

    /// Drops the pair learned longest ago; false when nothing is left to drop.
    fn drop_front(&mut self) -> bool {
        while let Some((key, exp)) = self.order.pop_front() {
            if self.expiry(&key) == Some(exp) {
                self.remove(&key);
                return true;
            }
        }
        false
    }

    fn drop_oldest_of(&mut self, pod: IpAddr) {
        let oldest = self
            .pods
            .get(&pod)
            .and_then(|p| p.iter().min_by_key(|(_, e)| *e))
            .map(|&(dst, _)| Key { pod, dst });
        if let Some(k) = oldest {
            self.remove(&k);
        }
    }

    fn compact(&mut self) {
        let mut live: Vec<(Key, Instant)> = self
            .pods
            .iter()
            .flat_map(|(&pod, p)| p.iter().map(move |&(dst, e)| (Key { pod, dst }, e)))
            .collect();
        live.sort_by_key(|&(_, e)| e);
        self.order = live.into();
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The process-wide cache: the `late_bytes` filters write it and `sniff` reads it, on any worker.
fn global() -> &'static RwLock<Cache> {
    static CACHE: OnceLock<RwLock<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(Cache::new(CAP, PER_POD, TTL)))
}

/// Whether the server of this pair spoke first recently.
pub fn known(key: &Key) -> bool {
    global()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(key, Instant::now())
}

/// Remembers that the server of this pair spoke first; a fresh entry skips the write lock.
pub fn learn(key: Key) {
    let now = Instant::now();
    if global()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .fresh(&key, now)
    {
        return;
    }
    global()
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, now);
}

/// Forgets this pair: its client turned out to be TLS or HTTP, so its connections must not skip the wait.
pub fn forget(key: &Key) {
    let cached = global()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .expiry(key)
        .is_some();
    if cached {
        global()
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

#[cfg(test)]
mod tests;
