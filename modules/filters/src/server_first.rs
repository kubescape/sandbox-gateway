//! (pod, destination) pairs whose server spoke first, so `sniff` can skip its wait for the client's bytes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// How long a pair is remembered after its server last spoke first.
pub const TTL: Duration = Duration::from_secs(600);

/// Most pairs kept for the whole Envoy process.
pub const CAP: usize = 4096;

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

/// A bounded map of pairs to when they expire.
#[derive(Debug)]
pub struct Cache {
    expiry: HashMap<Key, Instant>,
    cap: usize,
    ttl: Duration,
}

impl Cache {
    pub fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            expiry: HashMap::new(),
            cap,
            ttl,
        }
    }

    /// Whether `key` was learned and has not expired at `now`.
    pub fn contains(&self, key: &Key, now: Instant) -> bool {
        self.expiry.get(key).is_some_and(|&e| now < e)
    }

    /// Learns `key` at `now`. When full, expired pairs go first, then the one learned longest ago.
    pub fn insert(&mut self, key: Key, now: Instant) {
        if self.cap == 0 {
            return;
        }
        if !self.expiry.contains_key(&key) && self.expiry.len() >= self.cap {
            self.expiry.retain(|_, e| now < *e);
            if self.expiry.len() >= self.cap
                && let Some(oldest) = self.expiry.iter().min_by_key(|(_, e)| **e).map(|(k, _)| *k)
            {
                self.expiry.remove(&oldest);
            }
        }
        self.expiry
            .insert(key, now.checked_add(self.ttl).unwrap_or(now));
    }

    /// Whether `key` has more than half its TTL left at `now`, so learning it again can wait.
    pub fn fresh(&self, key: &Key, now: Instant) -> bool {
        self.expiry
            .get(key)
            .is_some_and(|&e| Some(e.saturating_duration_since(now)) > self.ttl.checked_div(2))
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.expiry.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.expiry.is_empty()
    }
}

/// The process-wide cache: the `late_bytes` filters write it and `sniff` reads it, on any worker.
fn global() -> &'static RwLock<Cache> {
    static CACHE: OnceLock<RwLock<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(Cache::new(CAP, TTL)))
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

#[cfg(test)]
mod tests;
