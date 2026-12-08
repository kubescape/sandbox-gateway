#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // panics are test failures here

use super::*;

fn key(pod: &str, port: u32) -> Key {
    Key::new(pod, "203.0.113.25", port).unwrap()
}

#[test]
fn keys_parse_envoy_addresses() {
    assert!(Key::new("10.0.0.1", "203.0.113.25", 25).is_some());
    assert!(Key::new("fd00::1", "2001:db8::25", 25).is_some());
    // An IPv4-mapped address is the same pod as its IPv4 form.
    assert_eq!(
        Key::new("::ffff:10.0.0.1", "203.0.113.25", 25),
        Key::new("10.0.0.1", "203.0.113.25", 25)
    );
    assert_eq!(Key::new("", "203.0.113.25", 25), None);
    assert_eq!(Key::new("10.0.0.1", "/run/x.sock", 0), None);
    assert_eq!(Key::new("10.0.0.1", "203.0.113.25", 70000), None);
}

#[test]
fn keys_are_canonical_on_both_sides() {
    // A destination in its IPv4-mapped form is the IPv4 destination; IPv6 spellings are one address.
    assert_eq!(
        Key::new("::ffff:10.0.0.1", "::ffff:203.0.113.25", 25),
        Key::new("10.0.0.1", "203.0.113.25", 25)
    );
    assert_eq!(
        Key::new("FD00:0:0::1", "2001:DB8:0:0::25", 25),
        Key::new("fd00::1", "2001:db8::25", 25)
    );
    // Different families, ports and IPv6 addresses stay apart.
    assert_ne!(
        Key::new("10.0.0.1", "203.0.113.25", 25),
        Key::new("10.0.0.1", "::203.0.113.25", 25)
    );
    assert_ne!(
        Key::new("fd00::1", "2001:db8::25", 25),
        Key::new("fd00::2", "2001:db8::25", 25)
    );
    assert_ne!(
        Key::new("fd00::1", "2001:db8::25", 25),
        Key::new("fd00::1", "2001:db8::25", 26)
    );
}

#[test]
fn a_pair_is_known_until_it_expires() {
    let t0 = Instant::now();
    let mut c = Cache::new(8, 8, Duration::from_secs(10));
    let k = key("10.0.0.1", 25);
    assert!(!c.contains(&k, t0));
    c.insert(k, t0);
    assert!(c.contains(&k, t0 + Duration::from_secs(9)));
    assert!(!c.contains(&k, t0 + Duration::from_secs(10)));
    // Speaking first again moves the expiry.
    c.insert(k, t0 + Duration::from_secs(9));
    assert!(c.contains(&k, t0 + Duration::from_secs(18)));
}

#[test]
fn pairs_are_per_pod_and_per_port() {
    let t0 = Instant::now();
    let mut c = Cache::new(8, 8, TTL);
    c.insert(key("10.0.0.1", 25), t0);
    assert!(!c.contains(&key("10.0.0.2", 25), t0));
    assert!(!c.contains(&key("10.0.0.1", 587), t0));
}

#[test]
fn a_full_cache_drops_the_pair_learned_longest_ago() {
    let t0 = Instant::now();
    let s = Duration::from_secs(1);
    let mut c = Cache::new(3, 8, Duration::from_secs(10));
    c.insert(key("10.0.0.1", 1), t0);
    c.insert(key("10.0.0.2", 2), t0 + s);
    c.insert(key("10.0.0.3", 3), t0 + 2 * s);
    c.insert(key("10.0.0.4", 4), t0 + 3 * s);
    assert_eq!(c.len(), 3);
    assert!(!c.contains(&key("10.0.0.1", 1), t0 + 3 * s));
    // Learning a pair again moves it to the back: 3 is now the oldest.
    c.insert(key("10.0.0.2", 2), t0 + 4 * s);
    assert_eq!(c.len(), 3);
    c.insert(key("10.0.0.5", 5), t0 + 5 * s);
    assert_eq!(c.len(), 3);
    assert!(!c.contains(&key("10.0.0.3", 3), t0 + 5 * s));
    for k in [key("10.0.0.2", 2), key("10.0.0.4", 4), key("10.0.0.5", 5)] {
        assert!(c.contains(&k, t0 + 5 * s), "{k:?}");
    }
}

#[test]
fn one_pod_cannot_take_more_than_its_quota() {
    let t0 = Instant::now();
    let mut c = Cache::new(100, 4, TTL);
    c.insert(key("10.0.0.9", 1), t0);
    for p in 0..50u32 {
        c.insert(
            key("10.0.0.1", 1000 + p),
            t0 + Duration::from_millis(u64::from(p)),
        );
    }
    assert_eq!(c.len(), 5);
    // The busy pod keeps its newest four; the other pod's pair is untouched.
    assert!(c.contains(&key("10.0.0.9", 1), t0));
    assert!(c.contains(&key("10.0.0.1", 1049), t0));
    assert!(!c.contains(&key("10.0.0.1", 1045), t0));
}

#[test]
fn a_removed_pair_is_unknown_and_frees_its_place() {
    let t0 = Instant::now();
    let mut c = Cache::new(2, 8, TTL);
    c.insert(key("10.0.0.1", 1), t0);
    c.insert(key("10.0.0.1", 2), t0);
    c.remove(&key("10.0.0.1", 1));
    c.remove(&key("10.0.0.1", 7));
    assert_eq!(c.len(), 1);
    assert!(!c.contains(&key("10.0.0.1", 1), t0));
    // Room again: nothing else is dropped.
    c.insert(key("10.0.0.2", 3), t0);
    assert!(c.contains(&key("10.0.0.1", 2), t0) && c.contains(&key("10.0.0.2", 3), t0));
}

#[test]
fn refreshes_never_grow_the_queue_past_four_times_the_cap() {
    let t0 = Instant::now();
    let mut c = Cache::new(4, 4, TTL);
    for i in 0..1000u64 {
        c.insert(
            key("10.0.0.1", (i % 4) as u32),
            t0 + Duration::from_millis(i),
        );
        assert!(c.order.len() <= 16, "{}", c.order.len());
    }
    assert_eq!(c.len(), 4);
}

#[test]
fn the_cache_never_grows_past_its_cap() {
    let t0 = Instant::now();
    let mut c = Cache::new(64, 64, TTL);
    for i in 0..10_000u32 {
        c.insert(key(&format!("10.0.{}.{}", i / 256, i % 256), i % 7), t0);
        assert!(c.len() <= 64);
        assert_eq!(c.len(), c.pods.values().map(Vec::len).sum::<usize>());
    }
    let mut none = Cache::new(0, 8, TTL);
    none.insert(key("10.0.0.1", 25), t0);
    assert!(none.is_empty());
}

#[test]
fn the_global_cache_is_shared() {
    let k = Key::new("192.0.2.77", "198.51.100.25", 2525).unwrap();
    assert!(!known(&k));
    learn(k);
    assert!(known(&k));
    forget(&k);
    assert!(!known(&k));
}

#[test]
fn a_pair_is_fresh_for_half_its_ttl() {
    let t0 = Instant::now();
    let mut c = Cache::new(8, 8, Duration::from_secs(10));
    let k = key("10.0.0.1", 25);
    assert!(!c.fresh(&k, t0));
    c.insert(k, t0);
    assert!(c.fresh(&k, t0 + Duration::from_secs(4)));
    assert!(!c.fresh(&k, t0 + Duration::from_secs(5)));
}
