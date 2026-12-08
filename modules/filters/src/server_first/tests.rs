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
fn a_pair_is_known_until_it_expires() {
    let t0 = Instant::now();
    let mut c = Cache::new(8, Duration::from_secs(10));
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
    let mut c = Cache::new(8, TTL);
    c.insert(key("10.0.0.1", 25), t0);
    assert!(!c.contains(&key("10.0.0.2", 25), t0));
    assert!(!c.contains(&key("10.0.0.1", 587), t0));
}

#[test]
fn a_full_cache_drops_expired_pairs_then_the_oldest() {
    let t0 = Instant::now();
    let s = Duration::from_secs(1);
    let mut c = Cache::new(3, Duration::from_secs(10));
    c.insert(key("10.0.0.1", 1), t0);
    c.insert(key("10.0.0.1", 2), t0 + s);
    c.insert(key("10.0.0.1", 3), t0 + 2 * s);
    // Full of live pairs: the one learned longest ago goes.
    c.insert(key("10.0.0.1", 4), t0 + 3 * s);
    assert_eq!(c.len(), 3);
    assert!(!c.contains(&key("10.0.0.1", 1), t0 + 3 * s));
    assert!(c.contains(&key("10.0.0.1", 2), t0 + 3 * s));
    // Refreshing a known pair never evicts.
    c.insert(key("10.0.0.1", 2), t0 + 4 * s);
    assert_eq!(c.len(), 3);
    // Past their expiry, both old pairs go to make room, the fresh one stays.
    c.insert(key("10.0.0.1", 5), t0 + 13 * s);
    assert_eq!(c.len(), 2);
    assert!(c.contains(&key("10.0.0.1", 2), t0 + 13 * s));
    assert!(c.contains(&key("10.0.0.1", 5), t0 + 13 * s));
}

#[test]
fn the_cache_never_grows_past_its_cap() {
    let t0 = Instant::now();
    let mut c = Cache::new(64, TTL);
    for i in 0..10_000u32 {
        c.insert(key(&format!("10.0.{}.{}", i / 256, i % 256), i % 7), t0);
        assert!(c.len() <= 64);
    }
    let mut none = Cache::new(0, TTL);
    none.insert(key("10.0.0.1", 25), t0);
    assert!(none.is_empty());
}

#[test]
fn the_global_cache_is_shared() {
    let k = Key::new("192.0.2.77", "198.51.100.25", 2525).unwrap();
    assert!(!known(&k));
    learn(k);
    assert!(known(&k));
}

#[test]
fn a_pair_is_fresh_for_half_its_ttl() {
    let t0 = Instant::now();
    let mut c = Cache::new(8, Duration::from_secs(10));
    let k = key("10.0.0.1", 25);
    assert!(!c.fresh(&k, t0));
    c.insert(k, t0);
    assert!(c.fresh(&k, t0 + Duration::from_secs(4)));
    assert!(!c.fresh(&k, t0 + Duration::from_secs(5)));
}
