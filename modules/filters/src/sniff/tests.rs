#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // panics are test failures here

use super::*;
use envoy_proxy_dynamic_modules_rust_sdk::listener::{
    MockEnvoyListenerFilter, MockEnvoyListenerFilterConfig,
};
use mockall::predicate::eq;

const GO_PQ_H2: &[u8] = include_bytes!("../../../wire/testdata/go-pq-h2.bin");
const GO_NOSNI: &[u8] = include_bytes!("../../../wire/testdata/go-nosni.bin");

fn u16be(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap().to_be_bytes()
}

fn vec16(b: &[u8]) -> Vec<u8> {
    [&u16be(b.len())[..], b].concat()
}

fn ext(typ: u16, data: &[u8]) -> Vec<u8> {
    [&typ.to_be_bytes()[..], &vec16(data)].concat()
}

/// A ClientHello handshake message with this SNI and these extra extension bytes.
fn hello_msg(sni: &str, extra: &[u8]) -> Vec<u8> {
    let name = [&[0u8][..], &vec16(sni.as_bytes())].concat();
    let exts = [ext(0, &vec16(&name)), extra.to_vec()].concat();
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(0);
    body.extend(vec16(&[0x13, 0x01]));
    body.extend([1, 0]);
    body.extend(vec16(&exts));
    let n = body.len();
    [vec![1, (n >> 16) as u8, (n >> 8) as u8, n as u8], body].concat()
}

/// Wraps a handshake message in records of at most `size` payload bytes.
fn records(msg: &[u8], size: usize) -> Vec<u8> {
    msg.chunks(size)
        .flat_map(|c| [&[0x16, 3, 1][..], &u16be(c.len()), c].concat())
        .collect()
}

fn tls(sni: Option<&str>, alpn: &[&str]) -> Verdict {
    Verdict::Tls {
        sni: sni.map(str::to_owned),
        alpn: alpn.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn tls_verdicts_carry_sni_and_alpn() {
    assert_eq!(
        decide(GO_PQ_H2),
        tls(Some("api.example.com"), &["h2", "http/1.1"])
    );
    assert_eq!(decide(GO_NOSNI), tls(None, &[]));
}

#[test]
fn the_server_name_is_lowercased() {
    let hello = records(&hello_msg("Mixed.Example.ORG", &[]), 16384);
    assert_eq!(decide(&hello), tls(Some("mixed.example.org"), &[]));
}

#[test]
fn a_split_hello_waits_then_decides() {
    let hello = records(&GO_PQ_H2[5..], 700);
    for end in 1..hello.len() {
        assert_eq!(
            decide(&hello[..end]),
            Verdict::Wait { tls: true },
            "prefix {end}"
        );
    }
    assert_eq!(
        decide(&hello),
        tls(Some("api.example.com"), &["h2", "http/1.1"])
    );
}

#[test]
fn http_verdicts_drain_leading_crlf() {
    let get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(
        decide(get),
        Verdict::Http {
            drain: 0,
            protocol: "http/1.1"
        }
    );
    let crlf = [&b"\r\n\r\n"[..], get].concat();
    assert_eq!(
        decide(&crlf),
        Verdict::Http {
            drain: 4,
            protocol: "http/1.1"
        }
    );
    assert_eq!(
        decide(b"\nOPTIONS * HTTP/1.0\n"),
        Verdict::Http {
            drain: 1,
            protocol: "http/1.0"
        }
    );
    assert_eq!(
        decide(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        Verdict::Http {
            drain: 0,
            protocol: "h2c"
        }
    );
    // Over the classifier's HTTP limits: the HTTP chain, never L4.
    let long = [b"GET /".as_slice(), &vec![b'a'; wire::MAX_REQUEST_LINE]].concat();
    let flood = [
        &[b'\n'; wire::MAX_LEADING_CRLF + 1][..],
        b"GET / HTTP/1.1\r\n",
    ]
    .concat();
    for b in [long, flood] {
        assert_eq!(
            decide(&b),
            Verdict::Http {
                drain: 0,
                protocol: "http/1.1"
            }
        );
    }
}

#[test]
fn tls_looking_bytes_that_fail_the_classifier_are_denied() {
    // A ServerHello, not a ClientHello.
    assert_eq!(decide(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]), Verdict::Deny);
    // An SSLv2-format ClientHello header.
    assert_eq!(decide(&[0x80, 0x2e, 1, 3, 1, 0, 0x15]), Verdict::Deny);
    // CR/LF before a ClientHello.
    assert_eq!(decide(&[&b"\r\n"[..], GO_PQ_H2].concat()), Verdict::Deny);
    // A duplicate extension.
    let dup = records(
        &hello_msg("a.example", &[0, 0x17, 0, 0, 0, 0x17, 0, 0]),
        16384,
    );
    assert_eq!(decide(&dup), Verdict::Deny);
    // More records than the classifier joins.
    let many = records(&GO_PQ_H2[5..], 1);
    assert_eq!(decide(&many[..6 * (wire::MAX_RECORDS + 1)]), Verdict::Deny);
}

#[test]
fn other_bytes_go_to_l4() {
    for b in [
        // 0x16 that is not a TLS record: a MongoDB OP_MSG of 278 bytes, and record version 2.
        &[0x16, 1, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0xdd, 7, 0, 0][..],
        &[0x16, 2, 0],
        &b"SSH-2.0-OpenSSH_9.6\r\n"[..],
        b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n",
        b"\x00\x00\x00\x00",
        b"GET / HTTP/2.0\r\n",
    ] {
        assert_eq!(decide(b), Verdict::L4, "{b:?}");
    }
}

const PROXY_V1: &[u8] = b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n";

#[test]
fn a_proxy_header_goes_to_l4_whatever_follows() {
    let v2 =
        b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc6\x33\x64\x07\xc0\x00\x02\x01\x10\x92\x01\xbb";
    for h in [PROXY_V1, &v2[..]] {
        for rest in [
            GO_PQ_H2,
            b"GET / HTTP/1.1\r\n",
            b"PING\r\n",
            b"",
            &[0x16, 3, 1, 0, 4, 2],
        ] {
            assert_eq!(decide(&[h, rest].concat()), Verdict::L4, "{rest:?}");
        }
    }
    // Past the limit: L4 too, where late_bytes flags it.
    let long = [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 200]].concat();
    assert_eq!(decide(&long), Verdict::L4);
    // A cut header waits; a v1 line that is a request line is HTTP.
    assert_eq!(decide(&PROXY_V1[..20]), Verdict::Wait { tls: false });
    assert_eq!(decide(&v2[..14]), Verdict::Wait { tls: false });
    assert_eq!(
        decide(b"PROXY TCP4 HTTP/1.1\r\n"),
        Verdict::Http {
            drain: 0,
            protocol: "http/1.1"
        }
    );
}

#[test]
fn lenient_request_lines_go_to_the_http_chain() {
    for (b, drain, protocol) in [
        (&b"GET  /  HTTP/1.1\r\n"[..], 0, "http/1.1"),
        (b"GET\t/ HTTP/1.0 \r\r\n", 0, "http/1.0"),
        (b"\r\nGET /\r\n", 2, "http/1.0"),
    ] {
        assert_eq!(decide(b), Verdict::Http { drain, protocol }, "{b:?}");
    }
    assert_eq!(decide(b"GET key\r\n"), Verdict::L4);
}

#[test]
fn undecided_bytes_wait() {
    assert_eq!(decide(&[0x16]), Verdict::Wait { tls: true });
    assert_eq!(decide(&[0x16, 3, 3, 0]), Verdict::Wait { tls: true });
    assert_eq!(decide(b"GE"), Verdict::Wait { tls: false });
    assert_eq!(decide(b"\r\n"), Verdict::Wait { tls: false });
    // After CR/LF, a record start or an SSLv2 header start waits for the bytes that tell.
    assert_eq!(decide(b"\r\n\x16"), Verdict::Wait { tls: false });
    assert_eq!(decide(b"\r\n\x16\xff"), Verdict::L4);
    assert_eq!(decide(&[0x80, 0x2e, 1]), Verdict::Wait { tls: false });
}

#[test]
fn max_read_holds_the_largest_hello() {
    // A ClientHello body of MAX_HELLO bytes, padded, in MAX_RECORDS records.
    let base = hello_msg("a.example", &[]).len() - 4;
    let msg = hello_msg("a.example", &ext(21, &vec![0; wire::MAX_HELLO - base - 4]));
    assert_eq!(msg.len(), 4 + wire::MAX_HELLO);
    let size = msg.len().div_ceil(wire::MAX_RECORDS);
    let hello = records(&msg, size);
    assert_eq!(hello.len(), MAX_READ);
    assert_eq!(decide(&hello[..MAX_READ - 1]), Verdict::Wait { tls: true });
    assert_eq!(decide(&hello), tls(Some("a.example"), &[]));
}

#[test]
fn random_bytes_never_panic_and_tls_is_never_l4() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..50_000 {
        let len = (next() % 600) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Half start like a TLS record, to get past the first checks.
        if i % 2 == 0 && len >= 3 {
            buf[..3].copy_from_slice(&[0x16, 3, (next() % 5) as u8]);
        }
        let v = decide(&buf);
        if wire::looks_tls(&buf) {
            assert!(
                !matches!(v, Verdict::L4 | Verdict::Http { .. }),
                "{buf:?}: {v:?}"
            );
        }
    }
}

const TLS: EnvoyCounterId = EnvoyCounterId(0);
const HTTP: EnvoyCounterId = EnvoyCounterId(1);
const L4: EnvoyCounterId = EnvoyCounterId(2);
const DENIED: EnvoyCounterId = EnvoyCounterId(3);
const TLS_TIMEOUT: EnvoyCounterId = EnvoyCounterId(4);

/// Expects exactly one increment of `id` by `n`; any other counter fails the test.
fn counted(f: &mut MockEnvoyListenerFilter, id: EnvoyCounterId, n: u64) {
    f.expect_increment_counter()
        .with(eq(id), eq(n))
        .times(1)
        .returning(|_, _| Ok(()));
}

fn with_bytes(f: &mut MockEnvoyListenerFilter, bytes: Vec<u8>) {
    f.expect_get_buffer_chunk()
        .returning(move || Some(EnvoyBuffer::new(&bytes)));
}

fn sniff_with(timeouts: Arc<AtomicU64>) -> Sniff {
    let counters = Counters {
        tls: TLS,
        http: HTTP,
        l4: L4,
        denied: DENIED,
        tls_timeout: TLS_TIMEOUT,
    };
    Sniff::new(counters, timeouts)
}

fn sniff() -> Sniff {
    sniff_with(Arc::default())
}

#[test]
fn filter_sets_tls_lowercase_sni_and_alpn() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, TLS, 1);
    let msg = hello_msg("API.Example.com", &ext(16, &vec16(b"\x02h2\x08http/1.1")));
    with_bytes(&mut f, records(&msg, 16384));
    f.expect_set_detected_transport_protocol()
        .with(eq("tls"))
        .times(1)
        .return_const(());
    f.expect_set_requested_server_name()
        .with(eq("api.example.com"))
        .times(1)
        .return_const(());
    f.expect_set_requested_application_protocols()
        .withf(|p| p == ["h2", "http/1.1"])
        .times(1)
        .return_const(());
    assert_eq!(sniff().on_data(&mut f, 0), Status::Continue);
}

#[test]
fn filter_drains_crlf_and_sets_http() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, HTTP, 1);
    with_bytes(&mut f, b"\r\n\r\nGET / HTTP/1.1\r\n".to_vec());
    f.expect_drain_buffer()
        .with(eq(4))
        .times(1)
        .return_const(());
    f.expect_set_requested_application_protocols()
        .withf(|p| p == ["http/1.1"])
        .times(1)
        .return_const(());
    assert_eq!(sniff().on_data(&mut f, 0), Status::Continue);
}

#[test]
fn filter_marks_a_partial_hello_tls_once() {
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, GO_PQ_H2[..100].to_vec());
    f.expect_set_detected_transport_protocol()
        .with(eq("tls"))
        .times(1)
        .return_const(());
    let mut s = sniff();
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
}

#[test]
fn filter_closes_a_malformed_hello() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, DENIED, 1);
    with_bytes(&mut f, vec![0x16, 3, 1, 0, 4, 2, 0, 0, 0]);
    f.expect_close_socket()
        .withf(|d| *d == Some("sniff_tls_denied"))
        .times(1)
        .return_const(());
    assert_eq!(sniff().on_data(&mut f, 0), Status::StopIteration);
}

#[test]
fn filter_sends_other_bytes_on_untouched() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, L4, 1);
    with_bytes(&mut f, b"SSH-2.0-x\r\n".to_vec());
    // No setter is expected: a call to one fails the test.
    assert_eq!(sniff().on_data(&mut f, 0), Status::Continue);
}

#[test]
fn filter_sends_a_proxy_prefixed_hello_on_untouched() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, L4, 1);
    with_bytes(&mut f, [PROXY_V1, GO_PQ_H2].concat());
    // No setter, no drain, no close is expected: a call to one fails the test.
    assert_eq!(sniff().on_data(&mut f, 0), Status::Continue);
}

/// A mock socket from `pod` to `dst`:25.
fn accepted(pod: &str, dst: &str) -> MockEnvoyListenerFilter {
    let mut f = MockEnvoyListenerFilter::new();
    let (pod, dst) = (pod.to_owned(), dst.to_owned());
    f.expect_get_remote_address()
        .returning(move || Some((pod.clone(), 40000)));
    f.expect_get_local_address()
        .returning(move || Some((dst.clone(), 25)));
    f
}

#[test]
fn filter_waits_for_bytes_and_peeks_max_read() {
    let mut f = accepted("10.0.0.1", "203.0.113.25");
    let mut s = sniff();
    assert_eq!(s.on_accept(&mut f), Status::StopIteration);
    assert_eq!(
        ListenerFilter::<MockEnvoyListenerFilter>::max_read_bytes(&mut s, &mut f),
        MAX_READ
    );
}

#[test]
fn a_partial_hello_cut_by_the_timeout_is_counted_on_the_next_accept() {
    let timeouts = Arc::new(AtomicU64::new(0));
    // Marked tls, then dropped with no verdict: Envoy's timeout.
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, GO_PQ_H2[..100].to_vec());
    f.expect_set_detected_transport_protocol().return_const(());
    let mut s = sniff_with(timeouts.clone());
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    drop(s);
    // Not counted: a client that closed, a hello decided after a partial read, and bytes that never looked like TLS.
    let mut closed = sniff_with(timeouts.clone());
    assert_eq!(closed.on_data(&mut f, 0), Status::StopIteration);
    closed.on_close(&mut f);
    drop(closed);
    let mut decided = sniff_with(timeouts.clone());
    assert_eq!(decided.on_data(&mut f, 0), Status::StopIteration);
    let mut g = MockEnvoyListenerFilter::new();
    counted(&mut g, TLS, 1);
    with_bytes(&mut g, GO_PQ_H2.to_vec());
    g.expect_set_detected_transport_protocol().return_const(());
    g.expect_set_requested_server_name().return_const(());
    g.expect_set_requested_application_protocols()
        .return_const(());
    assert_eq!(decided.on_data(&mut g, 0), Status::Continue);
    drop(decided);
    let mut h = MockEnvoyListenerFilter::new();
    with_bytes(&mut h, b"GE".to_vec());
    let mut http = sniff_with(timeouts.clone());
    assert_eq!(http.on_data(&mut h, 0), Status::StopIteration);
    drop(http);
    // The next accept flushes exactly one.
    let mut next = accepted("10.0.0.1", "203.0.113.25");
    counted(&mut next, TLS_TIMEOUT, 1);
    assert_eq!(
        sniff_with(timeouts.clone()).on_accept(&mut next),
        Status::StopIteration
    );
    assert_eq!(timeouts.load(Ordering::Relaxed), 0);
}

#[test]
fn a_known_server_first_pair_skips_the_wait() {
    let key = crate::server_first::Key::new("10.8.0.1", "203.0.113.25", 25).unwrap();
    crate::server_first::learn(key);
    let mut f = accepted("10.8.0.1", "203.0.113.25");
    counted(&mut f, L4, 1);
    assert_eq!(sniff().on_accept(&mut f), Status::Continue);
    // Another pod, or the same pod to another destination, still waits.
    for (pod, dst) in [("10.8.0.2", "203.0.113.25"), ("10.8.0.1", "203.0.113.26")] {
        let mut g = accepted(pod, dst);
        assert_eq!(sniff().on_accept(&mut g), Status::StopIteration);
    }
    // No address to look up: wait.
    let mut h = MockEnvoyListenerFilter::new();
    h.expect_get_remote_address().returning(|| None);
    h.expect_get_local_address().returning(|| None);
    assert_eq!(sniff().on_accept(&mut h), Status::StopIteration);
}

#[test]
fn config_refuses_settings() {
    let mut c = MockEnvoyListenerFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    assert!(Config::new(&mut c, b"").is_some());
    assert!(Config::new(&mut c, b"{}").is_none());
}

#[cfg(feature = "panic-trigger")]
#[test]
fn a_panic_closes_only_its_socket() {
    let mut c = MockEnvoyListenerFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    let config = Config::new(&mut c, b"").unwrap();
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, PANIC_TRIGGER.to_vec());
    f.expect_close_socket().times(1).return_const(());
    let mut filter = config.new_listener_filter(&mut f);
    assert_eq!(filter.on_data(&mut f, 0), Status::StopIteration);
}

#[cfg(feature = "panic-trigger")]
#[test]
fn a_panic_after_a_partial_hello_is_not_a_timeout() {
    let mut c = MockEnvoyListenerFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    let config = Config::new(&mut c, b"").unwrap();
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, GO_PQ_H2[..100].to_vec());
    f.expect_set_detected_transport_protocol().return_const(());
    let mut filter = config.new_listener_filter(&mut f);
    assert_eq!(filter.on_data(&mut f, 0), Status::StopIteration);
    let mut g = MockEnvoyListenerFilter::new();
    with_bytes(&mut g, PANIC_TRIGGER.to_vec());
    g.expect_close_socket().times(1).return_const(());
    assert_eq!(filter.on_data(&mut g, 0), Status::StopIteration);
    drop(filter);
    assert_eq!(config.tls_timeouts.load(Ordering::Relaxed), 0);
}
