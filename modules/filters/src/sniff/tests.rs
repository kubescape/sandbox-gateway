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
    // A v1 header ended by a bare LF: L4, where late_bytes flags it.
    let bare = [b"PROXY UNKNOWN\nx\r\n".as_slice(), GO_PQ_H2].concat();
    assert_eq!(decide(&bare), Verdict::L4);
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
fn random_bytes_never_panic_and_tls_is_never_l4_unless_behind_a_proxy_header() {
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
        // A quarter behind a PROXY header.
        if i % 4 == 0 {
            buf.splice(0..0, PROXY_V1.iter().copied());
        }
        let v = decide(&buf);
        match wire::proxy_prefix(&buf) {
            // late_bytes judges what follows a header, by the pod's mode.
            Proxy::Header(_) | Proxy::OverLimit => assert_eq!(v, Verdict::L4, "{buf:?}"),
            _ if wire::looks_tls(&buf) => assert!(
                !matches!(v, Verdict::L4 | Verdict::Http { .. }),
                "{buf:?}: {v:?}"
            ),
            _ => {}
        }
    }
}

const TLS: EnvoyCounterId = EnvoyCounterId(0);
const HTTP: EnvoyCounterId = EnvoyCounterId(1);
const L4: EnvoyCounterId = EnvoyCounterId(2);
const DENIED: EnvoyCounterId = EnvoyCounterId(3);
const TLS_TIMEOUT: EnvoyCounterId = EnvoyCounterId(4);
const NOSNI: EnvoyCounterId = EnvoyCounterId(5);
const NOSNI_CALLOUT: EnvoyCounterId = EnvoyCounterId(6);
const NOSNI_REFUSED: EnvoyCounterId = EnvoyCounterId(7);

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

const COUNTERS: Counters = Counters {
    tls: TLS,
    http: HTTP,
    l4: L4,
    denied: DENIED,
    tls_timeout: TLS_TIMEOUT,
    nosni: NOSNI,
    nosni_callout: NOSNI_CALLOUT,
    nosni_refused: NOSNI_REFUSED,
    nosni_callout_ms: EnvoyHistogramId(0),
};

fn sniff_with(late: Arc<Late>) -> Sniff {
    Sniff::new(COUNTERS, late, None)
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
    let timeouts = Arc::new(Late::default());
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
    assert_eq!(timeouts.tls_timeouts.load(Ordering::Relaxed), 0);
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
    // An IPv6 pair is known the same way.
    let v6 = crate::server_first::Key::new("fd00:8::1", "2001:db8::25", 25).unwrap();
    crate::server_first::learn(v6);
    let mut f = accepted("fd00:8::1", "2001:db8::25");
    counted(&mut f, L4, 1);
    assert_eq!(sniff().on_accept(&mut f), Status::Continue);
    for (pod, dst) in [("fd00:8::2", "2001:db8::25"), ("fd00:8::1", "2001:db8::26")] {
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
fn a_pair_learned_in_mapped_form_is_known_in_plain_form() {
    // late_bytes and sniff may see one IPv4 pod and destination spelled either way.
    let key = crate::server_first::Key::new("::ffff:10.8.3.1", "::ffff:203.0.113.27", 25).unwrap();
    crate::server_first::learn(key);
    let mut f = accepted("10.8.3.1", "203.0.113.27");
    counted(&mut f, L4, 1);
    assert_eq!(sniff().on_accept(&mut f), Status::Continue);
}

fn mock_config() -> MockEnvoyListenerFilterConfig {
    let mut c = MockEnvoyListenerFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    c.expect_define_histogram()
        .returning(|_| Ok(EnvoyHistogramId(0)));
    c
}

#[test]
fn config_refuses_unknown_or_bad_settings() {
    let mut c = mock_config();
    assert!(Config::new(&mut c, b"").is_some());
    assert!(Config::new(&mut c, b"{}").is_some());
    let good = br#"{"nosni":{"cluster":"node_controller","timeout_ms":750,"cache_ms":10000,"refused_ms":2000}}"#;
    assert!(Config::new(&mut c, good).is_some());
    for bad in [
        &br#"{"typo":1}"#[..],
        br#"{"nosni":{"cluster":"node_controller","timeout_ms":750,"cache_ms":10000,"refused_ms":2000,"x":1}}"#,
        br#"{"nosni":{"cluster":"","timeout_ms":750,"cache_ms":10000,"refused_ms":2000}}"#,
        br#"{"nosni":{"cluster":"n","timeout_ms":0,"cache_ms":10000,"refused_ms":2000}}"#,
        br#"{"nosni":{"cluster":"n","timeout_ms":60001,"cache_ms":10000,"refused_ms":2000}}"#,
        br#"{"nosni":{"cluster":"n","timeout_ms":750,"cache_ms":3600001,"refused_ms":2000}}"#,
        br#"{"nosni":{"cluster":"n","timeout_ms":750,"cache_ms":10000,"refused_ms":60001}}"#,
        br#"{"nosni":{"cluster":"n","timeout_ms":750}}"#,
        b"not json",
    ] {
        assert!(
            Config::new(&mut c, bad).is_none(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn settings_parse_the_nosni_block() {
    let s = Settings::parse(
        br#"{"nosni":{"cluster":"nc","timeout_ms":750,"cache_ms":0,"refused_ms":0}}"#,
    )
    .unwrap();
    assert_eq!(
        s.nosni,
        Some(NoSni {
            cluster: "nc".into(),
            timeout_ms: 750,
            cache_ms: 0,
            refused_ms: 0
        })
    );
    assert_eq!(Settings::parse(b"").unwrap(), Settings::default());
    // A config from before refused_ms takes its default.
    let old = Settings::parse(br#"{"nosni":{"cluster":"nc","timeout_ms":750,"cache_ms":10000}}"#)
        .unwrap();
    assert_eq!(old.nosni.map(|n| n.refused_ms), Some(2_000));
}

#[test]
fn a_client_sni_in_the_made_up_namespace_is_denied() {
    for sni in [
        "ip-1-2-3-4-p443.nosni.invalid",
        "IP-1-2-3-4-P443.NOSNI.INVALID",
        "x.nosni.invalid",
    ] {
        let hello = records(&hello_msg(sni, &[]), 16384);
        assert_eq!(decide(&hello), Verdict::Deny, "{sni}");
    }
    // Negative control: the SNI path's own refused names still reach the TLS chain.
    let hello = records(&hello_msg("x.refused.invalid", &[]), 16384);
    assert_eq!(decide(&hello), tls(Some("x.refused.invalid"), &[]));
}

#[test]
fn chains_expire_and_stay_bounded() {
    let c = Chains::new();
    let t0 = Instant::now();
    assert!(!c.fresh("a", t0));
    c.confirm("a", t0, Duration::from_secs(10));
    assert!(c.fresh("a", t0 + Duration::from_secs(9)));
    assert!(!c.fresh("a", t0 + Duration::from_secs(10)));
    // Zero ttl: confirmed, but asked again next time.
    c.confirm("b", t0, Duration::ZERO);
    assert!(!c.fresh("b", t0));
    for i in 0..MAX_CACHED + 10 {
        c.confirm(&format!("n{i}"), t0, Duration::from_secs(10));
    }
    assert!(c.len() <= MAX_CACHED);
    assert!(c.fresh(&format!("n{}", MAX_CACHED + 9), t0));
}

fn nosni_cfg(cache_ms: u64) -> Option<Arc<NoSni>> {
    Some(Arc::new(NoSni {
        cluster: "node_controller".into(),
        timeout_ms: 750,
        cache_ms,
        refused_ms: 60_000,
    }))
}

fn nosni_sniff(cache_ms: u64) -> Sniff {
    Sniff::new(COUNTERS, Arc::default(), nosni_cfg(cache_ms))
}

/// A no-SNI ClientHello to dst, through the parts every no-SNI connection shares.
fn no_sni_hello(f: &mut MockEnvoyListenerFilter, dst: Option<(&'static str, u32)>) {
    with_bytes(f, GO_NOSNI.to_vec());
    counted(f, TLS, 1);
    f.expect_set_detected_transport_protocol()
        .with(eq("tls"))
        .times(1)
        .return_const(());
    // Once for the destination, and once more for the server-first lookup when on_accept runs.
    f.expect_get_local_address()
        .times(1..=2)
        .returning(move || dst.map(|(a, p)| (a.to_string(), p)));
    from(f, "::ffff:172.30.0.21");
}

/// A connection whose addresses Envoy cannot give: the server-first lookup finds nothing.
fn no_address() -> MockEnvoyListenerFilter {
    let mut f = MockEnvoyListenerFilter::new();
    f.expect_get_remote_address().returning(|| None);
    f.expect_get_local_address().returning(|| None);
    f
}

/// The pod the connection comes from.
fn from(f: &mut MockEnvoyListenerFilter, src: &'static str) {
    f.expect_get_remote_address()
        .returning(move || Some((src.to_string(), 40000)));
}

/// Expects one callout for dst from 172.30.0.21, with the whole 750ms budget left.
fn expect_callout(f: &mut MockEnvoyListenerFilter, dst: &str, init: CalloutInit) {
    let body = format!(r#"{{"destination":"{dst}","source":"172.30.0.21","timeout_ms":750}}"#);
    f.expect_send_http_callout()
        .withf(move |cluster, headers, b, timeout| {
            cluster == "node_controller"
                && headers.contains(&(":method", b"POST".as_slice()))
                && headers.contains(&(":path", NOSNI_PATH.as_bytes()))
                && headers.iter().any(|(k, _)| *k == ":authority")
                && *b == Some(body.as_bytes())
                && *timeout == 750
        })
        .times(1)
        .returning(move |_, _, _, _| (init, 7));
}

/// The node controller's 200 body naming a chain, split in two chunks as Envoy may hand it over.
fn answer(name: &str) -> Vec<EnvoyBuffer<'static>> {
    let raw: &'static str = Box::leak(format!(r#"{{"serverName":"{name}"}}"#).into_boxed_str());
    let (a, b) = raw.split_at(5);
    vec![
        EnvoyBuffer::new(a.as_bytes()),
        EnvoyBuffer::new(b.as_bytes()),
    ]
}

fn status(code: &'static str) -> Vec<(EnvoyBuffer<'static>, EnvoyBuffer<'static>)> {
    vec![(
        EnvoyBuffer::new(b":status"),
        EnvoyBuffer::new(code.as_bytes()),
    )]
}

#[test]
fn no_sni_without_chains_goes_to_the_tls_chain_unnamed() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, TLS, 1);
    with_bytes(&mut f, GO_NOSNI.to_vec());
    f.expect_set_detected_transport_protocol()
        .with(eq("tls"))
        .times(1)
        .return_const(());
    // No server name, no callout: a call to either fails the test.
    assert_eq!(sniff().on_data(&mut f, 0), Status::Continue);
}

#[test]
fn no_sni_holds_the_socket_asks_once_then_uses_the_chain() {
    let name = "ip-198-51-100-1-p443.nosni.invalid";
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.1", 443)));
    expect_callout(&mut f, "198.51.100.1:443", CalloutInit::Success);
    counted(&mut f, NOSNI_CALLOUT, 1);
    let mut s = nosni_sniff(60_000);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    // More bytes while held: nothing is decided again.
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);

    let mut g = MockEnvoyListenerFilter::new();
    g.expect_record_histogram_value()
        .times(1)
        .returning(|_, _| Ok(()));
    g.expect_set_requested_server_name()
        .with(eq(name))
        .times(1)
        .return_const(());
    counted(&mut g, NOSNI, 1);
    g.expect_continue_filter_chain()
        .with(eq(true))
        .times(1)
        .return_const(());
    s.on_http_callout_done(
        &mut g,
        7,
        CalloutResult::Success,
        status("200"),
        answer(name),
    );
    // A late second answer changes nothing.
    s.on_http_callout_done(
        &mut g,
        7,
        CalloutResult::Success,
        status("200"),
        answer(name),
    );

    // The next connection to the same destination needs no callout.
    let mut h = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut h, Some(("198.51.100.1", 443)));
    h.expect_set_requested_server_name()
        .with(eq(name))
        .times(1)
        .return_const(());
    counted(&mut h, NOSNI, 1);
    assert_eq!(nosni_sniff(60_000).on_data(&mut h, 0), Status::Continue);
}

#[test]
fn an_expired_chain_is_asked_for_again() {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.2", 8443)));
    expect_callout(&mut f, "198.51.100.2:8443", CalloutInit::Success);
    counted(&mut f, NOSNI_CALLOUT, 1);
    f.expect_record_histogram_value().returning(|_, _| Ok(()));
    f.expect_set_requested_server_name()
        .times(1)
        .return_const(());
    counted(&mut f, NOSNI, 1);
    f.expect_continue_filter_chain()
        .with(eq(true))
        .times(1)
        .return_const(());
    let mut s = nosni_sniff(0);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    s.on_http_callout_done(
        &mut f,
        7,
        CalloutResult::Success,
        status("200"),
        answer("ip-198-51-100-2-p8443.nosni.invalid"),
    );
    // cache_ms 0: the next connection asks again.
    let mut g = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut g, Some(("198.51.100.2", 8443)));
    expect_callout(&mut g, "198.51.100.2:8443", CalloutInit::Success);
    counted(&mut g, NOSNI_CALLOUT, 1);
    assert_eq!(nosni_sniff(0).on_data(&mut g, 0), Status::StopIteration);
}

#[test]
fn an_ipv6_destination_is_sent_bracketed() {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("2001:db8::7", 443)));
    expect_callout(&mut f, "[2001:db8::7]:443", CalloutInit::Success);
    counted(&mut f, NOSNI_CALLOUT, 1);
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut f, 0),
        Status::StopIteration
    );
}

/// A no-SNI connection to `dst` that calls out with `body_dst`, gets `name`, and goes on with it; then the next one uses the cached chain.
fn uses_chain(dst: (&'static str, u32), body_dst: &str, name: &'static str) {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(dst));
    expect_callout(&mut f, body_dst, CalloutInit::Success);
    counted(&mut f, NOSNI_CALLOUT, 1);
    let mut s = nosni_sniff(60_000);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    let mut g = MockEnvoyListenerFilter::new();
    g.expect_record_histogram_value().returning(|_, _| Ok(()));
    g.expect_set_requested_server_name()
        .with(eq(name))
        .times(1)
        .return_const(());
    counted(&mut g, NOSNI, 1);
    g.expect_continue_filter_chain()
        .with(eq(true))
        .times(1)
        .return_const(());
    s.on_http_callout_done(
        &mut g,
        7,
        CalloutResult::Success,
        status("200"),
        answer(name),
    );
    let mut h = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut h, Some(dst));
    h.expect_set_requested_server_name()
        .with(eq(name))
        .times(1)
        .return_const(());
    counted(&mut h, NOSNI, 1);
    assert_eq!(nosni_sniff(60_000).on_data(&mut h, 0), Status::Continue);
}

#[test]
fn an_ipv6_destination_gets_its_ip6_chain() {
    uses_chain(
        ("2001:db8::8", 8443),
        "[2001:db8::8]:8443",
        "ip6-2001-db8--8-p8443.nosni.invalid",
    );
}

#[test]
fn a_mapped_destination_is_its_ipv4_chain() {
    // Asked and named in the IPv4 form, the same chain the plain address gets.
    uses_chain(
        ("::ffff:198.51.100.9", 443),
        "198.51.100.9:443",
        "ip-198-51-100-9-p443.nosni.invalid",
    );
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.9", 443)));
    f.expect_set_requested_server_name()
        .with(eq("ip-198-51-100-9-p443.nosni.invalid"))
        .times(1)
        .return_const(());
    counted(&mut f, NOSNI, 1);
    assert_eq!(nosni_sniff(60_000).on_data(&mut f, 0), Status::Continue);
}

#[test]
fn a_refused_or_failed_callout_closes_the_socket() {
    for (i, (result, code)) in [
        (CalloutResult::Success, "429"),
        (CalloutResult::Success, "503"),
        (CalloutResult::Success, "504"),
        (CalloutResult::Reset, "200"),
        (CalloutResult::ExceedResponseBufferLimit, "200"),
    ]
    .into_iter()
    .enumerate()
    {
        let ip: &'static str = Box::leak(format!("198.51.100.{}", 10 + i).into_boxed_str());
        let body = format!("{ip}:443");
        let mut f = MockEnvoyListenerFilter::new();
        no_sni_hello(&mut f, Some((ip, 443)));
        expect_callout(&mut f, &body, CalloutInit::Success);
        counted(&mut f, NOSNI_CALLOUT, 1);
        let mut s = nosni_sniff(60_000);
        assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
        let mut g = MockEnvoyListenerFilter::new();
        g.expect_record_histogram_value().returning(|_, _| Ok(()));
        counted(&mut g, NOSNI_REFUSED, 1);
        g.expect_close_socket()
            .withf(|d| *d == Some("sniff_nosni_refused"))
            .times(1)
            .return_const(());
        g.expect_continue_filter_chain()
            .with(eq(false))
            .times(1)
            .return_const(());
        s.on_http_callout_done(&mut g, 7, result, status(code), vec![]);
        // Not confirmed: the next connection asks again.
        assert!(!CHAINS.fresh(
            &format!("ip-198-51-100-{}-p443.nosni.invalid", 10 + i),
            Instant::now()
        ));
    }
}

#[test]
fn a_callout_that_cannot_be_sent_closes_the_socket() {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.30", 443)));
    expect_callout(&mut f, "198.51.100.30:443", CalloutInit::ClusterNotFound);
    counted(&mut f, NOSNI_REFUSED, 1);
    f.expect_close_socket()
        .withf(|d| *d == Some("sniff_nosni_refused"))
        .times(1)
        .return_const(());
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut f, 0),
        Status::StopIteration
    );
}

#[test]
fn no_sni_with_no_usable_destination_closes_the_socket() {
    for dst in [
        None,
        Some(("0.0.0.0", 443)),
        Some(("198.51.100.31", 0)),
        Some(("not-an-ip", 443)),
    ] {
        let mut f = MockEnvoyListenerFilter::new();
        no_sni_hello(&mut f, dst);
        counted(&mut f, NOSNI_REFUSED, 1);
        f.expect_close_socket()
            .withf(|d| *d == Some("sniff_nosni_refused"))
            .times(1)
            .return_const(());
        assert_eq!(
            nosni_sniff(60_000).on_data(&mut f, 0),
            Status::StopIteration,
            "{dst:?}"
        );
    }
}

#[test]
fn an_sni_hello_never_calls_out() {
    let mut f = MockEnvoyListenerFilter::new();
    counted(&mut f, TLS, 1);
    with_bytes(&mut f, GO_PQ_H2.to_vec());
    f.expect_set_detected_transport_protocol().return_const(());
    f.expect_set_requested_server_name()
        .with(eq("api.example.com"))
        .times(1)
        .return_const(());
    f.expect_set_requested_application_protocols()
        .return_const(());
    assert_eq!(nosni_sniff(60_000).on_data(&mut f, 0), Status::Continue);
}

/// A no-SNI connection from 172.30.0.21 to dst that calls out and gets this answer.
fn answered(dst: (&'static str, u32), code: &'static str, body: Vec<EnvoyBuffer<'static>>) {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(dst));
    expect_callout(
        &mut f,
        &format!("{}:{}", dst.0, dst.1),
        CalloutInit::Success,
    );
    counted(&mut f, NOSNI_CALLOUT, 1);
    let mut s = nosni_sniff(60_000);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    let mut g = MockEnvoyListenerFilter::new();
    g.expect_record_histogram_value().returning(|_, _| Ok(()));
    counted(&mut g, NOSNI_REFUSED, 1);
    g.expect_close_socket().times(1).return_const(());
    g.expect_continue_filter_chain()
        .with(eq(false))
        .times(1)
        .return_const(());
    s.on_http_callout_done(&mut g, 7, CalloutResult::Success, status(code), body);
}

#[test]
fn a_pod_over_the_cap_is_closed_at_once_for_a_while_and_only_that_pod() {
    answered(("198.51.100.50", 443), "429", vec![]);
    // The same pod and destination: closed without asking.
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.50", 443)));
    counted(&mut f, NOSNI_REFUSED, 1);
    f.expect_close_socket()
        .withf(|d| *d == Some("sniff_nosni_refused"))
        .times(1)
        .return_const(());
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut f, 0),
        Status::StopIteration
    );
    // Another pod to the same destination still asks.
    let mut g = MockEnvoyListenerFilter::new();
    with_bytes(&mut g, GO_NOSNI.to_vec());
    counted(&mut g, TLS, 1);
    counted(&mut g, NOSNI_CALLOUT, 1);
    g.expect_set_detected_transport_protocol().return_const(());
    g.expect_get_local_address()
        .returning(|| Some(("198.51.100.50".to_string(), 443)));
    from(&mut g, "172.30.0.22");
    g.expect_send_http_callout()
        .withf(|_, _, b, _| {
            String::from_utf8_lossy(b.unwrap_or_default()).contains(r#""source":"172.30.0.22""#)
        })
        .times(1)
        .returning(|_, _, _, _| (CalloutInit::Success, 8));
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut g, 0),
        Status::StopIteration
    );
    // Negative control: a 503 is not remembered.
    answered(("198.51.100.51", 443), "503", vec![]);
    let mut h = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut h, Some(("198.51.100.51", 443)));
    expect_callout(&mut h, "198.51.100.51:443", CalloutInit::Success);
    counted(&mut h, NOSNI_CALLOUT, 1);
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut h, 0),
        Status::StopIteration
    );
}

#[test]
fn a_200_naming_another_chain_is_a_refusal() {
    answered(
        ("198.51.100.52", 443),
        "200",
        answer("ip-198-51-100-53-p443.nosni.invalid"),
    );
    answered(("198.51.100.54", 443), "200", vec![EnvoyBuffer::new(b"ok")]);
    assert!(!CHAINS.fresh("ip-198-51-100-52-p443.nosni.invalid", Instant::now()));
}

#[test]
fn the_callout_gets_what_is_left_of_the_budget_since_accept() {
    let cfg = Some(Arc::new(NoSni {
        cluster: "node_controller".into(),
        timeout_ms: 200,
        cache_ms: 0,
        refused_ms: 0,
    }));
    // A hello 50ms after accept: the callout gets at most 150ms, and says so.
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.55", 443)));
    counted(&mut f, NOSNI_CALLOUT, 1);
    f.expect_send_http_callout()
        .withf(|_, _, b, timeout| {
            let body = String::from_utf8_lossy(b.unwrap_or_default()).into_owned();
            *timeout <= 150
                && *timeout > 0
                && body.contains(&format!(r#""timeout_ms":{timeout}}}"#))
        })
        .times(1)
        .returning(|_, _, _, _| (CalloutInit::Success, 7));
    let mut s = Sniff::new(COUNTERS, Arc::default(), cfg.clone());
    assert_eq!(s.on_accept(&mut f), Status::StopIteration);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    // A hello after the whole budget: closed without asking.
    let mut g = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut g, Some(("198.51.100.56", 443)));
    counted(&mut g, NOSNI_REFUSED, 1);
    g.expect_close_socket().times(1).return_const(());
    let mut late = Sniff::new(COUNTERS, Arc::default(), cfg);
    assert_eq!(late.on_accept(&mut g), Status::StopIteration);
    std::thread::sleep(Duration::from_millis(210));
    assert_eq!(late.on_data(&mut g, 0), Status::StopIteration);
}

#[test]
fn a_held_connection_that_ends_unanswered_is_counted() {
    let late = Arc::new(Late::default());
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.57", 443)));
    expect_callout(&mut f, "198.51.100.57:443", CalloutInit::Success);
    counted(&mut f, NOSNI_CALLOUT, 1);
    let mut s = Sniff::new(COUNTERS, late.clone(), nosni_cfg(60_000));
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    drop(s);
    // Flushed on the next accept, once.
    let mut g = no_address();
    counted(&mut g, NOSNI_REFUSED, 1);
    assert_eq!(
        Sniff::new(COUNTERS, late.clone(), None).on_accept(&mut g),
        Status::StopIteration
    );
    let mut h = no_address();
    assert_eq!(
        Sniff::new(COUNTERS, late, None).on_accept(&mut h),
        Status::StopIteration
    );
}

#[test]
fn an_unsent_callout_leaves_nothing_pending() {
    let mut f = MockEnvoyListenerFilter::new();
    no_sni_hello(&mut f, Some(("198.51.100.58", 443)));
    expect_callout(
        &mut f,
        "198.51.100.58:443",
        CalloutInit::CannotCreateRequest,
    );
    counted(&mut f, NOSNI_REFUSED, 1);
    f.expect_close_socket().times(1).return_const(());
    let mut s = nosni_sniff(60_000);
    assert_eq!(s.on_data(&mut f, 0), Status::StopIteration);
    // A stray answer after that does nothing: no call on g is expected.
    let mut g = MockEnvoyListenerFilter::new();
    s.on_http_callout_done(
        &mut g,
        7,
        CalloutResult::Success,
        status("200"),
        answer("x"),
    );
    drop(s);
    // And the drop counts nothing.
    let mut h = no_address();
    assert_eq!(nosni_sniff(60_000).on_accept(&mut h), Status::StopIteration);
}

#[test]
fn a_pod_address_that_cannot_be_read_is_left_out() {
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, GO_NOSNI.to_vec());
    counted(&mut f, TLS, 1);
    counted(&mut f, NOSNI_CALLOUT, 1);
    f.expect_set_detected_transport_protocol().return_const(());
    f.expect_get_local_address()
        .returning(|| Some(("198.51.100.59".to_string(), 443)));
    f.expect_get_remote_address().returning(|| None);
    f.expect_send_http_callout()
        .withf(|_, _, b, _| {
            *b == Some(br#"{"destination":"198.51.100.59:443","timeout_ms":750}"#.as_slice())
        })
        .times(1)
        .returning(|_, _, _, _| (CalloutInit::Success, 7));
    assert_eq!(
        nosni_sniff(60_000).on_data(&mut f, 0),
        Status::StopIteration
    );
}

#[cfg(feature = "panic-trigger")]
#[test]
fn a_panic_in_the_callout_answer_closes_and_releases_the_socket() {
    let mut c = mock_config();
    let config = Config::new(
        &mut c,
        br#"{"nosni":{"cluster":"node_controller","timeout_ms":750,"cache_ms":60000,"refused_ms":2000}}"#,
    )
    .unwrap();
    let mut f = MockEnvoyListenerFilter::new();
    with_bytes(&mut f, GO_NOSNI.to_vec());
    f.expect_increment_counter().returning(|_, _| Ok(()));
    f.expect_set_detected_transport_protocol().return_const(());
    f.expect_get_local_address()
        .returning(|| Some(("198.51.100.40".to_string(), 443)));
    f.expect_get_remote_address().returning(|| None);
    f.expect_send_http_callout()
        .returning(|_, _, _, _| (CalloutInit::Success, 7));
    let mut filter = config.new_listener_filter(&mut f);
    assert_eq!(filter.on_data(&mut f, 0), Status::StopIteration);
    let mut g = MockEnvoyListenerFilter::new();
    g.expect_close_socket()
        .withf(|d| *d == Some("filter panic"))
        .times(1)
        .return_const(());
    g.expect_continue_filter_chain()
        .with(eq(false))
        .times(1)
        .return_const(());
    let headers = vec![
        (EnvoyBuffer::new(b":status"), EnvoyBuffer::new(b"200")),
        (EnvoyBuffer::new(PANIC_HEADER), EnvoyBuffer::new(b"1")),
    ];
    filter.on_http_callout_done(&mut g, 7, CalloutResult::Success, headers, vec![]);
}

#[cfg(feature = "panic-trigger")]
#[test]
fn a_panic_closes_only_its_socket() {
    let mut c = mock_config();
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
    let mut c = mock_config();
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
    assert_eq!(config.late.tls_timeouts.load(Ordering::Relaxed), 0);
}
