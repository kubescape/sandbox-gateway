#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // panics are test failures here

use super::*;
use envoy_proxy_dynamic_modules_rust_sdk::network::{
    MockEnvoyNetworkFilter, MockEnvoyNetworkFilterConfig, MockEnvoyNetworkFilterScheduler,
};
use mockall::predicate::eq;
use std::sync::{Arc, Mutex, mpsc};

const GO_PQ_H2: &[u8] = include_bytes!("../../../wire/testdata/go-pq-h2.bin");

const TLS: EnvoyCounterId = EnvoyCounterId(0);
const HTTP: EnvoyCounterId = EnvoyCounterId(1);
const RESET: EnvoyCounterId = EnvoyCounterId(2);
const SERVER_FIRST: EnvoyCounterId = EnvoyCounterId(3);
const PROXY: EnvoyCounterId = EnvoyCounterId(4);

const SHORT_HOLD: Duration = Duration::from_millis(50);

fn filter(mode: Mode) -> LateBytes {
    LateBytes::new(
        mode,
        Counters {
            tls: TLS,
            http: HTTP,
            proxy: PROXY,
            reset: RESET,
            server_first: SERVER_FIRST,
        },
        SHORT_HOLD,
    )
}

/// Lets a held connection start its deadline; the returned channel hears each commit.
fn allow_scheduler(f: &mut MockEnvoyNetworkFilter) -> mpsc::Receiver<u64> {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let tx = Arc::new(tx);
    f.expect_new_scheduler().returning(move || {
        let tx = tx.clone();
        let mut s = MockEnvoyNetworkFilterScheduler::new();
        s.expect_commit().returning(move |e| {
            let _ = tx.lock().unwrap().send(e);
        });
        Box::new(s)
    });
    rx
}

/// What Envoy's read buffer holds; the test changes it between calls.
#[derive(Clone)]
struct ReadBuffer(Arc<Mutex<Vec<&'static [u8]>>>);

impl ReadBuffer {
    fn set(&self, chunks: &[&[u8]]) {
        *self.0.lock().unwrap() = chunks
            .iter()
            .map(|c| &*Box::leak(c.to_vec().into_boxed_slice()))
            .collect();
    }
}

/// A mock connection from `pod` to `dst`:25 whose read buffer the returned handle sets.
fn conn(pod: &str, dst: &str) -> (MockEnvoyNetworkFilter, ReadBuffer) {
    let mut f = MockEnvoyNetworkFilter::new();
    let buf = ReadBuffer(Arc::default());
    let b = buf.clone();
    f.expect_get_read_buffer_chunks().returning(move || {
        let chunks = b.0.lock().unwrap().clone();
        let total = chunks.iter().map(|c| c.len()).sum();
        (chunks.into_iter().map(EnvoyBuffer::new).collect(), total)
    });
    let (pod, dst) = (pod.to_owned(), dst.to_owned());
    f.expect_get_remote_address()
        .returning(move || (pod.clone(), 40000));
    f.expect_get_local_address()
        .returning(move || (dst.clone(), 25));
    (f, buf)
}

fn counted(f: &mut MockEnvoyNetworkFilter, id: EnvoyCounterId) {
    f.expect_increment_counter()
        .with(eq(id), eq(1))
        .times(1)
        .returning(|_, _| Ok(()));
}

fn flagged(f: &mut MockEnvoyNetworkFilter, proto: &'static str) {
    f.expect_set_dynamic_metadata_string()
        .withf(move |ns, k, v| ns == METADATA && k == "late_proto" && v == proto)
        .times(1)
        .return_const(());
}

fn reset(f: &mut MockEnvoyNetworkFilter, details: &'static str) {
    counted(f, RESET);
    f.expect_close_with_details()
        .withf(move |t, d| *t == CloseType::AbortReset && d == details)
        .times(1)
        .return_const(());
}

#[test]
fn config_is_the_mode() {
    let mut c = MockEnvoyNetworkFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    assert_eq!(Config::new(&mut c, b"audit").unwrap().mode, Mode::Audit);
    assert_eq!(Config::new(&mut c, b"enforce").unwrap().mode, Mode::Enforce);
    for bad in [&b""[..], b"Audit", b"enforce\n", b"{}"] {
        assert!(Config::new(&mut c, bad).is_none(), "{bad:?}");
    }
}

#[test]
fn audit_flags_a_late_hello_and_lets_it_through() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    let mut l = filter(Mode::Audit);
    assert_eq!(l.on_new_connection(&mut f), Status::Continue);
    buf.set(&[GO_PQ_H2]);
    assert_eq!(l.on_read(&mut f, GO_PQ_H2.len(), false), Status::Continue);
    // Decided: later bytes are not looked at.
    buf.set(&[b"GET / HTTP/1.1\r\n"]);
    assert_eq!(l.on_read(&mut f, 16, false), Status::Continue);
}

#[test]
fn audit_flags_a_hello_split_over_reads() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    let mut l = filter(Mode::Audit);
    l.on_new_connection(&mut f);
    // Audit lets each piece through, so the buffer holds only the new bytes.
    for piece in GO_PQ_H2.chunks(400) {
        buf.set(&[piece]);
        assert_eq!(l.on_read(&mut f, piece.len(), false), Status::Continue);
    }
}

#[test]
fn enforce_resets_a_late_request_line() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, HTTP);
    flagged(&mut f, "http");
    reset(&mut f, "late_bytes_http");
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[b"\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n"]);
    assert_eq!(l.on_read(&mut f, 30, false), Status::StopIteration);
}

#[test]
fn enforce_holds_a_split_hello_until_it_decides() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    let _deadline = allow_scheduler(&mut f);
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    reset(&mut f, "late_bytes_tls");
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[&GO_PQ_H2[..700]]);
    assert_eq!(l.on_read(&mut f, 700, false), Status::StopIteration);
    // Held bytes stay in Envoy's buffer: the next call sees them again, then the rest.
    buf.set(&[&GO_PQ_H2[..700], &GO_PQ_H2[700..1200]]);
    assert_eq!(l.on_read(&mut f, 1200, false), Status::StopIteration);
    buf.set(&[&GO_PQ_H2[..700], &GO_PQ_H2[700..1200], &GO_PQ_H2[1200..]]);
    assert_eq!(
        l.on_read(&mut f, GO_PQ_H2.len(), false),
        Status::StopIteration
    );
}

#[test]
fn enforce_releases_held_bytes_that_turn_out_other() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    let _deadline = allow_scheduler(&mut f);
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[b"GE"]);
    assert_eq!(l.on_read(&mut f, 2, false), Status::StopIteration);
    buf.set(&[b"GE", b"T\r\n"]);
    // No counter, no metadata, no close: the mock fails on any of them.
    assert_eq!(l.on_read(&mut f, 5, false), Status::Continue);
}

#[test]
fn other_first_bytes_pass_untouched_and_later_bytes_are_not_checked() {
    for mode in [Mode::Audit, Mode::Enforce] {
        let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
        let mut l = filter(mode);
        l.on_new_connection(&mut f);
        buf.set(&[b"*1\r\n$4\r\nPING\r\n"]);
        assert_eq!(l.on_read(&mut f, 14, false), Status::Continue);
        buf.set(&[GO_PQ_H2]);
        assert_eq!(l.on_read(&mut f, GO_PQ_H2.len(), false), Status::Continue);
    }
}

#[test]
fn a_partial_hello_then_end_of_stream_is_tls() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    reset(&mut f, "late_bytes_tls");
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[&GO_PQ_H2[..100]]);
    assert_eq!(l.on_read(&mut f, 100, true), Status::StopIteration);
}

#[test]
fn a_server_that_speaks_first_is_learned_and_starttls_is_not_flagged() {
    let (mut f, buf) = conn("10.9.0.1", "203.0.113.25");
    counted(&mut f, SERVER_FIRST);
    f.expect_set_dynamic_metadata_bool()
        .withf(|ns, k, v| ns == METADATA && k == "server_first" && *v)
        .times(1)
        .return_const(());
    let key = Key::new("10.9.0.1", "203.0.113.25", 25).unwrap();
    assert!(!server_first::known(&key));
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    assert_eq!(l.on_write(&mut f, 0, false), Status::Continue);
    assert!(!server_first::known(&key), "an empty write is not speaking");
    assert_eq!(l.on_write(&mut f, 22, false), Status::Continue);
    assert!(server_first::known(&key));
    assert_eq!(l.on_write(&mut f, 40, false), Status::Continue);
    // EHLO, STARTTLS, then the ClientHello the server agreed to: never flagged.
    for b in [&b"EHLO pod\r\n"[..], b"STARTTLS\r\n", GO_PQ_H2] {
        buf.set(&[b]);
        assert_eq!(l.on_read(&mut f, b.len(), false), Status::Continue);
    }
}

#[test]
fn an_ipv6_server_that_speaks_first_is_learned_for_its_pair() {
    let (mut f, _buf) = conn("fd00:9::1", "2001:db8::25");
    counted(&mut f, SERVER_FIRST);
    f.expect_set_dynamic_metadata_bool().return_const(());
    let mut l = filter(Mode::Audit);
    l.on_new_connection(&mut f);
    assert_eq!(l.on_write(&mut f, 22, false), Status::Continue);
    assert!(server_first::known(
        &Key::new("FD00:9:0::1", "2001:DB8::25", 25).unwrap()
    ));
    assert!(!server_first::known(
        &Key::new("fd00:9::2", "2001:db8::25", 25).unwrap()
    ));
}

#[test]
fn a_hello_as_the_first_client_bytes_is_flagged_even_after_a_greeting() {
    let (mut f, buf) = conn("10.9.0.2", "203.0.113.25");
    counted(&mut f, SERVER_FIRST);
    f.expect_set_dynamic_metadata_bool().return_const(());
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    let mut l = filter(Mode::Audit);
    l.on_new_connection(&mut f);
    l.on_write(&mut f, 22, false);
    buf.set(&[GO_PQ_H2]);
    assert_eq!(l.on_read(&mut f, GO_PQ_H2.len(), false), Status::Continue);
}

#[test]
fn a_server_answering_the_client_is_not_server_first() {
    let (mut f, buf) = conn("10.9.0.3", "203.0.113.25");
    let mut l = filter(Mode::Audit);
    l.on_new_connection(&mut f);
    buf.set(&[b"PING\r\n"]);
    l.on_read(&mut f, 6, false);
    assert_eq!(l.on_write(&mut f, 7, false), Status::Continue);
    assert!(!server_first::known(
        &Key::new("10.9.0.3", "203.0.113.25", 25).unwrap()
    ));
}

#[test]
fn a_held_client_is_not_server_first_either() {
    let (mut f, buf) = conn("10.9.0.4", "203.0.113.25");
    let _deadline = allow_scheduler(&mut f);
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[b"GE"]);
    assert_eq!(l.on_read(&mut f, 2, false), Status::StopIteration);
    l.on_write(&mut f, 22, false);
    assert!(!server_first::known(
        &Key::new("10.9.0.4", "203.0.113.25", 25).unwrap()
    ));
}

#[cfg(feature = "panic-trigger")]
#[test]
fn a_panic_closes_only_its_connection() {
    let mut c = MockEnvoyNetworkFilterConfig::new();
    c.expect_define_counter()
        .returning(|_| Ok(EnvoyCounterId(0)));
    let config = Config::new(&mut c, b"enforce").unwrap();
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    f.expect_close()
        .with(eq(CloseType::FlushWrite))
        .times(1)
        .return_const(());
    let mut l = config.new_network_filter(&mut f);
    l.on_new_connection(&mut f);
    buf.set(&[crate::sniff::PANIC_TRIGGER]);
    assert_eq!(l.on_read(&mut f, 21, false), Status::StopIteration);
}

#[test]
fn the_hold_deadline_passes_other_bytes_on() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    let deadline = allow_scheduler(&mut f);
    f.expect_continue_reading().times(1).return_const(());
    let mut l = filter(Mode::Enforce);
    // A ZooKeeper four-letter word: a valid method so far, so it is held.
    buf.set(&[b"ruok"]);
    assert_eq!(l.on_read(&mut f, 4, false), Status::StopIteration);
    assert_eq!(
        deadline.recv_timeout(Duration::from_secs(5)),
        Ok(HOLD_DEADLINE)
    );
    // No counter, metadata or close: the mock fails on any of them.
    l.on_scheduled(&mut f, HOLD_DEADLINE);
    // Passed on: the buffer now holds only new bytes, and a line end decides other for good.
    buf.set(&[b"\n"]);
    assert_eq!(l.on_read(&mut f, 1, false), Status::Continue);
    buf.set(&[GO_PQ_H2]);
    assert_eq!(l.on_read(&mut f, GO_PQ_H2.len(), false), Status::Continue);
}

#[test]
fn bytes_passed_on_at_the_deadline_are_still_judged() {
    for (first, rest, proto, details) in [
        // A method with no space yet, then the rest of the request line.
        (
            &b"GET"[..],
            &b" / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            "http",
            "late_bytes_http",
        ),
        // Empty lines, which HTTP servers skip, then a request line.
        (b"\r\n", b"GET / HTTP/1.1\r\n", "http", "late_bytes_http"),
        // One high-bit byte, then the rest of an SSLv2 ClientHello header.
        (
            &[0x80][..],
            &[0x2e, 1, 3, 1, 0, 0x15][..],
            "tls",
            "late_bytes_tls",
        ),
    ] {
        let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
        let deadline = allow_scheduler(&mut f);
        f.expect_continue_reading().times(1).return_const(());
        counted(&mut f, if proto == "tls" { TLS } else { HTTP });
        flagged(&mut f, proto);
        reset(&mut f, details);
        let mut l = filter(Mode::Enforce);
        buf.set(&[first]);
        assert_eq!(l.on_read(&mut f, first.len(), false), Status::StopIteration);
        assert_eq!(
            deadline.recv_timeout(Duration::from_secs(5)),
            Ok(HOLD_DEADLINE)
        );
        l.on_scheduled(&mut f, HOLD_DEADLINE);
        // The rest is reset before it reaches tcp_proxy.
        buf.set(&[rest]);
        assert_eq!(
            l.on_read(&mut f, rest.len(), false),
            Status::StopIteration,
            "{first:?}"
        );
    }
}

#[test]
fn passed_on_bytes_still_undecided_are_not_held_again() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    let deadline = allow_scheduler(&mut f);
    f.expect_continue_reading().times(1).return_const(());
    let mut l = filter(Mode::Enforce);
    buf.set(&[b"GE"]);
    assert_eq!(l.on_read(&mut f, 2, false), Status::StopIteration);
    assert_eq!(
        deadline.recv_timeout(Duration::from_secs(5)),
        Ok(HOLD_DEADLINE)
    );
    l.on_scheduled(&mut f, HOLD_DEADLINE);
    // Still a valid method prefix: passed through, and a second deadline does nothing.
    buf.set(&[b"T"]);
    assert_eq!(l.on_read(&mut f, 1, false), Status::Continue);
    l.on_scheduled(&mut f, HOLD_DEADLINE);
}

#[test]
fn the_hold_deadline_resets_a_cut_request_line_and_a_lone_record_byte() {
    for (bytes, proto, details) in [
        (&b"GET /x"[..], "http", "late_bytes_http"),
        (&[0x16][..], "tls", "late_bytes_tls"),
    ] {
        let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
        let deadline = allow_scheduler(&mut f);
        counted(&mut f, if proto == "tls" { TLS } else { HTTP });
        flagged(&mut f, proto);
        reset(&mut f, details);
        let mut l = filter(Mode::Enforce);
        buf.set(&[bytes]);
        assert_eq!(l.on_read(&mut f, bytes.len(), false), Status::StopIteration);
        assert_eq!(
            deadline.recv_timeout(Duration::from_secs(5)),
            Ok(HOLD_DEADLINE)
        );
        l.on_scheduled(&mut f, HOLD_DEADLINE);
        // Reset: nothing more reaches tcp_proxy, and a second deadline does nothing.
        assert_eq!(l.on_read(&mut f, 1, false), Status::StopIteration);
        l.on_scheduled(&mut f, HOLD_DEADLINE);
    }
}

#[test]
fn the_deadline_starts_once_per_connection() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    f.expect_new_scheduler().times(1).returning(|| {
        let mut s = MockEnvoyNetworkFilterScheduler::new();
        s.expect_commit().return_const(());
        Box::new(s)
    });
    let mut l = filter(Mode::Enforce);
    buf.set(&[b"G"]);
    assert_eq!(l.on_read(&mut f, 1, false), Status::StopIteration);
    buf.set(&[b"G", b"E"]);
    assert_eq!(l.on_read(&mut f, 2, false), Status::StopIteration);
}

#[test]
fn after_a_reset_reads_stop() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, HTTP);
    flagged(&mut f, "http");
    reset(&mut f, "late_bytes_http");
    let mut l = filter(Mode::Enforce);
    buf.set(&[b"GET / HTTP/1.1\r\n"]);
    assert_eq!(l.on_read(&mut f, 16, false), Status::StopIteration);
    buf.set(&[b"more"]);
    assert_eq!(l.on_read(&mut f, 4, false), Status::StopIteration);
    assert_eq!(l.on_read(&mut f, 0, true), Status::StopIteration);
}

#[test]
fn a_late_server_write_is_not_learned() {
    let (mut f, _buf) = conn("10.9.0.5", "203.0.113.25");
    counted(&mut f, SERVER_FIRST);
    f.expect_set_dynamic_metadata_bool().return_const(());
    let mut l = filter(Mode::Enforce);
    // An idle client's server answers 408 after its own timeout, well past the window.
    l.start = Instant::now() - SERVER_FIRST_WINDOW - Duration::from_millis(100);
    l.on_write(&mut f, 120, false);
    assert!(!server_first::known(
        &Key::new("10.9.0.5", "203.0.113.25", 25).unwrap()
    ));
}

#[test]
fn a_tls_or_http_verdict_forgets_the_pair() {
    for (pod, bytes, proto) in [
        ("10.9.0.6", GO_PQ_H2, "tls"),
        ("10.9.0.7", &b"GET / HTTP/1.1\r\n"[..], "http"),
    ] {
        let key = Key::new(pod, "203.0.113.25", 25).unwrap();
        server_first::learn(key);
        assert!(server_first::known(&key));
        let (mut f, buf) = conn(pod, "203.0.113.25");
        counted(&mut f, if proto == "tls" { TLS } else { HTTP });
        flagged(&mut f, proto);
        let mut l = filter(Mode::Audit);
        buf.set(&[bytes]);
        assert_eq!(l.on_read(&mut f, bytes.len(), false), Status::Continue);
        assert!(!server_first::known(&key), "{proto}");
    }
    // Negative control: other bytes keep it.
    let key = Key::new("10.9.0.8", "203.0.113.25", 25).unwrap();
    server_first::learn(key);
    let (mut f, buf) = conn("10.9.0.8", "203.0.113.25");
    let mut l = filter(Mode::Audit);
    buf.set(&[b"EHLO pod\r\n"]);
    l.on_read(&mut f, 10, false);
    assert!(server_first::known(&key));
}

const PROXY_V1: &[u8] = b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n";

#[test]
fn enforce_resets_tls_or_http_behind_a_proxy_header() {
    let lenient: &[u8] = b"GET  /x HTTP/1.1\r\nHost: a\r\n\r\n";
    for (bytes, counter, proto, details) in [
        ([PROXY_V1, GO_PQ_H2].concat(), TLS, "tls", "late_bytes_tls"),
        (
            [PROXY_V1, lenient].concat(),
            HTTP,
            "http",
            "late_bytes_http",
        ),
        (lenient.to_vec(), HTTP, "http", "late_bytes_http"),
    ] {
        let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
        counted(&mut f, counter);
        flagged(&mut f, proto);
        reset(&mut f, details);
        let mut l = filter(Mode::Enforce);
        l.on_new_connection(&mut f);
        buf.set(&[&bytes]);
        assert_eq!(l.on_read(&mut f, bytes.len(), false), Status::StopIteration);
    }
}

#[test]
fn audit_flags_tls_behind_a_proxy_header_and_lets_it_through() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, TLS);
    flagged(&mut f, "tls");
    let mut l = filter(Mode::Audit);
    l.on_new_connection(&mut f);
    let bytes = [PROXY_V1, GO_PQ_H2].concat();
    buf.set(&[&bytes]);
    assert_eq!(l.on_read(&mut f, bytes.len(), false), Status::Continue);
}

#[test]
fn a_proxy_header_past_the_limit_is_flagged() {
    let long = [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 200]].concat();
    for mode in [Mode::Audit, Mode::Enforce] {
        let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
        counted(&mut f, PROXY);
        flagged(&mut f, "proxy");
        if mode == Mode::Enforce {
            reset(&mut f, "late_bytes_proxy");
        }
        let mut l = filter(mode);
        l.on_new_connection(&mut f);
        buf.set(&[&long]);
        let want = match mode {
            Mode::Audit => Status::Continue,
            Mode::Enforce => Status::StopIteration,
        };
        assert_eq!(l.on_read(&mut f, long.len(), false), want);
    }
}

#[test]
fn other_bytes_behind_a_proxy_header_pass() {
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    let bytes = [PROXY_V1, b"*1\r\n$4\r\nPING\r\n"].concat();
    buf.set(&[&bytes]);
    // No counter, no metadata, no close: the mock fails on any of them.
    assert_eq!(l.on_read(&mut f, bytes.len(), false), Status::Continue);
}

#[test]
fn enforce_resets_a_v1_header_ended_by_a_bare_lf() {
    let probe = [b"PROXY UNKNOWN\nx\r\n".as_slice(), GO_PQ_H2].concat();
    let (mut f, buf) = conn("10.0.0.1", "203.0.113.1");
    counted(&mut f, PROXY);
    flagged(&mut f, "proxy");
    reset(&mut f, "late_bytes_proxy");
    let mut l = filter(Mode::Enforce);
    l.on_new_connection(&mut f);
    buf.set(&[&probe]);
    assert_eq!(l.on_read(&mut f, probe.len(), false), Status::StopIteration);
}
