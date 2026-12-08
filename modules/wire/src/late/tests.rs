#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // panics are test failures here

use super::*;

const GO_PQ_H2: &[u8] = include_bytes!("../../testdata/go-pq-h2.bin");

/// Feeds `data` in pieces of `size` bytes; the verdict and how many bytes it took.
fn feed_in(data: &[u8], size: usize) -> (Option<Late>, usize) {
    let mut f = FirstBytes::default();
    let mut fed = 0;
    for c in data.chunks(size) {
        fed += c.len();
        if let Some(v) = f.feed(c) {
            return (Some(v), fed);
        }
    }
    (None, fed)
}

#[test]
fn a_hello_is_tls_however_it_arrives() {
    for size in [1, 5, 7, 512, GO_PQ_H2.len()] {
        assert_eq!(feed_in(GO_PQ_H2, size).0, Some(Late::Tls), "size {size}");
    }
}

#[test]
fn request_lines_are_http_after_crlf_too() {
    for b in [
        &b"GET / HTTP/1.1\r\n"[..],
        b"\r\n\r\nPOST /x HTTP/1.0\n",
        b"PROPFIND /dav HTTP/1.1\r\n",
    ] {
        assert_eq!(feed_in(b, 1).0, Some(Late::Http), "{b:?}");
        assert_eq!(feed_in(b, b.len()).0, Some(Late::Http), "{b:?}");
    }
    let long = [b"GET /".as_slice(), &vec![b'a'; crate::MAX_REQUEST_LINE]].concat();
    assert_eq!(feed_in(&long, 4096).0, Some(Late::Http));
    assert_eq!(
        feed_in(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 3).0,
        Some(Late::H2c)
    );
}

#[test]
fn other_protocols_are_other() {
    for b in [
        &b"SSH-2.0-OpenSSH_9.6\r\n"[..],
        b"EHLO client.example\r\n",
        b"*1\r\n$4\r\nPING\r\n",
        b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    ] {
        assert_eq!(feed_in(b, 1).0, Some(Late::Other), "{b:?}");
    }
}

#[test]
fn a_tls_record_the_classifier_refuses_is_still_tls() {
    // A ServerHello, a record version that is not 3.x, and CR/LF before a ClientHello.
    assert_eq!(
        feed_in(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0], 9).0,
        Some(Late::Tls)
    );
    // An SSLv2-format ClientHello header, whole or a byte at a time.
    let v2 = [0x80, 0x2e, 1, 3, 1, 0, 0x15, 0, 0, 0, 0x10];
    assert_eq!(feed_in(&v2, 11).0, Some(Late::Tls));
    assert_eq!(feed_in(&v2, 1).0, Some(Late::Tls));
}

#[test]
fn a_0x16_that_is_not_a_tls_record_is_other() {
    // A MongoDB OP_MSG of 278 bytes starts 0x16 0x01; record version 2 is not TLS either.
    let mongo = [0x16, 1, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0xdd, 7, 0, 0];
    assert_eq!(feed_in(&mongo, 1).0, Some(Late::Other));
    assert_eq!(feed_in(&[0x16, 2, 0], 3).0, Some(Late::Other));
    // A refused record (empty) with minor 5 is not TLS-looking; with minor 3 it is.
    assert_eq!(feed_in(&[0x16, 3, 5, 0, 0], 5).0, Some(Late::Other));
    assert_eq!(feed_in(&[0x16, 3, 3, 0, 0], 5).0, Some(Late::Tls));
    // After CR/LF, a record start waits for the bytes that tell, however it is split.
    let crlf = [b'\n', 0x16, 0xff, 0xff];
    assert_eq!(feed_in(&crlf, 2).0, Some(Late::Other));
    assert_eq!(feed_in(&crlf, 4).0, Some(Late::Other));
    // High-bit binary that breaks the SSLv2 header shape decides at once.
    assert_eq!(feed_in(&[0x80, 0x2e, 2], 3).0, Some(Late::Other));
    assert_eq!(
        feed_in(&[&b"\r\n"[..], GO_PQ_H2].concat(), 64).0,
        Some(Late::Tls)
    );
}

#[test]
fn undecided_bytes_wait_and_finish_as_what_they_look_like() {
    let mut f = FirstBytes::default();
    assert_eq!(f.feed(&GO_PQ_H2[..100]), None);
    assert_eq!(f.feed(&[]), None);
    assert_eq!(f.finish(), Late::Tls);
    let mut g = FirstBytes::default();
    assert_eq!(g.feed(b"GE"), None);
    assert_eq!(g.finish(), Late::Other);
    // A ZooKeeper four-letter word is no request line.
    let mut z = FirstBytes::default();
    assert_eq!(z.feed(b"ruok"), None);
    assert_eq!(z.finish(), Late::Other);
    // A request line cut after its method, or after HTTP/, is HTTP.
    for cut in [&b"GET /x"[..], b"GET /x HTTP/1.0", b"\r\nPOST "] {
        let mut h = FirstBytes::default();
        assert_eq!(h.feed(cut), None, "{cut:?}");
        assert_eq!(h.finish(), Late::Http, "{cut:?}");
    }
    // A lone 0x16, and a short SSLv2 header start, finish as TLS.
    let mut t = FirstBytes::default();
    assert_eq!(t.feed(&[0x16]), None);
    assert_eq!(t.finish(), Late::Tls);
    let mut v = FirstBytes::default();
    assert_eq!(v.feed(&[0x80, 0x2e, 1]), None);
    assert_eq!(v.finish(), Late::Other);
    assert_eq!(FirstBytes::default().finish(), Late::Other);
}

#[test]
fn a_verdict_sticks_and_frees_the_buffer() {
    let mut f = FirstBytes::default();
    assert_eq!(f.feed(b"SSH-2.0-x\r\n"), Some(Late::Other));
    assert_eq!(f.feed(GO_PQ_H2), Some(Late::Other));
    assert_eq!(f.finish(), Late::Other);
    assert_eq!(f.buf.capacity(), 0);
}

#[test]
fn a_long_tls_start_decides_within_the_bound() {
    // A record that announces 16 KiB of handshake and then never ends it.
    let mut start = vec![0x16, 3, 1, 0x40, 0];
    start.extend([1, 0, 0x3f, 0xfc]);
    start.extend(vec![0; 64 * 1024]);
    let (v, fed) = feed_in(&start, 1000);
    assert_eq!(v, Some(Late::Tls));
    assert!(fed <= MAX_FIRST_BYTES + 1000, "decided after {fed} bytes");
    let mut f = FirstBytes::default();
    f.feed(&start);
    assert!(f.buf.is_empty());
}

#[test]
fn need_skips_classifying_inside_a_record() {
    let mut f = FirstBytes::default();
    // The record and handshake headers name the body's length.
    assert_eq!(f.feed(&GO_PQ_H2[..9]), None);
    let need = f.need;
    assert!(need > 1, "need {need}");
    assert_eq!(f.feed(&GO_PQ_H2[9..9 + need - 1]), None);
    assert_eq!(f.need, 1);
    assert_eq!(f.feed(&GO_PQ_H2[9 + need - 1..]), Some(Late::Tls));
}

#[test]
fn every_split_of_random_bytes_agrees_with_one_feed() {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..20_000 {
        let len = (next() % 400) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if i % 3 == 0 && len >= 3 {
            buf[..3].copy_from_slice(&[0x16, 3, (next() % 4) as u8]);
        }
        if i % 3 == 1 && len >= 4 {
            buf[..4].copy_from_slice(b"GET ");
        }
        let whole = FirstBytes::default().feed(&buf);
        let size = 1 + (next() % 50) as usize;
        assert_eq!(feed_in(&buf, size).0, whole, "{buf:?} in {size}");
    }
}

const V1: &[u8] = b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n";

/// A v2 header for TCP/IPv4.
fn v2() -> Vec<u8> {
    let mut h = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    h.extend([198, 51, 100, 7, 192, 0, 2, 1, 0x10, 0x92, 1, 0xbb]);
    h
}

#[test]
fn what_follows_a_proxy_header_decides() {
    for h in [V1.to_vec(), v2()] {
        for size in [1, 7, 64, 4096] {
            let hello = [&h[..], GO_PQ_H2].concat();
            assert_eq!(feed_in(&hello, size).0, Some(Late::Tls), "size {size}");
            let get = [&h[..], b"GET  /x HTTP/1.1\r\n"].concat();
            assert_eq!(feed_in(&get, size).0, Some(Late::Http), "size {size}");
            let ping = [&h[..], b"PING\r\n"].concat();
            assert_eq!(feed_in(&ping, size).0, Some(Late::Other), "size {size}");
        }
        // A refused record after the header is still TLS.
        let server_hello = [&h[..], &[0x16, 3, 1, 0, 4, 2, 0, 0, 0]].concat();
        assert_eq!(feed_in(&server_hello, 3).0, Some(Late::Tls));
    }
    // A header past the limit is its own verdict.
    let long = [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 200]].concat();
    assert_eq!(feed_in(&long, 1).0, Some(Late::Proxy));
    assert_eq!(Late::Proxy.as_str(), "proxy");
}

#[test]
fn a_proxy_header_then_silence_finishes_as_what_follows() {
    // A cut header is other: later bytes, if any, are still judged.
    let mut cut = FirstBytes::default();
    assert_eq!(cut.feed(&V1[..20]), None);
    assert_eq!(cut.peek(), Late::Other);
    assert_eq!(cut.feed(&V1[20..]), None);
    assert_eq!(cut.feed(b"GET /x"), None);
    assert_eq!(cut.finish(), Late::Http);
    let mut hello = FirstBytes::default();
    assert_eq!(hello.feed(&[V1, &GO_PQ_H2[..100]].concat()), None);
    assert_eq!(hello.finish(), Late::Tls);
    let mut quiet = FirstBytes::default();
    assert_eq!(quiet.feed(&v2()), None);
    assert_eq!(quiet.finish(), Late::Other);
}

/// Feeds `data` a byte at a time; the verdict and the bytes classified.
fn dribble(data: &[u8]) -> (Option<Late>, usize) {
    let mut f = FirstBytes::default();
    for b in data.chunks(1) {
        if let Some(v) = f.feed(b) {
            return (Some(v), f.work);
        }
    }
    (None, f.work)
}

#[test]
fn a_request_line_a_byte_at_a_time_costs_linear_work() {
    let lines = [
        [b"GET /".as_slice(), &vec![b'a'; 16 * 1024]].concat(),
        [b"\r\nGET".as_slice(), &vec![b' '; 16 * 1024]].concat(),
        [V1, b"POST /", &vec![b'a'; 16 * 1024]].concat(),
        [&v2()[..], b"GET /", &vec![b'a'; 8000], b" HTTP/1.1\r\n"].concat(),
    ];
    for line in lines {
        let (v, work) = dribble(&line);
        assert_eq!(v, Some(Late::Http));
        // Quadratic re-classification would be over 30 million bytes here.
        assert!(
            work < 4 * crate::MAX_REQUEST_LINE,
            "{work} bytes classified"
        );
    }
}

#[test]
fn a_v1_header_ended_by_a_bare_lf_is_proxy() {
    // A server reads an UNKNOWN header on to the first CRLF, so TLS or HTTP may follow "x".
    for rest in [&b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"[..], GO_PQ_H2] {
        let probe = [b"PROXY UNKNOWN\nx\r\n".as_slice(), rest].concat();
        for size in [1, 5, 4096] {
            assert_eq!(feed_in(&probe, size).0, Some(Late::Proxy), "size {size}");
        }
    }
}
