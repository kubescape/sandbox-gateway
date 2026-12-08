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
        b"GET / HTTP/2.0\r\n",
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
    assert_eq!(feed_in(&[0x16, 2, 0], 3).0, Some(Late::Tls));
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
