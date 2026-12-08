#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // panics are test failures here

use wire::{
    Class, MAX_HELLO, MAX_LEADING_CRLF, MAX_PROXY, MAX_RECORDS, MAX_REQUEST_LINE, Proxy, Version,
    classify, crlf_prefix, proxy_prefix,
};

const GO_PQ_H2: &[u8] = include_bytes!("../testdata/go-pq-h2.bin");
const GO_TLS12: &[u8] = include_bytes!("../testdata/go-tls12-http11.bin");
const GO_NOSNI: &[u8] = include_bytes!("../testdata/go-nosni.bin");

fn tls(sni: Option<&str>, alpn: &[&str]) -> Class {
    Class::Tls {
        sni: sni.map(str::to_owned),
        alpn: alpn.iter().map(|s| s.to_string()).collect(),
    }
}

fn http(method: &str, version: Version) -> Class {
    Class::Http {
        method: method.to_owned(),
        version,
    }
}

fn u16be(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap().to_be_bytes()
}

fn vec16(b: &[u8]) -> Vec<u8> {
    [&u16be(b.len())[..], b].concat()
}

fn ext(typ: u16, data: &[u8]) -> Vec<u8> {
    [&typ.to_be_bytes()[..], &vec16(data)].concat()
}

fn sni_ext(name: &[u8]) -> Vec<u8> {
    ext(0, &vec16(&[&[0u8][..], &vec16(name)].concat()))
}

fn alpn_ext(names: &[&[u8]]) -> Vec<u8> {
    let list: Vec<u8> = names
        .iter()
        .flat_map(|n| [&[n.len() as u8][..], n].concat())
        .collect();
    ext(16, &vec16(&list))
}

/// A ClientHello handshake message (header included) carrying these extension bytes.
fn hello_msg(exts: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(32);
    body.extend([9u8; 32]);
    body.extend(vec16(&[0x13, 0x01, 0x13, 0x02]));
    body.extend([1, 0]);
    if let Some(e) = exts {
        body.extend(vec16(e));
    }
    let n = body.len();
    let mut msg = vec![1, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    msg.extend(body);
    msg
}

/// A ClientHello whose body is exactly `body` bytes, filled with a padding extension.
fn padded_msg(body: usize) -> Vec<u8> {
    let base = hello_msg(Some(&[])).len() - 4;
    hello_msg(Some(&ext(21, &vec![0; body - base - 4])))
}

/// Wraps a handshake message in handshake records of at most `size` payload bytes.
fn records(msg: &[u8], size: usize) -> Vec<u8> {
    msg.chunks(size)
        .flat_map(|c| [&[0x16, 3, 1][..], &u16be(c.len()), c].concat())
        .collect()
}

/// The handshake message inside a single-record capture.
fn msg_of(capture: &[u8]) -> &[u8] {
    &capture[5..]
}

/// A Chrome-shaped ClientHello: GREASE, X25519MLKEM768 key share, ECH GREASE and padding.
fn pq_browser_msg() -> Vec<u8> {
    let mut e = Vec::new();
    e.extend(ext(0x0a0a, &[]));
    e.extend(sni_ext(b"chat.example.ai"));
    e.extend(ext(23, &[]));
    e.extend(ext(
        10,
        &vec16(&[0x0a, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]),
    ));
    let mut share = vec![0x11, 0xec];
    share.extend(vec16(&[0x5a; 1216]));
    share.extend([0x00, 0x1d]);
    share.extend(vec16(&[0x5b; 32]));
    e.extend(ext(51, &vec16(&share)));
    e.extend(alpn_ext(&[b"h2", b"http/1.1"]));
    e.extend(ext(0xfe0d, &[0x5c; 186]));
    e.extend(ext(21, &[0; 200]));
    e.extend(ext(0x1a1a, &[0]));
    hello_msg(Some(&e))
}

/// Checks the verdict at every prefix: Need never asks past the decision point, then it holds.
fn check_prefixes(buf: &[u8], want: &Class) {
    assert_eq!(&classify(buf), want, "full buffer");
    let decided = (0..=buf.len())
        .find(|&k| !matches!(classify(&buf[..k]), Class::Need(_)))
        .expect("decided within the buffer");
    for k in 0..=buf.len() {
        match classify(&buf[..k]) {
            Class::Need(n) => {
                assert!(k < decided, "Need at {k} after the decision at {decided}");
                assert!(
                    n >= 1 && k + n <= decided,
                    "Need({n}) at {k} asks past {decided}"
                );
            }
            got => assert_eq!(&got, want, "prefix {k}"),
        }
    }
}

#[test]
fn one_record_captures() {
    check_prefixes(GO_PQ_H2, &tls(Some("api.example.com"), &["h2", "http/1.1"]));
    check_prefixes(GO_TLS12, &tls(Some("example.org"), &["http/1.1"]));
    check_prefixes(GO_NOSNI, &tls(None, &[]));
}

#[test]
fn pq_hello_is_larger_than_a_segment() {
    assert!(
        GO_PQ_H2.len() > 1460,
        "Go's X25519MLKEM768 ClientHello is {} bytes",
        GO_PQ_H2.len()
    );
    let msg = pq_browser_msg();
    assert!(msg.len() > 1700);
    check_prefixes(
        &records(&msg, 16384),
        &tls(Some("chat.example.ai"), &["h2", "http/1.1"]),
    );
}

#[test]
fn need_is_exact_inside_one_record() {
    // Each header byte can decide on its own.
    for k in 1..9 {
        assert_eq!(classify(&GO_PQ_H2[..k]), Class::Need(1), "prefix {k}");
    }
    for k in 9..GO_PQ_H2.len() {
        assert_eq!(
            classify(&GO_PQ_H2[..k]),
            Class::Need(GO_PQ_H2.len() - k),
            "prefix {k}"
        );
    }
}

#[test]
fn split_records() {
    let want = tls(Some("api.example.com"), &["h2", "http/1.1"]);
    for size in [24, 25, 100, 512, 1000, 1500] {
        check_prefixes(&records(msg_of(GO_PQ_H2), size), &want);
    }
    let pq = tls(Some("chat.example.ai"), &["h2", "http/1.1"]);
    for size in [31, 1024, 1200] {
        check_prefixes(&records(&pq_browser_msg(), size), &pq);
    }
}

#[test]
fn need_stops_at_the_next_record_header() {
    // Message of M bytes in records of 1000: the first record's end, then one header byte.
    let msg = pq_browser_msg();
    let buf = records(&msg, 1000);
    assert_eq!(classify(&buf[..9]), Class::Need(1000 - 4 + 1));
    assert_eq!(classify(&buf[..1005]), Class::Need(1));
    assert_eq!(classify(&buf[..1010]), Class::Need(msg.len() - 1000));
}

#[test]
fn trailing_bytes_after_the_hello() {
    let mut buf = GO_TLS12.to_vec();
    buf.extend(b"\x17\x03\x03\x00\x05hello");
    assert_eq!(classify(&buf), tls(Some("example.org"), &["http/1.1"]));
    // A record that carries more than the message: the message decides.
    let mut msg = msg_of(GO_TLS12).to_vec();
    msg.extend([0x14, 0, 0, 0]);
    assert_eq!(
        classify(&records(&msg, 16384)),
        tls(Some("example.org"), &["http/1.1"])
    );
}

#[test]
fn record_header_rules() {
    let mut bad_version = GO_TLS12.to_vec();
    bad_version[1] = 2;
    assert_eq!(classify(&bad_version), Class::Other);
    // The legacy record minor version is ignored, as RFC 8446 asks.
    bad_version[1] = 3;
    bad_version[2] = 0x7f;
    assert_eq!(
        classify(&bad_version),
        tls(Some("example.org"), &["http/1.1"])
    );
    assert_eq!(
        classify(b"\x16\x03\x01\x00\x00"),
        Class::Other,
        "empty record"
    );
    assert_eq!(
        classify(b"\x16\x03\x01\x40\x01"),
        Class::Other,
        "record over 2^14"
    );
    assert_eq!(
        classify(b"\x16\x03\x01\x41"),
        Class::Other,
        "length high byte already too big"
    );
    assert_eq!(
        classify(b"\x16\x03\x01\x40\x00\x01"),
        Class::Need(1),
        "a 2^14 record is fine"
    );
    // Second record of another content type.
    let mut two = records(msg_of(GO_TLS12), 100);
    two[105] = 0x17;
    assert_eq!(classify(&two), Class::Other);
}

#[test]
fn not_a_client_hello() {
    assert_eq!(
        classify(b"\x16\x03\x03\x00\x30\x02"),
        Class::Other,
        "ServerHello"
    );
    let big = [0x16, 3, 1, 0x40, 0x00, 1, 0, 0x40, 0x01];
    assert_eq!(classify(&big), Class::Other, "body over MAX_HELLO");
    let fits = [0x16, 3, 1, 0x40, 0x00, 1, 0, 0x40, 0x00];
    assert_eq!(
        classify(&fits),
        Class::Need(16384 - 4 + 1),
        "body of exactly MAX_HELLO spans two records"
    );
    assert_eq!(
        classify(b"\x80\x2e\x01\x03\x01"),
        Class::Other,
        "SSLv2 hello"
    );
}

#[test]
fn no_extensions() {
    check_prefixes(&records(&hello_msg(None), 16384), &tls(None, &[]));
    check_prefixes(&records(&hello_msg(Some(&[])), 16384), &tls(None, &[]));
}

#[test]
fn malformed_hellos() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty name", sni_ext(b"")),
        ("NUL in name", sni_ext(b"a\0b.com")),
        ("space in name", sni_ext(b"a b.com")),
        ("non-ASCII name", sni_ext("bücher.de".as_bytes())),
        ("name over 255", sni_ext(&[b'a'; 256])),
        (
            "name type 1",
            ext(0, &vec16(&[&[1u8][..], &vec16(b"a.com")].concat())),
        ),
        (
            "two names",
            ext(
                0,
                &vec16(&[&[0u8][..], &vec16(b"a.com"), &[0], &vec16(b"b.com")].concat()),
            ),
        ),
        ("empty server_name", ext(0, &[])),
        (
            "bytes after the list",
            ext(
                0,
                &[&vec16(&[&[0u8][..], &vec16(b"a.com")].concat())[..], &[0]].concat(),
            ),
        ),
        (
            "duplicate server_name",
            [sni_ext(b"a.com"), sni_ext(b"b.com")].concat(),
        ),
        (
            "duplicate ALPN",
            [alpn_ext(&[b"h2"]), alpn_ext(&[b"h2"])].concat(),
        ),
        (
            "duplicate extended_master_secret",
            [sni_ext(b"a.com"), ext(23, &[]), ext(23, &[])].concat(),
        ),
        (
            "duplicate GREASE",
            [ext(0x0a0a, &[]), ext(0x0a0a, &[0])].concat(),
        ),
        ("empty ALPN list", ext(16, &vec16(&[]))),
        ("empty protocol", alpn_ext(&[b""])),
        ("extension past the block", vec![0, 5, 0, 9, 1]),
    ];
    for (name, e) in cases {
        assert_eq!(
            classify(&records(&hello_msg(Some(&e)), 16384)),
            Class::Other,
            "{name}"
        );
    }
    let mut trailing = hello_msg(Some(&sni_ext(b"a.com")));
    trailing.push(0);
    let n = trailing.len() - 4;
    trailing[1..4].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    assert_eq!(
        classify(&records(&trailing, 16384)),
        Class::Other,
        "bytes after the extensions"
    );
    let mut long_sid = hello_msg(None);
    long_sid[4 + 34] = 33;
    assert_eq!(
        classify(&records(&long_sid, 16384)),
        Class::Other,
        "session id over 32"
    );
}

#[test]
fn alpn_skips_names_that_are_not_utf8() {
    let e = [sni_ext(b"a.com"), alpn_ext(&[b"\xff\xfe", b"h2"])].concat();
    assert_eq!(
        classify(&records(&hello_msg(Some(&e)), 16384)),
        tls(Some("a.com"), &["h2"])
    );
}

#[test]
fn http_methods() {
    for m in [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "M-SEARCH",
    ] {
        check_prefixes(
            format!("{m} /v1/messages?x=1 HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes(),
            &http(m, Version::Http11),
        );
    }
    check_prefixes(
        b"CONNECT api.example.com:443 HTTP/1.1\r\n",
        &http("CONNECT", Version::Http11),
    );
    check_prefixes(b"OPTIONS * HTTP/1.0\r\n", &http("OPTIONS", Version::Http10));
    check_prefixes(
        b"GET http://a.example/x HTTP/1.1\n",
        &http("GET", Version::Http11),
    );
    check_prefixes(b"get / HTTP/1.1\r\n", &http("get", Version::Http11));
    check_prefixes(b"PRI / HTTP/1.1\r\n", &http("PRI", Version::Http11));
}

#[test]
fn http_need_is_one_byte() {
    // Any next byte can finish or break a request line.
    for p in [
        &b"G"[..],
        b"GET ",
        b"GET /",
        b"GET / ",
        b"GET / HTTP/1.",
        b"GET / HTTP/1.1",
        b"GET / HTTP/1.1\r",
    ] {
        assert_eq!(classify(p), Class::Need(1), "{p:?}");
    }
    assert_eq!(classify(b"GET / HTTP/1.1\n"), http("GET", Version::Http11));
}

#[test]
fn http_rejects() {
    let cases: &[&[u8]] = &[
        b"GET / HTTP/1.\r\n",
        b"GET / HTTP/.1\r\n",
        b"GET / HTTP/1\r\n",
        b"GET / HTTP/1.1.1\r\n",
        b"GET / HTTP/1.1\rX",
        b"GET / HTTP/1.1 \r x",
        b"GET /\x01 HTTP/1.1\r\n",
        b"GET /\x7f HTTP/1.1\r\n",
        b"GET\x0b/ HTTP/1.1\r\n",
        b"GET / http/1.1\r\n",
        b"GET / HTTP/1.1x\r\n",
        b"GET / H\r\n",
        b"GET \r\n",
        b"FOO /\r\n",
        b"get /\r\n",
        b"GET x\r\n",
        b"GET /x y\r\n",
        b"(GET) / HTTP/1.1\r\n",
        b" GET / HTTP/1.1\r\n",
        b"GET / HTTPS",
    ];
    for c in cases {
        assert_eq!(
            classify(c),
            Class::Other,
            "{:?}",
            String::from_utf8_lossy(c)
        );
    }
    // Long token methods are HTTP, as nginx and Go take them.
    assert_eq!(classify(&[b'A'; 1000]), Class::Need(1));
    let long = [&[b'A'; 1000][..], b" / HTTP/1.1\r\n"].concat();
    check_prefixes(&long, &http(&"A".repeat(1000), Version::Http11));
}

#[test]
fn request_line_limit() {
    let fits = [
        b"GET /".as_slice(),
        &vec![b'a'; MAX_REQUEST_LINE - 16],
        b" HTTP/1.1\r\n",
    ]
    .concat();
    assert_eq!(fits.len(), MAX_REQUEST_LINE);
    check_prefixes(&fits, &http("GET", Version::Http11));
    let over = [
        b"GET /".as_slice(),
        &vec![b'a'; MAX_REQUEST_LINE - 15],
        b" HTTP/1.1\r\n",
    ]
    .concat();
    check_prefixes(&over, &Class::HttpOverLimit);
    assert_eq!(classify(&over[..MAX_REQUEST_LINE - 1]), Class::Need(1));
    assert_eq!(classify(&over[..MAX_REQUEST_LINE]), Class::HttpOverLimit);
    // Past the cap after leading CR/LF too, and a line that is not HTTP still fails early.
    let crlf_over = [b"\r\n".as_slice(), &over].concat();
    check_prefixes(&crlf_over, &Class::HttpOverLimit);
    let not_http = [b"GET /".as_slice(), &vec![b'a'; MAX_REQUEST_LINE], b"\x00"].concat();
    assert_eq!(classify(&not_http), Class::HttpOverLimit);
    assert_eq!(classify(b"GET /a\x00"), Class::Other);
}

#[test]
fn h2_preface() {
    check_prefixes(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &Class::H2Preface);
    check_prefixes(
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x12\x04",
        &Class::H2Preface,
    );
    assert_eq!(classify(b"PRI * HTTP/2.0\r\n"), Class::Need(1));
    assert_eq!(classify(b"PRI"), Class::Need(1));
}

#[test]
fn leading_crlf() {
    for n in [1, 2, MAX_LEADING_CRLF / 2] {
        let crlf = b"\r\n".repeat(n);
        let req = [&crlf[..], b"GET / HTTP/1.1\r\n"].concat();
        assert_eq!(crlf_prefix(&req), 2 * n);
        check_prefixes(&req, &http("GET", Version::Http11));
        // No TLS stack or h2 server skips empty lines.
        check_prefixes(&[&crlf[..], GO_TLS12].concat(), &Class::Other);
        // After empty lines the preface is only a request line, as an HTTP/1 server reads it.
        check_prefixes(
            &[&crlf[..], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"].concat(),
            &http("PRI", Version::Http11),
        );
        assert_eq!(classify(&crlf), Class::Need(1));
    }
    check_prefixes(b"\r\nPRI / HTTP/1.1\r\n", &http("PRI", Version::Http11));
    assert_eq!(crlf_prefix(b"\n\n\rGET"), 3);
    assert_eq!(
        classify(b"\n\r\nGET / HTTP/1.0\n"),
        http("GET", Version::Http10)
    );
    assert_eq!(classify(b""), Class::Need(1));
    assert_eq!(crlf_prefix(b"GET"), 0);
}

#[test]
fn leading_crlf_is_capped() {
    let at_cap = [&vec![b'\n'; MAX_LEADING_CRLF][..], b"GET / HTTP/1.1\r\n"].concat();
    check_prefixes(&at_cap, &http("GET", Version::Http11));
    let over = [
        &vec![b'\n'; MAX_LEADING_CRLF + 1][..],
        b"GET / HTTP/1.1\r\n",
    ]
    .concat();
    check_prefixes(&over, &Class::HttpOverLimit);
    let flood = vec![b'\n'; 1 << 20];
    assert_eq!(classify(&flood), Class::HttpOverLimit);
    assert_eq!(crlf_prefix(&flood), MAX_LEADING_CRLF + 1);
}

#[test]
fn record_count_is_capped() {
    let msg = msg_of(GO_PQ_H2);
    let want = tls(Some("api.example.com"), &["h2", "http/1.1"]);
    let size = msg.len().div_ceil(MAX_RECORDS);
    assert_eq!(msg.len().div_ceil(size), MAX_RECORDS);
    check_prefixes(&records(msg, size), &want);
    check_prefixes(&records(msg, size - 1), &Class::Other);
}

#[test]
fn one_byte_records_end_early() {
    // A legal maximum-size hello in 1-byte records is ~98 KiB on the wire.
    let msg = padded_msg(MAX_HELLO);
    let buf = records(&msg, 1);
    assert!(buf.len() > 98_000);
    // A caller waiting on each Need reads only MAX_RECORDS records before Other.
    let (mut k, mut calls) = (0, 0);
    let verdict = loop {
        calls += 1;
        match classify(&buf[..k]) {
            Class::Need(n) => k += n,
            other => break other,
        }
    };
    assert_eq!(verdict, Class::Other);
    assert_eq!(k, MAX_RECORDS * 6);
    assert!(calls <= MAX_RECORDS * 6 + 1, "{calls} calls");
    check_prefixes(&buf[..2 * MAX_RECORDS * 6], &Class::Other);
}

#[test]
fn max_hello_body() {
    let msg = padded_msg(MAX_HELLO);
    assert_eq!(msg.len(), MAX_HELLO + 4);
    check_prefixes(&records(&msg, 16384), &tls(None, &[]));
    assert_eq!(
        classify(&records(&padded_msg(MAX_HELLO + 1), 16384)),
        Class::Other
    );
}

#[test]
fn garbage() {
    let cases: [&[u8]; 7] = [
        b"SSH-2.0-OpenSSH_9.6\r\n",
        b"*1\r\n$4\r\nPING\r\n",
        b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
        b"\x17\x03\x03\x00\x10",
        b"\xff",
        b"EHLO mail.example.com\r\n",
        b"\x05\x01\x00",
    ];
    for c in cases {
        check_prefixes(c, &Class::Other);
    }
    // A record header, then a handshake type that is not ClientHello.
    check_prefixes(b"\x16\x03\x01\x05\xec\x02\x00\x05\xe8", &Class::Other);
}

#[test]
fn random_bytes_never_panic() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..20_000 {
        let len = (next() % 600) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Bias towards the interesting first bytes.
        if let Some(b) = buf.first_mut() {
            *b = [0x16, b'G', b'P', b'\r', *b][(next() % 5) as usize];
        }
        if let Class::Need(n) = classify(&buf) {
            assert!(n >= 1);
        }
    }
}

#[test]
fn lenient_request_lines() {
    let v11 = Version::Http11;
    let cases: &[(&[u8], &str, Version)] = &[
        (b"GET  /  HTTP/1.1\r\n", "GET", v11),
        (b"GET\t/\tHTTP/1.1\r\n", "GET", v11),
        (b"POST \t /x  \t HTTP/1.0\n", "POST", Version::Http10),
        (b"GET / HTTP/1.1 \r\n", "GET", v11),
        (b"GET / HTTP/1.1\t \n", "GET", v11),
        (b"GET / HTTP/1.1\r\r\n", "GET", v11),
        (b"GET / HTTP/1.0 \r\r\n", "GET", Version::Http10),
        (b"PROPFIND  /dav HTTP/1.1\r\n", "PROPFIND", v11),
        // HTTP/0.9: a simple method and a path, no version.
        (b"GET /\r\n", "GET", Version::Http09),
        (b"GET /x?y=1\n", "GET", Version::Http09),
        (b"HEAD  /a \r\n", "HEAD", Version::Http09),
        (b"DELETE /x\r\r\n", "DELETE", Version::Http09),
    ];
    for (line, method, version) in cases {
        check_prefixes(line, &http(method, *version));
        check_prefixes(&[&b"\r\n"[..], line].concat(), &http(method, *version));
    }
    // Blanks count toward the line limit.
    let blanks = [b"GET".as_slice(), &vec![b' '; MAX_REQUEST_LINE]].concat();
    assert_eq!(classify(&blanks), Class::HttpOverLimit);
    assert_eq!(classify(&blanks[..MAX_REQUEST_LINE - 1]), Class::Need(1));
}

#[test]
fn binary_and_text_protocols_stay_other() {
    let cases: &[(&str, &[u8])] = &[
        (
            "MongoDB OP_MSG",
            b"\x2a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00\x00\x00\x00\x00\x00",
        ),
        (
            "MongoDB OP_MSG of 278 bytes",
            b"\x16\x01\x00\x00\x2a\x00\x00\x00",
        ),
        ("Redis RESP", b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"),
        ("Redis inline", b"PING\r\n"),
        ("Redis inline GET", b"GET key\r\n"),
        ("Redis inline SET", b"SET /k v\r\n"),
        ("memcached", b"get /k\r\n"),
        ("Postgres SSLRequest", b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
        (
            "Postgres startup",
            b"\x00\x00\x00\x25\x00\x03\x00\x00user\x00postgres\x00database\x00db\x00\x00",
        ),
        (
            "MySQL handshake response",
            b"\x55\x00\x00\x01\x8d\xa6\xff\x09\x00\x00\x00\x01\x21\x00\x00\x00",
        ),
        ("SMTP", b"EHLO client.example\r\n"),
        ("FTP", b"USER anonymous\r\n"),
        ("NATS", b"CONNECT {\"verbose\":false}\r\n"),
        ("SSH", b"SSH-2.0-OpenSSH_9.6\r\n"),
    ];
    for (name, b) in cases {
        assert_eq!(classify(b), Class::Other, "{name}");
        assert_eq!(proxy_prefix(b), Proxy::Absent, "{name}");
    }
}

const V1: &[u8] = b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n";

/// A v2 header: PROXY command over TCP/IPv4, then `body`.
fn v2(body: &[u8]) -> Vec<u8> {
    [
        b"\r\n\r\n\0\r\nQUIT\n".as_slice(),
        &[0x21, 0x11],
        &u16be(body.len()),
        body,
    ]
    .concat()
}

fn v2_ipv4() -> Vec<u8> {
    v2(&[198, 51, 100, 7, 192, 0, 2, 1, 0x10, 0x92, 1, 0xbb])
}

#[test]
fn proxy_headers_are_skipped() {
    let tls12 = tls(Some("example.org"), &["http/1.1"]);
    let get = &b"GET / HTTP/1.1\r\n"[..];
    let headers: [&[u8]; 6] = [
        V1,
        b"PROXY TCP6 2001:db8::1 2001:db8::2 4242 443\r\n",
        b"PROXY UNKNOWN\r\n",
        b"PROXY UNKNOWN anything at all\r\n",
        &v2_ipv4(),
        &v2(&[]),
    ];
    for h in headers {
        assert_eq!(proxy_prefix(h), Proxy::Header(h.len()), "{h:?}");
        check_prefixes(&[h, GO_TLS12].concat(), &tls12);
        check_prefixes(&[h, get].concat(), &http("GET", Version::Http11));
        check_prefixes(
            &[h, b"\r\nGET  / HTTP/1.0\n"].concat(),
            &http("GET", Version::Http10),
        );
        check_prefixes(&[h, b"SSH-2.0-x\r\n"].concat(), &Class::Other);
        check_prefixes(
            &[h, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"].concat(),
            &Class::H2Preface,
        );
        assert_eq!(classify(h), Class::Need(1), "{h:?}");
    }
    // Stacked headers, as an L4 proxy that keeps the bytes would forward them.
    let stacked = [V1, &v2_ipv4(), GO_TLS12].concat();
    check_prefixes(&stacked, &tls12);
    // A v2 header's version and command are not checked: servers that refuse them see no TLS either.
    let mut odd = v2_ipv4();
    odd[12] = 0xff;
    check_prefixes(&[&odd[..], GO_TLS12].concat(), &tls12);
}

#[test]
fn need_is_exact_inside_a_v2_header() {
    let h = v2(&[0; 200]);
    for k in 12..16 {
        assert_eq!(classify(&h[..k]), Class::Need(16 - k), "prefix {k}");
    }
    for k in 16..h.len() {
        assert_eq!(classify(&h[..k]), Class::Need(h.len() - k), "prefix {k}");
    }
    assert_eq!(classify(&h), Class::Need(1));
}

#[test]
fn proxy_headers_are_bounded() {
    // v1 must end within 107 bytes.
    let fits = [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 91], b"\r\n"].concat();
    assert_eq!(fits.len(), 107);
    check_prefixes(
        &[&fits[..], GO_TLS12].concat(),
        &tls(Some("example.org"), &["http/1.1"]),
    );
    let long = [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 92], b"\r\n"].concat();
    check_prefixes(&[&long[..], GO_TLS12].concat(), &Class::ProxyOverLimit);
    // v2 must end within MAX_PROXY bytes.
    let at_cap = v2(&vec![0; MAX_PROXY - 16]);
    check_prefixes(
        &[&at_cap[..], GO_TLS12].concat(),
        &tls(Some("example.org"), &["http/1.1"]),
    );
    let over = v2(&vec![0; MAX_PROXY - 15]);
    assert_eq!(classify(&over[..16]), Class::ProxyOverLimit);
    assert_eq!(classify(&over[..15]), Class::Need(1));
    assert_eq!(proxy_prefix(&over[..16]), Proxy::OverLimit);
    // A v2 length of 65535 is refused at the length bytes.
    assert_eq!(
        classify(&[&v2(&[])[..14], &[0xff, 0xff]].concat()),
        Class::ProxyOverLimit
    );
    // Stacked headers share the cap.
    let mut stacked = Vec::new();
    while stacked.len() + V1.len() <= MAX_PROXY {
        stacked.extend(V1);
    }
    check_prefixes(
        &[&stacked[..], b"GET / HTTP/1.1\r\n"].concat(),
        &http("GET", Version::Http11),
    );
    stacked.extend(V1);
    assert_eq!(
        classify(&[&stacked[..], GO_TLS12].concat()),
        Class::ProxyOverLimit
    );
}

#[test]
fn proxy_lookalikes() {
    // Cut headers wait.
    for cut in [
        &V1[..5],
        &V1[..20],
        &V1[..V1.len() - 1],
        b"\r\n\r\n\0\r\nQU",
    ] {
        assert_eq!(classify(cut), Class::Need(1), "{cut:?}");
        assert!(matches!(proxy_prefix(cut), Proxy::Need(_)), "{cut:?}");
    }
    // A v1 line that is also a request line is HTTP, with method PROXY.
    check_prefixes(b"PROXY TCP4 HTTP/1.1\r\n", &http("PROXY", Version::Http11));
    assert_eq!(proxy_prefix(b"PROXY TCP4 HTTP/1.1\r\n"), Proxy::Absent);
    // Other protocol words, or a header after CR/LF, are no header.
    for b in [
        &b"PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n"[..],
        b"PROXY tcp4 1.2.3.4 5.6.7.8 1 2\r\n",
        b"\r\nPROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n",
        b"\r\n\r\n\0\r\nQUIT\r",
    ] {
        assert_eq!(proxy_prefix(b), Proxy::Absent, "{b:?}");
        assert_eq!(classify(&[b, GO_TLS12].concat()), Class::Other, "{b:?}");
    }
    check_prefixes(b"PROXY / HTTP/1.1\r\n", &http("PROXY", Version::Http11));
}

#[test]
fn any_http_version_is_http() {
    let v11 = Version::Http11;
    let cases: &[(&[u8], Version)] = &[
        (b"GET / HTTP/1.2\r\n", v11),
        (b"GET / HTTP/1.10\r\n", v11),
        (b"GET / HTTP/01.1\r\n", v11),
        (b"GET / HTTP/1.00\r\n", Version::Http10),
        (b"GET / HTTP/001.0 \r\n", Version::Http10),
        (b"GET / HTTP/2.0\r\n", v11),
        (b"GET / HTTP/0.9\r\n", v11),
        (b"GET / HTTP/99999999999.99999999999\r\n", v11),
    ];
    for (line, version) in cases {
        check_prefixes(line, &http("GET", *version));
    }
}

#[test]
fn http09_takes_paths_and_http_urls() {
    for line in [
        &b"GET http://host/x\r\n"[..],
        b"GET HTTPS://host/x \r\n",
        b"HEAD Http://h\n",
    ] {
        check_prefixes(
            line,
            &http(
                &String::from_utf8_lossy(&line[..line.iter().position(|&b| b == b' ').unwrap()]),
                Version::Http09,
            ),
        );
    }
    for line in [
        &b"GET ftp://host/x\r\n"[..],
        b"GET http:/x\r\n",
        b"GET httpx://h\r\n",
        b"GET host/x\r\n",
    ] {
        assert_eq!(classify(line), Class::Other, "{line:?}");
    }
}

/// Probes where a server ends a v1 header at the first CRLF, past a bare LF.
fn bare_lf_probes() -> Vec<Vec<u8>> {
    vec![
        b"PROXY UNKNOWN\nx\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
        [b"PROXY UNKNOWN\nx\r\n".as_slice(), GO_TLS12].concat(),
        [
            b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\n".as_slice(),
            GO_TLS12,
        ]
        .concat(),
    ]
}

#[test]
fn a_v1_header_must_end_with_crlf() {
    for p in bare_lf_probes() {
        assert_eq!(proxy_prefix(&p), Proxy::OverLimit, "{p:?}");
        check_prefixes(&p, &Class::ProxyOverLimit);
    }
    // CRs before the CRLF are part of the header.
    check_prefixes(
        &[b"PROXY UNKNOWN \r\r\n".as_slice(), GO_TLS12].concat(),
        &tls(Some("example.org"), &["http/1.1"]),
    );
    // A bare-LF line that is a request line is still HTTP.
    check_prefixes(b"PROXY TCP4 HTTP/1.1\n", &http("PROXY", Version::Http11));
}

#[test]
fn a_request_line_after_stacked_headers_is_http_whatever_room_is_left() {
    let mut stacked = Vec::new();
    while stacked.len() + V1.len() + 22 <= MAX_PROXY {
        stacked.extend(V1);
    }
    stacked.extend(v2(&vec![0; MAX_PROXY - stacked.len() - 16 - 6]));
    let room = MAX_PROXY - stacked.len();
    let line = b"PROXY TCP4 HTTP/1.1\r\n";
    assert!(room < line.len(), "room {room}");
    check_prefixes(
        &[&stacked[..], line].concat(),
        &http("PROXY", Version::Http11),
    );
    assert_eq!(
        proxy_prefix(&[&stacked[..], line].concat()),
        Proxy::Header(stacked.len())
    );
}
