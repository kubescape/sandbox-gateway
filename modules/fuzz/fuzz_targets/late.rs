#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::late::{FirstBytes, Late, MAX_FIRST_BYTES};
use wire::{Class, MAX_PROXY, Proxy, classify, looks_tls, proxy_prefix, tls_pending};

/// PROXY headers the seed's top bits put in front of the client's bytes: none, v1, v2, both.
const HEADERS: [&[u8]; 4] = [
    b"",
    b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n",
    b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc6\x33\x64\x07\xc0\x00\x02\x01\x10\x92\x01\xbb",
    b"PROXY UNKNOWN\r\n\r\n\r\n\0\r\nQUIT\n\x20\x00\x00\x00",
];

/// The verdict on these bytes, from classify's class.
fn expected(buf: &[u8]) -> Option<Late> {
    match classify(buf) {
        Class::Tls { .. } => Some(Late::Tls),
        Class::Http { .. } | Class::HttpOverLimit => Some(Late::Http),
        Class::H2Preface => Some(Late::H2c),
        Class::ProxyOverLimit => Some(Late::Proxy),
        Class::Need(_) if buf.len() < MAX_FIRST_BYTES => None,
        Class::Other if buf.len() < MAX_FIRST_BYTES && tls_pending(buf) => None,
        Class::Need(_) | Class::Other if looks_tls(buf) => Some(Late::Tls),
        Class::Need(_) | Class::Other => Some(Late::Other),
    }
}

// The first byte seeds the read sizes and a PROXY header; the rest is what the client sends.
fuzz_target!(|data: &[u8]| {
    let Some((&seed, client)) = data.split_first() else {
        return;
    };
    let header = HEADERS[usize::from(seed >> 6)];
    let prefixed = [header, client].concat();
    let input = &prefixed[..];
    // Behind a header, the client's bytes decide as they would alone.
    if !header.is_empty()
        && proxy_prefix(client) == Proxy::Absent
        && client.len() <= MAX_FIRST_BYTES - MAX_PROXY
    {
        let mut alone = FirstBytes::default();
        let mut behind = FirstBytes::default();
        assert_eq!(behind.feed(input), alone.feed(client), "behind {header:?}");
        assert_eq!(
            behind.finish(),
            alone.finish(),
            "finished behind {header:?}"
        );
    }
    let kept = &input[..input.len().min(MAX_FIRST_BYTES)];
    let whole = FirstBytes::default().feed(input);
    // One feed gives classify's class, mapped, or waits exactly when classify does.
    assert_eq!(whole, expected(kept), "one feed of {} bytes", input.len());

    // Reads of any sizes reach the same verdict, at the same byte.
    let mut f = FirstBytes::default();
    let mut rest = input;
    let mut size = usize::from(seed % 64).saturating_add(1);
    let mut fed = 0usize;
    let mut got = None;
    while !rest.is_empty() {
        let (read, tail) = rest.split_at(size.min(rest.len()));
        rest = tail;
        fed = fed.saturating_add(read.len());
        if let Some(v) = f.feed(read) {
            got = Some(v);
            break;
        }
        size = size.wrapping_mul(7).wrapping_add(usize::from(seed)) % 97 + 1;
    }
    assert_eq!(got, whole, "split reads");
    if got.is_some() {
        // The verdict needed no byte past the read that decided it.
        assert_eq!(
            FirstBytes::default().feed(&input[..fed]),
            got,
            "decided at {fed}"
        );
        assert_eq!(f.feed(b"more"), got, "a verdict sticks");
    }

    let finished = f.finish();
    // A TLS record start never passes as Other; 0x16 not followed by 3 is not one.
    if looks_tls(input) {
        assert_ne!(finished, Late::Other);
    }
    if let [0x16, b, ..] = input
        && *b != 3
    {
        assert_eq!(finished, Late::Other, "0x16 {b:#x}");
    }
    // A whole SSLv2-format ClientHello header is TLS.
    if let [h, _, 1, 3, minor, ..] = input
        && h & 0x80 != 0
        && *minor <= 4
    {
        assert_eq!(finished, Late::Tls);
    }
});
