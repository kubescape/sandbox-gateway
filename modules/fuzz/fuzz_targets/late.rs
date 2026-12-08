#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::late::{FirstBytes, Late, MAX_FIRST_BYTES};
use wire::{Class, classify, looks_tls, tls_pending};

/// The verdict on these bytes, from classify's class.
fn expected(buf: &[u8]) -> Option<Late> {
    match classify(buf) {
        Class::Tls { .. } => Some(Late::Tls),
        Class::Http { .. } | Class::HttpOverLimit => Some(Late::Http),
        Class::H2Preface => Some(Late::H2c),
        Class::Need(_) if buf.len() < MAX_FIRST_BYTES => None,
        Class::Other if buf.len() < MAX_FIRST_BYTES && tls_pending(buf) => None,
        Class::Need(_) | Class::Other if looks_tls(buf) => Some(Late::Tls),
        Class::Need(_) | Class::Other => Some(Late::Other),
    }
}

// The first byte seeds the read sizes; the rest is what the client sends.
fuzz_target!(|data: &[u8]| {
    let Some((&seed, input)) = data.split_first() else {
        return;
    };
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
