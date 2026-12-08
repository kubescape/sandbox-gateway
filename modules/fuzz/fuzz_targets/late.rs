#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::late::{FirstBytes, Late, MAX_FIRST_BYTES};
use wire::{Class, classify};

// The first byte seeds the read sizes; the rest is what the client sends.
fuzz_target!(|data: &[u8]| {
    let Some((&seed, input)) = data.split_first() else {
        return;
    };
    let whole = FirstBytes::default().feed(input);
    // One feed decides exactly when classify does, or at the bound.
    let undecided = matches!(classify(input), Class::Need(_));
    assert_eq!(
        whole.is_none(),
        undecided && input.len() < MAX_FIRST_BYTES,
        "one feed of {} bytes",
        input.len()
    );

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

    // Bytes that start a TLS record never pass as Other.
    let finished = f.finish();
    if input.iter().find(|&&b| b != b'\r' && b != b'\n') == Some(&0x16) {
        assert_ne!(finished, Late::Other);
    }
});
