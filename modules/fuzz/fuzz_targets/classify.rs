#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::{Class, MAX_LEADING_CRLF, MAX_REQUEST_LINE, classify, crlf_prefix};

fuzz_target!(|data: &[u8]| {
    let full = classify(data);
    let decided = !matches!(full, Class::Need(_));
    // Over the HTTP limits only once a limit's worth of bytes is in.
    if full == Class::HttpOverLimit {
        assert!(
            crlf_prefix(data) > MAX_LEADING_CRLF
                || data.len() >= crlf_prefix(data).saturating_add(MAX_REQUEST_LINE),
            "HttpOverLimit on {} bytes",
            data.len()
        );
    }

    // A caller that waits for each Need(n) reaches the same verdict and never waits past the data.
    let mut k = 0;
    loop {
        match classify(&data[..k]) {
            Class::Need(n) => {
                assert!(n >= 1, "Need(0) at {k}");
                match k.checked_add(n).filter(|&next| next <= data.len()) {
                    Some(next) => k = next,
                    None => {
                        assert!(!decided, "Need({n}) at {k} waits past {} bytes", data.len());
                        break;
                    }
                }
            }
            got => {
                assert_eq!(got, full, "verdict at {k}");
                break;
            }
        }
    }

    // Short inputs, every prefix: Need never asks past the first decided prefix, then the verdict holds.
    if data.len() <= 1024 {
        let first = (0..=data.len()).find(|&k| !matches!(classify(&data[..k]), Class::Need(_)));
        for k in 0..=data.len() {
            match classify(&data[..k]) {
                Class::Need(n) => {
                    assert!(n >= 1, "Need(0) at {k}");
                    if let Some(d) = first {
                        assert!(
                            k < d && k.saturating_add(n) <= d,
                            "Need({n}) at {k}, decided at {d}"
                        );
                    }
                }
                got => assert_eq!(got, full, "verdict at {k}"),
            }
        }
        return;
    }

    // Long inputs, 16 prefixes: a verdict never changes, and Need stays within decided data.
    let step = data.len() / 16;
    for k in (0..data.len()).step_by(step) {
        match classify(&data[..k]) {
            Class::Need(n) => assert!(
                !decided || k.saturating_add(n) <= data.len(),
                "Need({n}) at {k}"
            ),
            got => assert_eq!(got, full, "verdict at {k}"),
        }
    }
});
