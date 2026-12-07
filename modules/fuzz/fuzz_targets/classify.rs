#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::{Class, classify};

fuzz_target!(|data: &[u8]| {
    let full = classify(data);
    let decided = !matches!(full, Class::Need(_));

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

    // Spot-check other prefixes: a verdict never changes, and Need stays within the data.
    let step = (data.len() / 16).max(1);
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
