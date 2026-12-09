#![no_main]

use libfuzzer_sys::fuzz_target;
use wire::{Class, MAX_LEADING_CRLF, MAX_REQUEST_LINE, Proxy, classify, crlf_prefix, proxy_prefix};

/// PROXY headers the input is also checked behind: v1, v2, and both stacked.
const HEADERS: [&[u8]; 3] = [
    b"PROXY TCP4 198.51.100.7 192.0.2.1 4242 443\r\n",
    b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc6\x33\x64\x07\xc0\x00\x02\x01\x10\x92\x01\xbb",
    b"PROXY UNKNOWN\r\n\r\n\r\n\0\r\nQUIT\n\x20\x00\x00\x00",
];

fuzz_target!(|data: &[u8]| {
    check(data);
    for h in HEADERS {
        let behind = [h, data].concat();
        check(&behind);
        // A header changes nothing but where the client's bytes start.
        if proxy_prefix(data) == Proxy::Absent {
            assert_eq!(proxy_prefix(&behind), Proxy::Header(h.len()));
            assert_eq!(classify(&behind), classify(data), "behind {h:?}");
        }
    }
});

/// Checks the verdict on `data` and on every prefix a caller could see.
fn check(data: &[u8]) {
    let full = classify(data);
    let decided = !matches!(full, Class::Need(_));
    let payload = &data[proxy_prefix(data).header_len()..];
    // Over the HTTP limits only once a limit's worth of bytes is in.
    if full == Class::HttpOverLimit {
        assert!(
            crlf_prefix(payload) > MAX_LEADING_CRLF
                || payload.len() >= crlf_prefix(payload).saturating_add(MAX_REQUEST_LINE),
            "HttpOverLimit on {} bytes",
            data.len()
        );
    }
    // A v1 header ends at CRLF: one whose first LF is bare is never skipped as a header.
    if data.starts_with(b"PROXY ")
        && let Some(i) = data.iter().take(107).position(|&b| b == b'\n')
        && (i == 0 || data[i - 1] != b'\r')
    {
        assert!(
            !matches!(proxy_prefix(data), Proxy::Header(_)),
            "bare LF at {i}"
        );
    }
    // Over the PROXY limit only once a v1 line end or a whole v2 header is in.
    if full == Class::ProxyOverLimit {
        assert_eq!(proxy_prefix(data), Proxy::OverLimit);
        assert!(
            data.len() >= 16 || data.contains(&b'\n'),
            "ProxyOverLimit on {} bytes",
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
}
