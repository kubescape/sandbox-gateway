use crate::{Class, MAX_PROXY, Proxy, http};

/// What a v1 header starts with; servers refuse any other protocol word.
const V1: [&[u8]; 3] = [b"PROXY TCP4 ", b"PROXY TCP6 ", b"PROXY UNKNOWN"];
/// The longest v1 header, its line end included.
const MAX_V1: usize = 107;
const V2_SIG: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
/// The v2 signature, version and command, family, and a two-byte length.
const V2_HEADER: usize = 16;

/// PROXY headers at the start of `buf`, stacked ones counted together within MAX_PROXY.
pub(crate) fn prefix(buf: &[u8]) -> Proxy {
    let mut total = 0usize;
    loop {
        let rest = buf.get(total..).unwrap_or_default();
        match one(rest, MAX_PROXY.saturating_sub(total)) {
            Proxy::Header(n) => total = total.saturating_add(n),
            Proxy::Absent if total > 0 => return Proxy::Header(total),
            p => return p,
        }
    }
}

/// One header at the start of `b`, which must end within `room` bytes.
fn one(b: &[u8], room: usize) -> Proxy {
    if b.is_empty() {
        return Proxy::Absent;
    }
    match v2(b, room) {
        Proxy::Absent => v1(b, room),
        p => p,
    }
}

/// Whether `b` starts with `sig`; None while `b` is a shorter piece of it.
fn starts(b: &[u8], sig: &[u8]) -> Option<bool> {
    match b.len() < sig.len() {
        true if sig.starts_with(b) => None,
        true => Some(false),
        false => Some(b.starts_with(sig)),
    }
}

/// A binary header: its signature, then 16 bytes in all plus the length they announce. Version and command are not checked.
fn v2(b: &[u8], room: usize) -> Proxy {
    match starts(b, V2_SIG) {
        Some(false) => return Proxy::Absent,
        None => return Proxy::Need(1),
        Some(true) => {}
    }
    let Some(&[hi, lo]) = b.get(14..V2_HEADER) else {
        return Proxy::Need(V2_HEADER.saturating_sub(b.len()));
    };
    let total = V2_HEADER.saturating_add(u16::from_be_bytes([hi, lo]).into());
    if total > room {
        return Proxy::OverLimit;
    }
    match total.checked_sub(b.len()) {
        Some(missing @ 1..) => Proxy::Need(missing),
        _ => Proxy::Header(total),
    }
}

/// A text header: a known start, then anything up to CRLF within MAX_V1 bytes, unless the line is an HTTP request line.
fn v1(b: &[u8], room: usize) -> Proxy {
    let sig = V1.map(|s| starts(b, s));
    if !sig.contains(&Some(true)) {
        return match sig.contains(&None) {
            true => Proxy::Need(1),
            false => Proxy::Absent,
        };
    }
    // The window is MAX_V1 whatever room is left, so a request line is told apart the same way when stacked.
    let window = b.get(..MAX_V1).unwrap_or(b);
    let Some(i) = window.iter().position(|&c| c == b'\n') else {
        return match b.len() >= MAX_V1 {
            true => Proxy::OverLimit,
            false => Proxy::Need(1),
        };
    };
    let line = b.get(..=i).unwrap_or(b);
    // A bare LF is not where servers end it: nginx reads an UNKNOWN header on to the first CRLF.
    let crlf = i.checked_sub(1).and_then(|j| b.get(j)) == Some(&b'\r');
    match http::request_line(line) {
        Class::Http { .. } => Proxy::Absent,
        _ if !crlf || line.len() > room => Proxy::OverLimit,
        _ => Proxy::Header(line.len()),
    }
}
