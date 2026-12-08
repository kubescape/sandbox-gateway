//! Classifies a connection's first client bytes: TLS ClientHello, HTTP/1 request line or h2 preface.

mod http;
pub mod late;
pub mod nosni;
mod reader;
mod tls;

/// What the first client bytes are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// A well-formed ClientHello; `sni` is its host_name and `alpn` its protocols, in order.
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
    },
    /// A well-formed HTTP/1 request line.
    Http { method: String, version: Version },
    /// The HTTP/2 connection preface (h2 with prior knowledge).
    H2Preface,
    /// HTTP/1 past a limit: a valid request-line prefix of MAX_REQUEST_LINE bytes, or more than MAX_LEADING_CRLF leading CR/LF.
    HttpOverLimit,
    /// Undecided: no verdict is possible before this many more bytes arrive.
    Need(usize),
    /// Neither, or malformed.
    Other,
}

/// The HTTP/1 version on the request line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

/// Largest ClientHello body accepted, without its 4-byte handshake header.
pub const MAX_HELLO: usize = 16384;

/// Most handshake records a ClientHello may span.
pub const MAX_RECORDS: usize = tls::MAX_RECORDS;

/// Most leading CR and LF bytes skipped before an HTTP/1 request line.
pub const MAX_LEADING_CRLF: usize = 16;

/// The request line, terminator included, must end within this many bytes.
pub const MAX_REQUEST_LINE: usize = 8192;

/// Number of leading CR and LF bytes (counted up to one past the cap); drain them before an HTTP verdict.
pub fn crlf_prefix(buf: &[u8]) -> usize {
    buf.iter()
        .take(MAX_LEADING_CRLF.saturating_add(1))
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count()
}

/// Whether the bytes after any leading CR/LF start a TLS handshake record (0x16, 3, <=4) or an SSLv2-format ClientHello.
pub fn looks_tls(buf: &[u8]) -> bool {
    let rest = buf.get(crlf_prefix(buf)..).unwrap_or_default();
    match rest {
        [tls::HANDSHAKE, more @ ..] => {
            more.first().is_none_or(|&b| b == 3) && more.get(1).is_none_or(|&b| b <= 4)
        }
        _ => sslv2_hello(rest) == Some(true),
    }
}

/// Whether `looks_tls` still needs bytes: a TLS record header or SSLv2 header started but not whole.
pub fn tls_pending(buf: &[u8]) -> bool {
    let rest = buf.get(crlf_prefix(buf)..).unwrap_or_default();
    match rest {
        [tls::HANDSHAKE, more @ ..] => more.len() < 2 && looks_tls(buf),
        _ => sslv2_hello(rest).is_none(),
    }
}

/// An SSLv2-format ClientHello header: length with the top bit set, type 1, version 3.0 to 3.4; None while too short to tell.
fn sslv2_hello(b: &[u8]) -> Option<bool> {
    let fits = |i: usize, ok: fn(u8) -> bool| b.get(i).is_none_or(|&x| ok(x));
    let consistent = fits(0, |x| x & 0x80 != 0)
        && fits(2, |x| x == 1)
        && fits(3, |x| x == 3)
        && fits(4, |x| x <= 4);
    match (consistent, b.len() >= 5) {
        (false, _) => Some(false),
        (true, true) => Some(true),
        (true, false) if b.is_empty() => Some(false),
        (true, false) => None,
    }
}

/// Classifies the client's first bytes in linear time; after `Need(n)`, wait for `n` more bytes.
pub fn classify(buf: &[u8]) -> Class {
    let skip = crlf_prefix(buf);
    // Only an HTTP/1 server skips empty lines, and lenient ones skip more than the cap.
    if skip > MAX_LEADING_CRLF {
        return Class::HttpOverLimit;
    }
    let rest = buf.get(skip..).unwrap_or_default();
    match rest.first() {
        None => Class::Need(1),
        // Only an HTTP/1 server ignores empty lines; TLS and h2 never follow them.
        Some(_) if skip > 0 => http::request_line(rest),
        Some(&tls::HANDSHAKE) => tls::classify(rest),
        Some(_) => http::classify(rest),
    }
}
