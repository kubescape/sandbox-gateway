//! Classifies a connection's first client bytes: TLS ClientHello, HTTP/1 request line or h2 preface, after any PROXY protocol header.

mod http;
pub mod late;
pub mod nosni;
mod proxy;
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
    /// An HTTP/1 request line, in the lenient forms servers take, or an HTTP/0.9 one.
    Http { method: String, version: Version },
    /// The HTTP/2 connection preface (h2 with prior knowledge).
    H2Preface,
    /// HTTP/1 past a limit: a valid request-line prefix of MAX_REQUEST_LINE bytes, or more than MAX_LEADING_CRLF leading CR/LF.
    HttpOverLimit,
    /// A PROXY protocol header that does not end within MAX_PROXY bytes.
    ProxyOverLimit,
    /// Undecided: no verdict is possible before this many more bytes arrive.
    Need(usize),
    /// Neither, or malformed.
    Other,
}

/// The HTTP/1 version on the request line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// A line with no version: a simple method and a path.
    Http09,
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

/// Most bytes of PROXY protocol headers, stacked ones together, skipped before the client's protocol.
pub const MAX_PROXY: usize = 536;

/// PROXY protocol headers (v1 or v2) at the start of the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proxy {
    /// None: the bytes start with something else.
    Absent,
    /// The headers end after this many bytes; the client's protocol follows.
    Header(usize),
    /// A header started; no verdict before this many more bytes.
    Need(usize),
    /// A header that does not end within MAX_PROXY bytes.
    OverLimit,
}

/// PROXY protocol headers at the start of `buf`. A v1 line that is also an HTTP request line is HTTP.
pub fn proxy_prefix(buf: &[u8]) -> Proxy {
    proxy::prefix(buf)
}

impl Proxy {
    /// Bytes of whole headers; 0 unless `Header`.
    pub fn header_len(self) -> usize {
        match self {
            Proxy::Header(n) => n,
            _ => 0,
        }
    }
}

/// The bytes after any whole PROXY headers.
fn payload(buf: &[u8]) -> &[u8] {
    buf.get(proxy::prefix(buf).header_len()..)
        .unwrap_or_default()
}

/// Number of leading CR and LF bytes (counted up to one past the cap); drain them before an HTTP verdict.
pub fn crlf_prefix(buf: &[u8]) -> usize {
    buf.iter()
        .take(MAX_LEADING_CRLF.saturating_add(1))
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count()
}

/// Whether the bytes after any PROXY headers and CR/LF start a TLS handshake record (0x16, 3, <=4) or an SSLv2-format ClientHello.
pub fn looks_tls(buf: &[u8]) -> bool {
    let buf = payload(buf);
    let rest = buf.get(crlf_prefix(buf)..).unwrap_or_default();
    match rest {
        [tls::HANDSHAKE, more @ ..] => record_start(more),
        _ => sslv2_hello(rest) == Some(true),
    }
}

/// Whether the bytes after 0x16 fit a record header so far: major 3, then a minor of at most 4.
fn record_start(more: &[u8]) -> bool {
    more.first().is_none_or(|&b| b == 3) && more.get(1).is_none_or(|&b| b <= 4)
}

/// Whether `looks_tls` still needs bytes: a TLS record header or SSLv2 header started but not whole.
pub fn tls_pending(buf: &[u8]) -> bool {
    let buf = payload(buf);
    let rest = buf.get(crlf_prefix(buf)..).unwrap_or_default();
    match rest {
        [tls::HANDSHAKE, more @ ..] => more.len() < 2 && record_start(more),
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
    match proxy::prefix(buf) {
        p @ (Proxy::Absent | Proxy::Header(_)) => {
            classify_payload(buf.get(p.header_len()..).unwrap_or_default())
        }
        Proxy::Need(n) => Class::Need(n),
        Proxy::OverLimit => Class::ProxyOverLimit,
    }
}

/// Where the request line starts once only it can decide `buf` and any bytes added to it; None before that.
pub(crate) fn line_start(buf: &[u8]) -> Option<usize> {
    let header = match proxy::prefix(buf) {
        p @ (Proxy::Absent | Proxy::Header(_)) => p.header_len(),
        Proxy::Need(_) | Proxy::OverLimit => return None,
    };
    let payload = buf.get(header..)?;
    let skip = crlf_prefix(payload);
    let rest = payload.get(skip..).filter(|_| skip <= MAX_LEADING_CRLF)?;
    // Without CR/LF a record or the h2 preface can still decide, until the bytes leave it.
    let n = rest.len().min(http::PREFACE.len());
    let first = *rest.first()?;
    if skip == 0 && (first == tls::HANDSHAKE || rest.get(..n) == http::PREFACE.get(..n)) {
        return None;
    }
    header.checked_add(skip)
}

/// Classifies the bytes after any PROXY headers.
fn classify_payload(buf: &[u8]) -> Class {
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
