//! Classifies a connection's first client bytes: TLS ClientHello, HTTP/1 request line or h2 preface.

mod http;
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

/// Largest ClientHello handshake message accepted, header included (Envoy's tls_inspector limit).
pub const MAX_HELLO: usize = 16384;

/// The request line, terminator included, must end within this many bytes.
pub const MAX_REQUEST_LINE: usize = 8192;

/// Number of leading CR and LF bytes, which [`classify`] skips; drain them before handing on.
pub fn crlf_prefix(buf: &[u8]) -> usize {
    buf.iter()
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count()
}

/// Classifies the client's first bytes in linear time; after `Need(n)`, wait for `n` more bytes.
pub fn classify(buf: &[u8]) -> Class {
    let rest = buf.get(crlf_prefix(buf)..).unwrap_or_default();
    match rest.first() {
        None => Class::Need(1),
        Some(&tls::HANDSHAKE) => tls::classify(rest),
        Some(_) => http::classify(rest),
    }
}
