//! The client's first bytes on a connection the L4 chain carries: is a TLS or HTTP client hiding there?

use crate::{
    Class, MAX_HELLO, MAX_LEADING_CRLF, MAX_PROXY, MAX_RECORDS, MAX_REQUEST_LINE, Proxy, classify,
    crlf_prefix, http, line_start, looks_tls, payload, proxy_prefix, tls_pending,
};

/// Most bytes kept before a verdict: PROXY headers, then the largest ClientHello the classifier takes, in `MAX_RECORDS` records.
pub const MAX_FIRST_BYTES: usize = MAX_PROXY + 4 + MAX_HELLO + 5 * MAX_RECORDS;

// A request line decides before the buffer is full.
const _: () = assert!(MAX_PROXY + MAX_LEADING_CRLF + MAX_REQUEST_LINE < MAX_FIRST_BYTES);

/// What a connection's first client bytes are, as the L4 chain sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Late {
    /// A ClientHello, or bytes that start a TLS handshake record.
    Tls,
    /// An HTTP/1 request line, past the classifier's limits included.
    Http,
    /// The HTTP/2 preface.
    H2c,
    /// A PROXY protocol header past the classifier's limit.
    Proxy,
    /// Neither: what the L4 chain is for.
    Other,
}

impl Late {
    /// The name the filter logs and puts in dynamic metadata.
    pub fn as_str(self) -> &'static str {
        match self {
            Late::Tls => "tls",
            Late::Http => "http",
            Late::H2c => "h2c",
            Late::Proxy => "proxy",
            Late::Other => "other",
        }
    }
}

/// Collects a connection's first client bytes as they arrive, until they decide.
#[derive(Debug, Default)]
pub struct FirstBytes {
    buf: Vec<u8>,
    // Bytes classify asked for before it can decide anything new.
    need: usize,
    // Once only a request line can decide: where it starts in buf, and how far it is parsed.
    line: Option<(usize, http::Line)>,
    verdict: Option<Late>,
    // Bytes classified, for the tests' linear-work check.
    #[cfg(test)]
    work: usize,
}

impl FirstBytes {
    /// Adds bytes that arrived; the verdict once there is one. Keeps at most `MAX_FIRST_BYTES`.
    pub fn feed(&mut self, data: &[u8]) -> Option<Late> {
        if self.verdict.is_some() || data.is_empty() {
            return self.verdict;
        }
        let room = MAX_FIRST_BYTES.saturating_sub(self.buf.len());
        let take = data.get(..room).unwrap_or(data);
        self.buf.extend_from_slice(take);
        self.need = self.need.saturating_sub(take.len());
        if self.need > 0 && self.buf.len() < MAX_FIRST_BYTES {
            return None;
        }
        let class = match &mut self.line {
            // Parsing on from where the line stopped keeps a request line sent a byte at a time linear.
            Some((start, line)) => {
                #[cfg(test)]
                {
                    self.work = self.work.saturating_add(take.len());
                }
                let rest = self.buf.get(*start..).unwrap_or_default();
                line.resume(rest).unwrap_or(Class::Need(1))
            }
            None => {
                #[cfg(test)]
                {
                    self.work = self.work.saturating_add(self.buf.len());
                }
                classify(&self.buf)
            }
        };
        match class {
            Class::Need(n) if self.buf.len() < MAX_FIRST_BYTES => {
                self.need = n;
                if self.line.is_none() {
                    self.line = line_start(&self.buf).map(|start| {
                        let mut line = http::Line::default();
                        let _ = line.resume(self.buf.get(start..).unwrap_or_default());
                        (start, line)
                    });
                }
                None
            }
            // Bytes that may still start a TLS record or an SSLv2 hello wait until looks_tls can tell.
            Class::Other if tls_pending(&self.buf) => {
                self.need = 1;
                None
            }
            c => Some(self.decide(verdict(&c, &self.buf))),
        }
    }

    /// The verdict if no more bytes came, without deciding: later bytes can still change it.
    pub fn peek(&self) -> Late {
        if let Some(v) = self.verdict {
            return v;
        }
        // A header cut short is other: bytes that come later are still judged.
        if matches!(proxy_prefix(&self.buf), Proxy::Need(_)) {
            return Late::Other;
        }
        let rest = payload(&self.buf);
        let line = rest.get(crlf_prefix(rest)..).unwrap_or_default();
        // A request line cut after its method and blank is HTTP: no other protocol starts that way and stops.
        if http::past_method(line) {
            Late::Http
        } else {
            verdict(&Class::Other, &self.buf)
        }
    }

    /// The verdict when no more bytes will come: an undecided start counts as what it looks like.
    pub fn finish(&mut self) -> Late {
        let v = self.peek();
        self.decide(v)
    }

    fn decide(&mut self, v: Late) -> Late {
        self.verdict = Some(v);
        self.buf = Vec::new();
        self.line = None;
        v
    }
}

/// Maps a verdict on `buf` to what the L4 chain makes of it.
fn verdict(c: &Class, buf: &[u8]) -> Late {
    match c {
        Class::Tls { .. } => Late::Tls,
        Class::Http { .. } | Class::HttpOverLimit => Late::Http,
        Class::H2Preface => Late::H2c,
        Class::ProxyOverLimit => Late::Proxy,
        // A record the classifier refuses may still be one a TLS server takes, as may an SSLv2 hello.
        Class::Need(_) | Class::Other if looks_tls(buf) => Late::Tls,
        Class::Need(_) | Class::Other => Late::Other,
    }
}

#[cfg(test)]
mod tests;
