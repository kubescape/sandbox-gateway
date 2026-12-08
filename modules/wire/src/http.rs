use crate::{Class, MAX_REQUEST_LINE, Version};

pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Methods a line with no version (HTTP/0.9) may carry.
const SIMPLE_METHODS: [&[u8]; 9] = [
    b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
];
const NAME: &[u8] = b"HTTP/";

// Any next byte can end a request line or break it, so an undecided line always needs one more.
pub(crate) fn classify(buf: &[u8]) -> Class {
    let n = buf.len().min(PREFACE.len());
    match buf.get(..n) == PREFACE.get(..n) {
        true if n == PREFACE.len() => Class::H2Preface,
        true => Class::Need(1),
        false => request_line(buf),
    }
}

/// Parses a request line within MAX_REQUEST_LINE, as lenient servers read one.
pub(crate) fn request_line(buf: &[u8]) -> Class {
    Line::default().resume(buf).unwrap_or(Class::Need(1))
}

/// Whether a valid but unfinished request line already has its method and the blank after it.
pub(crate) fn past_method(line: &[u8]) -> bool {
    let mut l = Line::default();
    l.resume(line).is_none() && l.state != State::Method
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Method,
    /// Blanks after the method.
    Gap1,
    Target,
    /// Blanks after the target.
    Gap2,
    /// This many bytes of `HTTP/` matched.
    Name(usize),
    Major,
    /// The dot after the major version, no minor digit yet.
    Dot,
    Minor,
    /// Blanks and CRs before the LF.
    Tail,
}

/// A request line parsed so far: `method blanks target [blanks HTTP/d+.d+] [blanks or CR]* LF`, a blank being SP or HTAB.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Line {
    /// Bytes parsed.
    pos: usize,
    state: State,
    method: usize,
    /// Where the target starts.
    target: usize,
    major: u32,
    minor: u32,
    version: Option<Version>,
}

impl Line {
    /// Parses on from where the last call stopped; `line` is the same line with any bytes added. None while undecided.
    pub(crate) fn resume(&mut self, line: &[u8]) -> Option<Class> {
        let line = line.get(..MAX_REQUEST_LINE).unwrap_or(line);
        while let Some(&b) = line.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            if let Some(c) = self.step(b, line) {
                return Some(c);
            }
        }
        (line.len() >= MAX_REQUEST_LINE).then_some(Class::HttpOverLimit)
    }

    fn step(&mut self, b: u8, line: &[u8]) -> Option<Class> {
        let blank = b == b' ' || b == b'\t';
        let eol = b == b'\r' || b == b'\n';
        let digit = b.is_ascii_digit().then(|| u32::from(b.wrapping_sub(b'0')));
        self.state = match self.state {
            State::Method if is_tchar(b) => {
                self.method = self.method.saturating_add(1);
                State::Method
            }
            State::Method if blank && self.method > 0 => State::Gap1,
            State::Gap1 if blank => State::Gap1,
            State::Gap1 if is_target(b) => {
                self.target = self.pos.saturating_sub(1);
                State::Target
            }
            State::Target if is_target(b) => State::Target,
            State::Target | State::Gap2 if blank => State::Gap2,
            State::Target | State::Gap2 if eol && self.simple(line) => State::Tail,
            State::Gap2 if b == b'H' => State::Name(1),
            State::Name(k) if NAME.get(k) == Some(&b) => State::Name(k.saturating_add(1)),
            State::Name(k) if k == NAME.len() && digit.is_some() => {
                self.major = digit.unwrap_or_default();
                State::Major
            }
            State::Major if digit.is_some() => {
                self.major = push(self.major, digit);
                State::Major
            }
            State::Major if b == b'.' => State::Dot,
            State::Dot | State::Minor if digit.is_some() => {
                self.minor = push(self.minor, digit);
                State::Minor
            }
            State::Minor if blank || eol => {
                self.version = Some(match (self.major, self.minor) {
                    (1, 0) => Version::Http10,
                    _ => Version::Http11,
                });
                State::Tail
            }
            State::Tail if blank || eol => State::Tail,
            _ => return Some(Class::Other),
        };
        (b == b'\n').then(|| self.done(line))
    }

    /// Whether a line ending with no version is HTTP/0.9: a simple method, and a path or an http(s) URL.
    fn simple(&self, line: &[u8]) -> bool {
        let method = line.get(..self.method).unwrap_or_default();
        let target = line.get(self.target..).unwrap_or_default();
        let url = |scheme: &[u8]| {
            target
                .get(..scheme.len())
                .is_some_and(|t| t.eq_ignore_ascii_case(scheme))
        };
        SIMPLE_METHODS.contains(&method)
            && (target.first() == Some(&b'/') || url(b"http://") || url(b"https://"))
    }

    /// The verdict on a line that just ended.
    fn done(&self, line: &[u8]) -> Class {
        let method = line.get(..self.method).unwrap_or_default();
        Class::Http {
            method: String::from_utf8_lossy(method).into_owned(),
            version: self.version.unwrap_or(Version::Http09),
        }
    }
}

/// The number `n` with decimal digit `d` appended, saturating.
fn push(n: u32, d: Option<u32>) -> u32 {
    n.saturating_mul(10).saturating_add(d.unwrap_or_default())
}

/// RFC 9110 tchar, the method's alphabet (the same set as Envoy's http_inspector).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Any byte but a space, a control or DEL.
fn is_target(b: u8) -> bool {
    b > b' ' && b != 0x7f
}
