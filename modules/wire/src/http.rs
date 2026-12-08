use crate::{Class, MAX_REQUEST_LINE, Version};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_METHOD: usize = 32;

// Any next byte can end a request line or break it, so an undecided line always needs one more.
pub(crate) fn classify(buf: &[u8]) -> Class {
    let n = buf.len().min(PREFACE.len());
    match buf.get(..n) == PREFACE.get(..n) {
        true if n == PREFACE.len() => Class::H2Preface,
        true => Class::Need(1),
        false => request_line(buf),
    }
}

/// Parses `method SP target SP HTTP/1.x` ended by CRLF or LF, within MAX_REQUEST_LINE.
pub(crate) fn request_line(buf: &[u8]) -> Class {
    let line = buf.get(..MAX_REQUEST_LINE).unwrap_or(buf);
    match parse(line) {
        Some(class) => class,
        None if line.len() >= MAX_REQUEST_LINE => Class::HttpOverLimit,
        None => Class::Need(1),
    }
}

/// Whether a valid but unfinished request line already has its method and the space after it.
pub(crate) fn past_method(line: &[u8]) -> bool {
    let (method, rest) = split_run(line, is_tchar);
    !method.is_empty() && rest.first() == Some(&b' ')
}

/// The verdict on a request line, or None while it is a valid but unfinished prefix.
fn parse(line: &[u8]) -> Option<Class> {
    let (method, rest) = split_run(line, is_tchar);
    if method.len() > MAX_METHOD {
        return Some(Class::Other);
    }
    let rest = match rest {
        [] => return None,
        [b' ', rest @ ..] if !method.is_empty() => rest,
        _ => return Some(Class::Other),
    };
    let (target, rest) = split_run(rest, is_target);
    let rest = match rest {
        [] => return None,
        [b' ', rest @ ..] if !target.is_empty() => rest,
        _ => return Some(Class::Other),
    };
    let version = match rest.get(..8) {
        Some(b"HTTP/1.1") => Version::Http11,
        Some(b"HTTP/1.0") => Version::Http10,
        Some(_) => return Some(Class::Other),
        None if b"HTTP/1.1".starts_with(rest) || b"HTTP/1.0".starts_with(rest) => return None,
        None => return Some(Class::Other),
    };
    match rest.get(8..).unwrap_or_default() {
        [] | [b'\r'] => None,
        [b'\n', ..] | [b'\r', b'\n', ..] => Some(match std::str::from_utf8(method) {
            Ok(m) => Class::Http {
                method: m.to_owned(),
                version,
            },
            Err(_) => Class::Other,
        }),
        _ => Some(Class::Other),
    }
}

/// Splits `b` after its leading run of `allowed` bytes.
fn split_run(b: &[u8], allowed: fn(u8) -> bool) -> (&[u8], &[u8]) {
    let len = b.iter().take_while(|&&c| allowed(c)).count();
    b.split_at_checked(len).unwrap_or((b, &[]))
}

/// RFC 9110 tchar, the method's alphabet (the same set as Envoy's http_inspector).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Any byte but a space, a control or DEL.
fn is_target(b: u8) -> bool {
    b > b' ' && b != 0x7f
}
