use std::borrow::Cow;

use crate::reader::Reader;
use crate::{Class, MAX_HELLO};

pub(crate) const HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const RECORD_HEADER: usize = 5;
const MAX_RECORD: usize = 16384;
/// A ClientHello spread over more records than this is refused, which bounds the wire bytes.
pub(crate) const MAX_RECORDS: usize = 64;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ALPN: u16 = 16;

pub(crate) fn classify(buf: &[u8]) -> Class {
    match reassemble(buf) {
        Ok(msg) => parse_hello(&msg).unwrap_or(Class::Other),
        Err(class) => class,
    }
}

/// Joins handshake record payloads into the ClientHello message, or says why it can't yet.
fn reassemble(buf: &[u8]) -> Result<Cow<'_, [u8]>, Class> {
    let mut rest = buf;
    let mut msg: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    let mut record_missing: Option<usize> = None;
    let mut records = 0usize;
    loop {
        let want = message_len(&msg)?;
        if let Some(w) = want.filter(|&w| msg.len() >= w) {
            return Ok(match msg {
                Cow::Borrowed(b) => Cow::Borrowed(b.get(..w).unwrap_or(b)),
                Cow::Owned(mut v) => {
                    v.truncate(w);
                    Cow::Owned(v)
                }
            });
        }
        if let Some(missing) = record_missing {
            let need = want.and_then(|w| w.checked_sub(msg.len())).unwrap_or(1);
            // Past this record the next header's first byte, or the record cap, decides.
            let past = if records >= MAX_RECORDS {
                missing
            } else {
                missing.saturating_add(1)
            };
            return Err(Class::Need(need.min(past)));
        }
        if records >= MAX_RECORDS {
            return Err(Class::Other);
        }
        let Some((header, tail)) = rest.split_at_checked(RECORD_HEADER) else {
            check_header(rest)?;
            return Err(Class::Need(1));
        };
        let len = check_header(header)?;
        records = records.saturating_add(1);
        let (body, after) = tail.split_at_checked(len).unwrap_or((tail, &[]));
        if msg.is_empty() {
            msg = Cow::Borrowed(body);
        } else {
            msg.to_mut().extend_from_slice(body);
        }
        record_missing = len.checked_sub(body.len()).filter(|&n| n > 0);
        rest = after;
    }
}

/// Total length of the handshake message, header included; None until the header is in.
fn message_len(msg: &[u8]) -> Result<Option<usize>, Class> {
    match *msg {
        [t, ..] if t != CLIENT_HELLO => Err(Class::Other),
        [_, a, b, c, ..] => {
            let body = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
            if body > MAX_HELLO {
                Err(Class::Other)
            } else {
                Ok(Some(body.saturating_add(4)))
            }
        }
        _ => Ok(None),
    }
}

/// Checks the record header bytes seen so far and returns the record length once known.
fn check_header(h: &[u8]) -> Result<usize, Class> {
    let ok = h.first().is_none_or(|&t| t == HANDSHAKE)
        && h.get(1).is_none_or(|&major| major == 3)
        && h.get(3)
            .is_none_or(|&hi| usize::from(hi) << 8 <= MAX_RECORD);
    if !ok {
        return Err(Class::Other);
    }
    match *h {
        [_, _, _, hi, lo, ..] => match usize::from(u16::from_be_bytes([hi, lo])) {
            0 => Err(Class::Other),
            len if len > MAX_RECORD => Err(Class::Other),
            len => Ok(len),
        },
        _ => Ok(0),
    }
}

/// Reads SNI and ALPN from a ClientHello message; None if it is malformed.
fn parse_hello(msg: &[u8]) -> Option<Class> {
    let mut r = Reader::new(msg.get(4..)?);
    r.bytes(34)?; // legacy_version, random
    if r.vec8()?.len() > 32 {
        return None; // session id
    }
    let suites = r.vec16()?;
    if suites.is_empty() || !suites.len().is_multiple_of(2) {
        return None;
    }
    if r.vec8()?.is_empty() {
        return None; // compression methods
    }
    let (mut sni, mut alpn) = (None, None);
    if !r.is_empty() {
        let mut exts = Reader::new(r.vec16()?);
        if !r.is_empty() {
            return None;
        }
        let mut seen = [0u64; 1024]; // one bit per extension type
        while !exts.is_empty() {
            let typ = exts.u16()?;
            let data = exts.vec16()?;
            let word = seen.get_mut(usize::from(typ >> 6))?;
            let bit = 1u64 << (typ & 63);
            if *word & bit != 0 {
                return None; // duplicate extension
            }
            *word |= bit;
            match typ {
                EXT_SERVER_NAME => sni = Some(server_name(data)?),
                EXT_ALPN => alpn = Some(protocols(data)?),
                _ => {}
            }
        }
    }
    Some(Class::Tls {
        sni,
        alpn: alpn.unwrap_or_default(),
    })
}

/// The single host_name of a server_name extension, printable ASCII, 1 to 255 bytes.
fn server_name(data: &[u8]) -> Option<String> {
    let mut r = Reader::new(data);
    let mut list = Reader::new(r.vec16()?);
    if !r.is_empty() || list.u8()? != 0 {
        return None;
    }
    let name = list.vec16()?;
    if !list.is_empty()
        || name.is_empty()
        || name.len() > 255
        || !name.iter().all(u8::is_ascii_graphic)
    {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

/// The protocol names of an ALPN extension; names that are not UTF-8 are skipped.
fn protocols(data: &[u8]) -> Option<Vec<String>> {
    let mut r = Reader::new(data);
    let mut list = Reader::new(r.vec16()?);
    if !r.is_empty() || list.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    while !list.is_empty() {
        let name = list.vec8()?;
        if name.is_empty() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(name) {
            out.push(s.to_owned());
        }
    }
    Some(out)
}
