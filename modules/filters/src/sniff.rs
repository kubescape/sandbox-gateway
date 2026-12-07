//! The `sniff` listener filter: sets what the chain matcher reads from a connection's first bytes, in place of tls_inspector and http_inspector.

use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_on_listener_filter_status as Status;
use envoy_proxy_dynamic_modules_rust_sdk::*;
use wire::{Class, Version};

/// The filter_name the listener config gives.
pub const NAME: &str = "sniff";

/// A TLS record starts with this content type (handshake).
const TLS_HANDSHAKE: u8 = 0x16;

/// Bytes to peek: the largest ClientHello the classifier takes, in `MAX_RECORDS` records of 5-byte headers.
pub const MAX_READ: usize = 4 + wire::MAX_HELLO + 5 * wire::MAX_RECORDS;

// An HTTP request line is decided within MAX_READ too.
const _: () = assert!(wire::MAX_LEADING_CRLF + wire::MAX_REQUEST_LINE <= MAX_READ);

/// A connection that starts with these bytes panics in on_data (feature `panic-trigger`).
#[cfg(feature = "panic-trigger")]
pub const PANIC_TRIGGER: &[u8] = b"SANDBOX-GATEWAY-PANIC";

/// What the filter does with the bytes seen so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A ClientHello: the TLS chain, with its server name lowercased.
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
    },
    /// Plain HTTP: drain `drain` leading CR/LF bytes, then the HTTP chain.
    Http {
        drain: usize,
        protocol: &'static str,
    },
    /// Undecided. `tls` is true when the bytes start a TLS record.
    Wait { tls: bool },
    /// TLS-looking bytes that are not an acceptable ClientHello: close.
    Deny,
    /// Anything else: the L4 chain.
    L4,
}

/// Decides on the first `buf` bytes of a connection; `buf` holds at most `MAX_READ` bytes.
pub fn decide(buf: &[u8]) -> Verdict {
    match wire::classify(buf) {
        Class::Tls { sni, alpn } => Verdict::Tls {
            sni: sni.map(|s| s.to_ascii_lowercase()),
            alpn,
        },
        Class::Http { version, .. } => Verdict::Http {
            drain: wire::crlf_prefix(buf),
            protocol: match version {
                Version::Http10 => "http/1.0",
                Version::Http11 => "http/1.1",
            },
        },
        Class::H2Preface => Verdict::Http {
            drain: 0,
            protocol: "h2c",
        },
        Class::Need(_) if buf.len() < MAX_READ => Verdict::Wait {
            tls: buf.first() == Some(&TLS_HANDSHAKE),
        },
        Class::Need(_) | Class::Other if looks_tls(buf) => Verdict::Deny,
        Class::Need(_) | Class::Other => Verdict::L4,
    }
}

/// Whether the first byte after any leading CR/LF starts a TLS handshake record.
fn looks_tls(buf: &[u8]) -> bool {
    buf.iter().find(|&&b| b != b'\r' && b != b'\n') == Some(&TLS_HANDSHAKE)
}

/// Counter ids, defined once per filter config.
#[derive(Clone, Copy)]
struct Counters {
    tls: EnvoyCounterId,
    http: EnvoyCounterId,
    l4: EnvoyCounterId,
    denied: EnvoyCounterId,
}

/// The filter config: one per listener.
pub struct Config {
    counters: Counters,
}

impl Config {
    /// Takes no settings; any config bytes are refused so a typo can't pass silently.
    pub fn new<EC: EnvoyListenerFilterConfig>(envoy: &mut EC, config: &[u8]) -> Option<Self> {
        if !config.is_empty() {
            envoy_log_error!("sniff takes no config, got {} bytes", config.len());
            return None;
        }
        let mut counter = |name: &str| envoy.define_counter(name).ok();
        Some(Self {
            counters: Counters {
                tls: counter("sniff_tls")?,
                http: counter("sniff_http")?,
                l4: counter("sniff_l4")?,
                denied: counter("sniff_tls_denied")?,
            },
        })
    }
}

impl<ELF: EnvoyListenerFilter> ListenerFilterConfig<ELF> for Config {
    fn new_listener_filter(&self, _envoy: &mut ELF) -> Box<dyn ListenerFilter<ELF>> {
        // A panic closes this socket only; the SDK's own guard would leave it to the timeout.
        Box::new(CatchUnwind::new(Sniff {
            counters: self.counters,
            tls_marked: false,
        }))
    }
}

/// One accepted connection.
struct Sniff {
    counters: Counters,
    tls_marked: bool,
}

/// The server-first cache answers here; until it exists every connection waits for bytes.
fn known_server_first<ELF: EnvoyListenerFilter>(_envoy: &ELF) -> bool {
    false
}

impl<ELF: EnvoyListenerFilter> ListenerFilter<ELF> for Sniff {
    fn on_accept(&mut self, envoy: &mut ELF) -> Status {
        if known_server_first(envoy) {
            let _ = envoy.increment_counter(self.counters.l4, 1);
            return Status::Continue;
        }
        Status::StopIteration
    }

    fn max_read_bytes(&mut self, _envoy: &mut ELF) -> usize {
        MAX_READ
    }

    fn on_data(&mut self, envoy: &mut ELF, _data_length: usize) -> Status {
        let verdict = match envoy.get_buffer_chunk() {
            Some(chunk) => {
                #[cfg(feature = "panic-trigger")]
                if chunk.as_slice().starts_with(PANIC_TRIGGER) {
                    panic!("sniff: panic trigger");
                }
                decide(chunk.as_slice())
            }
            None => return Status::StopIteration,
        };
        match verdict {
            Verdict::Tls { sni, alpn } => {
                envoy.set_detected_transport_protocol("tls");
                if let Some(sni) = &sni {
                    envoy.set_requested_server_name(sni);
                }
                if !alpn.is_empty() {
                    let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
                    envoy.set_requested_application_protocols(&alpn);
                }
                let _ = envoy.increment_counter(self.counters.tls, 1);
                Status::Continue
            }
            Verdict::Http { drain, protocol } => {
                if drain > 0 {
                    envoy.drain_buffer(drain);
                }
                envoy.set_requested_application_protocols(&[protocol]);
                let _ = envoy.increment_counter(self.counters.http, 1);
                Status::Continue
            }
            Verdict::Wait { tls } => {
                // A timeout continues with what is set: a partial ClientHello goes to the TLS chain, not L4.
                if tls && !self.tls_marked {
                    envoy.set_detected_transport_protocol("tls");
                    self.tls_marked = true;
                }
                Status::StopIteration
            }
            Verdict::Deny => {
                let _ = envoy.increment_counter(self.counters.denied, 1);
                let peer = envoy.get_remote_address();
                envoy_log_info!(
                    "sniff: closed a connection from {peer:?}: TLS record that is not an acceptable ClientHello"
                );
                envoy.close_socket(Some("sniff_tls_denied"));
                Status::StopIteration
            }
            Verdict::L4 => {
                let _ = envoy.increment_counter(self.counters.l4, 1);
                Status::Continue
            }
        }
    }
}

#[cfg(test)]
mod tests;
