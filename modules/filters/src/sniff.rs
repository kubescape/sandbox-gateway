//! The `sniff` listener filter: sets what the chain matcher reads from a connection's first bytes, in place of tls_inspector and http_inspector.

use crate::server_first::{self, Key};
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_init_result as CalloutInit;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_result as CalloutResult;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_on_listener_filter_status as Status;
use envoy_proxy_dynamic_modules_rust_sdk::*;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use wire::{Class, Proxy, Version, nosni};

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

/// A callout answer with this header panics in on_http_callout_done (feature `panic-trigger`).
#[cfg(feature = "panic-trigger")]
pub const PANIC_HEADER: &[u8] = b"x-sandbox-gateway-panic";

/// The node controller's path that adds a chain for a destination.
pub const NOSNI_PATH: &str = "/v1/nosni-chains";

/// Most confirmed chains remembered; past it the expired ones go, then all of them.
const MAX_CACHED: usize = 4096;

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
    /// Anything else, or a PROXY header: the L4 chain.
    L4,
}

/// Decides on the first `buf` bytes of a connection; `buf` holds at most `MAX_READ` bytes.
pub fn decide(buf: &[u8]) -> Verdict {
    // The TLS and HTTP chains can't take a PROXY header; late_bytes judges what follows it by the pod's mode.
    if let Proxy::Header(_) = wire::proxy_prefix(buf) {
        return Verdict::L4;
    }
    match wire::classify(buf) {
        // Only the filter names a connection in the made-up namespace.
        Class::Tls { sni: Some(s), .. } if nosni::is_server_name(&s) => Verdict::Deny,
        Class::Tls { sni, alpn } => Verdict::Tls {
            sni: sni.map(|s| s.to_ascii_lowercase()),
            alpn,
        },
        Class::Http { version, .. } => Verdict::Http {
            drain: wire::crlf_prefix(buf),
            protocol: match version {
                Version::Http09 | Version::Http10 => "http/1.0",
                Version::Http11 => "http/1.1",
            },
        },
        Class::H2Preface => Verdict::Http {
            drain: 0,
            protocol: "h2c",
        },
        // Past the classifier's limits, never L4: the HTTP chain parses it with its own limits.
        Class::HttpOverLimit => Verdict::Http {
            drain: 0,
            protocol: "http/1.1",
        },
        Class::Need(_) if buf.len() < MAX_READ => Verdict::Wait {
            tls: buf.first() == Some(&TLS_HANDSHAKE),
        },
        // looks_tls needs these bytes before it can tell.
        Class::Other if buf.len() < MAX_READ && wire::tls_pending(buf) => {
            Verdict::Wait { tls: false }
        }
        Class::ProxyOverLimit => Verdict::L4,
        Class::Need(_) | Class::Other if wire::looks_tls(buf) => Verdict::Deny,
        Class::Need(_) | Class::Other => Verdict::L4,
    }
}

/// Counter and histogram ids, defined once per filter config.
#[derive(Clone, Copy)]
struct Counters {
    tls: EnvoyCounterId,
    http: EnvoyCounterId,
    l4: EnvoyCounterId,
    denied: EnvoyCounterId,
    tls_timeout: EnvoyCounterId,
    nosni: EnvoyCounterId,
    nosni_callout: EnvoyCounterId,
    nosni_refused: EnvoyCounterId,
    nosni_callout_ms: EnvoyHistogramId,
}

/// The listener config's settings, as JSON; empty config bytes are all defaults.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Per-destination chains for a ClientHello with no SNI; absent leaves it to the TLS chain, which refuses it.
    pub nosni: Option<NoSni>,
}

/// Where and how long to ask the node controller for a destination's chain.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NoSni {
    /// The node controller's cluster in the bootstrap.
    pub cluster: String,
    /// Bound on one callout; under the listener filter timeout, so the filter decides, not the timeout.
    pub timeout_ms: u64,
    /// How long a chain the node controller confirmed is used without asking again.
    pub cache_ms: u64,
    /// How long a pod's connections to a destination are closed at once after the cap refused it; 2s when absent.
    #[serde(default = "default_refused_ms")]
    pub refused_ms: u64,
}

fn default_refused_ms() -> u64 {
    2_000
}

impl Settings {
    /// Parses and checks the settings; any unknown field is refused so a typo can't pass silently.
    pub fn parse(config: &[u8]) -> Result<Self, String> {
        if config.is_empty() {
            return Ok(Self::default());
        }
        let s: Self = serde_json::from_slice(config).map_err(|e| e.to_string())?;
        if let Some(n) = &s.nosni {
            if n.cluster.is_empty() {
                return Err("nosni.cluster is empty".into());
            }
            if !(1..=60_000).contains(&n.timeout_ms) {
                return Err(format!(
                    "nosni.timeout_ms {} is not 1..=60000",
                    n.timeout_ms
                ));
            }
            if n.cache_ms > 3_600_000 {
                return Err(format!("nosni.cache_ms {} is over an hour", n.cache_ms));
            }
            if n.refused_ms > 60_000 {
                return Err(format!(
                    "nosni.refused_ms {} is over a minute",
                    n.refused_ms
                ));
            }
        }
        Ok(s)
    }
}

/// The filter config: one per listener.
pub struct Config {
    counters: Counters,
    nosni: Option<Arc<NoSni>>,
    // Counted when a filter drops, flushed on the next accept: Envoy gives no callback for its own timeout.
    late: Arc<Late>,
}

/// Outcomes known only when a filter drops.
#[derive(Default)]
pub(crate) struct Late {
    // A partial ClientHello the listener filter timeout cut.
    tls_timeouts: AtomicU64,
    // A held no-SNI connection that ended before the node controller answered.
    nosni_dropped: AtomicU64,
}

impl Config {
    /// Builds the config from its settings; bad settings refuse the listener.
    pub fn new<EC: EnvoyListenerFilterConfig>(envoy: &mut EC, config: &[u8]) -> Option<Self> {
        let settings = match Settings::parse(config) {
            Ok(s) => s,
            Err(e) => {
                envoy_log_error!("sniff config: {e}");
                return None;
            }
        };
        let nosni_callout_ms = envoy.define_histogram("sniff_nosni_callout_ms").ok()?;
        let mut counter = |name: &str| envoy.define_counter(name).ok();
        Some(Self {
            counters: Counters {
                tls: counter("sniff_tls")?,
                http: counter("sniff_http")?,
                l4: counter("sniff_l4")?,
                denied: counter("sniff_tls_denied")?,
                tls_timeout: counter("sniff_tls_timeout")?,
                nosni: counter("sniff_nosni")?,
                nosni_callout: counter("sniff_nosni_callout")?,
                nosni_refused: counter("sniff_nosni_refused")?,
                nosni_callout_ms,
            },
            nosni: settings.nosni.map(Arc::new),
            late: Arc::default(),
        })
    }
}

impl<ELF: EnvoyListenerFilter> ListenerFilterConfig<ELF> for Config {
    fn new_listener_filter(&self, _envoy: &mut ELF) -> Box<dyn ListenerFilter<ELF>> {
        // A panic closes this socket only; the SDK's own guard would leave it to the timeout.
        Box::new(CatchUnwind::new(Sniff::new(
            self.counters,
            self.late.clone(),
            self.nosni.clone(),
        )))
    }
}

/// Destinations whose chain the node controller confirmed, with when to ask again; shared by every listener config.
pub(crate) struct Chains {
    until: Mutex<HashMap<String, Instant>>,
}

/// The process-wide set: a listener update makes a new Config, and the chains outlive it.
pub(crate) static CHAINS: LazyLock<Chains> = LazyLock::new(Chains::new);

/// Pod and destination pairs the cap just refused, keyed "source name", so a pod over its share stops calling out.
pub(crate) static REFUSED: LazyLock<Chains> = LazyLock::new(Chains::new);

impl Chains {
    fn new() -> Self {
        Self {
            until: Mutex::new(HashMap::new()),
        }
    }

    /// Whether name's chain was confirmed and its time to ask again has not come.
    fn fresh(&self, name: &str, now: Instant) -> bool {
        let until = self.until.lock().unwrap_or_else(|e| e.into_inner());
        until.get(name).is_some_and(|&t| now < t)
    }

    /// Records name's chain as confirmed at now for ttl.
    fn confirm(&self, name: &str, now: Instant, ttl: Duration) {
        let Some(t) = now.checked_add(ttl) else {
            return;
        };
        let mut until = self.until.lock().unwrap_or_else(|e| e.into_inner());
        if until.len() >= MAX_CACHED {
            until.retain(|_, &mut t| now < t);
            if until.len() >= MAX_CACHED {
                until.clear();
            }
        }
        until.insert(name.to_owned(), t);
    }

    /// Number of names held, expired ones included.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.until.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// A callout in flight for the made-up server name of this connection's destination.
struct Pending {
    name: String,
    refused_key: String,
    started: Instant,
    cache: Duration,
    refused: Duration,
}

/// The body of the node controller's 200.
#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "serverName")]
    server_name: String,
}

/// One accepted connection.
struct Sniff {
    counters: Counters,
    late: Arc<Late>,
    nosni: Option<Arc<NoSni>>,
    // When Envoy accepted the socket: the listener filter timeout runs from here.
    accepted: Option<Instant>,
    tls_marked: bool,
    // A verdict was reached or the client closed; Envoy has no callback for its own timeout.
    done: bool,
    // The socket is held while the node controller adds this destination's chain.
    pending: Option<Pending>,
}

impl Sniff {
    fn new(counters: Counters, late: Arc<Late>, nosni: Option<Arc<NoSni>>) -> Self {
        Self {
            counters,
            late,
            nosni,
            accepted: None,
            tls_marked: false,
            done: false,
            pending: None,
        }
    }

    /// Closes a no-SNI connection that has no chain to go to.
    fn refuse<ELF: EnvoyListenerFilter>(&self, envoy: &mut ELF) {
        let _ = envoy.increment_counter(self.counters.nosni_refused, 1);
        envoy.close_socket(Some("sniff_nosni_refused"));
    }

    /// A ClientHello with no SNI: its destination's chain, asking the node controller for it first when needed.
    fn no_sni<ELF: EnvoyListenerFilter>(&mut self, envoy: &mut ELF, cfg: &NoSni) -> Status {
        let dst = envoy
            .get_local_address()
            .and_then(|(addr, port)| nosni::destination(&addr, port));
        let Some((ip, port)) = dst else {
            self.refuse(envoy);
            return Status::StopIteration;
        };
        let name = nosni::server_name(ip, port);
        let now = Instant::now();
        if CHAINS.fresh(&name, now) {
            envoy.set_requested_server_name(&name);
            let _ = envoy.increment_counter(self.counters.nosni, 1);
            return Status::Continue;
        }
        let source = envoy
            .get_remote_address()
            .and_then(|(addr, _)| nosni::source(&addr));
        let refused_key = format!(
            "{} {name}",
            source.map(|s| s.to_string()).unwrap_or_default()
        );
        if REFUSED.fresh(&refused_key, now) {
            self.refuse(envoy);
            return Status::StopIteration;
        }
        // The budget runs from accept: the ClientHello may have come late.
        let waited = self.accepted.map_or(0, |a| {
            u64::try_from(now.saturating_duration_since(a).as_millis()).unwrap_or(u64::MAX)
        });
        let timeout_ms = cfg.timeout_ms.saturating_sub(waited);
        if timeout_ms == 0 {
            self.refuse(envoy);
            return Status::StopIteration;
        }
        let source_field = source.map_or(String::new(), |s| format!(r#","source":"{s}""#));
        let body = format!(
            r#"{{"destination":"{}"{source_field},"timeout_ms":{timeout_ms}}}"#,
            SocketAddr::new(ip, port)
        );
        let headers = vec![
            (":method", b"POST".as_slice()),
            (":path", NOSNI_PATH.as_bytes()),
            (":authority", b"node-controller".as_slice()),
            ("content-type", b"application/json".as_slice()),
        ];
        // Set first: an answer delivered inside send_http_callout must find it.
        self.pending = Some(Pending {
            name,
            refused_key,
            started: now,
            cache: Duration::from_millis(cfg.cache_ms),
            refused: Duration::from_millis(cfg.refused_ms),
        });
        let (init, _) =
            envoy.send_http_callout(&cfg.cluster, headers, Some(body.as_bytes()), timeout_ms);
        if init != CalloutInit::Success {
            self.pending = None;
            envoy_log_debug!("sniff: no-SNI callout not sent: {}", init as i32);
            self.refuse(envoy);
            return Status::StopIteration;
        }
        let _ = envoy.increment_counter(self.counters.nosni_callout, 1);
        Status::StopIteration
    }

    /// The node controller answered: 200 means the chain is in the listener Envoy runs.
    fn callout_done<ELF: EnvoyListenerFilter>(
        &mut self,
        envoy: &mut ELF,
        result: CalloutResult,
        headers: &[(EnvoyBuffer, EnvoyBuffer)],
        body: &[EnvoyBuffer],
    ) {
        let Some(p) = self.pending.take() else {
            return;
        };
        #[cfg(feature = "panic-trigger")]
        if headers
            .iter()
            .any(|(k, _)| k.as_slice() == std::hint::black_box(PANIC_HEADER))
        {
            panic!("sniff: callout panic trigger");
        }
        let ms = u64::try_from(p.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = envoy.record_histogram_value(self.counters.nosni_callout_ms, ms);
        let status = |code: &[u8]| {
            result == CalloutResult::Success
                && headers
                    .iter()
                    .any(|(k, v)| k.as_slice() == b":status" && v.as_slice() == code)
        };
        // The 200 must name this connection's chain: a misrouted answer is a refusal.
        let named = || {
            let raw: Vec<u8> = body
                .iter()
                .flat_map(|b| b.as_slice().iter().copied())
                .collect();
            serde_json::from_slice::<Answer>(&raw).is_ok_and(|a| a.server_name == p.name)
        };
        if !(status(b"200") && named()) {
            if status(b"429") {
                REFUSED.confirm(&p.refused_key, Instant::now(), p.refused);
            }
            self.refuse(envoy);
            envoy.continue_filter_chain(false);
            return;
        }
        CHAINS.confirm(&p.name, Instant::now(), p.cache);
        envoy.set_requested_server_name(&p.name);
        let _ = envoy.increment_counter(self.counters.nosni, 1);
        envoy.continue_filter_chain(true);
    }
}

impl Drop for Sniff {
    fn drop(&mut self) {
        // Marked tls with no verdict: the timeout sent it to the TLS chain without a server name.
        if self.tls_marked && !self.done {
            self.late.tls_timeouts.fetch_add(1, Ordering::Relaxed);
        }
        // Held and never answered: the client left, or Envoy's timeout sent it on unnamed.
        if self.pending.is_some() {
            self.late.nosni_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Whether `late_bytes` saw this pod's server at this destination speak first; such a connection skips the wait.
fn known_server_first<ELF: EnvoyListenerFilter>(envoy: &ELF) -> bool {
    let (Some((pod, _)), Some((dst, port))) =
        (envoy.get_remote_address(), envoy.get_local_address())
    else {
        return false;
    };
    Key::new(&pod, &dst, port).is_some_and(|k| server_first::known(&k))
}

impl<ELF: EnvoyListenerFilter> ListenerFilter<ELF> for Sniff {
    fn on_accept(&mut self, envoy: &mut ELF) -> Status {
        self.accepted = Some(Instant::now());
        let timeouts = self.late.tls_timeouts.swap(0, Ordering::Relaxed);
        if timeouts > 0 {
            let _ = envoy.increment_counter(self.counters.tls_timeout, timeouts);
        }
        let dropped = self.late.nosni_dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            let _ = envoy.increment_counter(self.counters.nosni_refused, dropped);
        }
        if known_server_first(envoy) {
            self.done = true;
            let _ = envoy.increment_counter(self.counters.l4, 1);
            return Status::Continue;
        }
        Status::StopIteration
    }

    fn max_read_bytes(&mut self, _envoy: &mut ELF) -> usize {
        MAX_READ
    }

    fn on_close(&mut self, _envoy: &mut ELF) {
        self.done = true;
    }

    fn on_data(&mut self, envoy: &mut ELF, _data_length: usize) -> Status {
        // Bytes that arrive while the socket is held change nothing.
        if self.pending.is_some() {
            return Status::StopIteration;
        }
        // Set first, so a panic below (socket closed by CatchUnwind) is not counted as a timeout.
        self.done = true;
        let verdict = match envoy.get_buffer_chunk() {
            Some(chunk) => {
                #[cfg(feature = "panic-trigger")]
                if chunk
                    .as_slice()
                    .starts_with(std::hint::black_box(PANIC_TRIGGER))
                {
                    panic!("sniff: panic trigger");
                }
                decide(chunk.as_slice())
            }
            None => return Status::StopIteration,
        };
        self.done = !matches!(verdict, Verdict::Wait { .. });
        match verdict {
            Verdict::Tls { sni, alpn } => {
                envoy.set_detected_transport_protocol("tls");
                // With no SNI and no chains, Envoy's sni mapper asks for its refused default.
                if let Some(sni) = &sni {
                    envoy.set_requested_server_name(sni);
                }
                if !alpn.is_empty() {
                    let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
                    envoy.set_requested_application_protocols(&alpn);
                }
                let _ = envoy.increment_counter(self.counters.tls, 1);
                match self.nosni.as_ref().filter(|_| sni.is_none()).cloned() {
                    Some(cfg) => self.no_sni(envoy, &cfg),
                    None => Status::Continue,
                }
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
                // Debug only: a pod could flood the log; sniff_tls_denied counts them.
                envoy_log_debug!(
                    "sniff: closed a TLS record that is not an acceptable ClientHello"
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

    fn on_http_callout_done(
        &mut self,
        envoy: &mut ELF,
        _callout_id: u64,
        result: CalloutResult,
        headers: Vec<(EnvoyBuffer, EnvoyBuffer)>,
        body: Vec<EnvoyBuffer>,
    ) {
        // CatchUnwind would close the socket but leave it to the listener timeout; this also releases it.
        let done = catch_unwind(AssertUnwindSafe(|| {
            self.callout_done(envoy, result, &headers, &body)
        }));
        if done.is_err() {
            envoy_log_error!("sniff: panic in the no-SNI callout answer");
            envoy.close_socket(Some("filter panic"));
            envoy.continue_filter_chain(false);
        }
    }
}

#[cfg(test)]
mod tests;
