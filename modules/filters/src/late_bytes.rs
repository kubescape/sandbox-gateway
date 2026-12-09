//! The `late_bytes` network filter on the L4 chains: catches a TLS or HTTP client whose bytes came too late for `sniff` or follow a PROXY header, and learns server-first destinations.

use crate::server_first::{self, Key};
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_network_connection_close_type as CloseType;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_on_network_filter_data_status as Status;
use envoy_proxy_dynamic_modules_rust_sdk::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use wire::late::{FirstBytes, Late};

/// The filter_name the chain config gives.
pub const NAME: &str = "late_bytes";

/// The dynamic metadata namespace the filter writes, read by the L4 access log.
pub const METADATA: &str = "sandbox_gateway";

/// How long enforce holds undecided client bytes: a client's first flight, plus one retransmission at the initial 1 s RTO, with room.
pub const HOLD: Duration = Duration::from_secs(3);

/// A server write counts as speaking first only this soon after the connection reaches the chain; a greeting comes within an RTT, an idle timeout's 408 seconds later.
pub const SERVER_FIRST_WINDOW: Duration = Duration::from_secs(1);

/// Set once the missing timer thread was logged, so it is logged once per process.
static NO_TIMER_LOGGED: AtomicBool = AtomicBool::new(false);

/// The scheduler event that ends a hold.
const HOLD_DEADLINE: u64 = 1;

/// What the filter does with a TLS or HTTP client it catches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Records it in dynamic metadata and lets the bytes through.
    Audit,
    /// Records it, then resets the connection before the bytes reach the upstream.
    Enforce,
}

/// Counter ids, defined once per filter config.
#[derive(Debug, Clone, Copy)]
struct Counters {
    tls: EnvoyCounterId,
    http: EnvoyCounterId,
    proxy: EnvoyCounterId,
    reset: EnvoyCounterId,
    server_first: EnvoyCounterId,
}

/// The filter config: one per L4 chain.
pub struct Config {
    mode: Mode,
    counters: Counters,
}

impl Config {
    /// The config is the mode, `audit` or `enforce`; anything else is refused.
    pub fn new<EC: EnvoyNetworkFilterConfig>(envoy: &mut EC, config: &[u8]) -> Option<Self> {
        let mode = match config {
            b"audit" => Mode::Audit,
            b"enforce" => Mode::Enforce,
            _ => {
                envoy_log_error!("late_bytes: the config must be audit or enforce");
                return None;
            }
        };
        let mut counter = |name: &str| envoy.define_counter(name).ok();
        Some(Self {
            mode,
            counters: Counters {
                tls: counter("late_bytes_tls")?,
                http: counter("late_bytes_http")?,
                proxy: counter("late_bytes_proxy")?,
                reset: counter("late_bytes_reset")?,
                server_first: counter("late_bytes_server_first")?,
            },
        })
    }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilterConfig<ENF> for Config {
    fn new_network_filter(&self, _envoy: &mut ENF) -> Box<dyn NetworkFilter<ENF>> {
        // A panic closes this connection only.
        Box::new(CatchUnwind::new(LateBytes::new(
            self.mode,
            self.counters,
            HOLD,
        )))
    }
}

/// One connection on an L4 chain.
struct LateBytes {
    mode: Mode,
    counters: Counters,
    first: FirstBytes,
    // Client bytes still in Envoy's read buffer from an earlier call: enforce holds them until they decide.
    held: usize,
    client_spoke: bool,
    server_spoke_first: bool,
    decided: bool,
    // The hold ran out on bytes that were not TLS or HTTP yet: later reads pass on, but still decide.
    watching: bool,
    // The connection was reset: no later read may reach tcp_proxy.
    reset: bool,
    hold: Duration,
    hold_timer_set: bool,
    start: Instant,
}

impl LateBytes {
    fn new(mode: Mode, counters: Counters, hold: Duration) -> Self {
        Self {
            mode,
            counters,
            first: FirstBytes::default(),
            held: 0,
            client_spoke: false,
            server_spoke_first: false,
            decided: false,
            watching: false,
            reset: false,
            hold,
            hold_timer_set: false,
            start: Instant::now(),
        }
    }

    fn key<ENF: EnvoyNetworkFilter>(envoy: &ENF) -> Option<Key> {
        let (pod, _) = envoy.get_remote_address();
        let (dst, port) = envoy.get_local_address();
        Key::new(&pod, &dst, port)
    }

    /// Feeds the bytes not seen yet; the verdict once the client's first bytes decide.
    fn feed<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) -> (Option<Late>, usize) {
        let (chunks, total) = envoy.get_read_buffer_chunks();
        let mut skip = self.held;
        for chunk in &chunks {
            let bytes = chunk.as_slice();
            let new = bytes.get(skip..).unwrap_or_default();
            skip = skip.saturating_sub(bytes.len());
            if new.is_empty() {
                continue;
            }
            #[cfg(feature = "panic-trigger")]
            if !self.client_spoke
                && new.starts_with(std::hint::black_box(crate::sniff::PANIC_TRIGGER))
            {
                panic!("late_bytes: panic trigger");
            }
            self.client_spoke = true;
            if let Some(v) = self.first.feed(new) {
                return (Some(v), total);
            }
        }
        (None, total)
    }

    fn judge<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, late: Late) -> Status {
        self.decided = true;
        self.held = 0;
        let (counter, details) = match late {
            Late::Other => return Status::Continue,
            Late::Tls => (self.counters.tls, "late_bytes_tls"),
            Late::Http | Late::H2c => (self.counters.http, "late_bytes_http"),
            Late::Proxy => (self.counters.proxy, "late_bytes_proxy"),
        };
        envoy.set_dynamic_metadata_string(METADATA, "late_proto", late.as_str());
        let _ = envoy.increment_counter(counter, 1);
        // A TLS or HTTP client here: this pair's connections must wait for their bytes again.
        if let Some(key) = Self::key(envoy) {
            server_first::forget(&key);
        }
        // Debug only: the L4 access log has late_proto, and a pod could flood Envoy's own log.
        envoy_log_debug!(
            "late_bytes: {} on the L4 chain, server spoke first: {}, mode {:?}",
            late.as_str(),
            self.server_spoke_first,
            self.mode
        );
        if self.mode == Mode::Audit {
            return Status::Continue;
        }
        let _ = envoy.increment_counter(self.counters.reset, 1);
        self.reset = true;
        envoy.close_with_details(CloseType::AbortReset, details);
        Status::StopIteration
    }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for LateBytes {
    fn on_read(&mut self, envoy: &mut ENF, _data_length: usize, end_stream: bool) -> Status {
        if self.reset {
            return Status::StopIteration;
        }
        if self.decided {
            return Status::Continue;
        }
        let (late, total) = self.feed(envoy);
        match late {
            Some(late) => self.judge(envoy, late),
            None if end_stream => {
                let late = self.first.finish();
                self.judge(envoy, late)
            }
            // Undecided bytes: enforce keeps them from the upstream, audit lets them through.
            None if self.mode == Mode::Enforce && !self.watching => {
                self.held = total;
                if !self.hold_timer_set {
                    self.hold_timer_set = true;
                    if !crate::timer::after(
                        self.hold,
                        HOLD_DEADLINE,
                        Box::new(envoy.new_scheduler()),
                    ) && !NO_TIMER_LOGGED.swap(true, Ordering::Relaxed)
                    {
                        envoy_log_error!("late_bytes: no timer thread; held bytes wait for more");
                    }
                }
                Status::StopIteration
            }
            None => Status::Continue,
        }
    }

    fn on_scheduled(&mut self, envoy: &mut ENF, event_id: u64) {
        if event_id != HOLD_DEADLINE || self.decided || self.reset || self.watching {
            return;
        }
        // The hold ran out: TLS or HTTP so far is reset; anything else goes on, and later bytes still decide.
        match self.first.peek() {
            Late::Other => {
                self.watching = true;
                self.held = 0;
                envoy.continue_reading();
            }
            late => {
                self.judge(envoy, late);
            }
        }
    }

    fn on_write(&mut self, envoy: &mut ENF, data_length: usize, _end_stream: bool) -> Status {
        if data_length > 0 && !self.client_spoke && !self.server_spoke_first {
            self.server_spoke_first = true;
            if self.start.elapsed() <= SERVER_FIRST_WINDOW
                && let Some(key) = Self::key(envoy)
            {
                server_first::learn(key);
            }
            envoy.set_dynamic_metadata_bool(METADATA, "server_first", true);
            let _ = envoy.increment_counter(self.counters.server_first, 1);
        }
        Status::Continue
    }
}

#[cfg(test)]
mod tests;
