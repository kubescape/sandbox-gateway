//! The gateway's Envoy dynamic module. Envoy loads it as `libsandbox_gateway.so`.

use envoy_proxy_dynamic_modules_rust_sdk::*;

pub mod late_bytes;
pub mod server_first;
pub mod sniff;
mod timer;

declare_all_init_functions!(
    init,
    listener: new_listener_filter_config,
    network: new_network_filter_config,
);

fn init() -> bool {
    true
}

fn new_listener_filter_config<EC: EnvoyListenerFilterConfig, ELF: EnvoyListenerFilter>(
    envoy: &mut EC,
    name: &str,
    config: &[u8],
) -> Option<Box<dyn ListenerFilterConfig<ELF>>> {
    match name {
        sniff::NAME => sniff::Config::new(envoy, config).map(|c| Box::new(c) as _),
        _ => {
            envoy_log_error!("unknown listener filter {name:?}");
            None
        }
    }
}

fn new_network_filter_config<EC: EnvoyNetworkFilterConfig, ENF: EnvoyNetworkFilter>(
    envoy: &mut EC,
    name: &str,
    config: &[u8],
) -> Option<Box<dyn NetworkFilterConfig<ENF>>> {
    match name {
        late_bytes::NAME => late_bytes::Config::new(envoy, config).map(|c| Box::new(c) as _),
        _ => {
            envoy_log_error!("unknown network filter {name:?}");
            None
        }
    }
}

// Unit tests run outside Envoy: stand-ins for the host's log callbacks the SDK's panic guard calls.
#[cfg(test)]
mod host_stubs {
    use envoy_proxy_dynamic_modules_rust_sdk::abi::*;

    #[unsafe(no_mangle)]
    extern "C" fn envoy_dynamic_module_callback_log_enabled(
        _: envoy_dynamic_module_type_log_level,
    ) -> bool {
        false
    }

    #[unsafe(no_mangle)]
    extern "C" fn envoy_dynamic_module_callback_log_v2(
        _: envoy_dynamic_module_type_log_level,
        _: envoy_dynamic_module_type_module_buffer,
        _: envoy_dynamic_module_type_module_buffer,
        _: u32,
    ) {
    }
}
