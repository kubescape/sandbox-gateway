#![no_main]

use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wire::nosni::{SUFFIX, destination, is_server_name, server_name, source};

/// A made-up name is a lowercase DNS name in the namespace, whatever the address.
fn check_name(ip: IpAddr, port: u16) {
    let name = server_name(ip, port);
    assert!(name.len() <= 253, "{name}");
    assert!(name.ends_with(SUFFIX) && is_server_name(&name), "{name}");
    for label in name.split('.') {
        assert!(!label.is_empty() && label.len() <= 63, "{name}");
        assert!(!label.starts_with('-') && !label.ends_with('-'), "{name}");
        assert!(
            label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "{name}"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let port = u32::from_be_bytes(*head);
    // Any string Envoy could hand over: a refusal or a destination that names itself again.
    if let Ok(addr) = std::str::from_utf8(rest) {
        if let Some((ip, p)) = destination(addr, port) {
            assert_eq!(u32::from(p), port);
            assert_eq!(destination(&ip.to_string(), port), Some((ip, p)));
            check_name(ip, p);
        }
        let _ = is_server_name(addr);
        // A source is never left in its IPv4-mapped form.
        if let Some(IpAddr::V6(v6)) = source(addr) {
            assert!(v6.to_ipv4_mapped().is_none(), "{v6}");
        }
    }
    // Any address and port: the name is well formed, and only an IPv4 address or one mapped to it uses the IPv4 form.
    let p = (port & 0xffff) as u16;
    if let Some(b) = rest.first_chunk::<16>() {
        let v6 = Ipv6Addr::from(*b);
        check_name(IpAddr::V6(v6), p);
        let v4_form = server_name(IpAddr::V6(v6), p).starts_with("ip-");
        assert_eq!(v4_form, v6.to_ipv4_mapped().is_some());
    }
    if let Some(b) = rest.first_chunk::<4>() {
        check_name(IpAddr::V4(Ipv4Addr::from(*b)), p);
    }
});
