//! Server names the listener filter makes up for a ClientHello with no SNI, one per original destination.

use std::net::IpAddr;

/// Every made-up name ends with this; the SNI path never mints a name under `.invalid`.
pub const SUFFIX: &str = ".nosni.invalid";

/// The made-up server name for a destination: `ip-a-b-c-d-pPORT.nosni.invalid`, or `ip6-<RFC 5952 address, ':' as '-'>-pPORT.nosni.invalid`.
pub fn server_name(ip: IpAddr, port: u16) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("ip-{a}-{b}-{c}-{d}-p{port}{SUFFIX}")
        }
        IpAddr::V6(v6) => format!("ip6-{}-p{port}{SUFFIX}", v6.to_string().replace(':', "-")),
    }
}

/// An IPv4-mapped IPv6 address is the IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Whether a server name is in the made-up namespace, in any case and with or without a trailing dot.
pub fn is_server_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let tail = |n: usize| name.len().checked_sub(n).and_then(|i| name.get(i..));
    let ends = |s: &str| tail(s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s));
    name.eq_ignore_ascii_case(SUFFIX.trim_start_matches('.')) || ends(SUFFIX)
}

/// A connection's source address, IPv4-mapped addresses as IPv4.
pub fn source(address: &str) -> Option<IpAddr> {
    address.parse().ok().map(canonical)
}

/// The destination an Envoy address string and port name, if it is one a chain can be made for.
pub fn destination(address: &str, port: u32) -> Option<(IpAddr, u16)> {
    let ip: IpAddr = address.parse().ok()?;
    let ip = canonical(ip);
    let port = u16::try_from(port).ok().filter(|&p| p != 0)?;
    let unusable = match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    };
    (!unusable).then_some((ip, port))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)] // panics are test failures here
mod tests {
    use super::*;

    // One vector per line: "<address> <port> <name>"; the Go side reads the same file.
    const VECTORS: &str = include_str!("../testdata/nosni-names.txt");

    #[test]
    fn names_match_the_shared_vectors() {
        let mut n = 0;
        for line in VECTORS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [addr, port, want] = f.as_slice() else {
                panic!("bad vector {line:?}")
            };
            let (ip, port) = destination(addr, port.parse().unwrap()).unwrap();
            assert_eq!(server_name(ip, port), *want, "{line}");
            assert!(is_server_name(want));
            n += 1;
        }
        assert!(n >= 6, "only {n} vectors");
    }

    #[test]
    fn names_are_lowercase_dns_names() {
        for (addr, port) in [
            ("255.255.255.254", 65535u32),
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:fffe", 65535),
        ] {
            let (ip, port) = destination(addr, port).unwrap();
            let name = server_name(ip, port);
            assert!(name.len() <= 253, "{name}");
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
    }

    #[test]
    fn destinations_a_chain_cannot_serve_are_refused() {
        for (addr, port) in [
            ("0.0.0.0", 443u32),
            ("224.0.0.1", 443),
            ("255.255.255.255", 443),
            ("::", 443),
            ("ff02::1", 443),
            ("10.0.0.1", 0),
            ("10.0.0.1", 65536),
            ("10.0.0.1:443", 443),
            ("[2001:db8::1]", 443),
            ("fe80::1%eth0", 443),
            ("example.com", 443),
            ("", 443),
        ] {
            assert_eq!(destination(addr, port), None, "{addr} {port}");
        }
    }

    #[test]
    fn the_namespace_is_matched_in_any_case() {
        assert!(is_server_name("ip-1-2-3-4-p443.NoSNI.Invalid"));
        assert!(is_server_name("nosni.invalid"));
        assert!(is_server_name("anything.nosni.invalid"));
        assert!(is_server_name("ip-1-2-3-4-p443.nosni.invalid."));
        assert!(is_server_name("NOSNI.INVALID."));
        assert!(!is_server_name("nosni.invalid.."));
        assert!(!is_server_name("nosni.invalid.example.com"));
        assert!(!is_server_name("xnosni.invalid"));
        assert!(!is_server_name("refused.invalid"));
    }
}
