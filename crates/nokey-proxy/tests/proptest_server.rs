use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use nokey_proxy::{join_host_port, split_host_port, strip_port, validate_listen_addr};
use proptest::prelude::*;

fn check_listen_addr_loopback_invariant(addr: &str) -> Result<(), TestCaseError> {
    if validate_listen_addr(addr).is_err() {
        return Ok(());
    }

    let (host, port) = split_host_port(addr).ok_or_else(|| {
        TestCaseError::fail(format!("accepted {addr:?} but split_host_port failed"))
    })?;
    prop_assert!(port.is_some(), "accepted {addr:?} without port");

    if host.eq_ignore_ascii_case("localhost") {
        prop_assert!(!host.ends_with('.'));
        return Ok(());
    }

    // Strip optional %zone on IPv6.
    let ip_str = match host.split_once('%') {
        Some((ip, zone)) => {
            prop_assert!(!zone.is_empty());
            ip
        }
        None => host.as_str(),
    };
    let ip: IpAddr = ip_str.parse().map_err(|e| {
        TestCaseError::fail(format!(
            "accepted {addr:?} whose host {host:?} is not IP or localhost: {e}"
        ))
    })?;

    let is_loopback = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    prop_assert!(
        is_loopback,
        "accepted {addr:?} which is not loopback ({ip})"
    );

    if let Ok(sock) = addr.parse::<SocketAddr>() {
        let sock_loopback = match sock.ip() {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
        prop_assert!(sock_loopback);
    }

    Ok(())
}

#[test]
fn validate_listen_addr_seeds() {
    let seeds = [
        "127.0.0.1:0",
        "localhost:8080",
        "LOCALHOST:1",
        "[::1]:0",
        "[::ffff:127.0.0.1]:0",
        "[::1%lo0]:0",
        "127.255.255.254:9",
        ":8080",
        "0.0.0.0:8080",
        "[::]:0",
        "10.0.0.1:80",
        "[::ffff:10.0.0.1]:0",
        "127.1:0",
        "0x7f.0.0.1:0",
        "localhost.:0",
        "127.0.0.1",
        "[127.0.0.1]:0",
    ];
    for seed in seeds {
        check_listen_addr_loopback_invariant(seed).unwrap();
    }
}

fn addr_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        (any::<[u8; 4]>(), any::<u16>()).prop_map(|(octs, port)| {
            format!("{}.{}.{}.{}:{port}", octs[0], octs[1], octs[2], octs[3])
        }),
        (any::<[u16; 8]>(), any::<u16>()).prop_map(|(segs, port)| {
            let ip = Ipv6Addr::from(segs);
            format!("[{ip}]:{port}")
        }),
        ("[A-Za-z0-9._-]{0,20}", any::<u16>()).prop_map(|(h, p)| format!("{h}:{p}")),
    ]
}

proptest! {
    #[test]
    fn proptest_validate_listen_addr_never_accepts_non_loopback(addr in addr_strategy()) {
        check_listen_addr_loopback_invariant(&addr)?;
    }

    #[test]
    fn proptest_host_port_roundtrip(
        v4 in any::<[u8; 4]>(),
        v6 in any::<[u16; 8]>(),
        port in any::<u16>(),
    ) {
        let h4 = std::net::Ipv4Addr::from(v4).to_string();
        let hp4 = join_host_port(&h4, port);
        prop_assert_eq!(split_host_port(&hp4), Some((h4.clone(), Some(port))));
        prop_assert_eq!(strip_port(&hp4), h4);

        let h6 = Ipv6Addr::from(v6).to_string();
        let hp6 = join_host_port(&h6, port);
        prop_assert_eq!(split_host_port(&hp6), Some((h6.clone(), Some(port))));
        prop_assert_eq!(strip_port(&hp6), h6);
    }
}
