//! TUN 本地链路上的地址不能再次作为代理出口目标，否则 DIRECT 会把包送回自身。
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::IpAddr;

pub fn forwardable(
    destination: IpAddr,
    gateway: Ipv4Net,
    gateway_v6: Option<Ipv6Net>,
) -> bool {
    match destination {
        IpAddr::V4(ip) => {
            !gateway.contains(&ip)
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            !gateway_v6.is_some_and(|network| network.contains(&ip))
                && !ip.is_multicast()
                && !ip.is_unspecified()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_local_destinations_cannot_reenter_direct_on_any_port() {
        let gateway = "198.18.0.1/30".parse().unwrap();
        let gateway_v6 = Some("fdfe:dcba:9876::1/126".parse().unwrap());
        for address in [
            "198.18.0.0",
            "198.18.0.1",
            "198.18.0.2",
            "198.18.0.3",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::",
            "ff02::fb",
            "fdfe:dcba:9876::",
            "fdfe:dcba:9876::1",
            "fdfe:dcba:9876::2",
            "fdfe:dcba:9876::3",
        ] {
            assert!(
                !forwardable(address.parse().unwrap(), gateway, gateway_v6),
                "{address}"
            );
        }
        // 不屏蔽整个 UDP 协议、NetBIOS 端口或 Fake-IP 地址池。
        for address in [
            "198.18.0.4",
            "198.19.0.3",
            "192.168.31.255",
            "10.126.126.1",
            "144.76.136.87",
            "fdfe:dcba:9876::4",
            "fd00::1234",
            "2606:4700:4700::1111",
        ] {
            assert!(
                forwardable(address.parse().unwrap(), gateway, gateway_v6),
                "{address}"
            );
        }
    }

    #[test]
    fn guard_uses_configured_subnet_instead_of_a_fixed_ip() {
        let gateway = "100.80.0.1/29".parse().unwrap();
        assert!(!forwardable("100.80.0.7".parse().unwrap(), gateway, None));
        assert!(forwardable("198.18.0.3".parse().unwrap(), gateway, None));
        assert!(forwardable("100.80.0.8".parse().unwrap(), gateway, None));
    }
}
