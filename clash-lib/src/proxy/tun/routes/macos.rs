use ipnet::IpNet;

use crate::{app::net::OutboundInterface, config::internal::config::TunConfig};

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let family = match dest {
        IpNet::V4(_) => "-net",
        IpNet::V6(_) => "-inet6",
    };
    let mut cmd = std::process::Command::new("route");
    let gateway = match dest {
        IpNet::V4(_) => via.addr_v4.map(std::net::IpAddr::V4),
        IpNet::V6(_) => via.addr_v6.map(std::net::IpAddr::V6),
    }
    .ok_or_else(|| std::io::Error::other("TUN interface gateway address missing"))?;
    cmd.args(["add", family, &dest.to_string(), &gateway.to_string()]);
    super::command::run(&mut cmd)
}

/// The routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    Ok(())
}
