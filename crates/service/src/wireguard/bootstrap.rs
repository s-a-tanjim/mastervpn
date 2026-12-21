//! Explicit pre-protection endpoint lookup. No guard or resolver settings change.
use super::{EngineError, dns::Resolved, domains::DirectServer};
use mastervpn_core::openvpn::remote::{Remote, TransportTarget};
use mastervpn_core::wireguard::WireGuardConfig;
use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    os::fd::AsRawFd,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::watch};

pub(super) trait Lookup {
    async fn addresses(&self, hostname: &str) -> Result<Vec<IpAddr>, EngineError>;
}

pub(super) async fn resolve(
    config: &WireGuardConfig,
    lookup: &impl Lookup,
    cancelled: &watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>, EngineError> {
    let started = crate::clock::boot_time().ok_or(EngineError::DnsUnavailable)?;
    let mut endpoints = Vec::with_capacity(config.peers().len());
    for peer in config.peers() {
        current(started, cancelled)?;
        let endpoint = peer.endpoint();
        let address = if let Some(address) = endpoint.socket_addr() {
            address
        } else {
            let answers = answers(endpoint.host(), lookup, cancelled, started).await?;
            SocketAddr::new(answers[0], endpoint.port())
        };
        endpoints.push(address);
    }
    Ok(endpoints)
}

pub(super) async fn resolve_remote(
    remote: &Remote,
    lookup: &impl Lookup,
    cancelled: &watch::Receiver<bool>,
) -> Result<TransportTarget, EngineError> {
    let started = crate::clock::boot_time().ok_or(EngineError::DnsUnavailable)?;
    current(started, cancelled)?;
    if let Some(target) = remote.numeric_target() {
        return Ok(target);
    }
    answers(remote.endpoint().host(), lookup, cancelled, started)
        .await?
        .into_iter()
        .find_map(|answer| remote.resolved_target(answer))
        .ok_or(EngineError::DnsUnavailable)
}

/// One lookup of a server's name, before any guard.
pub(super) async fn resolve_host(
    hostname: &str,
    lookup: &impl Lookup,
    cancelled: &watch::Receiver<bool>,
) -> Result<Vec<IpAddr>, EngineError> {
    let started = crate::clock::boot_time().ok_or(EngineError::DnsUnavailable)?;
    answers(hostname, lookup, cancelled, started).await
}

async fn answers(
    hostname: &str,
    lookup: &impl Lookup,
    cancelled: &watch::Receiver<bool>,
    started: Duration,
) -> Result<Vec<IpAddr>, EngineError> {
    let remaining = current(started, cancelled)?;
    let answers = tokio::time::timeout(
        remaining.min(Duration::from_secs(5)),
        lookup.addresses(hostname),
    )
    .await
    .map_err(|_| EngineError::DnsUnavailable)??;
    current(started, cancelled)?;
    if answers.is_empty() || answers.len() > 64 || answers.iter().any(|address| !usable(*address)) {
        return Err(EngineError::DnsUnavailable);
    }
    Ok(answers)
}

fn current(started: Duration, cancelled: &watch::Receiver<bool>) -> Result<Duration, EngineError> {
    if *cancelled.borrow() {
        return Err(EngineError::Cancelled);
    }
    let now = crate::clock::boot_time().ok_or(EngineError::DnsUnavailable)?;
    if now < started || now - started >= Duration::from_secs(10) {
        return Err(EngineError::DnsUnavailable);
    }
    Ok(Duration::from_secs(10) - (now - started))
}

fn usable(address: IpAddr) -> bool {
    if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
        return false;
    }
    match address {
        IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
    }
}

impl Lookup for Resolved {
    async fn addresses(&self, hostname: &str) -> Result<Vec<IpAddr>, EngineError> {
        self.resolve_hostname(hostname).await
    }
}

/// How the controller looks up a server's name: through systemd-resolved,
/// or, while lockdown blocks everything else, by asking this computer's own
/// DNS servers itself. Its sockets carry a mark only root can set and are
/// bound to the server's interface, so the standing guard lets out these
/// queries and no one else's.
pub(super) enum SystemLookup {
    Resolver(Resolved),
    Direct(Vec<DirectServer>),
}

impl SystemLookup {
    pub(super) async fn connect() -> Result<Self, EngineError> {
        let resolver = Resolved::connect().await?;
        if !super::lockdown::enabled() {
            return Ok(Self::Resolver(resolver));
        }
        // Every link's servers: no tunnel exists yet.
        let (servers, _) = resolver.ordinary(0).await?;
        if servers.is_empty() {
            return Err(EngineError::DnsUnavailable);
        }
        Ok(Self::Direct(servers))
    }
}

impl Lookup for SystemLookup {
    async fn addresses(&self, hostname: &str) -> Result<Vec<IpAddr>, EngineError> {
        match self {
            Self::Resolver(resolver) => resolver.resolve_hostname(hostname).await,
            Self::Direct(servers) => {
                for server in servers {
                    if let Ok(addresses) = ask_direct(server, hostname).await
                        && !addresses.is_empty()
                    {
                        return Ok(addresses);
                    }
                }
                Err(EngineError::DnsUnavailable)
            }
        }
    }
}

/// One server's A and AAAA answers for `hostname`, IPv4 first.
async fn ask_direct(server: &DirectServer, hostname: &str) -> io::Result<Vec<IpAddr>> {
    let target = match server.address {
        // A link-local server is only meaningful on its own link.
        IpAddr::V6(address) if address.is_unicast_link_local() => {
            SocketAddr::V6(SocketAddrV6::new(address, 53, 0, server.index))
        }
        address => SocketAddr::new(address, 53),
    };
    let socket = UdpSocket::bind(SocketAddr::new(
        crate::names::forwarder::unspecified(target.ip()),
        0,
    ))
    .await?;
    crate::names::bind_to_index(socket.as_raw_fd(), server.index, target.is_ipv6())?;
    super::names_host::set_mark(socket.as_raw_fd(), super::firewall::standing::LOOKUP_MARK)?;
    socket.connect(target).await?;
    crate::bootstrap::ask_server(&socket, hostname).await
}

#[cfg(test)]
mod tests;
