//! Explicit pre-protection endpoint lookup. No guard or resolver settings change.
use super::{EngineError, dns::Resolved};
use mastervpn_core::openvpn::remote::{Remote, TransportTarget};
use mastervpn_core::wireguard::WireGuardConfig;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::sync::watch;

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

#[cfg(test)]
mod tests;
