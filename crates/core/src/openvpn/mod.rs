//! Policy review of copied OpenVPN TUN proposals. No engine linking or OS mutations.
pub mod abi;
pub mod auth;
pub mod observation;
pub mod profile;
pub mod proxy;
pub mod remote;
pub mod selection;
pub mod transport;
pub mod web_sign_in;

use crate::policy::{DnsPlan, MAX_DESTINATIONS, PolicyError, usable_unicast};
use abi::{Ip, TunOffer};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TunPolicyError {
    #[error("The TUN proposal is not a complete, pending review.")]
    NotPending,
    #[error("The TUN proposal contains invalid fields or exceeds supported limits.")]
    Malformed,
    #[error("The proposed endpoint differs from the selected transport endpoint.")]
    Endpoint,
    #[error("The proposal requires unsupported bypass, topology, or family-blocking behavior.")]
    Unsupported,
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelAddress {
    pub address: IpNet,
    pub gateway: Option<IpAddr>,
}

/// An owned policy result for one handle-scoped generation, not permission to establish.
/// The caller must bind it to that live handle/session and apply verified OS protection.
pub struct TunPlan {
    generation: u64,
    remote: IpAddr,
    mtu: u16,
    addresses: Vec<TunnelAddress>,
    destinations: Vec<IpNet>,
    /// IPv4, IPv6: whether the tunnel carries the family (see `compile`).
    carried: [bool; 2],
    /// IPv4, IPv6: carried destinations the server offered no route for.
    unoffered: [usize; 2],
    dns: DnsPlan,
    /// Domains the server names as its own (search and split domains).
    domains: Vec<String>,
}

impl TunPlan {
    /// `selected` and `expected_remote` must come from the user's pinned policy and
    /// independently authorized transport, never from this offer. Full means both /0s.
    /// The selection alone decides what is routed and guarded. The server's
    /// routes never widen it: offered routes outside it stay on the ordinary
    /// path, so a user can keep, for example, the local network off the tunnel.
    /// Nor do they narrow it: an OpenVPN client may send its server any
    /// destination (nothing like WireGuard's AllowedIPs drops it), and the
    /// importer leaves a profile's own `redirect-gateway` out because the user
    /// chooses routing. A selection wider than the offer is kept whole and
    /// counted (see `unoffered`); whether the server forwards it is the
    /// server's business.
    /// The offer does decide which families the tunnel carries: those it has
    /// an address for, except a family the server pushes no route for while it
    /// pushes some for the other. Such a server rarely forwards that family,
    /// so its part of the selection is left out (see `carries`) for the caller
    /// to block, which fails at once where the tunnel would time out. A
    /// selection with nothing carried is refused. Net30 (Core's default
    /// without `topology`) is an IPv4 /30 whose gateway is the server's peer
    /// address.
    pub fn compile(
        offer: &TunOffer,
        selected: &[IpNet],
        expected_remote: IpAddr,
    ) -> Result<Self, TunPolicyError> {
        Self::compile_with_dns(offer, selected, expected_remote, &[])
    }

    /// [`compile`](Self::compile), with DNS servers chosen by the user in
    /// place of the server's when `dns` is not empty. Fails with
    /// `PolicyError::DnsRequired` when no server the tunnel carries is left.
    pub fn compile_with_dns(
        offer: &TunOffer,
        selected: &[IpNet],
        expected_remote: IpAddr,
        dns: &[IpAddr],
    ) -> Result<Self, TunPolicyError> {
        if offer.state != 2 || offer.error != 0 || offer.generation == 0 {
            return Err(TunPolicyError::NotPending);
        }
        if !(1..=2).contains(&offer.address_count)
            || offer.route_count > 256
            || offer.dns_count > 16
            || offer.domain_count > 64
            || !(576..=9000).contains(&offer.mtu)
            || !(-1..=1_000_000).contains(&offer.route_metric)
        {
            return Err(TunPolicyError::Malformed);
        }
        let redirects = [flag(offer.redirect_ipv4)?, flag(offer.redirect_ipv6)?];
        let allowed = [flag(offer.allow_ipv4)?, flag(offer.allow_ipv6)?];
        // Core sets this whenever the server omits block-outside-dns, so most servers
        // send it. It only permits local resolvers (Windows WFP uses it); the Linux
        // guard still blocks all off-tunnel DNS, so it is validated and then ignored.
        flag(offer.allow_local_dns)?;
        let remote = ip(offer.remote)?;
        if !usable_unicast(remote) || remote != expected_remote {
            return Err(TunPolicyError::Endpoint);
        }
        // An empty selection is a map that sends only names through the
        // tunnel: it routes the assigned resolvers and learned addresses.
        if selected.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit.into());
        }
        let selected = IpNet::aggregate(&selected.iter().map(IpNet::trunc).collect::<Vec<_>>());
        let mut addresses = Vec::new();
        let mut families = [false; 2];
        for entry in &offer.addresses[..offer.address_count as usize] {
            let local = ip(entry.local)?;
            let address = network(local, entry.prefix)?;
            let family = usize::from(local.is_ipv6());
            if families[family] || !usable_host(address) || local == remote {
                return Err(PolicyError::InvalidAddress.into());
            }
            // Pinned Core tunprop.hpp passes net30 as local/30 with the peer as
            // gateway; the gateway checks below keep both hosts in that /30.
            if flag(entry.net30)?
                && (local.is_ipv6()
                    || entry.prefix != 30
                    || (entry.gateway.family == 0 && entry.gateway.bytes == [0; 16]))
            {
                return Err(TunPolicyError::Malformed);
            }
            let gateway = if entry.gateway.family == 0 && entry.gateway.bytes == [0; 16] {
                None
            } else {
                let gateway = ip(entry.gateway)?;
                if !address.contains(&gateway)
                    || gateway == local
                    || gateway == remote
                    || !usable_host(network(gateway, entry.prefix)?)
                {
                    return Err(PolicyError::InvalidAddress.into());
                }
                Some(gateway)
            };
            families[family] = true;
            addresses.push(TunnelAddress { address, gateway });
        }
        if families[1] && offer.mtu < 1280 {
            return Err(TunPolicyError::Malformed);
        }
        for family in 0..2 {
            // Core ignores allow-family for a family that has a tunnel address.
            if !families[family] && !allowed[family] {
                return Err(TunPolicyError::Unsupported);
            }
        }
        validate_redirects(offer.redirect_flags, redirects, families)?;
        let mut proposed = Vec::new();
        for entry in &offer.routes[..offer.route_count as usize] {
            if !(-1..=1_000_000).contains(&entry.metric) {
                return Err(TunPolicyError::Malformed);
            }
            if flag(entry.exclude)? {
                return Err(TunPolicyError::Unsupported);
            }
            let prefix = network(ip(entry.network)?, entry.prefix)?;
            if prefix != prefix.trunc() {
                return Err(TunPolicyError::Malformed);
            }
            proposed.push(prefix);
        }
        for (enabled, network) in redirects.into_iter().zip(["0.0.0.0/0", "::/0"]) {
            if enabled {
                proposed.push(network.parse().expect("constant network"));
            }
        }
        let offered = IpNet::aggregate(&proposed);
        let routed = |family: usize| {
            offered
                .iter()
                .any(|route| usize::from(route.addr().is_ipv6()) == family)
        };
        // The caller blocks a family's part of the selection when the tunnel
        // does not carry it (RoutePlan::carried_by).
        let mut carried = [false; 2];
        for family in 0..2 {
            carried[family] = families[family] && (routed(family) || !routed(1 - family));
        }
        let destinations: Vec<IpNet> = selected
            .iter()
            .copied()
            .filter(|prefix| carried[usize::from(prefix.addr().is_ipv6())])
            .collect();
        if destinations.len() < selected.len().min(1) || !carried.contains(&true) {
            return Err(PolicyError::AddressFamily.into());
        }
        let mut unoffered = [0; 2];
        for wanted in &destinations {
            if !offered.iter().any(|route| route.contains(wanted)) {
                unoffered[usize::from(wanted.addr().is_ipv6())] += 1;
            }
        }
        let mut servers = offer.dns[..offer.dns_count as usize].to_vec();
        if servers
            .iter()
            .any(|server| !(-128..=127).contains(&server.priority))
        {
            return Err(TunPolicyError::Malformed);
        }
        servers.sort_by_key(|server| server.priority);
        let servers = servers
            .iter()
            .map(|server| ip(server.address))
            .collect::<Result<Vec<_>, _>>()?;
        let servers = if dns.is_empty() {
            servers
        } else {
            dns.to_vec()
        };
        // A resolver the tunnel cannot reach is skipped, never used directly.
        let servers: Vec<_> = servers
            .into_iter()
            .filter(|server| carried[usize::from(server.is_ipv6())])
            .collect();
        // Resolvers outside the selection are routed by the caller
        // (RoutePlan::with_resolvers), never reached directly.
        let dns = DnsPlan::assigned(&servers)?;
        Ok(Self {
            generation: offer.generation,
            remote,
            mtu: offer.mtu as u16,
            addresses,
            destinations,
            carried,
            unoffered,
            dns,
            domains: offer.domains[..offer.domain_count as usize]
                .iter()
                .map(|name| {
                    let length = name
                        .iter()
                        .position(|byte| *byte == 0)
                        .ok_or(TunPolicyError::Malformed)?;
                    std::str::from_utf8(&name[..length])
                        .map(str::to_owned)
                        .map_err(|_| TunPolicyError::Malformed)
                })
                .collect::<Result<_, _>>()?,
        })
    }

    /// Whether the tunnel carries IPv4 (`true`) or IPv6 (`false`) traffic.
    pub fn carries(&self, ipv4: bool) -> bool {
        self.carried[usize::from(!ipv4)]
    }

    /// For the log when the selection is wider than the server's routes: such
    /// traffic uses the tunnel, and only the server knows whether it goes on.
    /// Counts only, never an address.
    pub fn unoffered(&self) -> Option<String> {
        let [ipv4, ipv6] = self.unoffered;
        (ipv4 + ipv6 > 0).then(|| {
            format!(
                "The server offered no route for {ipv4} IPv4 and {ipv6} IPv6 selected networks. They use the tunnel as selected; the server may not forward them."
            )
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn remote(&self) -> IpAddr {
        self.remote
    }
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
    pub fn addresses(&self) -> &[TunnelAddress] {
        &self.addresses
    }
    pub fn destinations(&self) -> &[IpNet] {
        &self.destinations
    }
    pub fn dns(&self) -> &DnsPlan {
        &self.dns
    }
    /// Unchecked names: `AutomaticNames` keeps the valid ones.
    pub fn domains(&self) -> &[String] {
        &self.domains
    }
}

fn flag(value: u32) -> Result<bool, TunPolicyError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(TunPolicyError::Malformed),
    }
}

fn ip(value: Ip) -> Result<IpAddr, TunPolicyError> {
    match value.family {
        4 if value.bytes[4..] == [0; 12] => Ok(Ipv4Addr::new(
            value.bytes[0],
            value.bytes[1],
            value.bytes[2],
            value.bytes[3],
        )
        .into()),
        6 => Ok(Ipv6Addr::from(value.bytes).into()),
        _ => Err(TunPolicyError::Malformed),
    }
}

fn network(address: IpAddr, prefix: u32) -> Result<IpNet, TunPolicyError> {
    let prefix = u8::try_from(prefix).map_err(|_| TunPolicyError::Malformed)?;
    IpNet::new(address, prefix).map_err(|_| TunPolicyError::Malformed)
}

fn usable_host(network: IpNet) -> bool {
    usable_unicast(network.addr())
        && !matches!(network, IpNet::V4(net) if net.prefix_len() < 31
            && (net.addr() == net.network() || net.addr() == net.broadcast()))
}

fn validate_redirects(
    flags: u32,
    redirects: [bool; 2],
    families: [bool; 2],
) -> Result<(), TunPolicyError> {
    // Pinned Core rgopt.hpp: enable, reroute, def1, IPv4, IPv6 only.
    // Local/DHCP/DNS bypass, block-local, route emulation, and unknown bits need adapters.
    const SUPPORTED: u32 = 1 | 2 | 16 | 256 | 512;
    if flags & !SUPPORTED != 0 || !matches!(flags & 3, 0 | 3) {
        return Err(TunPolicyError::Unsupported);
    }
    let enabled = flags & 3 == 3;
    if redirects
        != [
            enabled && families[0] && flags & 256 != 0,
            enabled && families[1] && flags & 512 != 0,
        ]
    {
        return Err(TunPolicyError::Malformed);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
