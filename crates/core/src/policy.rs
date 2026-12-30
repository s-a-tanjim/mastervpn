//! Validated OS route selection, kept separate from WireGuard peer authorization.
use crate::domain::lookup::{MAX_RESOLVER_SERVERS, MAX_RESOLVERS};
use crate::wireguard::WireGuardConfig;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

pub const MAX_DESTINATIONS: usize = 256;
/// Host routes a session may add for the tunnel's resolvers beyond the
/// selection (see `RoutePlan::with_resolvers`). Kept apart from
/// `MAX_DESTINATIONS` so a server's assignment never fails a full selection:
/// the VPN's own 16, and every resolver a routing map may add.
pub const MAX_RESOLVER_ROUTES: usize = 16 + MAX_RESOLVERS * MAX_RESOLVER_SERVERS;
/// Every prefix a session may route through the tunnel.
pub const MAX_ROUTES: usize = MAX_DESTINATIONS + MAX_RESOLVER_ROUTES;
/// Half of a family's Internet: what routes that much is an uplink, or a
/// tunnel that carries the Internet. Networks sent direct by hand never take
/// it below, and corporate or provider networks never reach it.
const UPLINK_PART: u32 = 2;
/// An eighth of it: too wide to stay reachable as another VPN's networks.
/// Those of an organisation, or the published ranges of a large service,
/// never add up to it.
const WIDE_PART: u32 = 8;

pub enum RouteSelection {
    Profile,
    Full,
    Include(Vec<IpNet>),
}

impl RouteSelection {
    /// No override keeps profile routes; an explicit selection must not be empty.
    pub fn from_strings(destinations: Option<&[String]>) -> Result<Self, PolicyError> {
        Self::from_request(destinations, false)
    }

    /// Like `from_strings`, but an explicit selection may be empty when the
    /// map sends names through the tunnel: the tunnel then carries only its
    /// resolvers and the addresses those names resolve to.
    pub fn from_request(
        destinations: Option<&[String]>,
        tunnel_names: bool,
    ) -> Result<Self, PolicyError> {
        let Some(destinations) = destinations else {
            return Ok(Self::Profile);
        };
        if (destinations.is_empty() && !tunnel_names) || destinations.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        destinations
            .iter()
            .map(|value| {
                if value.len() > 49 {
                    return Err(PolicyError::InvalidDestination);
                }
                value.parse().map_err(|_| PolicyError::InvalidDestination)
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self::Include)
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("Select between one and 256 destination networks.")]
    DestinationLimit,
    #[error("Use IPv4 or IPv6 destination networks in CIDR notation, such as 10.20.0.0/16.")]
    InvalidDestination,
    #[error("The requested routes exceed the WireGuard peers' AllowedIPs authorization.")]
    UnauthorizedDestination,
    #[error("Two peers authorize the same network. Resolve that ambiguity before connecting.")]
    AmbiguousPeer,
    #[error(
        "Each routed address family needs a usable tunnel address. IPv6 blocking requires a separately qualified protection policy."
    )]
    AddressFamily,
    #[error("A tunnel address is unspecified, multicast, or loopback.")]
    InvalidAddress,
    #[error("Set between one and 16 DNS servers in the profile before connecting.")]
    DnsRequired,
    #[error("Each DNS server must be a usable unicast address the tunnel can reach.")]
    DnsUnreachable,
}

/// Global DNS through the selected tunnel; destination routing may still be split.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsPlan {
    servers: Vec<IpAddr>,
}

impl DnsPlan {
    pub fn compile(config: &WireGuardConfig, routes: &RoutePlan) -> Result<Self, PolicyError> {
        let plan = Self::assigned(config.dns_servers())?;
        plan.validate(routes.destinations())?;
        Ok(plan)
    }

    /// Resolvers a server assigns while connecting. They need not lie inside
    /// the selection: the caller routes them through the tunnel with
    /// `RoutePlan::with_resolvers`.
    pub fn assigned(source: &[IpAddr]) -> Result<Self, PolicyError> {
        let mut servers = Vec::new();
        for address in source {
            if !servers.contains(address) {
                servers.push(*address);
            }
        }
        let plan = Self { servers };
        plan.usable()?;
        Ok(plan)
    }

    /// At least one resolver, each a distinct address a tunnel can reach.
    pub fn usable(&self) -> Result<(), PolicyError> {
        if self.servers.is_empty() || self.servers.len() > 16 {
            return Err(PolicyError::DnsRequired);
        }
        for (index, address) in self.servers.iter().enumerate() {
            if !usable_unicast(*address) || self.servers[..index].contains(address) {
                return Err(PolicyError::DnsUnreachable);
            }
        }
        Ok(())
    }

    pub fn validate(&self, destinations: &[IpNet]) -> Result<(), PolicyError> {
        self.usable()?;
        if self
            .servers
            .iter()
            .any(|address| !destinations.iter().any(|prefix| prefix.contains(address)))
        {
            return Err(PolicyError::DnsUnreachable);
        }
        Ok(())
    }

    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// Link configuration that points the system resolver at the controller's
    /// own domain-rule forwarder on the tunnel address. Never a guard or
    /// journal plan: the forwarder relays to the validated profile servers.
    pub fn local_forwarder(address: IpAddr) -> Self {
        Self {
            servers: vec![address],
        }
    }
}

/// `prefix` without `hole`, as whole prefixes.
fn subtract(prefix: IpNet, hole: &IpNet) -> Vec<IpNet> {
    if hole.contains(&prefix) {
        return Vec::new();
    }
    if !prefix.contains(hole) {
        return vec![prefix];
    }
    prefix
        .subnets(prefix.prefix_len() + 1)
        .expect("a prefix containing a longer one can be split")
        .flat_map(|half| subtract(half, hole))
        .collect()
}

/// Every address of both families but those of `local`, as whole prefixes.
pub fn everything_but(local: &[IpNet]) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = vec![
        "0.0.0.0/0".parse().expect("constant network"),
        "::/0".parse().expect("constant network"),
    ];
    for hole in local {
        networks = networks
            .into_iter()
            .flat_map(|prefix| subtract(prefix, hole))
            .collect();
    }
    networks
}

/// The networks "local network access" leaves off the tunnel, from this
/// computer's interface addresses (address, prefix length): private IPv4
/// (RFC 1918) and link-local IPv4, and IPv6 unique-local networks. Public
/// subnets are never exempted: a host's public /24 is not its LAN. Very short
/// prefixes are refused so one odd interface cannot exempt a whole range.
pub fn local_networks(addresses: &[(IpAddr, u8)]) -> Vec<IpNet> {
    let private: [IpNet; 5] = [
        "10.0.0.0/8".parse().unwrap(),
        "172.16.0.0/12".parse().unwrap(),
        "192.168.0.0/16".parse().unwrap(),
        "169.254.0.0/16".parse().unwrap(),
        "fc00::/7".parse().unwrap(),
    ];
    let networks: Vec<IpNet> = addresses
        .iter()
        .filter(|(address, prefix)| {
            !address.is_loopback()
                && match address {
                    IpAddr::V4(_) => (16..=30).contains(prefix),
                    IpAddr::V6(_) => (48..=127).contains(prefix),
                }
        })
        .filter_map(|(address, prefix)| IpNet::new(*address, *prefix).ok().map(|net| net.trunc()))
        .filter(|network| private.iter().any(|range| range.contains(network)))
        .collect();
    IpNet::aggregate(&networks)
}

/// Whether a packet to `address` goes to one host, by way of the routes: not to
/// the device itself, its link alone, a group, or an IPv4 host under an IPv6
/// name.
pub fn usable_unicast(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
        && !matches!(address, IpAddr::V4(address) if address.is_link_local() || address.is_broadcast())
        && !matches!(address, IpAddr::V6(address) if address.is_unicast_link_local() || address.to_ipv4_mapped().is_some())
}

/// Whether `address` is never Internet traffic: [`LOCAL_IPV4`], or IPv6
/// unique local (fc00::/7), link-local, loopback, unspecified or multicast.
pub fn is_local_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => LOCAL_IPV4.iter().any(|prefix| {
            prefix
                .parse::<ipnet::Ipv4Net>()
                .expect("constant network")
                .contains(&v4)
        }),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_address(IpAddr::V4(v4)),
            None => {
                v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
            }
        },
    }
}

/// IPv4 that is never Internet traffic: this host, private, shared (CGNAT),
/// loopback, link-local, multicast and reserved.
const LOCAL_IPV4: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// Traffic that never leaves the local link: link-local, multicast and the
/// limited broadcast (DHCP), which address configuration and neighbor
/// discovery need. Blocking a family never blocks these.
const LINK_SCOPE: [&str; 5] = [
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fe80::/10",
    "ff00::/8",
];

/// All of IPv6 except link-local `fe80::/10` and multicast `ff00::/8`, which
/// neighbor discovery, SLAAC and DHCPv6 need and which never leave the link.
const BLOCKED_IPV6: [&str; 9] = [
    "::/1",
    "8000::/2",
    "c000::/3",
    "e000::/4",
    "f000::/5",
    "f800::/6",
    "fc00::/7",
    "fe00::/9",
    "fec0::/10",
];

#[derive(Clone, Debug)]
pub struct RoutePlan {
    destinations: Vec<IpNet>,
    blocked: Vec<IpNet>,
    /// The mode the user chose, kept when local networks were cut out of it.
    before_local: Option<crate::model::RoutingMode>,
    /// The other end of the tunnel may connect to this computer.
    incoming: bool,
}

impl RoutePlan {
    fn new(destinations: Vec<IpNet>) -> Self {
        let blocked = Self::blocked_for(&destinations);
        Self {
            destinations,
            blocked,
            before_local: None,
            incoming: false,
        }
    }

    /// A selection that carries the IPv4 Internet through the tunnel but not
    /// the IPv6 Internet, typically for a server that assigns only IPv4, would
    /// otherwise let IPv6 reach the Internet directly. Such plans block IPv6
    /// instead: connections fail at once so apps fall back to IPv4, and the
    /// guard drops anything else. How they fail is the platform's: Linux has
    /// unreachable routes for blocked IPv6, and the guard's refusal on the
    /// tunnel for the IPv4 that `carried_by` blocks. Selected IPv6 destinations
    /// stay routed: they are more specific. The desktop's routing map mirrors
    /// this rule (`ipv6Blocked` in routing-plan.ts).
    fn blocked_for(destinations: &[IpNet]) -> Vec<IpNet> {
        if !Self::carries_ipv4_internet(destinations) || Self::carries_ipv6_internet(destinations) {
            return Vec::new();
        }
        BLOCKED_IPV6
            .iter()
            .map(|prefix| prefix.parse::<IpNet>().expect("constant network"))
            .filter(|blocked| !destinations.iter().any(|route| route.contains(blocked)))
            .collect()
    }

    /// The plan for a tunnel that carries only some address families, such as
    /// a server that assigns no IPv6. Selected destinations of a missing family
    /// are blocked instead of refusing the connection: they neither leave
    /// directly nor wait on a tunnel that would drop them. Only a selection
    /// with nothing the tunnel can carry is refused.
    pub fn carried_by(self, ipv4: bool, ipv6: bool) -> Result<Self, PolicyError> {
        let (destinations, dropped): (Vec<IpNet>, Vec<IpNet>) = self
            .destinations
            .iter()
            .partition(|prefix| if prefix.addr().is_ipv4() { ipv4 } else { ipv6 });
        if dropped.is_empty() {
            return Ok(self);
        }
        if destinations.is_empty() {
            return Err(PolicyError::AddressFamily);
        }
        // Link-scope traffic never leaves the link, and the host still needs it.
        let mut dropped = dropped;
        for hole in LINK_SCOPE {
            let hole: IpNet = hole.parse().expect("constant network");
            dropped = dropped
                .into_iter()
                .flat_map(|prefix| subtract(prefix, &hole))
                .collect();
        }
        let blocked = IpNet::aggregate(&[self.blocked.as_slice(), &dropped].concat());
        if blocked.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        Ok(Self {
            destinations,
            blocked,
            ..self
        })
    }

    /// Routes the tunnel's resolvers through it even when the selection leaves
    /// them out. The guard drops DNS everywhere else, so a resolver that stayed
    /// off the tunnel could answer nothing. Call it after `excluding`: a host
    /// route is more specific than any network left off the tunnel, so a
    /// resolver inside the local network still uses the tunnel.
    pub fn with_resolvers(self, servers: &[IpAddr]) -> Result<Self, PolicyError> {
        let mut missing: Vec<IpNet> = servers
            .iter()
            .filter(|server| {
                !self
                    .destinations
                    .iter()
                    .any(|route| route.contains(*server))
            })
            .map(|server| IpNet::from(*server))
            .collect();
        missing.sort();
        missing.dedup();
        if missing.is_empty() {
            return Ok(self);
        }
        if missing.len() > MAX_RESOLVER_ROUTES {
            return Err(PolicyError::DestinationLimit);
        }
        let destinations = IpNet::aggregate(&[self.destinations.as_slice(), &missing].concat());
        if destinations.len() > MAX_ROUTES {
            return Err(PolicyError::DestinationLimit);
        }
        Ok(Self {
            destinations,
            ..self
        })
    }

    /// The profile's resolvers routed through the tunnel (`with_resolvers`),
    /// with the DNS plan that uses them. Each must be an address the peers
    /// authorize, of a family the tunnel has an address for: WireGuard drops
    /// anything else, so such a resolver could never answer.
    pub fn with_profile_resolvers(
        self,
        config: &WireGuardConfig,
    ) -> Result<(Self, DnsPlan), PolicyError> {
        let dns = DnsPlan::assigned(config.dns_servers())?;
        let authorized: Vec<IpNet> = config
            .peers()
            .iter()
            .flat_map(|peer| peer.allowed_ips().iter().copied())
            .collect();
        if dns.servers().iter().any(|server| {
            !authorized.iter().any(|allowed| allowed.contains(server))
                || !config
                    .addresses()
                    .iter()
                    .any(|address| address.addr().is_ipv4() == server.is_ipv4())
        }) {
            return Err(PolicyError::DnsUnreachable);
        }
        let plan = self.with_resolvers(dns.servers())?;
        dns.validate(&plan.destinations)?;
        Ok((plan, dns))
    }

    /// A selection with no networks, for a map that sends only names through
    /// the tunnel. Before an OpenVPN server assigns resolvers it routes
    /// nothing; `with_resolvers` adds them once known.
    pub fn names_only() -> Self {
        Self::new(Vec::new())
    }

    /// Explicit user-selected OS destinations before OpenVPN negotiation. This
    /// grants no peer authorization; WireGuard callers must use `compile`.
    pub fn from_destinations(destinations: &[IpNet]) -> Result<Self, PolicyError> {
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        Ok(Self::new(IpNet::aggregate(
            &destinations.iter().map(|p| p.trunc()).collect::<Vec<_>>(),
        )))
    }

    pub fn compile(
        config: &WireGuardConfig,
        selection: RouteSelection,
    ) -> Result<Self, PolicyError> {
        let mut owners = HashMap::new();
        for (index, peer) in config.peers().iter().enumerate() {
            for prefix in peer.allowed_ips() {
                if owners
                    .insert(*prefix, index)
                    .is_some_and(|owner| owner != index)
                {
                    return Err(PolicyError::AmbiguousPeer);
                }
            }
        }
        let authorized = IpNet::aggregate(&owners.into_keys().collect::<Vec<_>>());
        // Only `RouteSelection::from_request` builds an empty selection, for a
        // map whose tunnel carries names alone.
        let names_only =
            matches!(&selection, RouteSelection::Include(prefixes) if prefixes.is_empty());
        let selected = match selection {
            RouteSelection::Profile => authorized.clone(),
            RouteSelection::Full => vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            // A session's own plan, revalidated on retry, may also hold
            // resolver routes, hence `MAX_ROUTES`; requests are bounded to
            // `MAX_DESTINATIONS` in `from_request`.
            RouteSelection::Include(prefixes) => {
                if prefixes.len() > MAX_ROUTES {
                    return Err(PolicyError::DestinationLimit);
                }
                prefixes.into_iter().map(|prefix| prefix.trunc()).collect()
            }
        };
        let destinations = IpNet::aggregate(&selected);
        if (destinations.is_empty() && !names_only) || destinations.len() > MAX_ROUTES {
            return Err(PolicyError::DestinationLimit);
        }
        if config.addresses().iter().any(|address| {
            address.addr().is_unspecified()
                || address.addr().is_multicast()
                || address.addr().is_loopback()
        }) {
            return Err(PolicyError::InvalidAddress);
        }
        // A family needs both an interface address and a peer that accepts it.
        let carries = |ipv4: bool| {
            config
                .addresses()
                .iter()
                .any(|address| address.addr().is_ipv4() == ipv4)
                && authorized
                    .iter()
                    .any(|allowed| allowed.addr().is_ipv4() == ipv4)
        };
        let plan = Self::new(destinations).carried_by(carries(true), carries(false))?;
        if plan
            .destinations
            .iter()
            .any(|prefix| !authorized.iter().any(|allowed| allowed.contains(prefix)))
        {
            return Err(PolicyError::UnauthorizedDestination);
        }
        Ok(plan)
    }

    /// At least half of public IPv4 goes through the tunnel: the whole IPv4
    /// Internet, or all of it except the LAN or a few excluded hosts. A split
    /// tunnel to corporate or provider networks stays far below this.
    fn carries_ipv4_internet(destinations: &[IpNet]) -> bool {
        Self::takes_public_ipv4(destinations, UPLINK_PART)
    }

    /// Whether aggregated `destinations` hold at least one `part`th of the
    /// public IPv4 addresses.
    fn takes_public_ipv4(destinations: &[IpNet], part: u32) -> bool {
        let size = |prefix: &IpNet| 1u64 << (32 - u32::from(prefix.prefix_len()));
        let local: Vec<IpNet> = LOCAL_IPV4
            .iter()
            .map(|prefix| prefix.parse().expect("constant network"))
            .collect();
        let public = (1u64 << 32) - local.iter().map(size).sum::<u64>();
        // Both lists are aggregated, so CIDR overlaps are whole and never counted twice.
        let covered: u64 = destinations
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4())
            .map(|prefix| {
                size(prefix)
                    - local
                        .iter()
                        .map(|other| {
                            if prefix.contains(other) {
                                size(other)
                            } else if other.contains(prefix) {
                                size(prefix)
                            } else {
                                0
                            }
                        })
                        .sum::<u64>()
            })
            .sum();
        covered * u64::from(part) >= public
    }

    /// At least half of global unicast IPv6 (2000::/3) goes through the
    /// tunnel. A map that tunnels IPv6 but sends a local range direct keeps it.
    fn carries_ipv6_internet(destinations: &[IpNet]) -> bool {
        Self::takes_public_ipv6(destinations, UPLINK_PART)
    }

    /// [`takes_public_ipv4`](Self::takes_public_ipv4) for 2000::/3.
    fn takes_public_ipv6(destinations: &[IpNet], part: u32) -> bool {
        let global: IpNet = "2000::/3".parse().expect("constant network");
        let size = |prefix: &IpNet| 1u128 << (128 - u32::from(prefix.prefix_len()));
        let covered: u128 = destinations
            .iter()
            .filter(|prefix| prefix.addr().is_ipv6())
            .map(|prefix| {
                if prefix.contains(&global) {
                    size(&global)
                } else if global.contains(prefix) {
                    size(prefix)
                } else {
                    0
                }
            })
            .sum();
        covered >= size(&global) / u128::from(part)
    }

    pub fn destinations(&self) -> &[IpNet] {
        &self.destinations
    }

    /// Whether the map's "everything else" uses the tunnel for either family:
    /// the family's whole space, or all of its Internet but networks sent
    /// direct by hand. Unruled names are then looked up through the tunnel.
    pub fn everything_else_tunneled(&self) -> bool {
        self.destinations
            .iter()
            .any(|prefix| prefix.prefix_len() == 0)
            || Self::carries_ipv4_internet(&self.destinations)
            || Self::carries_ipv6_internet(&self.destinations)
    }

    /// Leaves the given local networks off the tunnel ("allow local network
    /// access"). They are removed from the selection, so neither routes nor the
    /// guard cover them; IPv6 blocking is decided again for what remains.
    /// Resolvers are routed afterwards (`with_resolvers`), so a tunnel DNS
    /// server inside a local network keeps its host route through the tunnel.
    pub fn excluding(self, local: &[IpNet]) -> Result<Self, PolicyError> {
        let chosen = self.mode();
        let mut remaining = self.destinations.clone();
        for hole in local {
            remaining = remaining
                .into_iter()
                .flat_map(|prefix| subtract(prefix, hole))
                .collect();
        }
        let destinations = IpNet::aggregate(&remaining);
        if destinations == self.destinations {
            return Ok(self);
        }
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        Ok(Self {
            before_local: Some(chosen),
            incoming: self.incoming,
            ..Self::new(destinations)
        })
    }

    /// Whether the guard lets in what begins at the other end of the tunnel and
    /// is for this computer's own address on it. Off unless the user asked.
    pub fn admitting_incoming(self, incoming: bool) -> Self {
        Self { incoming, ..self }
    }

    pub fn admits_incoming(&self) -> bool {
        self.incoming
    }

    /// Prefixes that are neither carried by the tunnel nor allowed around it.
    pub fn blocked(&self) -> &[IpNet] {
        &self.blocked
    }

    /// Whether aggregated `prefixes` are an uplink's: they take most of either
    /// family's Internet ([`UPLINK_PART`]).
    pub fn carries_internet(prefixes: &[IpNet]) -> bool {
        Self::carries_ipv4_internet(prefixes) || Self::carries_ipv6_internet(prefixes)
    }

    /// As `carries_internet`, for destinations as a routing table lists them.
    pub fn table_carries_internet<'a>(destinations: impl IntoIterator<Item = &'a str>) -> bool {
        let prefixes: Vec<IpNet> = destinations
            .into_iter()
            .filter_map(|text| text.parse().ok())
            .collect();
        Self::carries_internet(&IpNet::aggregate(&prefixes))
    }

    /// Whether aggregated `prefixes` are too wide to be another VPN's own
    /// networks ([`WIDE_PART`]).
    pub fn takes_internet_share(prefixes: &[IpNet]) -> bool {
        Self::takes_public_ipv4(prefixes, WIDE_PART) || Self::takes_public_ipv6(prefixes, WIDE_PART)
    }

    fn mode(&self) -> crate::model::RoutingMode {
        use crate::model::RoutingMode;
        let default = |ipv4: bool| {
            self.destinations
                .iter()
                .any(|prefix| prefix.prefix_len() == 0 && prefix.addr().is_ipv4() == ipv4)
        };
        // "Most" is a family's Internet minus networks sent direct by hand.
        let most_ipv4 = !default(true) && Self::carries_ipv4_internet(&self.destinations);
        let most_ipv6 = !default(false) && Self::carries_ipv6_internet(&self.destinations);
        match (default(true), default(false)) {
            _ if most_ipv4 || most_ipv6 => RoutingMode::ExceptSelected,
            (true, true) => RoutingMode::Full,
            (true, false) => RoutingMode::Ipv4Only,
            (false, true) => RoutingMode::Ipv6Only,
            (false, false) => RoutingMode::Split,
        }
    }

    pub fn summary(&self) -> crate::connection::model::SessionRouting {
        crate::connection::model::SessionRouting {
            mode: self.before_local.clone().unwrap_or_else(|| self.mode()),
            destination_count: self.destinations.len() as u32,
            local_networks_excluded: self.before_local.is_some(),
            incoming_allowed: self.incoming,
            domains: None,
            dns: None,
            other_vpns: Vec::new(),
        }
    }

    pub fn is_full_tunnel(&self) -> bool {
        self.destinations.len() == 2
            && self
                .destinations
                .iter()
                .all(|prefix| prefix.prefix_len() == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_profile;
    use zeroize::Zeroizing;

    #[test]
    fn local_addresses_are_private_shared_and_link_scoped() {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.5",
            "100.64.0.1",
            "169.254.1.1",
            "127.0.0.1",
            "fd00::5",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.5",
        ] {
            assert!(is_local_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "198.51.100.5",
            "203.0.113.5",
            "192.0.2.1",
            "2001:db8::5",
            "::ffff:198.51.100.5",
        ] {
            assert!(!is_local_address(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn explicit_openvpn_destinations_are_bounded_and_normalized() {
        assert!(RoutePlan::from_destinations(&[]).is_err());
        assert!(
            RoutePlan::from_destinations(&vec!["0.0.0.0/0".parse().unwrap(); MAX_DESTINATIONS + 1])
                .is_err()
        );
        let plan = RoutePlan::from_destinations(&[
            "10.2.3.4/8".parse().unwrap(),
            "10.4.0.0/16".parse().unwrap(),
            "2001:db8::1234/32".parse().unwrap(),
        ])
        .unwrap();
        assert_eq!(
            plan.destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.0.0.0/8", "2001:db8::/32"]
        );
        assert!(!plan.is_full_tunnel());
        assert!(plan.blocked().is_empty());
    }

    fn plan(destinations: &[&str]) -> RoutePlan {
        RoutePlan::from_destinations(
            &destinations
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn local_network_access_exempts_only_attached_private_networks() {
        let address = |text: &str, prefix| (text.parse::<IpAddr>().unwrap(), prefix);
        let local = local_networks(&[
            address("192.168.1.23", 24),
            address("10.20.30.40", 24),
            address("fd12:3456:789a:1::5", 64),
            // Never exempted: public, loopback, too broad, single host, link-local v6.
            address("203.0.113.7", 24),
            address("127.0.0.1", 8),
            address("10.1.2.3", 8),
            address("192.168.9.9", 32),
            address("fe80::1", 64),
            address("2001:db8::5", 64),
        ]);
        let shown: Vec<_> = local.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            ["10.20.30.0/24", "192.168.1.0/24", "fd12:3456:789a:1::/64"]
        );

        // All IPv4: the LAN leaves the tunnel, IPv6 stays blocked, the rest is untouched.
        let ipv4 = plan(&["0.0.0.0/0"]).excluding(&local).unwrap();
        assert!(
            !ipv4
                .destinations()
                .iter()
                .any(|prefix| prefix.contains(&"192.168.1.9".parse::<IpAddr>().unwrap()))
        );
        assert!(
            ipv4.destinations()
                .iter()
                .any(|prefix| prefix.contains(&"192.168.2.9".parse::<IpAddr>().unwrap()))
        );
        assert!(
            ipv4.destinations()
                .iter()
                .any(|prefix| prefix.contains(&"8.8.8.8".parse::<IpAddr>().unwrap()))
        );
        assert_eq!(ipv4.blocked().len(), 9);
        // Full tunnel: the IPv6 LAN leaves too, and nothing is blocked.
        let full = plan(&["0.0.0.0/0", "::/0"]).excluding(&local).unwrap();
        assert!(full.blocked().is_empty());
        // Whether connections may come in is kept, and off unless asked for.
        assert!(!full.admits_incoming() && !full.summary().incoming_allowed);
        let incoming = plan(&["0.0.0.0/0"])
            .admitting_incoming(true)
            .excluding(&local)
            .unwrap()
            .carried_by(true, false)
            .unwrap();
        assert!(incoming.admits_incoming() && incoming.summary().incoming_allowed);
        // The summary still names the user's choice and says the LAN was left out.
        let summary = full.summary();
        assert_eq!(summary.mode, crate::model::RoutingMode::Full);
        assert!(summary.local_networks_excluded);
        assert!(summary.destination_count > 2);
        assert_eq!(ipv4.summary().mode, crate::model::RoutingMode::Ipv4Only);
        assert!(
            !plan(&["10.200.0.0/24"])
                .excluding(&local)
                .unwrap()
                .summary()
                .local_networks_excluded
        );
        assert!(
            !full
                .destinations()
                .iter()
                .any(|prefix| prefix.contains(&"fd12:3456:789a:1::9".parse::<IpAddr>().unwrap()))
        );
        // A split tunnel elsewhere is unchanged; one covering only the LAN is refused.
        assert_eq!(
            plan(&["10.200.0.0/24"])
                .excluding(&local)
                .unwrap()
                .destinations(),
            plan(&["10.200.0.0/24"]).destinations()
        );
        assert!(plan(&["192.168.1.0/24"]).excluding(&local).is_err());
        assert_eq!(
            plan(&["0.0.0.0/0"]).excluding(&[]).unwrap().destinations(),
            plan(&["0.0.0.0/0"]).destinations()
        );
    }

    #[test]
    fn maps_that_send_a_few_networks_direct_report_except_selected() {
        use crate::model::RoutingMode;
        for (destinations, mode) in [
            (&["0.0.0.0/0", "::/0"][..], RoutingMode::Full),
            (&["0.0.0.0/0"], RoutingMode::Ipv4Only),
            (&["::/0"], RoutingMode::Ipv6Only),
            (&["10.0.0.0/8", "fd00::/8"], RoutingMode::Split),
            // All IPv4 except 128.0.0.0/2, all IPv6.
            (
                &["0.0.0.0/1", "192.0.0.0/2", "::/0"],
                RoutingMode::ExceptSelected,
            ),
            // All IPv4, all IPv6 except 3000::/4.
            (
                &["0.0.0.0/0", "::/3", "2000::/4", "4000::/2", "8000::/1"],
                RoutingMode::ExceptSelected,
            ),
            // IPv4 except a /8 with IPv6 left out (and therefore blocked).
            (
                &[
                    "0.0.0.0/5",
                    "8.0.0.0/7",
                    "11.0.0.0/8",
                    "12.0.0.0/6",
                    "16.0.0.0/4",
                    "32.0.0.0/3",
                    "64.0.0.0/2",
                    "128.0.0.0/1",
                ],
                RoutingMode::ExceptSelected,
            ),
        ] {
            assert_eq!(plan(destinations).summary().mode, mode, "{destinations:?}");
        }
    }

    #[test]
    fn all_ipv4_without_an_ipv6_default_blocks_ipv6_except_the_link() {
        let blocked = plan(&["0.0.0.0/0"]).blocked().to_vec();
        assert_eq!(blocked, IpNet::aggregate(&blocked));
        // Exactly ::/0 minus link-local and multicast: disjoint and complete.
        let covered = |address: &str| {
            let address: IpAddr = address.parse().unwrap();
            blocked
                .iter()
                .filter(|prefix| prefix.contains(&address))
                .count()
        };
        for address in [
            "::1",
            "64:ff9b::1.2.3.4",
            "2001:db8::1",
            "2a00::1",
            "fc00::1",
            "fe00::1",
            "fec0::1",
            "feff::1",
        ] {
            assert_eq!(covered(address), 1, "{address}");
        }
        for address in ["fe80::1", "febf::1", "ff02::1:2", "ff0e::1"] {
            assert_eq!(covered(address), 0, "{address}");
        }
        let size: u128 = blocked
            .iter()
            .map(|prefix| 1u128 << (128 - u32::from(prefix.prefix_len())))
            .sum::<u128>();
        assert_eq!(size, u128::MAX - (1u128 << 118) - (1u128 << 120) + 1);

        // Two halves aggregate to the IPv4 default and block the same way.
        assert_eq!(plan(&["0.0.0.0/1", "128.0.0.0/1"]).blocked(), blocked);

        // A selected IPv6 destination stays routed; a blocked prefix inside it is dropped.
        let mixed = plan(&["0.0.0.0/0", "fc00::/7"]);
        assert!(!mixed.blocked().contains(&"fc00::/7".parse().unwrap()));
        assert_eq!(mixed.blocked().len(), 8);
        assert_eq!(plan(&["0.0.0.0/0", "fd00::/8"]).blocked().len(), 9);

        // Most of the IPv4 Internet counts too: all but the LAN, or a few hosts.
        for destinations in [
            &[
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1",
            ][..],
            &["0.0.0.0/1", "128.0.0.0/2", "193.0.0.0/8"],
            &["0.0.0.0/1"],
        ] {
            assert_eq!(plan(destinations).blocked(), blocked, "{destinations:?}");
        }

        // Dual stack, split, private-only and IPv6-only selections block nothing.
        for destinations in [
            &["0.0.0.0/0", "::/0"][..],
            // IPv6 tunneled except a local range sent direct.
            &[
                "0.0.0.0/0",
                "::/1",
                "8000::/2",
                "c000::/3",
                "e000::/4",
                "f000::/5",
                "f800::/6",
                "fe00::/7",
            ],
            &["0.0.0.0/0", "2000::/3"],
            &["128.0.0.0/2"],
            &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
            ],
            &["203.0.113.0/24", "10.0.0.0/8"],
            &["::/0"],
            &["2001:db8::/32"],
        ] {
            assert!(plan(destinations).blocked().is_empty(), "{destinations:?}");
        }
    }

    const FIXTURE: &str = include_str!("../../../tests/fixtures/wireguard-test.conf");

    fn config(text: &str) -> WireGuardConfig {
        parse_profile(Zeroizing::new(text.into()))
            .unwrap()
            .wireguard
    }

    #[test]
    fn connection_destinations_are_bounded_and_keep_authorization_separate() {
        assert!(matches!(
            RouteSelection::from_strings(None).unwrap(),
            RouteSelection::Profile
        ));
        for values in [vec![], vec!["10.0.0.0/8".into(); MAX_DESTINATIONS + 1]] {
            assert!(matches!(
                RouteSelection::from_strings(Some(&values)),
                Err(PolicyError::DestinationLimit)
            ));
        }
        for value in [
            "private.invalid".to_owned(),
            "10.0.0.1".into(),
            "10.0.0.0/33".into(),
            "::/129".into(),
            "x".repeat(50),
        ] {
            assert!(matches!(
                RouteSelection::from_strings(Some(&[value])),
                Err(PolicyError::InvalidDestination)
            ));
        }
        let valid = config(FIXTURE);
        let before = valid.peers()[0].allowed_ips().to_vec();
        let requested = [
            "10.8.0.99/24".into(),
            "fd00::123/64".into(),
            "10.8.0.0/25".into(),
        ];
        let routes = RoutePlan::compile(
            &valid,
            RouteSelection::from_strings(Some(&requested)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            routes
                .destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.8.0.0/24", "fd00::/64"]
        );
        assert_eq!(valid.peers()[0].allowed_ips(), before);
        assert!(DnsPlan::compile(&valid, &routes).is_ok());
        assert_eq!(routes.summary().mode, crate::model::RoutingMode::Split);
        assert_eq!(routes.summary().destination_count, 2);
        assert_eq!(
            RoutePlan::compile(&valid, RouteSelection::Profile)
                .unwrap()
                .summary()
                .mode,
            crate::model::RoutingMode::Full
        );
        let limited = config(&FIXTURE.replace("0.0.0.0/0, ::/0", "10.8.0.0/24, fd00::/64"));
        assert_eq!(
            RoutePlan::compile(
                &limited,
                RouteSelection::from_strings(Some(&["0.0.0.0/0".into()])).unwrap()
            )
            .unwrap_err(),
            PolicyError::UnauthorizedDestination
        );
    }

    #[test]
    fn full_selection_requires_authorization_for_both_families() {
        let valid = config(FIXTURE);
        assert!(
            RoutePlan::compile(&valid, RouteSelection::Full)
                .unwrap()
                .is_full_tunnel()
        );
        let split = config(&FIXTURE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8, fd00::/8"));
        assert_eq!(
            RoutePlan::compile(&split, RouteSelection::Full).unwrap_err(),
            PolicyError::UnauthorizedDestination
        );
        assert!(
            !RoutePlan::compile(&split, RouteSelection::Profile)
                .unwrap()
                .is_full_tunnel()
        );
    }

    #[test]
    fn include_selection_is_normalized_without_expanding_peer_authorization() {
        let config = config(FIXTURE);
        let selected = [
            "10.20.1.2/24",
            "10.20.0.0/24",
            "10.20.0.0/25",
            "2001:db8::1/64",
        ];
        let plan = RoutePlan::compile(
            &config,
            RouteSelection::Include(
                selected
                    .iter()
                    .map(|prefix| prefix.parse().unwrap())
                    .collect(),
            ),
        )
        .unwrap();
        assert_eq!(
            plan.destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.20.0.0/23", "2001:db8::/64"]
        );
        assert_eq!(config.peers()[0].allowed_ips().len(), 2);
    }

    #[test]
    fn rejects_ambiguous_peers_but_preserves_longest_prefix_authorization() {
        let base = FIXTURE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        let extra = "\n[Peer]\nPublicKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\nEndpoint = 192.0.2.4:51820\nAllowedIPs = 10.0.0.0/8\n";
        assert_eq!(
            RoutePlan::compile(&config(&(base.clone() + extra)), RouteSelection::Profile)
                .unwrap_err(),
            PolicyError::AmbiguousPeer
        );
        let nested = config(&(base + &extra.replace("10.0.0.0/8", "10.1.0.0/16")));
        assert_eq!(
            RoutePlan::compile(&nested, RouteSelection::Profile)
                .unwrap()
                .destinations()[0]
                .to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            nested.peers()[1].allowed_ips()[0].to_string(),
            "10.1.0.0/16"
        );
    }

    #[test]
    fn rejects_empty_excessive_or_unusable_route_requests() {
        let valid = config(FIXTURE);
        let distinct: Vec<IpNet> = (0..=MAX_ROUTES as u32)
            .map(|index| {
                IpNet::from(IpAddr::from(std::net::Ipv4Addr::from(
                    0x0a00_0000 + index * 2,
                )))
            })
            .collect();
        assert_eq!(
            RoutePlan::compile(&valid, RouteSelection::Include(distinct)).unwrap_err(),
            PolicyError::DestinationLimit
        );
        assert_eq!(
            RoutePlan::compile(&valid, RouteSelection::Profile)
                .unwrap()
                .destinations()
                .len(),
            2
        );

        let v4_only = config(&FIXTURE.replace(", fd00::2/128", ""));
        assert_eq!(
            RoutePlan::compile(
                &v4_only,
                RouteSelection::Include(vec!["fd00::/8".parse().unwrap()])
            )
            .unwrap_err(),
            PolicyError::AddressFamily
        );
        let invalid = config(&FIXTURE.replace("10.8.0.2/32", "127.0.0.2/32"));
        assert_eq!(
            RoutePlan::compile(&invalid, RouteSelection::Profile).unwrap_err(),
            PolicyError::InvalidAddress
        );
    }

    #[test]
    fn resolvers_outside_the_selection_are_routed_through_the_tunnel() {
        let nets = |values: &[&str]| -> Vec<IpNet> {
            values.iter().map(|value| value.parse().unwrap()).collect()
        };
        let servers: Vec<IpAddr> = vec![
            "10.234.254.254".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "192.0.2.7".parse().unwrap(),
        ];
        let narrow = RoutePlan::from_destinations(&nets(&["192.0.2.7/32"]))
            .unwrap()
            .with_resolvers(&servers)
            .unwrap();
        assert_eq!(
            narrow.destinations(),
            nets(&["8.8.8.8/32", "10.234.254.254/32", "192.0.2.7/32"])
        );
        assert!(narrow.blocked().is_empty());
        // A selection that already covers them is unchanged.
        let full = RoutePlan::from_destinations(&nets(&["0.0.0.0/0", "::/0"])).unwrap();
        assert_eq!(
            full.clone()
                .with_resolvers(&servers)
                .unwrap()
                .destinations(),
            full.destinations()
        );
        // An IPv6 resolver stays routed where the rest of IPv6 is blocked.
        let ipv4 = RoutePlan::from_destinations(&nets(&["0.0.0.0/0"])).unwrap();
        let routed = ipv4
            .clone()
            .with_resolvers(&["fd00::53".parse().unwrap()])
            .unwrap();
        assert_eq!(routed.destinations(), nets(&["0.0.0.0/0", "fd00::53/128"]));
        assert_eq!(routed.blocked(), ipv4.blocked());
        let crowded: Vec<IpNet> = (0..MAX_DESTINATIONS)
            .map(|index| format!("10.{index}.0.1/32").parse().unwrap())
            .collect();
        // Resolver routes have their own budget beside a full selection.
        assert_eq!(
            RoutePlan::from_destinations(&crowded)
                .unwrap()
                .with_resolvers(&servers)
                .unwrap()
                .destinations()
                .len(),
            MAX_DESTINATIONS + servers.len()
        );
        let many: Vec<IpAddr> = (0..=MAX_RESOLVER_ROUTES as u8)
            .map(|index| IpAddr::from([192, 0, 2, index]))
            .collect();
        assert_eq!(
            RoutePlan::from_destinations(&crowded)
                .unwrap()
                .with_resolvers(&many)
                .err(),
            Some(PolicyError::DestinationLimit)
        );
    }

    #[test]
    fn a_family_the_tunnel_cannot_carry_is_blocked_instead_of_refused() {
        let v4_only = config(&FIXTURE.replace(", fd00::2/128", ""));
        let full = RoutePlan::compile(&v4_only, RouteSelection::Full).unwrap();
        assert_eq!(
            full.destinations(),
            &["0.0.0.0/0".parse::<IpNet>().unwrap()]
        );
        // The same block an IPv4-only selection gets: link-scope IPv6 stays open.
        let ipv4_only = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
        assert_eq!(full.blocked(), ipv4_only.blocked());
        assert!(!full.blocked().iter().any(|prefix| {
            prefix.contains(&"fe80::1".parse::<IpAddr>().unwrap())
                || prefix.contains(&"ff02::1".parse::<IpAddr>().unwrap())
        }));

        // The user's own carve-outs stay direct; only what was meant for the
        // tunnel is blocked.
        let lan: IpNet = "fd17:625c:f037:2::/64".parse().unwrap();
        let without_lan =
            RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
                .unwrap()
                .excluding(&[lan])
                .unwrap()
                .carried_by(true, false)
                .unwrap();
        assert_eq!(
            without_lan.destinations(),
            &["0.0.0.0/0".parse::<IpNet>().unwrap()]
        );
        assert!(
            !without_lan
                .blocked()
                .iter()
                .any(|prefix| prefix.contains(&lan))
        );
        for address in ["2606:4700::1", "fd17:625c:f037:3::1"] {
            let address: IpAddr = address.parse().unwrap();
            assert!(
                without_lan
                    .blocked()
                    .iter()
                    .any(|prefix| prefix.contains(&address))
            );
        }

        // An IPv6-only tunnel blocks IPv4 the same way, keeping DHCP and
        // link-local IPv4 open.
        let ipv6_only =
            RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
                .unwrap()
                .carried_by(false, true)
                .unwrap();
        assert_eq!(
            ipv6_only.destinations(),
            &["::/0".parse::<IpNet>().unwrap()]
        );
        for (address, blocked) in [
            ("8.8.8.8", true),
            ("255.255.255.255", false),
            ("169.254.1.1", false),
            ("224.0.0.251", false),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(
                ipv6_only
                    .blocked()
                    .iter()
                    .any(|prefix| prefix.contains(&address)),
                blocked,
                "{address}"
            );
        }

        // A family is carried only if the peer also accepts it.
        let v4_peer = config(&FIXTURE.replace("0.0.0.0/0, ::/0", "0.0.0.0/0"));
        let plan = RoutePlan::compile(&v4_peer, RouteSelection::Full).unwrap();
        assert_eq!(
            plan.destinations(),
            &["0.0.0.0/0".parse::<IpNet>().unwrap()]
        );
        // Within a carried family, the peer must still accept every destination.
        let narrow_peer = config(&FIXTURE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8, ::/0"));
        assert_eq!(
            RoutePlan::compile(&narrow_peer, RouteSelection::Full).unwrap_err(),
            PolicyError::UnauthorizedDestination
        );
    }

    #[test]
    fn dns_policy_requires_explicit_servers_inside_selected_routes() {
        let valid = config(FIXTURE);
        let full = RoutePlan::compile(&valid, RouteSelection::Full).unwrap();
        assert_eq!(
            DnsPlan::compile(&valid, &full).unwrap().servers(),
            &["10.8.0.1".parse::<IpAddr>().unwrap()]
        );
        let selected = RoutePlan::compile(
            &valid,
            RouteSelection::Include(vec!["10.9.0.0/16".parse().unwrap()]),
        )
        .unwrap();
        assert_eq!(
            DnsPlan::compile(&valid, &selected),
            Err(PolicyError::DnsUnreachable)
        );
        let missing = config(&FIXTURE.replace("DNS = 10.8.0.1\n", ""));
        assert_eq!(
            DnsPlan::compile(&missing, &full),
            Err(PolicyError::DnsRequired)
        );
    }

    #[test]
    fn profile_resolvers_outside_the_selection_get_host_routes_the_peers_allow() {
        let valid = config(FIXTURE);
        let selected = RoutePlan::compile(
            &valid,
            RouteSelection::Include(vec!["10.9.0.0/16".parse().unwrap()]),
        )
        .unwrap();
        let (routed, dns) = selected.with_profile_resolvers(&valid).unwrap();
        assert_eq!(
            routed
                .destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.8.0.1/32", "10.9.0.0/16"]
        );
        assert_eq!(DnsPlan::compile(&valid, &routed).unwrap(), dns);

        // A map that sends only names through the tunnel routes the resolver alone.
        let names = RouteSelection::from_request(Some(&[]), true).unwrap();
        let empty = RoutePlan::compile(&valid, names).unwrap();
        assert!(empty.destinations().is_empty());
        let (routed, _) = empty
            .excluding(&["10.8.0.0/24".parse().unwrap()])
            .unwrap()
            .with_profile_resolvers(&valid)
            .unwrap();
        assert_eq!(
            routed.destinations(),
            ["10.8.0.1/32".parse::<IpNet>().unwrap()]
        );
        assert!(matches!(
            RouteSelection::from_request(Some(&[]), false),
            Err(PolicyError::DestinationLimit)
        ));

        // Peers that do not allow the resolver could never carry its answers.
        let narrow = config(&FIXTURE.replace("0.0.0.0/0, ::/0", "10.9.0.0/16"));
        let selected = RoutePlan::compile(
            &narrow,
            RouteSelection::Include(vec!["10.9.0.0/16".parse().unwrap()]),
        )
        .unwrap();
        assert_eq!(
            selected.with_profile_resolvers(&narrow).unwrap_err(),
            PolicyError::DnsUnreachable
        );
        // Nor can a family without a tunnel address.
        let v6_dns = config(
            &FIXTURE
                .replace("DNS = 10.8.0.1", "DNS = fd00::1")
                .replace(", fd00::2/128", ""),
        );
        let full = RoutePlan::compile(&v6_dns, RouteSelection::Profile).unwrap();
        assert_eq!(
            full.with_profile_resolvers(&v6_dns).unwrap_err(),
            PolicyError::DnsUnreachable
        );
        let missing = config(&FIXTURE.replace("DNS = 10.8.0.1\n", ""));
        let full = RoutePlan::compile(&missing, RouteSelection::Full).unwrap();
        assert_eq!(
            full.with_profile_resolvers(&missing).unwrap_err(),
            PolicyError::DnsRequired
        );
    }

    #[test]
    fn dns_policy_rejects_local_stub_and_scoped_addresses_and_preserves_order() {
        let valid = config(FIXTURE);
        let full = RoutePlan::compile(&valid, RouteSelection::Full).unwrap();
        for address in [
            "127.0.0.53",
            "::1",
            "0.0.0.0",
            "ff02::1",
            "224.0.0.1",
            "169.254.1.1",
            "fe80::1",
            "::ffff:127.0.0.53",
            "255.255.255.255",
        ] {
            let profile = config(&FIXTURE.replace("DNS = 10.8.0.1", &format!("DNS = {address}")));
            assert_eq!(
                DnsPlan::compile(&profile, &full),
                Err(PolicyError::DnsUnreachable)
            );
        }
        let ordered = config(&FIXTURE.replace(
            "DNS = 10.8.0.1",
            "DNS = 10.8.0.2, fd00::1, 10.8.0.1, 10.8.0.2",
        ));
        let plan = DnsPlan::compile(&ordered, &full).unwrap();
        assert_eq!(
            plan.servers()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.8.0.2", "fd00::1", "10.8.0.1"]
        );
        let excessive = DnsPlan {
            servers: (1..=17)
                .map(|last| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last)))
                .collect(),
        };
        assert_eq!(
            excessive.validate(full.destinations()),
            Err(PolicyError::DnsRequired)
        );
    }
}
