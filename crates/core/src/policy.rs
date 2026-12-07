//! Validated OS route selection, kept separate from WireGuard peer authorization.
use crate::wireguard::WireGuardConfig;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use thiserror::Error;

pub const MAX_DESTINATIONS: usize = 256;

pub enum RouteSelection {
    Profile,
    Full,
    Include(Vec<IpNet>),
}

impl RouteSelection {
    /// No override keeps profile routes; an explicit selection must not be empty.
    pub fn from_strings(destinations: Option<&[String]>) -> Result<Self, PolicyError> {
        let Some(destinations) = destinations else {
            return Ok(Self::Profile);
        };
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS {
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
    #[error("Choose between one and 16 DNS servers from the profile before connecting.")]
    DnsRequired,
    #[error(
        "Each DNS server must be a usable unicast address covered by the selected tunnel routes."
    )]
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
        Self::from_servers(config.dns_servers(), routes.destinations())
    }

    pub(crate) fn from_servers(
        source: &[IpAddr],
        destinations: &[IpNet],
    ) -> Result<Self, PolicyError> {
        let mut servers = Vec::new();
        for address in source {
            if !servers.contains(address) {
                servers.push(*address);
            }
        }
        let plan = Self { servers };
        plan.validate(destinations)?;
        Ok(plan)
    }

    pub fn validate(&self, destinations: &[IpNet]) -> Result<(), PolicyError> {
        if self.servers.is_empty() || self.servers.len() > 16 {
            return Err(PolicyError::DnsRequired);
        }
        for (index, address) in self.servers.iter().enumerate() {
            if !usable_unicast(*address)
                || self.servers[..index].contains(address)
                || !destinations.iter().any(|prefix| prefix.contains(address))
            {
                return Err(PolicyError::DnsUnreachable);
            }
        }
        Ok(())
    }

    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }
}

pub(crate) fn usable_unicast(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
        && !matches!(address, IpAddr::V4(address) if address.is_link_local() || address.is_broadcast())
        && !matches!(address, IpAddr::V6(address) if address.is_unicast_link_local() || address.to_ipv4_mapped().is_some())
}

#[derive(Clone, Debug)]
pub struct RoutePlan {
    destinations: Vec<IpNet>,
}

impl RoutePlan {
    /// Explicit user-selected OS destinations before OpenVPN negotiation. This
    /// grants no peer authorization; WireGuard callers must use `compile`.
    pub fn from_destinations(destinations: &[IpNet]) -> Result<Self, PolicyError> {
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        Ok(Self {
            destinations: IpNet::aggregate(
                &destinations.iter().map(|p| p.trunc()).collect::<Vec<_>>(),
            ),
        })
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
        let selected = match selection {
            RouteSelection::Profile => authorized.clone(),
            RouteSelection::Full => vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            RouteSelection::Include(prefixes) => {
                if prefixes.is_empty() || prefixes.len() > MAX_DESTINATIONS {
                    return Err(PolicyError::DestinationLimit);
                }
                prefixes.into_iter().map(|prefix| prefix.trunc()).collect()
            }
        };
        let destinations = IpNet::aggregate(&selected);
        if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS {
            return Err(PolicyError::DestinationLimit);
        }
        if destinations
            .iter()
            .any(|prefix| !authorized.iter().any(|allowed| allowed.contains(prefix)))
        {
            return Err(PolicyError::UnauthorizedDestination);
        }
        if config.addresses().iter().any(|address| {
            address.addr().is_unspecified()
                || address.addr().is_multicast()
                || address.addr().is_loopback()
        }) {
            return Err(PolicyError::InvalidAddress);
        }
        for prefix in &destinations {
            if !config
                .addresses()
                .iter()
                .any(|address| address.addr().is_ipv4() == prefix.addr().is_ipv4())
            {
                return Err(PolicyError::AddressFamily);
            }
        }
        Ok(Self { destinations })
    }

    pub fn destinations(&self) -> &[IpNet] {
        &self.destinations
    }

    pub fn summary(&self) -> crate::connection::model::SessionRouting {
        use crate::model::RoutingMode;
        let v4 = self
            .destinations
            .iter()
            .any(|prefix| prefix.prefix_len() == 0 && prefix.addr().is_ipv4());
        let v6 = self
            .destinations
            .iter()
            .any(|prefix| prefix.prefix_len() == 0 && prefix.addr().is_ipv6());
        crate::connection::model::SessionRouting {
            mode: match (v4, v6) {
                (true, true) => RoutingMode::Full,
                (true, false) => RoutingMode::Ipv4Only,
                (false, true) => RoutingMode::Ipv6Only,
                (false, false) => RoutingMode::Split,
            },
            destination_count: self.destinations.len() as u32,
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
        for prefixes in [
            vec![],
            vec!["10.0.0.0/8".parse().unwrap(); MAX_DESTINATIONS + 1],
        ] {
            assert_eq!(
                RoutePlan::compile(&valid, RouteSelection::Include(prefixes)).unwrap_err(),
                PolicyError::DestinationLimit
            );
        }
        let v4_only = config(&FIXTURE.replace(", fd00::2/128", ""));
        assert_eq!(
            RoutePlan::compile(&v4_only, RouteSelection::Full).unwrap_err(),
            PolicyError::AddressFamily
        );
        let invalid = config(&FIXTURE.replace("10.8.0.2/32", "127.0.0.2/32"));
        assert_eq!(
            RoutePlan::compile(&invalid, RouteSelection::Profile).unwrap_err(),
            PolicyError::InvalidAddress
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
