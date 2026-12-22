//! What a session pins about other VPN software when it connects, and what
//! differs from that later.
use super::EngineError;
use crate::other_vpns::{MAX_DOMAINS, MAX_FOUND, MAX_RESOLVERS, OtherVpn, Reachable};
use mastervpn_core::other_vpn::{Detected, too_wide};
use std::{collections::BTreeSet, net::IpAddr};

/// One interface's DNS servers and domains in the system resolver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LinkNames {
    pub index: u32,
    pub servers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// `found` with the user's choice. An interface in `allowed` that is no
/// other VPN's tunnel, or one whose networks are too many to pin or amount
/// to the Internet, refuses the connection rather than being left out.
pub(super) fn pin(
    allowed: &[String],
    found: Vec<Detected>,
    names: &[LinkNames],
) -> Result<Vec<OtherVpn>, EngineError> {
    if found.len() > MAX_FOUND
        || !allowed
            .iter()
            .all(|name| found.iter().any(|vpn| vpn.interface == *name))
    {
        return Err(EngineError::OtherVpnChanged);
    }
    found
        .into_iter()
        .map(|vpn| {
            let names = names.iter().find(|names| names.index == vpn.index);
            let mut domains = names.map(|names| names.domains.clone()).unwrap_or_default();
            // Reverse zones are the ones left out when not all fit.
            domains.sort_by_key(|domain| domain.ends_with(".arpa"));
            domains.truncate(MAX_DOMAINS);
            let reachable = if allowed.contains(&vpn.interface) {
                if vpn.destinations.is_empty() {
                    return Err(EngineError::OtherVpnChanged);
                }
                if too_wide(&vpn.destinations) {
                    return Err(EngineError::OtherVpnTooWide);
                }
                let mut open = Reachable {
                    networks: vpn.destinations,
                    resolvers: Vec::new(),
                };
                open.resolvers = names
                    .into_iter()
                    .flat_map(|names| &names.servers)
                    .copied()
                    .filter(|server| open.contains(*server))
                    .take(MAX_RESOLVERS)
                    .collect();
                Some(open)
            } else {
                None
            };
            Ok(OtherVpn {
                index: vpn.index,
                interface: vpn.interface,
                program: vpn.program,
                reachable,
                domains,
            })
        })
        .collect()
}

/// The pinned VPNs that are no longer what was pinned: gone, another
/// interface under the same name, or a reachable one with other networks.
pub(super) fn changed(pinned: &[OtherVpn], found: &[Detected]) -> BTreeSet<String> {
    pinned
        .iter()
        .filter(|vpn| {
            !found.iter().any(|now| {
                now.interface == vpn.interface
                    && now.index == vpn.index
                    && now.program == vpn.program
                    && vpn
                        .reachable
                        .as_ref()
                        .is_none_or(|open| open.networks == now.destinations)
            })
        })
        .map(|vpn| vpn.interface.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::other_vpn::{MAX_PREFIXES, OtherVpnProgram};

    fn found(interface: &str, index: u32, destinations: &[&str]) -> Detected {
        Detected {
            index,
            interface: interface.into(),
            program: OtherVpnProgram::Unknown,
            destinations: destinations.iter().map(|d| d.parse().unwrap()).collect(),
            everything: false,
            too_wide: false,
        }
    }

    #[test]
    fn a_named_interface_must_be_another_vpns_tunnel() {
        let wg = || found("wg0", 7, &["198.51.100.0/24"]);
        assert!(pin(&["wg0".into()], vec![wg()], &[]).unwrap()[0].valid());
        for name in ["eth0", "wg1"] {
            assert_eq!(
                pin(&[name.into()], vec![wg()], &[]),
                Err(EngineError::OtherVpnChanged)
            );
        }
        // Found but not named: recorded, and nothing may leave through it.
        assert_eq!(pin(&[], vec![wg()], &[]).unwrap()[0].reachable, None);
        let many: Vec<String> = (0..=MAX_PREFIXES as u32)
            .map(|n| format!("2001:db8:{:x}:{:x}::/64", n / 256, (n % 256) * 2))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            pin(&["wg0".into()], vec![found("wg0", 7, &many)], &[]),
            Err(EngineError::OtherVpnTooWide)
        );
        assert!(pin(&[], vec![found("wg0", 7, &many)], &[]).is_ok());
        // A large part of the Internet is no network of its own.
        let part = || found("wg0", 7, &["64.0.0.0/2"]);
        assert_eq!(
            pin(&["wg0".into()], vec![part()], &[]),
            Err(EngineError::OtherVpnTooWide)
        );
        assert!(pin(&[], vec![part()], &[]).unwrap()[0].valid());
    }

    #[test]
    fn only_resolvers_inside_its_networks_are_pinned() {
        let names = [
            LinkNames {
                index: 7,
                servers: ["198.51.100.53", "192.0.2.53"]
                    .map(|a| a.parse().unwrap())
                    .into(),
                domains: vec!["2.0.192.in-addr.arpa".into(), "corp.example.com".into()],
            },
            LinkNames {
                index: 2,
                servers: vec!["198.51.100.54".parse().unwrap()],
                domains: vec!["lan.example.com".into()],
            },
        ];
        let pinned = pin(
            &["wg0".into()],
            vec![found("wg0", 7, &["198.51.100.0/24"])],
            &names,
        )
        .unwrap();
        assert_eq!(
            pinned[0].reachable.as_ref().unwrap().resolvers,
            ["198.51.100.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            pinned[0].domains,
            ["corp.example.com", "2.0.192.in-addr.arpa"]
        );
    }

    #[test]
    fn a_change_is_reported_and_never_pinned() {
        let before = found("wg0", 7, &["198.51.100.0/24"]);
        let pinned = pin(&["wg0".into()], vec![before.clone()], &[]).unwrap();
        assert!(changed(&pinned, std::slice::from_ref(&before)).is_empty());
        for now in [
            vec![],
            vec![found("wg0", 8, &["198.51.100.0/24"])],
            vec![found("wg0", 7, &["198.51.100.0/24", "203.0.113.0/24"])],
        ] {
            assert_eq!(changed(&pinned, &now), ["wg0".to_owned()].into());
        }
        // The networks of a blocked one change nothing for the session.
        let blocked = pin(&[], vec![before], &[]).unwrap();
        assert!(changed(&blocked, &[found("wg0", 7, &["203.0.113.0/24"])]).is_empty());
    }
}
