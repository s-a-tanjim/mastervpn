//! The other VPN software a session leaves reachable, as pinned when it
//! connects. Only the Linux controller supports it; elsewhere a request
//! that names any is refused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::SessionOtherVpn,
    domain::DomainPattern,
    other_vpn::{MAX_PREFIXES, OtherVpnProgram, valid_interface, valid_selection},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{Arc, OnceLock, PoisonError, RwLock},
};

/// The most tunnels of other software one session records.
pub(crate) const MAX_FOUND: usize = 32;
pub(crate) const MAX_RESOLVERS: usize = 16;
pub(crate) const MAX_DOMAINS: usize = 128;

/// Another VPN's tunnel as the session's guard and journal hold it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OtherVpn {
    pub index: u32,
    pub interface: String,
    pub program: OtherVpnProgram,
    /// `None`: nothing leaves through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<Reachable>,
    /// Names its DNS servers answer. A blocked VPN's names have no answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

/// What may leave through a VPN the user keeps reachable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Reachable {
    /// The networks it routed when the session connected, aggregated.
    pub networks: Vec<IpNet>,
    /// Its DNS servers, inside `networks`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<IpAddr>,
}

impl OtherVpn {
    pub fn valid(&self) -> bool {
        self.index != 0
            && valid_interface(&self.interface)
            && self.domains.len() <= MAX_DOMAINS
            && self.reachable.as_ref().is_none_or(|open| {
                (1..=MAX_PREFIXES).contains(&open.networks.len())
                    && open.networks == IpNet::aggregate(&open.networks)
                    && open.networks.iter().all(|network| network.prefix_len() > 0)
                    && open.resolvers.len() <= MAX_RESOLVERS
                    && open.resolvers.iter().all(|server| open.contains(*server))
            })
    }

    /// The networks the session's own table hands back to the main one.
    /// Tailscale's rules come before the session's, so it needs none.
    pub fn handed_back(&self) -> &[IpNet] {
        match &self.reachable {
            Some(open) if self.program != OtherVpnProgram::Tailscale => &open.networks,
            _ => &[],
        }
    }
}

impl Reachable {
    pub fn contains(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(&address))
    }
}

/// How the names of one other VPN are looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Names {
    patterns: Vec<DomainPattern>,
    index: u32,
    /// Empty while the VPN is blocked.
    resolvers: Vec<IpAddr>,
}

/// The other VPNs of one connection: what the request allows, what was found
/// when it connected, and what changed since.
#[derive(Debug, Default)]
pub(crate) struct OtherVpns {
    allowed: Vec<String>,
    pinned: OnceLock<Vec<OtherVpn>>,
    names: OnceLock<Vec<Names>>,
    changed: RwLock<BTreeSet<String>>,
}

impl OtherVpns {
    /// `None` when the interfaces are not a valid selection.
    pub fn new(allowed: Vec<String>) -> Option<Arc<Self>> {
        valid_selection(&allowed).then(|| {
            Arc::new(Self {
                allowed,
                ..Self::default()
            })
        })
    }

    pub fn allowed(&self) -> &[String] {
        &self.allowed
    }

    /// Kept for every retry of the connection.
    pub fn pin(&self, found: Vec<OtherVpn>) {
        let names = found
            .iter()
            .map(|vpn| Names {
                patterns: vpn
                    .domains
                    .iter()
                    .filter_map(|domain| DomainPattern::parse(domain).ok())
                    .collect(),
                index: vpn.index,
                resolvers: vpn
                    .reachable
                    .as_ref()
                    .map(|open| open.resolvers.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let _ = self.names.set(names);
        let _ = self.pinned.set(found);
    }

    pub fn pinned(&self) -> Option<&[OtherVpn]> {
        self.pinned.get().map(Vec::as_slice)
    }

    /// The servers that answer `name` (normalized) and their interface, when
    /// it belongs to another VPN: the longest domain wins. No servers: the
    /// VPN is blocked, or has none that may be asked.
    pub fn resolvers_for(&self, name: &str) -> Option<(u32, &[IpAddr])> {
        self.names
            .get()?
            .iter()
            .flat_map(|names| {
                names
                    .patterns
                    .iter()
                    .filter(|pattern| pattern.matches(name))
                    .map(move |pattern| (pattern.name().len(), names))
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, names)| (names.index, names.resolvers.as_slice()))
    }

    /// Domains of reachable VPNs, which the tunnel link takes as well so the
    /// system resolver also asks the forwarder for them.
    pub fn link_domains(&self) -> impl Iterator<Item = &String> {
        self.pinned()
            .unwrap_or_default()
            .iter()
            .filter(|vpn| vpn.reachable.is_some())
            .flat_map(|vpn| &vpn.domains)
            .take(MAX_DOMAINS)
    }

    /// Whether `address` leaves through a reachable VPN, whatever a name
    /// rule says about it.
    pub fn takes(&self, address: IpAddr) -> bool {
        self.pinned()
            .unwrap_or_default()
            .iter()
            .filter_map(|vpn| vpn.reachable.as_ref())
            .any(|open| open.contains(address))
    }

    /// Replaces the interfaces that differ from what was pinned, and logs
    /// each once when it starts to.
    pub fn set_changed(&self, changed: BTreeSet<String>) {
        let mut known = self.changed.write().unwrap_or_else(PoisonError::into_inner);
        for interface in changed.difference(&known) {
            crate::log_info!(
                "routing",
                "Another VPN on {interface} changed: what is new stays blocked until the next connection."
            );
        }
        *known = changed;
    }

    pub fn summary(&self) -> Vec<SessionOtherVpn> {
        let changed = self.changed.read().unwrap_or_else(PoisonError::into_inner);
        self.pinned()
            .unwrap_or_default()
            .iter()
            .map(|vpn| SessionOtherVpn {
                interface: vpn.interface.clone(),
                program: vpn.program,
                reachable: vpn.reachable.is_some(),
                changed: changed.contains(&vpn.interface),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn(interface: &str, networks: &[&str], resolvers: &[&str]) -> OtherVpn {
        OtherVpn {
            index: 7,
            interface: interface.into(),
            program: OtherVpnProgram::Unknown,
            reachable: Some(Reachable {
                networks: networks.iter().map(|n| n.parse().unwrap()).collect(),
                resolvers: resolvers.iter().map(|r| r.parse().unwrap()).collect(),
            }),
            domains: vec!["corp.example.com".into()],
        }
    }

    #[test]
    fn a_record_is_bounded_and_its_resolvers_lie_in_its_networks() {
        assert!(vpn("wg0", &["198.51.100.0/24"], &["198.51.100.53"]).valid());
        assert!(!vpn("wg0", &["198.51.100.0/24"], &["192.0.2.53"]).valid());
        assert!(!vpn("wg0", &["0.0.0.0/0"], &[]).valid());
        assert!(!vpn("wg0", &[], &[]).valid());
        assert!(!vpn("mvpn0", &["198.51.100.0/24"], &[]).valid());
    }

    #[test]
    fn names_reach_only_their_own_vpns_servers() {
        let state = OtherVpns::new(vec!["wg0".into()]).unwrap();
        assert!(state.resolvers_for("host.corp.example.com").is_none());
        let blocked = OtherVpn {
            interface: "wg1".into(),
            index: 8,
            reachable: None,
            domains: vec!["example.com".into()],
            ..vpn("wg1", &[], &[])
        };
        state.pin(vec![
            vpn("wg0", &["198.51.100.0/24"], &["198.51.100.53"]),
            blocked,
        ]);
        let server: IpAddr = "198.51.100.53".parse().unwrap();
        assert_eq!(
            state.resolvers_for("host.corp.example.com"),
            Some((7, &[server][..]))
        );
        assert_eq!(state.resolvers_for("www.example.com"), Some((8, &[][..])));
        assert!(state.resolvers_for("example.org").is_none());
        assert_eq!(
            state.link_domains().collect::<Vec<_>>(),
            ["corp.example.com"]
        );
        assert!(state.takes("198.51.100.9".parse().unwrap()));
        assert!(!state.takes("192.0.2.9".parse().unwrap()));
        state.set_changed(["wg0".to_owned()].into());
        let summary = state.summary();
        assert!(summary[0].changed && summary[0].reachable);
        assert!(!summary[1].changed && !summary[1].reachable);
    }

    #[test]
    fn a_selection_is_validated() {
        assert!(OtherVpns::new(vec!["mvpt0".into()]).is_none());
        assert!(OtherVpns::new(vec!["wg*".into()]).is_none());
        assert!(OtherVpns::new((0..5).map(|n| format!("wg{n}")).collect()).is_none());
    }
}
