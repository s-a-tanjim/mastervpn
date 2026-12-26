//! The other VPN software a session leaves reachable, as pinned when it
//! connects: what each platform's controller found, joined with the user's
//! choice, and what differs from that later.
#[cfg(any(windows, target_os = "macos", test))]
use crate::names::state::DomainState;
use ipnet::IpNet;
#[cfg(any(windows, target_os = "macos", test))]
use mastervpn_core::connection::model::FailureCode;
#[cfg(any(windows, test))]
use mastervpn_core::other_vpn::windows::NameRules;
use mastervpn_core::{
    connection::model::SessionOtherVpn,
    domain::DomainPattern,
    other_vpn::{Detected, OtherVpnProgram, registry_name, too_wide, valid_selection},
    policy::RoutePlan,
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
/// Bytes of JSON for the names one Status lists, over all VPNs.
const MAX_LISTED: usize = 4096;

/// Another VPN's tunnel as the session's guard and journal hold it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OtherVpn {
    pub index: u32,
    /// What Windows' filters match instead of the index; 0 elsewhere.
    #[serde(skip)]
    pub luid: u64,
    /// The adapter's GUID on Windows, which gives a LUID out again; empty
    /// elsewhere.
    #[serde(skip)]
    pub guid: String,
    /// Whether it may be any user's tunnel, on Windows: then the VPN server is
    /// not reached through it either.
    #[serde(skip)]
    pub untrusted: bool,
    /// What macOS counted when it made the interface: a later one can get both
    /// its name and its index. `None` before macOS 14, and elsewhere.
    #[serde(skip)]
    pub generation: Option<u64>,
    pub interface: String,
    pub program: OtherVpnProgram,
    /// `None`: nothing leaves through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<Reachable>,
    /// Names its DNS servers claim, as its link lists them. A blocked VPN's
    /// names have no answer.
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
    /// Whether a journal's record can be one this controller wrote.
    #[cfg(any(target_os = "linux", test))]
    pub fn valid(&self) -> bool {
        self.index != 0
            && mastervpn_core::other_vpn::valid_interface(&self.interface)
            && self.domains.len() <= MAX_DOMAINS
            && self.reachable.as_ref().is_none_or(|open| {
                !open.networks.is_empty()
                    && open.networks == IpNet::aggregate(&open.networks)
                    && !too_wide(&open.networks)
                    && open.resolvers.len() <= MAX_RESOLVERS
                    && open.resolvers.iter().all(|server| open.contains(*server))
            })
    }

    /// The networks the session's own table hands back to the main one.
    /// Tailscale's rules come before the session's, so it needs none.
    #[cfg(target_os = "linux")]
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

/// Why a connection is refused rather than made without what was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Changed,
    TooWide,
}

/// One interface's DNS servers and domains in the system resolver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LinkNames {
    pub index: u32,
    pub servers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

#[cfg(any(windows, target_os = "macos", test))]
impl From<Refused> for FailureCode {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Changed => Self::OtherVpnChanged,
            Refused::TooWide => Self::OtherVpnTooWide,
        }
    }
}

/// `found` with the user's choice. An interface in `allowed` that is no
/// other VPN's tunnel, or one whose networks are too many to pin or amount
/// to the Internet, refuses the connection rather than being left out.
pub(crate) fn pin(
    allowed: &[String],
    found: Vec<Detected>,
    names: &[LinkNames],
) -> Result<Vec<OtherVpn>, Refused> {
    if found.len() > MAX_FOUND
        || !allowed
            .iter()
            .all(|name| found.iter().any(|vpn| vpn.interface == *name))
    {
        return Err(Refused::Changed);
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
                    return Err(Refused::Changed);
                }
                if too_wide(&vpn.destinations) {
                    return Err(Refused::TooWide);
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
                luid: 0,
                guid: String::new(),
                untrusted: false,
                generation: None,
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
pub(crate) fn changed(pinned: &[OtherVpn], found: &[Detected]) -> BTreeSet<String> {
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

/// A network adapter as Windows lists it now, up or not.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Present {
    pub luid: u64,
    pub guid: String,
    /// Whether an administrator installed its device.
    pub installed: bool,
}

/// The LUIDs of kept VPNs whose adapter is not `present` as it was pinned.
/// Another adapter may get such a LUID, so nothing may stay permitted on it.
#[cfg(any(windows, test))]
pub(crate) fn lost(pinned: &[OtherVpn], present: &[Present]) -> Vec<u64> {
    pinned
        .iter()
        .filter(|vpn| {
            vpn.reachable.is_some()
                && !present.iter().any(|now| {
                    now.installed
                        && now.luid == vpn.luid
                        && now.guid.eq_ignore_ascii_case(&vpn.guid)
                })
        })
        .map(|vpn| vpn.luid)
        .collect()
}

/// The DNS servers of a kept VPN that Windows' own resolver may ask, on that
/// VPN's interface.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SystemLookups {
    pub luid: u64,
    pub servers: Vec<IpAddr>,
}

/// What Windows' own resolver may ask kept VPNs directly, as it does where a
/// VPN's rule (`rules`, all but ours) wins over ours for the same name.
///
/// A filter sees the server, not the name. So a server is left out unless the
/// rules are all that sends it names, and send it only names the forwarder
/// would ask of that VPN alone. One that any adapter lists (`listed`) may be
/// asked every name. While a rule is not understood, no server is asked.
#[cfg(any(windows, test))]
pub(crate) fn system_lookups(
    pinned: &[OtherVpn],
    rules: &NameRules,
    listed: &[IpAddr],
    state: &DomainState,
) -> Vec<SystemLookups> {
    if !rules.unclear().is_empty() {
        return Vec::new();
    }
    pinned
        .iter()
        .filter_map(|vpn| {
            let mut servers = vpn.reachable.as_ref()?.resolvers.clone();
            servers.retain(|server| {
                let mut names = rules
                    .claims()
                    .iter()
                    .filter(|rule| rule.servers.contains(server))
                    .flat_map(|rule| &rule.names)
                    .peekable();
                !listed.contains(server)
                    && names.peek().is_some()
                    && names.all(|name| {
                        let domain = name.trim_matches('.').to_ascii_lowercase();
                        state.left_to_other_vpn(&domain, vpn.index)
                    })
            });
            (!servers.is_empty()).then_some(SystemLookups {
                luid: vpn.luid,
                servers,
            })
        })
        .collect()
}

/// When an attempt that waits for its link looks at the kept VPNs again: as
/// often as the guard is read between attempts.
#[cfg(any(windows, target_os = "macos", test))]
pub(crate) struct Pace(tokio::time::Instant);

#[cfg(any(windows, target_os = "macos", test))]
impl Pace {
    /// The attempt looked at them when it was prepared.
    pub(crate) fn start() -> Self {
        Self(tokio::time::Instant::now())
    }

    pub(crate) fn due(&mut self) -> bool {
        let due = self.0.elapsed() >= crate::executor::GUARD_CHECK;
        if due {
            *self = Self::start();
        }
        due
    }
}

/// A tunnel interface as macOS lists it now, with routes or without.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tunnel {
    pub interface: String,
    pub index: u32,
    pub generation: Option<u64>,
}

/// The names of kept VPNs whose interface is not among `present` as it was
/// pinned. pf knows an interface by its name, which another may have by now,
/// so nothing may stay passed on it.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn lost_tunnels(pinned: &[OtherVpn], present: &[Tunnel]) -> BTreeSet<String> {
    pinned
        .iter()
        .filter(|vpn| {
            vpn.reachable.is_some()
                && !present.iter().any(|now| {
                    now.interface == vpn.interface
                        && now.index == vpn.index
                        && now.generation == vpn.generation
                })
        })
        .map(|vpn| vpn.interface.clone())
        .collect()
}

/// What a session's own routes leave to other VPNs: their networks, and the
/// session's resolvers inside them, which must stay on the tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Yield {
    pub networks: Vec<IpNet>,
    pub resolvers: Vec<IpAddr>,
}

impl Yield {
    /// Where a more specific route of another VPN's takes what a session's
    /// own wider one leaves to it: every reachable VPN's networks. `own` are
    /// the tunnel's DNS servers.
    #[cfg(any(windows, target_os = "macos", test))]
    pub fn to(others: &OtherVpns, own: &[IpAddr], state: Option<&DomainState>) -> Self {
        let networks: Vec<IpNet> = others
            .pinned()
            .unwrap_or_default()
            .iter()
            .filter_map(|vpn| vpn.reachable.as_ref())
            .flat_map(|open| open.networks.iter().copied())
            .collect();
        Self {
            networks: IpNet::aggregate(&networks),
            resolvers: state.map_or_else(|| own.to_vec(), |state| state.tunnel_resolvers(own)),
        }
    }

    /// The resolvers inside another VPN's network. Through the tunnel only
    /// DNS reaches them.
    #[cfg(any(windows, target_os = "macos", test))]
    pub fn dns_only(&self) -> Vec<IpAddr> {
        let mut servers: Vec<IpAddr> = self
            .resolvers
            .iter()
            .copied()
            .filter(|server| self.takes(&IpNet::from(*server)))
            .collect();
        servers.sort_unstable();
        servers.dedup();
        servers
    }

    pub fn takes(&self, prefix: &IpNet) -> bool {
        self.networks.iter().any(|network| network.contains(prefix))
    }

    /// The plan's tunnel routes without what lies in another VPN's networks,
    /// except the session's own resolvers.
    pub fn destinations(&self, plan: &RoutePlan) -> Vec<IpNet> {
        let mut routes = self.outside(plan.destinations());
        for server in &self.resolvers {
            let host = IpNet::from(*server);
            if self.takes(&host) && !routes.contains(&host) {
                routes.push(host);
            }
        }
        routes
    }

    pub fn outside(&self, prefixes: &[IpNet]) -> Vec<IpNet> {
        prefixes
            .iter()
            .filter(|prefix| !self.takes(prefix))
            .copied()
            .collect()
    }

    /// The networks a Linux session's table hands back to the main one,
    /// without one that is itself such a resolver.
    #[cfg(target_os = "linux")]
    pub fn thrown(&self) -> Vec<IpNet> {
        self.networks
            .iter()
            .filter(|network| {
                !self
                    .resolvers
                    .iter()
                    .any(|server| IpNet::from(*server) == **network)
            })
            .copied()
            .collect()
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
                    .filter(|pattern| !registry_name(pattern.name()))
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

    pub fn log_pinned(&self) {
        for vpn in self.pinned().unwrap_or_default() {
            crate::log_info!(
                "routing",
                "Another VPN on {}: {}.",
                vpn.interface,
                match &vpn.reachable {
                    Some(open) => format!("reachable, {} networks", open.networks.len()),
                    None => "blocked while connected".into(),
                }
            );
        }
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

    /// Whether another VPN than the one on `index` claims a name `within`.
    #[cfg(any(windows, test))]
    pub fn claimed_beside(&self, index: u32, within: impl Fn(&str) -> bool) -> bool {
        self.names
            .get()
            .into_iter()
            .flatten()
            .filter(|names| names.index != index)
            .flat_map(|names| &names.patterns)
            .any(|pattern| within(pattern.name()))
    }

    /// Every domain another VPN's link claims, those of reachable ones first.
    /// The tunnel link takes them as well, so the system resolver also asks
    /// the forwarder, which decides whose a name is: the claim may be refused,
    /// or the name the user's or the session's own.
    pub fn link_domains(&self) -> impl Iterator<Item = &String> {
        let of = |reachable: bool| {
            self.pinned()
                .unwrap_or_default()
                .iter()
                .filter(move |vpn| vpn.reachable.is_some() == reachable)
                .flat_map(|vpn| &vpn.domains)
        };
        of(true).chain(of(false)).take(MAX_DOMAINS)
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
        let claims = self.names.get().map(Vec::as_slice).unwrap_or_default();
        let mut room = MAX_LISTED;
        self.pinned()
            .unwrap_or_default()
            .iter()
            .zip(claims)
            .map(|(vpn, claim)| {
                // Reverse zones only name its own addresses.
                let names: Vec<String> = claim
                    .patterns
                    .iter()
                    .filter(|pattern| !pattern.name().ends_with(".arpa"))
                    .map(ToString::to_string)
                    .collect();
                SessionOtherVpn {
                    interface: vpn.interface.clone(),
                    program: vpn.program,
                    reachable: vpn.reachable.is_some(),
                    changed: changed.contains(&vpn.interface),
                    name_count: names.len() as u32,
                    names: names
                        .into_iter()
                        .take_while(|name| {
                            // With its quotes and comma.
                            let size = name.len() + 3;
                            let fits = size <= room;
                            room = room.saturating_sub(size);
                            fits
                        })
                        .collect(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::other_vpn::MAX_PREFIXES;

    fn vpn(interface: &str, networks: &[&str], resolvers: &[&str]) -> OtherVpn {
        OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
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
        assert!(!vpn("wg0", &["64.0.0.0/2"], &[]).valid());
        assert!(!vpn("wg0", &[], &[]).valid());
        assert!(!vpn("wg\n0", &["198.51.100.0/24"], &[]).valid());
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
            ["corp.example.com", "example.com"]
        );
        assert!(state.takes("198.51.100.9".parse().unwrap()));
        assert!(!state.takes("192.0.2.9".parse().unwrap()));
        state.set_changed(["wg0".to_owned()].into());
        let summary = state.summary();
        assert!(summary[0].changed && summary[0].reachable);
        assert!(!summary[1].changed && !summary[1].reachable);
    }

    #[test]
    fn a_reachable_vpns_networks_are_left_to_it_but_for_the_sessions_resolvers() {
        let state = OtherVpns::new(vec!["wg0".into()]).unwrap();
        let blocked = OtherVpn {
            reachable: None,
            ..vpn("wg1", &["203.0.113.0/24"], &[])
        };
        state.pin(vec![vpn("wg0", &["198.51.100.0/24"], &[]), blocked]);
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let left = Yield::to(&state, &[ip("198.51.100.53"), ip("192.0.2.53")], None);
        let nets: Vec<IpNet> = ["198.51.100.0/25", "203.0.113.0/24", "192.0.2.0/24"]
            .map(|text| text.parse().unwrap())
            .into();
        let plan = RoutePlan::from_destinations(&nets).unwrap();
        let mut routes = left.destinations(&plan);
        routes.sort();
        assert_eq!(
            routes,
            ["192.0.2.0/24", "198.51.100.53/32", "203.0.113.0/24"]
                .map(|text| text.parse::<IpNet>().unwrap())
        );
        assert_eq!(left.dns_only(), [ip("198.51.100.53")]);
        assert_eq!(
            FailureCode::from(Refused::TooWide),
            FailureCode::OtherVpnTooWide
        );
        assert_eq!(
            FailureCode::from(mastervpn_core::other_vpn::Conflict::ExitNode),
            FailureCode::TailscaleExitNode
        );
    }

    #[test]
    fn windows_asks_a_kept_vpn_only_where_no_other_name_can_go() {
        use crate::names::state::LookupPolicy;
        use mastervpn_core::{domain::DomainRules, other_vpn::windows::StoredRule};
        const LUID: u64 = 0x35_0001_0000_0000;
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let rule = |names: &[&str], server: &str| StoredRule {
            version: Some(2),
            names: Some(names.join("\0")),
            servers: Some(server.into()),
            options: Some(8),
            ..StoredRule::default()
        };
        let table = |stored: &[StoredRule]| {
            let mut rules = NameRules::default();
            for rule in stored {
                assert!(rules.add("table", "rule", rule));
            }
            rules
        };
        let kept = |domains: &[&str]| OtherVpn {
            luid: LUID,
            domains: domains.iter().map(|name| (*name).to_owned()).collect(),
            ..vpn(
                "wg0",
                &["198.51.100.0/24", "2001:db8::/64"],
                &["198.51.100.53", "2001:db8::53"],
            )
        };
        let state = |tunnel: &[&str], pinned: Vec<OtherVpn>| {
            let others = OtherVpns::new(vec!["wg0".into()]).unwrap();
            others.pin(pinned);
            let names: Vec<String> = tunnel.iter().map(|name| (*name).to_owned()).collect();
            let state = DomainState::with_lookup(
                DomainRules::compile(&names, &[], &["203.0.113.0/24".into()]).unwrap(),
                RoutePlan::from_destinations(&["203.0.113.0/24".parse().unwrap()]).unwrap(),
                None,
                LookupPolicy::default(),
            );
            state.set_other_vpns(others);
            state
        };
        let one = [kept(&["corp.example.com"])];
        let plain = state(&[], one.to_vec());
        let both = [
            rule(&[".corp.example.com"], "198.51.100.53"),
            rule(&[".Corp.example.com"], "2001:db8::53"),
        ];
        assert_eq!(
            system_lookups(&one, &table(&both), &[], &plain),
            [SystemLookups {
                luid: LUID,
                servers: vec![ip("198.51.100.53"), ip("2001:db8::53")],
            }]
        );
        // Windows asks a server an adapter lists for any name.
        assert_eq!(
            system_lookups(&one, &table(&both), &[ip("198.51.100.53")], &plain)[0].servers,
            [ip("2001:db8::53")]
        );
        let first = &both[..1];
        let none = |pinned: &[OtherVpn], rules: &[StoredRule], state: &DomainState| {
            system_lookups(pinned, &table(rules), &[], state).is_empty()
        };
        // Any rule that is not understood could send them more.
        let mut unclear = table(&both);
        assert!(!unclear.add("table", "rule", &StoredRule::default()));
        assert!(system_lookups(&one, &unclear, &[], &plain).is_empty());
        // Tailscale's rule claims its reverse zones too.
        let zones = [
            "corp.example.com",
            "64.100.in-addr.arpa",
            "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
        ];
        let tailnet = [kept(&zones)];
        let claims = zones.map(|zone| rule(&[&format!(".{zone}")], "198.51.100.53"));
        assert!(!none(&tailnet, &claims, &state(&[], tailnet.to_vec())));
        // No rule sends it anything, or one sends more than was pinned.
        assert!(none(&one, &[], &plain));
        for wider in [".", ".example.com", ".example.org", ".co.uk", "corp"] {
            let more = [first[0].clone(), rule(&[wider], "198.51.100.53")];
            assert!(none(&one, &more, &plain), "{wider}");
        }
        // A registry name is not the VPN's, though its rule claims it.
        let registry = [kept(&["co.uk"])];
        let claimed = [rule(&[".co.uk"], "198.51.100.53")];
        assert!(none(&registry, &claimed, &state(&[], registry.to_vec())));
        // The map holds the domain, a name in it or one above it.
        for ours in ["corp.example.com", "db.corp.example.com", "example.com"] {
            assert!(none(&one, first, &state(&[ours], one.to_vec())), "{ours}");
        }
        assert!(!none(&one, first, &state(&["example.org"], one.to_vec())));
        // The session's own names, once the server assigned them.
        let assigned = state(&[], one.to_vec());
        assigned.set_profile_names(vec!["db.corp.example.com".into()]);
        assert!(none(&one, first, &assigned));
        // A third VPN claims a name in it.
        let third = OtherVpn {
            index: 8,
            interface: "wg1".into(),
            reachable: None,
            domains: vec!["lab.corp.example.com".into()],
            ..vpn("wg1", &[], &[])
        };
        let two = [one[0].clone(), third];
        assert!(none(&two, first, &state(&[], two.to_vec())));
        // Blocked, or without DNS servers of its own.
        let mut silent = one.clone();
        silent[0].reachable.as_mut().unwrap().resolvers.clear();
        assert!(none(&silent, first, &state(&[], silent.to_vec())));
        silent[0].reachable = None;
        assert!(none(&silent, first, &state(&[], silent.to_vec())));
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_attempt_looks_at_kept_vpns_every_second() {
        let mut pace = Pace::start();
        let mut looks = Vec::new();
        for poll in 0..=12 {
            if pace.due() {
                looks.push(poll);
            }
            tokio::time::advance(std::time::Duration::from_millis(250)).await;
        }
        assert_eq!(looks, [4, 8, 12]);
    }

    #[test]
    fn every_wait_for_a_link_looks_at_kept_vpns() {
        for source in [
            include_str!("windows/tunnel.rs"),
            include_str!("windows/openvpn.rs"),
            include_str!("windows/remote.rs"),
            include_str!("macos/tunnel.rs"),
            include_str!("macos/openvpn.rs"),
            include_str!("macos/remote.rs"),
        ] {
            let (_, waiting) = source.split_once("Pace::start();").unwrap();
            let (_, look) = waiting.split_once("if looks.due()").unwrap();
            let (look, _) = look.split_once('}').unwrap();
            assert!(look.contains("other_vpns::recheck("));
        }
    }

    #[test]
    fn a_selection_is_validated() {
        assert!(OtherVpns::new(vec!["wg\n0".into()]).is_none());
        assert!(OtherVpns::new(vec!["wg*".into()]).is_none());
        assert!(OtherVpns::new((0..5).map(|n| format!("wg{n}")).collect()).is_none());
    }

    #[test]
    fn what_a_vpn_answers_is_listed_without_registry_names_and_within_bounds() {
        let state = OtherVpns::new(vec!["wg0".into()]).unwrap();
        let claims = |interface: &str, index, domains: Vec<String>| OtherVpn {
            index,
            domains,
            ..vpn(interface, &["198.51.100.0/24"], &["198.51.100.53"])
        };
        let long = |n: usize| format!("{}.name{n}.example.com", "a".repeat(60));
        state.pin(vec![
            claims(
                "wg0",
                7,
                [
                    "co.uk",
                    "com",
                    "corp.example.com",
                    "100.51.198.in-addr.arpa",
                ]
                .map(String::from)
                .into(),
            ),
            claims("wg1", 8, (0..MAX_DOMAINS).map(long).collect()),
        ]);
        assert!(state.resolvers_for("www.example.co.uk").is_none());
        // The tunnel link takes it all the same, or the name would only be
        // asked where the guard refuses it.
        assert!(state.link_domains().any(|domain| domain == "co.uk"));
        let listed = state.summary();
        assert_eq!(listed[0].names, ["corp.example.com"]);
        assert_eq!(listed[0].name_count, 1);
        assert_eq!(listed[1].name_count as usize, MAX_DOMAINS);
        assert!((1..MAX_DOMAINS).contains(&listed[1].names.len()));
        let bytes: usize = listed
            .iter()
            .flat_map(|vpn| &vpn.names)
            .map(|name| name.len() + 3)
            .sum();
        assert!(bytes <= MAX_LISTED);
    }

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
            assert_eq!(pin(&[name.into()], vec![wg()], &[]), Err(Refused::Changed));
        }
        // Found but not named: recorded, and nothing may leave through it.
        assert_eq!(pin(&[], vec![wg()], &[]).unwrap()[0].reachable, None);
        let many: Vec<String> = (0..=MAX_PREFIXES as u32)
            .map(|n| format!("2001:db8:{:x}:{:x}::/64", n / 256, (n % 256) * 2))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            pin(&["wg0".into()], vec![found("wg0", 7, &many)], &[]),
            Err(Refused::TooWide)
        );
        assert!(pin(&[], vec![found("wg0", 7, &many)], &[]).is_ok());
        // A large part of the Internet is no network of its own.
        let part = || found("wg0", 7, &["64.0.0.0/2"]);
        assert_eq!(
            pin(&["wg0".into()], vec![part()], &[]),
            Err(Refused::TooWide)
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

    #[test]
    fn a_kept_vpn_is_lost_unless_its_own_adapter_is_there() {
        const GUID: &str = "{0D1C2B3A-0000-4000-8000-000000000001}";
        const OTHER: &str = "{0D1C2B3A-0000-4000-8000-000000000002}";
        let kept = OtherVpn {
            luid: 7,
            guid: GUID.into(),
            ..vpn("wg0", &["198.51.100.0/24"], &[])
        };
        let adapter = |luid, guid: &str, installed| Present {
            luid,
            guid: guid.into(),
            installed,
        };
        for (what, present, gone) in [
            ("present", vec![adapter(7, GUID, true)], false),
            (
                "present beside another",
                vec![adapter(8, OTHER, true), adapter(7, GUID, true)],
                false,
            ),
            ("gone", vec![], true),
            ("another with its LUID", vec![adapter(7, OTHER, true)], true),
            (
                "its GUID with another LUID",
                vec![adapter(8, GUID, true)],
                true,
            ),
            (
                "unidentified or dialled",
                vec![adapter(7, GUID, false)],
                true,
            ),
            (
                "its LUID and GUID on two others",
                vec![adapter(7, OTHER, true), adapter(8, GUID, true)],
                true,
            ),
        ] {
            let expected: &[u64] = if gone { &[7] } else { &[] };
            assert_eq!(
                lost(std::slice::from_ref(&kept), &present),
                expected,
                "{what}"
            );
        }
        // A blocked one has no permit to lose.
        let blocked = OtherVpn {
            reachable: None,
            ..kept
        };
        assert!(lost(&[blocked], &[]).is_empty());
    }

    #[test]
    fn a_kept_vpn_is_lost_unless_its_own_interface_has_its_name() {
        let kept = OtherVpn {
            generation: Some(40),
            ..vpn("utun6", &["198.51.100.0/24"], &[])
        };
        let tunnel = |interface: &str, index, generation| Tunnel {
            interface: interface.into(),
            index,
            generation,
        };
        let own = tunnel("utun6", 7, Some(40));
        for (what, present, gone) in [
            ("present", vec![own.clone()], false),
            (
                "present beside a new one",
                vec![tunnel("utun7", 8, Some(41)), own.clone()],
                false,
            ),
            ("gone", vec![], true),
            (
                "gone beside a new one",
                vec![tunnel("utun7", 8, Some(41))],
                true,
            ),
            (
                "its name on another",
                vec![tunnel("utun6", 8, Some(41))],
                true,
            ),
            (
                "its name and index on another",
                vec![tunnel("utun6", 7, Some(42))],
                true,
            ),
            (
                "its index under another name",
                vec![tunnel("utun7", 7, Some(40))],
                true,
            ),
            (
                "its generation unread",
                vec![tunnel("utun6", 7, None)],
                true,
            ),
        ] {
            let lost = lost_tunnels(std::slice::from_ref(&kept), &present);
            assert_eq!(lost.contains("utun6"), gone, "{what}");
            assert_eq!(lost.len(), usize::from(gone), "{what}");
        }
        // Before macOS 14 name and index are all there is.
        let old = OtherVpn {
            generation: None,
            ..kept.clone()
        };
        assert!(lost_tunnels(std::slice::from_ref(&old), &[tunnel("utun6", 7, None)]).is_empty());
        assert!(!lost_tunnels(&[old], &[tunnel("utun6", 8, None)]).is_empty());
        // A blocked one has no pass to lose.
        let blocked = OtherVpn {
            reachable: None,
            ..kept
        };
        assert!(lost_tunnels(&[blocked], &[]).is_empty());
    }
}
