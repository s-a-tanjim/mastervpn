//! Other VPN software on this computer, and what a session of our own looks
//! like on Linux. The controller enforces with these definitions and the
//! desktop draws with them, so both recognise the same things.
use crate::{connection::model::FailureCode, policy::RoutePlan};
pub use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod macos;
pub mod windows;

/// A Linux session's routing table and mark: this base plus 24 bits of the
/// session. The derivation is part of the journal's schema.
pub const SESSION_TABLE: u32 = 0x6d00_0000;
pub const SESSION_TABLE_MASK: u32 = 0xff00_0000;
/// The protocol number on a session's routes and rules.
pub const SESSION_PROTOCOL: u8 = 253;
/// The priority of a session's policy rule.
pub const SESSION_PRIORITY: u32 = 10_000;
/// How a session's links begin: WireGuard, OpenVPN, IKEv2, PPP and the one
/// that carries the lookups of a web sign-in.
pub const SESSION_LINKS: [&str; 5] = ["mvpn", "mvpt", "mvpi", "mvpp", "mvpw"];
/// The network a session's DNS forwarder listens in (127.77.0.0/16).
pub const FORWARDER_RANGE: [u8; 2] = [127, 77];

/// The table and priority of the rule a system strongSwan daemon adds for
/// its policy routes (`charon.routing_table`).
pub const STRONGSWAN_TABLE: u32 = 220;
/// Tailscale's routing table (wgengine/router, `tailscaleRouteTable`).
pub const TAILSCALE_TABLE: u32 = 52;
/// The bits of a packet mark Tailscale claims (tsconst, `LinuxFwmarkMask`).
pub const TAILSCALE_MARK_MASK: u32 = 0x00ff_0000;
/// tailscaled's own packets, which must not enter its tunnel.
pub const TAILSCALE_BYPASS_MARK: u32 = 0x0008_0000;
/// Mullvad's mark, also its routing table (talpid-core, `TUNNEL_FWMARK`):
/// among the values a session's table can take.
pub const MULLVAD_MARK: u32 = 0x6d6f_6c65;
/// Packets a subnet router forwards.
pub const TAILSCALE_SUBNET_MARK: u32 = 0x0004_0000;

const MAIN_TABLE: u32 = 254;
const DEFAULT_TABLE: u32 = 253;

/// How many other VPNs one connection may leave reachable.
pub const MAX_ALLOWED: usize = 4;
/// How many networks of one other VPN a session pins.
pub const MAX_PREFIXES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Lookup(u32),
    Unreachable,
}

/// A policy rule without any condition but a mark, as (value, mask).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub priority: u32,
    pub mark: Option<(u32, u32)>,
    pub action: RuleAction,
}

const fn bypass(priority: u32, action: RuleAction) -> PolicyRule {
    PolicyRule {
        priority,
        mark: Some((TAILSCALE_BYPASS_MARK, TAILSCALE_MARK_MASK)),
        action,
    }
}

/// Software whose policy rules a session knows how to live with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSet {
    /// strongSwan's daemon. Harmless only while its table is empty.
    Strongswan,
    Tailscale,
}

/// Every rule a session accepts besides the kernel's own, exactly as its
/// owner installs it. Tailscale: `baseIPRules` at `ipPolicyPrefBase` 5200,
/// the same from 1.60 to 1.106; its variants for UBNT devices and mwan3 are
/// not in the table, so they refuse a connection like any unknown rule.
pub const RECOGNISED_RULES: &[(RuleSet, &[PolicyRule])] = &[
    (
        RuleSet::Strongswan,
        &[PolicyRule {
            priority: STRONGSWAN_TABLE,
            mark: None,
            action: RuleAction::Lookup(STRONGSWAN_TABLE),
        }],
    ),
    (
        RuleSet::Tailscale,
        &[
            bypass(5210, RuleAction::Lookup(MAIN_TABLE)),
            bypass(5230, RuleAction::Lookup(DEFAULT_TABLE)),
            bypass(5250, RuleAction::Unreachable),
            PolicyRule {
                priority: 5270,
                mark: None,
                action: RuleAction::Lookup(TAILSCALE_TABLE),
            },
        ],
    ),
];

/// The software that installs exactly this rule.
pub fn recognise(rule: &PolicyRule) -> Option<RuleSet> {
    RECOGNISED_RULES
        .iter()
        .find(|(_, rules)| rules.contains(rule))
        .map(|(set, _)| *set)
}

/// Whether `rules` hold all of `set`.
pub fn holds_all(rules: &[PolicyRule], set: RuleSet) -> bool {
    RECOGNISED_RULES
        .iter()
        .filter(|(known, _)| *known == set)
        .all(|(_, wanted)| wanted.iter().all(|rule| rules.contains(rule)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum OtherVpnProgram {
    Tailscale,
    Twingate,
    /// A tunnel nothing names.
    Unknown,
}

/// The program that names its interfaces like this. Only a hint: anyone may
/// name an interface.
pub fn named_program(interface: &str) -> Option<OtherVpnProgram> {
    [
        ("tailscale", OtherVpnProgram::Tailscale),
        ("sdwan", OtherVpnProgram::Twingate),
        ("Twingate", OtherVpnProgram::Twingate),
    ]
    .into_iter()
    .find(|(prefix, _)| interface.starts_with(prefix))
    .map(|(_, program)| program)
}

/// Whether Docker names its interfaces like this.
pub fn docker_interface(name: &str) -> bool {
    matches!(name, "docker0" | "docker_gwbridge")
        || name
            .strip_prefix("br-")
            .is_some_and(|id| id.len() == 12 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Whether libvirt names its interfaces like this.
pub fn libvirt_interface(name: &str) -> bool {
    name.starts_with("virbr")
}

/// The longest interface name any platform reports, in bytes.
pub const MAX_INTERFACE: usize = 64;

/// An interface name that may be sent and stored: never one of ours.
pub fn valid_interface(name: &str) -> bool {
    if cfg!(windows) {
        windows::valid_alias(name)
    } else {
        valid_link(name)
    }
}

/// A Linux or macOS interface name that may also be written into a firewall
/// rule: no pattern.
fn valid_link(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !matches!(name, "." | ".." | "lo")
        && !SESSION_LINKS.iter().any(|link| name.starts_with(link))
}

/// The interfaces of a connect request: few, valid and named once.
pub fn valid_selection(names: &[String]) -> bool {
    names.len() <= MAX_ALLOWED
        && names
            .iter()
            .enumerate()
            .all(|(position, name)| valid_interface(name) && !names[..position].contains(name))
}

/// What another VPN does that refuses a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// It takes the Internet: a Tailscale exit node is on.
    ExitNode,
    /// Tailscale's DNS answers every name.
    TailscaleDns,
    /// Another program's DNS answers every name.
    OtherDns,
    /// Another program's VPN carries the Internet, where that rules out ours.
    OtherInternet,
}

/// The failure a connection beside it ends in.
impl From<Conflict> for FailureCode {
    fn from(conflict: Conflict) -> Self {
        match conflict {
            Conflict::ExitNode => Self::TailscaleExitNode,
            Conflict::TailscaleDns => Self::TailscaleDns,
            Conflict::OtherDns => Self::OtherDns,
            Conflict::OtherInternet => Self::OtherVpnInternet,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// A TUN device or a WireGuard interface.
    pub tunnel: bool,
}

/// The kinds of virtual Ethernet device that pass a local network on. The Linux
/// guard matches the same ones.
pub const LAN_KINDS: [&str; 11] = [
    "bond", "bridge", "dsa", "ipvlan", "ipvtap", "macsec", "macvlan", "macvtap", "team", "veth",
    "vlan",
];

/// Whether a Linux link attaches this computer to a local network, by what the
/// kernel says it is and never by its name: Ethernet framing, Wi-Fi's too, on
/// a real adapter (no `kind`) or on a kind that passes such a network on. The
/// domains such a link has are what that network advertised, no other VPN's
/// claim. TAP devices, tunnels and kinds not listed are not such links.
pub fn lan_link(ethernet: bool, kind: Option<&str>) -> bool {
    ethernet && kind.is_none_or(|kind| LAN_KINDS.contains(&kind))
}

/// What a Linux link that answers every name, neither ours nor a
/// [`lan_link`], refuses a connection with.
pub fn answers_all(interface: &str) -> Conflict {
    match named_program(interface) {
        Some(OtherVpnProgram::Tailscale) => Conflict::TailscaleDns,
        _ => Conflict::OtherDns,
    }
}

/// A unicast route through one interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkRoute {
    pub table: u32,
    pub index: u32,
    pub destination: IpNet,
}

/// Another VPN's tunnel and the networks it takes, aggregated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detected {
    pub index: u32,
    pub interface: String,
    pub program: OtherVpnProgram,
    pub destinations: Vec<IpNet>,
    /// It takes the Internet too: a Tailscale exit node is on, or its
    /// networks amount to one (see [`takes_internet`]).
    pub everything: bool,
    /// It cannot be kept reachable beside a session (see [`too_wide`]).
    pub too_wide: bool,
}

/// Whether the networks another VPN routes are more than networks of its
/// own. An exit node's default route is, and so is the Internet in parts,
/// which whoever administers that VPN may hand out as subnets.
pub fn takes_internet(networks: &[IpNet]) -> bool {
    RoutePlan::takes_internet_share(&IpNet::aggregate(&networks.to_vec()))
}

/// Whether aggregated `networks` are more than a session may leave to another
/// VPN: too many to pin, or a large part of the Internet.
pub fn too_wide(networks: &[IpNet]) -> bool {
    networks.len() > MAX_PREFIXES || takes_internet(networks)
}

/// Whether Tailscale's routing table takes the Internet, whichever links its
/// routes use.
pub fn tailscale_takes_internet(routes: impl Iterator<Item = LinkRoute>) -> bool {
    let networks: Vec<IpNet> = routes
        .filter(|route| route.table == TAILSCALE_TABLE)
        .map(|route| route.destination.trunc())
        .collect();
    takes_internet(&networks)
}

/// Second-level labels under which country registries sell names.
const REGISTRY_LABELS: [&str; 14] = [
    "ac", "co", "com", "edu", "go", "gob", "gov", "gouv", "mil", "ne", "net", "nom", "or", "org",
];

/// Whether `name` (normalized) is a registry's own, such as `co.uk`, which no
/// organisation holds. Without a suffix list only this common form is known.
pub fn registry_name(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(label, country)| country.len() == 2 && REGISTRY_LABELS.contains(&label))
}

/// The other VPNs whose tunnels have routes, by interface name. Tailscale is
/// judged by its routing table and complete rules (`tailscale`), any other by
/// its interface and its routes in the main table. An unknown tunnel that
/// carries this computer's Internet traffic is its uplink, not an exit
/// beside ours, and is left out.
pub fn detect(links: &[Link], routes: &[LinkRoute], tailscale: bool) -> Vec<Detected> {
    detect_named(valid_link, |_| true, links, routes, tailscale)
}

/// `may_be_uplink` says whether a link that carries the Internet may be this
/// computer's uplink. One that may not is listed like any other.
fn detect_named(
    valid: impl Fn(&str) -> bool,
    may_be_uplink: impl Fn(&Link) -> bool,
    links: &[Link],
    routes: &[LinkRoute],
    tailscale: bool,
) -> Vec<Detected> {
    let mut found: Vec<Detected> = links
        .iter()
        .filter(|link| link.tunnel && valid(&link.name))
        .filter_map(|link| {
            let through = |table: u32| {
                routes
                    .iter()
                    .filter(|route| route.table == table && route.index == link.index)
                    .map(|route| route.destination.trunc())
                    .filter(|prefix| !link_scope(prefix))
                    .collect::<Vec<IpNet>>()
            };
            let own_table = if tailscale {
                through(TAILSCALE_TABLE)
            } else {
                Vec::new()
            };
            if !own_table.is_empty() {
                let everything = takes_internet(&own_table);
                let destinations: Vec<IpNet> = own_table
                    .into_iter()
                    .filter(|prefix| prefix.prefix_len() > 0)
                    .collect();
                let destinations = IpNet::aggregate(&destinations);
                return Some(Detected {
                    index: link.index,
                    interface: link.name.clone(),
                    program: OtherVpnProgram::Tailscale,
                    everything,
                    // An exit node already refuses the connection.
                    too_wide: !everything && too_wide(&destinations),
                    destinations,
                });
            }
            let destinations = IpNet::aggregate(&through(MAIN_TABLE));
            if destinations.is_empty()
                || (RoutePlan::carries_internet(&destinations) && may_be_uplink(link))
            {
                return None;
            }
            Some(Detected {
                index: link.index,
                interface: link.name.clone(),
                program: match named_program(&link.name) {
                    Some(OtherVpnProgram::Twingate) => OtherVpnProgram::Twingate,
                    _ => OtherVpnProgram::Unknown,
                },
                everything: false,
                too_wide: too_wide(&destinations),
                destinations,
            })
        })
        .collect();
    found.sort_by(|left, right| left.interface.cmp(&right.interface));
    found
}

/// Never leaves its link, whichever interface lists it.
fn link_scope(prefix: &IpNet) -> bool {
    match prefix {
        IpNet::V4(v4) => v4.addr().is_link_local() || v4.addr().is_multicast(),
        IpNet::V6(v6) => v6.addr().is_unicast_link_local() || v6.addr().is_multicast(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, name: &str) -> Link {
        Link {
            index,
            name: name.into(),
            tunnel: true,
        }
    }

    fn route(table: u32, index: u32, destination: &str) -> LinkRoute {
        LinkRoute {
            table,
            index,
            destination: destination.parse().unwrap(),
        }
    }

    #[test]
    fn only_the_exact_rules_are_recognised() {
        for (set, rules) in RECOGNISED_RULES {
            for rule in *rules {
                assert_eq!(recognise(rule), Some(*set));
                let altered = [
                    PolicyRule {
                        priority: rule.priority + 1,
                        ..*rule
                    },
                    PolicyRule {
                        mark: Some((TAILSCALE_BYPASS_MARK, u32::MAX)),
                        ..*rule
                    },
                    PolicyRule {
                        mark: Some((TAILSCALE_SUBNET_MARK, TAILSCALE_MARK_MASK)),
                        ..*rule
                    },
                    PolicyRule {
                        action: RuleAction::Lookup(100),
                        ..*rule
                    },
                ];
                assert!(altered.iter().all(|rule| recognise(rule).is_none()));
            }
        }
        let tailscale = RECOGNISED_RULES[1].1;
        assert!(holds_all(tailscale, RuleSet::Tailscale));
        assert!(!holds_all(&tailscale[1..], RuleSet::Tailscale));
    }

    #[test]
    fn interface_names_are_bounded_and_never_ours() {
        for good in ["tailscale0", "sdwan0", "wg-lab", "tun0.1", "utun_9"] {
            assert!(valid_link(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "lo",
            "wg*",
            "wg 0",
            "a/b",
            "wg\"",
            "a-name-too-long0",
            "mvpn0123456789a",
            "mvpt0",
        ] {
            assert!(!valid_link(bad), "{bad}");
        }
        let names = |values: &[&str]| values.iter().map(|v| (*v).into()).collect::<Vec<String>>();
        assert!(valid_selection(&[]));
        assert!(valid_selection(&names(&["tailscale0", "wg0"])));
        assert!(!valid_selection(&names(&["wg0", "wg0"])));
        assert!(!valid_selection(&names(&["a", "b", "c", "d", "e"])));
    }

    #[test]
    fn tailscale_is_judged_by_its_table_and_rules() {
        let links = [link(5, "tailscale0")];
        let routes = [
            route(52, 5, "100.64.0.0/10"),
            route(52, 5, "198.51.100.0/24"),
            route(52, 5, "fd7a:115c:a1e0::/48"),
            route(254, 5, "fe80::/64"),
        ];
        let found = detect(&links, &routes, true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].program, OtherVpnProgram::Tailscale);
        assert_eq!(found[0].destinations.len(), 3);
        assert!(!found[0].everything);
        assert!(detect(&links, &routes, false).is_empty());

        let exit = [routes[0], route(52, 5, "0.0.0.0/0"), route(52, 5, "::/0")];
        assert!(detect(&links, &exit, true)[0].everything);
    }

    #[test]
    fn a_vpn_that_is_too_wide_to_pin_says_so() {
        let wide = |table: u32, destinations: &[String]| {
            let routes: Vec<_> = destinations.iter().map(|d| route(table, 5, d)).collect();
            let found = detect(&[link(5, "wg0")], &routes, table == TAILSCALE_TABLE);
            (found[0].too_wide, found[0].everything)
        };
        let own = "198.51.100.0/24".to_owned();
        let quarter = "64.0.0.0/2".to_owned();
        let many: Vec<String> = (0..=MAX_PREFIXES)
            .map(|n| format!("2001:db8:{:x}:{:x}::/64", n / 256, (n % 256) * 2))
            .collect();
        assert_eq!(wide(MAIN_TABLE, &[own]), (false, false));
        assert_eq!(
            wide(MAIN_TABLE, std::slice::from_ref(&quarter)),
            (true, false)
        );
        assert_eq!(wide(MAIN_TABLE, &many), (true, false));
        assert_eq!(wide(TAILSCALE_TABLE, &many), (true, false));
        // An exit node refuses the connection by itself.
        assert_eq!(wide(TAILSCALE_TABLE, &[quarter]), (false, true));
    }

    #[test]
    fn a_local_network_is_told_by_what_carries_it() {
        for kind in [None, Some("bridge"), Some("vlan"), Some("veth")] {
            assert!(lan_link(true, kind), "{kind:?}");
            assert!(!lan_link(false, kind), "{kind:?}");
        }
        for kind in ["tun", "wireguard", "vxlan", "gretap", "dummy", "new"] {
            assert!(!lan_link(true, Some(kind)), "{kind}");
        }
        assert_eq!(answers_all("tailscale0"), Conflict::TailscaleDns);
        assert_eq!(answers_all("wg0"), Conflict::OtherDns);
    }

    #[test]
    fn other_tunnels_are_judged_by_their_main_table_routes() {
        let links = [
            link(7, "wg-lab"),
            link(8, "sdwan0"),
            link(9, "mvpn0123456789a"),
            Link {
                tunnel: false,
                ..link(2, "eth0")
            },
            link(10, "idle0"),
        ];
        let routes = [
            route(254, 7, "198.51.100.0/25"),
            route(254, 7, "198.51.100.128/25"),
            route(254, 8, "203.0.113.0/24"),
            route(254, 9, "192.0.2.0/24"),
            route(254, 2, "0.0.0.0/0"),
            route(100, 10, "192.0.2.0/24"),
        ];
        let found = detect(&links, &routes, false);
        assert_eq!(
            found
                .iter()
                .map(|vpn| (vpn.interface.as_str(), vpn.program))
                .collect::<Vec<_>>(),
            [
                ("sdwan0", OtherVpnProgram::Twingate),
                ("wg-lab", OtherVpnProgram::Unknown)
            ]
        );
        assert_eq!(
            found[1].destinations,
            ["198.51.100.0/24".parse::<IpNet>().unwrap()]
        );
        // A tunnel this computer reaches the Internet through is its uplink.
        for halves in [&["0.0.0.0/0"][..], &["0.0.0.0/1", "128.0.0.0/1"]] {
            let routes: Vec<_> = halves.iter().map(|net| route(254, 7, net)).collect();
            assert!(detect(&links, &routes, false).is_empty());
        }
    }

    #[test]
    fn the_internet_in_parts_is_an_exit_node() {
        let nets = |values: &[&str]| -> Vec<IpNet> {
            values.iter().map(|value| value.parse().unwrap()).collect()
        };
        let tailscale = |destinations: &[&str]| {
            let routes: Vec<_> = ["100.64.0.0/10"]
                .iter()
                .chain(destinations)
                .map(|destination| route(TAILSCALE_TABLE, 5, destination))
                .collect();
            let found = detect(&[link(5, "tailscale0")], &routes, true);
            assert_eq!(
                found[0].everything,
                tailscale_takes_internet(routes.into_iter())
            );
            found[0].everything
        };
        for parts in [
            &["0.0.0.0/0"][..],
            &["0.0.0.0/1", "128.0.0.0/1"],
            &["0.0.0.0/1", "128.0.0.0/2"],
            &["64.0.0.0/2"],
            &["::/0"],
            &["2000::/3"],
            &["2000::/4", "3000::/5"],
        ] {
            assert!(tailscale(parts), "{parts:?}");
            assert!(takes_internet(&nets(parts)), "{parts:?}");
        }
        // Every private range at once, and large public blocks beside them.
        for own in [
            &[][..],
            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
            &[
                "10.0.0.0/8",
                "fc00::/7",
                "198.0.0.0/8",
                "203.0.0.0/8",
                "2001::/16",
            ],
        ] {
            assert!(!tailscale(own), "{own:?}");
            assert!(!takes_internet(&nets(own)), "{own:?}");
        }
    }

    #[test]
    fn a_registrys_own_name_is_told_from_an_organisations() {
        for name in ["co.uk", "com.au", "gouv.fr"] {
            assert!(registry_name(name), "{name}");
        }
        for name in [
            "example.com",
            "example.uk",
            "example.co.uk",
            "ts.net",
            "co.example",
        ] {
            assert!(!registry_name(name), "{name}");
        }
    }
}
