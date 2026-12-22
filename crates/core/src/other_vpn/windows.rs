//! Other VPN software on Windows, told from what the system lists: adapters,
//! their driver, routes and the name resolution policy table (NRPT). Pure, so
//! both the controller and the desktop use it and it is tested anywhere.
//!
//! What counts as another VPN's tunnel is an adapter whose driver
//! an administrator installed. A connection dialled through Windows' own VPN
//! client (RAS) needs no such rights, so it is found but never reachable.
use super::{
    Conflict, Detected, Link, LinkRoute, MAIN_TABLE, MAX_INTERFACE, OtherVpnProgram,
    TAILSCALE_TABLE, detect_named,
};
use ipnet::IpNet;
use std::net::IpAddr;

/// The interface GUID Tailscale asks Wintun for (tsconst, `WintunInterfaceGUID`).
const TAILSCALE_ADAPTER: &str = "{37217669-42da-4657-a55b-0d995d328250}";
/// Where Tailscale's own resolver answers.
const TAILSCALE_RESOLVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 100));

/// `IF_TYPE_PPP`: a connection of Windows' own VPN client, or PPPoE.
const PPP: u32 = 23;
/// `IF_TYPE_PROP_VIRTUAL`: what Wintun and WireGuardNT adapters report.
const VIRTUAL: u32 = 53;
/// Tunnel drivers whose adapters report themselves as Ethernet: TAP-Windows
/// and OpenVPN's data channel offload.
const TUNNEL_DRIVERS: [&str; 3] = ["tap0901", r"root\tap0901", "ovpn-dco"];

/// The registry class of network devices. An adapter's instance under it
/// names its GUID (`NetCfgInstanceId`) and its driver (`ComponentId`).
pub const DEVICE_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
/// The NRPT of this computer, and that of a group policy, whose presence
/// makes Windows ignore the first.
pub const NAME_RULES: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
pub const POLICY_NAME_RULES: &str =
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// An adapter that is up and not MasterVPN's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    /// Its connection name, which only administrators change.
    pub name: String,
    /// Its GUID in braces.
    pub guid: String,
    /// Its `IfType`.
    pub kind: u32,
    /// The driver of its device, when [`DEVICE_CLASS`] lists one.
    pub driver: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// Its connection-specific DNS suffix.
    pub suffix: String,
}

impl Adapter {
    fn tunnel(&self) -> bool {
        self.dialled()
            || self.kind == VIRTUAL
            || self.driver.as_deref().is_some_and(|driver| {
                TUNNEL_DRIVERS
                    .iter()
                    .any(|known| driver.eq_ignore_ascii_case(known))
            })
    }

    /// Whether anyone but an administrator may have made it: it belongs to
    /// Windows' VPN client, or no installed device stands behind it.
    fn dialled(&self) -> bool {
        self.kind == PPP || (self.kind == VIRTUAL && self.driver.is_none())
    }

    fn is_tailscale(&self) -> bool {
        !self.dialled() && self.guid.eq_ignore_ascii_case(TAILSCALE_ADAPTER)
    }

    /// The name it goes by here: Windows', unless that cannot be sent.
    fn label(&self) -> String {
        if valid_alias(&self.name) {
            self.name.clone()
        } else {
            format!("Interface {}", self.index)
        }
    }
}

/// A connection name that may be sent and stored: never one of ours.
pub(super) fn valid_alias(name: &str) -> bool {
    (1..=MAX_INTERFACE).contains(&name.len())
        && name.trim() == name
        && !name
            .chars()
            .any(|letter| letter.is_control() || r#"\/:*?"<>|"#.contains(letter))
        && !name.to_ascii_lowercase().starts_with("mastervpn")
}

/// A rule of the NRPT that names DNS servers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameRule {
    /// `.` is every name; a leading dot takes in the names below.
    pub names: Vec<String>,
    pub servers: Vec<IpAddr>,
}

impl NameRule {
    /// From the registry's texts: `Name` with its entries separated by NUL,
    /// and `GenericDNSServers`. `None` when it names no server.
    pub fn parse(names: &str, servers: &str) -> Option<Self> {
        let servers: Vec<IpAddr> = servers
            .split(['\0', ';', ',', ' '])
            .filter_map(|server| server.parse().ok())
            .collect();
        (!servers.is_empty()).then(|| Self {
            names: names
                .split('\0')
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
            servers,
        })
    }

    pub fn answers_all(&self) -> bool {
        self.names.iter().any(|name| name == ".")
    }

    /// Whether one of its servers is inside `vpn`'s networks.
    pub fn belongs_to(&self, vpn: &Detected) -> bool {
        self.servers.iter().any(|server| {
            (vpn.program == OtherVpnProgram::Tailscale && *server == TAILSCALE_RESOLVER)
                || vpn
                    .destinations
                    .iter()
                    .any(|network| network.contains(server))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub vpn: Detected,
    /// Not made by an administrator: nothing may leave through it.
    pub dialled: bool,
    pub servers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// The other VPNs among `adapters`, by their `routes` (an adapter's index and
/// a destination), with the DNS servers and names of each.
pub fn find(adapters: &[Adapter], routes: &[(u32, IpNet)], rules: &[NameRule]) -> Vec<Found> {
    let links: Vec<Link> = adapters
        .iter()
        .map(|adapter| Link {
            index: adapter.index,
            name: adapter.label(),
            tunnel: adapter.tunnel(),
        })
        .collect();
    let routes: Vec<LinkRoute> = routes
        .iter()
        .filter_map(|(index, destination)| {
            let adapter = adapters.iter().find(|adapter| adapter.index == *index)?;
            (!own_address(adapter, destination, routes)).then_some(LinkRoute {
                table: if adapter.is_tailscale() {
                    TAILSCALE_TABLE
                } else {
                    MAIN_TABLE
                },
                index: *index,
                destination: *destination,
            })
        })
        .collect();
    detect_named(valid_alias, &links, &routes, true)
        .into_iter()
        .filter_map(|vpn| {
            let adapter = adapters.iter().find(|adapter| adapter.index == vpn.index)?;
            let rules: Vec<&NameRule> = rules.iter().filter(|rule| rule.belongs_to(&vpn)).collect();
            let mut servers = adapter.dns.clone();
            let mut domains = vec![adapter.suffix.clone()];
            for rule in rules {
                servers.extend(&rule.servers);
                domains.extend(rule.names.iter().cloned());
            }
            let mut domains: Vec<String> = domains
                .iter()
                .map(|name| name.trim_matches('.').to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect();
            domains.sort_unstable();
            domains.dedup();
            servers.sort_unstable();
            servers.dedup();
            Some(Found {
                dialled: adapter.dialled(),
                vpn,
                servers,
                domains,
            })
        })
        .collect()
}

/// Routes Windows adds for an adapter's own address and for broadcasts, which
/// say nothing about the networks behind it.
fn own_address(adapter: &Adapter, destination: &IpNet, routes: &[(u32, IpNet)]) -> bool {
    if destination.prefix_len() != destination.max_prefix_len() {
        return false;
    }
    let address = destination.addr();
    adapter.addresses.contains(&address)
        || address == IpAddr::from([255; 4])
        || routes.iter().any(|(index, network)| {
            *index == adapter.index
                && matches!(network, IpNet::V4(v4) if v4.prefix_len() < 31 && v4.broadcast() == address)
        })
}

/// The program behind Tailscale's service, from the service's registry key:
/// its `ImagePath` and `ObjectName`. `None` unless it runs as LocalSystem and
/// is `tailscaled.exe` below `program_files`, where only administrators write:
/// a program elsewhere that has the name proves nothing.
pub fn tailscaled(image_path: &str, account: &str, program_files: &str) -> Option<String> {
    let path = match image_path.trim().strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?.0,
        None => image_path.trim(),
    };
    let (path_lower, folder) = (
        path.to_ascii_lowercase(),
        program_files.trim_end_matches('\\').to_ascii_lowercase(),
    );
    let below = path_lower.strip_prefix(&folder)?;
    (account.eq_ignore_ascii_case("LocalSystem")
        && folder.get(1..3) == Some(r":\")
        && below.starts_with('\\')
        && below.ends_with(r"\tailscaled.exe")
        && !below.contains(['/', ':'])
        && !below.split('\\').any(|part| part == ".."))
    .then(|| path.to_owned())
}

/// What refuses a connection. The exit node goes first: it may be what
/// answers every name. Only an administrator writes such a rule: the domains a
/// local network advertises are its adapter's and never one.
pub fn conflict(found: &[Found], rules: &[NameRule]) -> Option<Conflict> {
    if found.iter().any(|found| found.vpn.everything) {
        return Some(Conflict::ExitNode);
    }
    let all = rules.iter().find(|rule| rule.answers_all())?;
    let tailscale = found
        .iter()
        .any(|found| found.vpn.program == OtherVpnProgram::Tailscale && all.belongs_to(&found.vpn));
    Some(if tailscale {
        Conflict::TailscaleDns
    } else {
        Conflict::OtherDns
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn adapter(index: u32, name: &str, kind: u32, driver: Option<&str>) -> Adapter {
        Adapter {
            index,
            name: name.into(),
            guid: format!("{{00000000-0000-0000-0000-0000000000{index:02}}}"),
            kind,
            driver: driver.map(Into::into),
            ..Default::default()
        }
    }

    fn tailscale() -> Adapter {
        Adapter {
            guid: TAILSCALE_ADAPTER.to_ascii_uppercase(),
            addresses: vec![ip("100.64.0.9")],
            suffix: "Tail.example.TS.net".into(),
            ..adapter(5, "Tailscale", VIRTUAL, Some("wintun"))
        }
    }

    #[test]
    fn a_tunnel_is_told_by_its_driver_and_a_dialled_one_is_marked() {
        let adapters = [
            adapter(1, "Ethernet", 6, Some(r"pci\ven_0000")),
            adapter(2, "Office", VIRTUAL, Some("wireguard")),
            adapter(3, "Lab TAP", 6, Some("TAP0901")),
            adapter(4, "Dialled", PPP, None),
            adapter(6, "Store app", VIRTUAL, None),
            adapter(7, "vEthernet", 6, Some("vms_mp")),
        ];
        let routes: Vec<_> = adapters
            .iter()
            .map(|a| (a.index, net(&format!("198.51.{}.0/24", a.index))))
            .collect();
        let found = find(&adapters, &routes, &[]);
        assert_eq!(
            found
                .iter()
                .map(|found| (found.vpn.interface.as_str(), found.dialled))
                .collect::<Vec<_>>(),
            [
                ("Dialled", true),
                ("Lab TAP", false),
                ("Office", false),
                ("Store app", true)
            ]
        );
    }

    #[test]
    fn tailscale_is_told_by_its_guid_and_never_by_a_name() {
        let named = adapter(8, "Tailscale 2", VIRTUAL, Some("wintun"));
        let routes = [
            (5, net("100.64.0.9/32")),
            (5, net("100.100.100.100/32")),
            (5, net("198.51.100.0/24")),
            (5, net("fe80::/64")),
            (8, net("203.0.113.0/24")),
        ];
        let found = find(&[tailscale(), named], &routes, &[]);
        assert_eq!(found[0].vpn.program, OtherVpnProgram::Tailscale);
        assert_eq!(
            found[0].vpn.destinations,
            [net("100.100.100.100/32"), net("198.51.100.0/24")]
        );
        assert_eq!(found[1].vpn.program, OtherVpnProgram::Unknown);

        // The same GUID without an installed device proves nothing.
        let forged = Adapter {
            driver: None,
            ..tailscale()
        };
        let found = find(&[forged], &routes, &[]);
        assert_eq!(found[0].vpn.program, OtherVpnProgram::Unknown);
        assert!(found[0].dialled);
    }

    #[test]
    fn own_addresses_and_broadcasts_are_no_networks() {
        let mut wg = adapter(2, "Office", VIRTUAL, Some("wireguard"));
        wg.addresses = vec![ip("192.0.2.9")];
        let idle = [
            (2, net("192.0.2.9/32")),
            (2, net("255.255.255.255/32")),
            (2, net("224.0.0.0/4")),
        ];
        assert!(find(&[wg.clone()], &idle, &[]).is_empty());
        let mut routes = idle.to_vec();
        routes.extend([(2, net("192.0.2.0/25")), (2, net("192.0.2.127/32"))]);
        // A peer's own address stays.
        routes.push((2, net("203.0.113.7/32")));
        assert_eq!(
            find(&[wg], &routes, &[])[0].vpn.destinations,
            [net("192.0.2.0/25"), net("203.0.113.7/32")]
        );
    }

    #[test]
    fn name_rules_go_to_the_vpn_that_holds_their_servers() {
        let mut wg = adapter(2, "Office", VIRTUAL, Some("wireguard"));
        wg.dns = vec![ip("198.51.100.53")];
        let routes = [(2, net("198.51.100.0/24")), (5, net("100.64.0.0/10"))];
        let rules = [
            NameRule::parse(".corp.example.com\0.example.net\0", "198.51.100.54").unwrap(),
            NameRule::parse(".Tail.example.ts.net", "100.100.100.100;").unwrap(),
            NameRule::parse(".lan.example.org", "192.0.2.53").unwrap(),
        ];
        assert!(NameRule::parse(".direct.example.com", "").is_none());
        let found = find(&[tailscale(), wg], &routes, &rules);
        assert_eq!(found[0].vpn.interface, "Office");
        assert_eq!(found[0].domains, ["corp.example.com", "example.net"]);
        assert_eq!(found[0].servers, [ip("198.51.100.53"), ip("198.51.100.54")]);
        assert_eq!(found[1].domains, ["tail.example.ts.net"]);
        assert_eq!(found[1].servers, [TAILSCALE_RESOLVER]);
        assert_eq!(conflict(&found, &rules), None);
    }

    #[test]
    fn an_exit_node_then_a_rule_for_every_name_refuses() {
        let nets = |more: &[&str]| -> Vec<(u32, IpNet)> {
            ["100.64.0.0/10"]
                .iter()
                .chain(more)
                .map(|text| (5, net(text)))
                .collect()
        };
        let all = |servers: &str| [NameRule::parse(".", servers).unwrap()];
        let judge = |routes: &[(u32, IpNet)], rules: &[NameRule]| {
            conflict(&find(&[tailscale()], routes, rules), rules)
        };
        assert_eq!(judge(&nets(&[]), &[]), None);
        assert_eq!(
            judge(&nets(&["0.0.0.0/0"]), &all("100.100.100.100")),
            Some(Conflict::ExitNode)
        );
        assert_eq!(
            judge(&nets(&[]), &all("100.100.100.100")),
            Some(Conflict::TailscaleDns)
        );
        assert_eq!(
            judge(&nets(&[]), &all("192.0.2.53")),
            Some(Conflict::OtherDns)
        );
        assert_eq!(conflict(&[], &all("192.0.2.53")), Some(Conflict::OtherDns));
    }

    #[test]
    fn tailscales_service_is_trusted_by_its_whole_path_and_account() {
        let folder = r"C:\Program Files";
        let real = r"C:\Program Files\Tailscale\tailscaled.exe";
        let judge = |path: &str, account| tailscaled(path, account, folder);
        assert_eq!(judge(real, "LocalSystem").as_deref(), Some(real));
        let quoted = format!("\"{real}\" --port 41641");
        assert_eq!(judge(&quoted, "localsystem").as_deref(), Some(real));
        assert_eq!(judge(real, r".\someone"), None);
        for path in [
            r"C:\Users\someone\tailscaled.exe",
            r"C:\Program Files (x86)\Tailscale\tailscaled.exe",
            r"C:\Program FilesX\tailscaled.exe",
            r"C:\Program Files\..\Users\someone\tailscaled.exe",
            r"C:\Program Files\Tailscale\other.exe",
            r"C:\Program Files\Tailscale\nottailscaled.exe",
            r"C:\Program Files\Tailscale\x:\tailscaled.exe",
            r"tailscaled.exe",
            "",
        ] {
            assert_eq!(judge(path, "LocalSystem"), None, "{path}");
        }
        assert_eq!(tailscaled(real, "LocalSystem", ""), None);
    }

    #[test]
    fn connection_names_are_bounded_and_never_ours() {
        for good in ["Tailscale", "Office VPN (lab)", "Büro", "wg0"] {
            assert!(valid_alias(good), "{good}");
        }
        let long = "a".repeat(MAX_INTERFACE + 1);
        for bad in [
            "",
            " x",
            "x ",
            "a\nb",
            "a\"b",
            "MasterVPN",
            "mastervpn 2",
            &long,
        ] {
            assert!(!valid_alias(bad), "{bad:?}");
        }
        // Such an adapter is still found, under a name of ours.
        let odd = adapter(9, "MasterVPN copy", VIRTUAL, Some("wintun"));
        let found = find(&[odd], &[(9, net("198.51.100.0/24"))], &[]);
        assert_eq!(found[0].vpn.interface, "Interface 9");
    }
}
