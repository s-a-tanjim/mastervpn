//! Other VPN software on Windows, told from what the system lists: adapters,
//! the devices behind them, routes and the name resolution policy table
//! (NRPT). Pure, so both the controller and the desktop use it and it is
//! tested anywhere.
//!
//! Only a tunnel whose device an administrator installed can be kept
//! reachable. A connection dialled through Windows' own VPN client (RAS) needs
//! no such rights, and a tunnel without a known device may be anyone's: both
//! are found, but never reachable and never this computer's uplink. RAS also
//! dials lines to the Internet (PPPoE, a modem, ISDN); those may be the uplink.
use super::{
    Conflict, Detected, Link, LinkRoute, MAIN_TABLE, MAX_INTERFACE, OtherVpnProgram,
    TAILSCALE_TABLE, detect_named,
};
use crate::policy::RoutePlan;
use ipnet::IpNet;
use std::net::IpAddr;

/// The interface GUID Tailscale asks Wintun for (tsconst, `WintunInterfaceGUID`).
const TAILSCALE_ADAPTER: &str = "{37217669-42da-4657-a55b-0d995d328250}";
/// Where Tailscale's own resolver answers.
const TAILSCALE_RESOLVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 100));

/// `IF_TYPE_PPP`: a connection of Windows' own VPN client, or a [`LINES`] one.
pub const PPP: u32 = 23;
/// `IF_TYPE_PROP_VIRTUAL`: what Wintun and WireGuardNT adapters report.
const VIRTUAL: u32 = 53;
/// `IF_TYPE_ETHERNET_CSMACD`.
const ETHERNET: u32 = 6;
/// The devices of RAS itself, its WAN miniports.
const RAS_DEVICES: &str = r"SWD\MSRRAS\";
/// The device types (`RASDT_*`) of a line to the Internet. Everything else,
/// `vpn` first of all, is a tunnel.
const LINES: [&str; 3] = ["PPPoE", "modem", "isdn"];
/// Tunnel drivers whose adapters report themselves as Ethernet: TAP-Windows
/// and OpenVPN's data channel offload.
const TUNNEL_DRIVERS: [&str; 3] = ["tap0901", r"root\tap0901", "ovpn-dco"];

/// The NRPT of this computer, and that of a group policy, whose presence
/// makes Windows ignore the first.
pub const NAME_RULES: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
pub const POLICY_NAME_RULES: &str =
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// A present network device, with what Windows keeps in its driver's key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    /// Its device instance ID.
    pub instance: String,
    /// The GUID of its adapter in braces (`NetCfgInstanceId`).
    pub adapter: Option<String>,
    /// The LUID of its adapter (`*IfType` and `NetLuidIndex`).
    pub luid: Option<u64>,
    /// Its driver (`ComponentId`, else `MatchingDeviceId`).
    pub driver: Option<String>,
}

/// A LUID value from its two parts, as `NET_LUID` lays them out.
pub fn luid(kind: u32, index: u32) -> Option<u64> {
    (kind <= 0xffff && index <= 0x00ff_ffff)
        .then(|| (u64::from(kind) << 48) | (u64::from(index) << 24))
}

/// A connection RAS lists as up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RasConnection {
    /// The GUID of its phonebook entry in braces, which its interface gets.
    pub entry: String,
    /// The type of the device it was dialled on (`szDeviceType`).
    pub device: String,
}

impl RasConnection {
    pub fn on(&self, guid: &str) -> bool {
        self.entry.eq_ignore_ascii_case(guid)
    }

    /// The kind of line to the Internet it is, one of [`LINES`].
    pub fn line(&self) -> Option<&'static str> {
        LINES
            .into_iter()
            .find(|line| self.device.eq_ignore_ascii_case(line))
    }
}

/// Who made an adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    /// An administrator: the one device that is this adapter's has a driver.
    Installed { driver: String },
    /// RAS, for any user: a VPN, or a connection whose kind is not known.
    Dialled,
    /// RAS, on a line to the Internet.
    Line,
    /// Not known, so possibly any user.
    #[default]
    Unidentified,
}

impl Origin {
    pub fn installed(&self) -> bool {
        matches!(self, Self::Installed { .. })
    }

    /// Whether an adapter of this `IfType` can be this computer's own network:
    /// its uplink, its DNS servers and its local network. A tunnel that may be
    /// any user's cannot.
    pub fn may_be_uplink(&self, kind: u32) -> bool {
        match self {
            Self::Installed { .. } | Self::Line => true,
            Self::Dialled => false,
            Self::Unidentified => kind != VIRTUAL,
        }
    }

    /// The origin of the adapter with this `IfType`, GUID and LUID. The GUID
    /// alone proves nothing: a user's phonebook names that of a RAS connection.
    /// So such an adapter is a line only if every one of the `connections`
    /// with its GUID is, and there is one.
    pub fn of(
        kind: u32,
        guid: &str,
        luid: u64,
        devices: &[Device],
        connections: &[RasConnection],
    ) -> Self {
        if kind == PPP {
            let mut own = connections
                .iter()
                .filter(|connection| connection.on(guid))
                .peekable();
            return if own.peek().is_some() && own.all(|connection| connection.line().is_some()) {
                Self::Line
            } else {
                Self::Dialled
            };
        }
        let mut own = devices.iter().filter(|device| {
            device.luid == Some(luid)
                && device
                    .adapter
                    .as_deref()
                    .is_some_and(|adapter| adapter.eq_ignore_ascii_case(guid))
        });
        let (Some(device), None) = (own.next(), own.next()) else {
            return Self::Unidentified;
        };
        if device
            .instance
            .to_ascii_uppercase()
            .starts_with(RAS_DEVICES)
        {
            return Self::Dialled;
        }
        match device.driver.as_deref() {
            None | Some("") => Self::Unidentified,
            Some(driver) => Self::Installed {
                driver: driver.to_owned(),
            },
        }
    }
}

/// Whether an adapter is MasterVPN's: the `session`'s, by its LUID, or one of
/// the LUIDs `own` that our adapters' GUIDs lead to. Those count only with a
/// device, as a dialled connection can name any GUID.
pub fn ours(luid: u64, origin: &Origin, session: Option<u64>, own: &[u64]) -> bool {
    Some(luid) == session || (origin.installed() && own.contains(&luid))
}

/// The best of the default `routes`, best first, that leaves by this
/// computer's own network: the LUID and next hop of the first one on an
/// interface among `uplinks`.
pub fn uplink(routes: &[(u64, IpAddr)], uplinks: &[u64]) -> Option<(u64, IpAddr)> {
    routes
        .iter()
        .find(|(luid, _)| uplinks.contains(luid))
        .copied()
}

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
    pub origin: Origin,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// Its connection-specific DNS suffix.
    pub suffix: String,
}

impl Adapter {
    fn tunnel(&self) -> bool {
        self.kind == VIRTUAL
            || match &self.origin {
                Origin::Dialled | Origin::Line => true,
                Origin::Installed { driver } => TUNNEL_DRIVERS
                    .iter()
                    .any(|known| driver.eq_ignore_ascii_case(known)),
                Origin::Unidentified => false,
            }
    }

    fn is_tailscale(&self) -> bool {
        self.origin.installed() && self.guid.eq_ignore_ascii_case(TAILSCALE_ADAPTER)
    }

    /// Whether it should have had a device: a tunnel, or an Ethernet adapter,
    /// which may be a TAP.
    pub fn lacks_device(&self) -> bool {
        self.origin == Origin::Unidentified && matches!(self.kind, VIRTUAL | ETHERNET)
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

/// Between the entries of a rule's `GenericDNSServers`.
const SERVER_SEPARATORS: [char; 4] = ['\0', ';', ',', ' '];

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
            .split(SERVER_SEPARATORS)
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

/// How Windows names the rule it writes for a dialled connection. Any user can
/// dial one and choose its names and servers.
const DIALLED_RULE: &str = "VPN_CONNECTION_";

/// The rules of other programs. Only [`add`](Self::add) fills it, so nothing
/// can take a VPN's names from a rule that is not in [`claims`](Self::claims).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameRules {
    claims: Vec<NameRule>,
    unclear: Vec<String>,
    unclear_answers_all: bool,
}

impl NameRules {
    /// Adds the rule `key` of `table`, and returns whether it is a claim.
    pub fn add(&mut self, table: &str, key: &str, stored: &StoredRule) -> bool {
        let dialled = key
            .get(..DIALLED_RULE.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(DIALLED_RULE));
        let rule = stored.rule();
        if !dialled
            && stored.understood()
            && let Some(rule) = rule
        {
            self.claims.push(rule);
            return true;
        }
        self.unclear.push(format!(r"{table}\{key}"));
        self.unclear_answers_all |= rule.is_some_and(|rule| rule.answers_all());
        false
    }

    /// The rules that are understood in full and not a dialled connection's:
    /// all that may say which names are another VPN's.
    pub fn claims(&self) -> &[NameRule] {
        &self.claims
    }

    /// The registry keys of all others. Such a rule can send any name to any
    /// server.
    pub fn unclear(&self) -> &[String] {
        &self.unclear
    }
}

/// A rule as the registry holds it. A value is `None` when it is missing or of
/// another type than Windows' own tools write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredRule {
    pub version: Option<u32>,
    /// Entries separated by NUL.
    pub names: Option<String>,
    pub servers: Option<String>,
    pub options: Option<u32>,
    pub restriction: Option<String>,
    /// The names of all its values.
    pub values: Vec<String>,
}

impl StoredRule {
    /// What can be read of it, understood or not.
    pub fn rule(&self) -> Option<NameRule> {
        NameRule::parse(self.names.as_ref()?, self.servers.as_ref()?)
    }

    /// Whether it says "ask these servers for these names" and nothing else.
    fn understood(&self) -> bool {
        /// `ConfigOptions` of a rule that only names DNS servers.
        const SERVERS_ONLY: u32 = 8;
        /// The last two are remarks.
        const KNOWN: [&str; 7] = [
            "Version",
            "Name",
            "GenericDNSServers",
            "ConfigOptions",
            RESTRICTION,
            "Comment",
            "DisplayName",
        ];
        const RESTRICTION: &str = "IPSECCARestriction";
        let is = |value: &String, name: &str| value.eq_ignore_ascii_case(name);
        let names = self.names.as_ref().is_some_and(|names| {
            names.split('\0').all(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            })
        });
        let servers = self.servers.as_ref().is_some_and(|servers| {
            let mut entries = servers
                .split(SERVER_SEPARATORS)
                .filter(|entry| !entry.is_empty())
                .peekable();
            entries.peek().is_some() && entries.all(|entry| entry.parse::<IpAddr>().is_ok())
        });
        let restricted = self.values.iter().any(|value| is(value, RESTRICTION))
            && self.restriction.as_deref() != Some("");
        matches!(self.version, Some(1 | 2))
            && self.options == Some(SERVERS_ONLY)
            && names
            && servers
            && !restricted
            && self
                .values
                .iter()
                .all(|value| KNOWN.iter().any(|name| is(value, name)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub vpn: Detected,
    pub origin: Origin,
    pub servers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

impl Found {
    /// Whether the user may keep it reachable: only what an administrator
    /// made. Nothing leaves through any other, and it has no names or servers.
    pub fn keepable(&self) -> bool {
        self.origin.installed()
    }

    /// Whether it may be any user's tunnel: MasterVPN's own packets never
    /// leave through it either.
    pub fn untrusted(&self) -> bool {
        matches!(self.origin, Origin::Dialled | Origin::Unidentified)
    }
}

/// The other VPNs among `adapters`, by their `routes` (an adapter's index and
/// a destination), with the DNS servers and names of each that an
/// administrator made. Those of any other are a user's choice. One that
/// carries the Internet is left out only if it may be this computer's uplink.
pub fn find(adapters: &[Adapter], routes: &[(u32, IpNet)], rules: &NameRules) -> Vec<Found> {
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
    let may_be_uplink = |link: &Link| {
        adapters
            .iter()
            .filter(|adapter| adapter.index == link.index)
            .all(|adapter| adapter.origin.may_be_uplink(adapter.kind))
    };
    detect_named(valid_alias, may_be_uplink, &links, &routes, true)
        .into_iter()
        .filter_map(|vpn| {
            let adapter = adapters.iter().find(|adapter| adapter.index == vpn.index)?;
            let mut servers = Vec::new();
            let mut domains = Vec::new();
            if adapter.origin.installed() {
                servers.extend(&adapter.dns);
                domains.push(adapter.suffix.clone());
                for rule in rules.claims().iter().filter(|rule| rule.belongs_to(&vpn)) {
                    servers.extend(&rule.servers);
                    domains.extend(rule.names.iter().cloned());
                }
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
                origin: adapter.origin.clone(),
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
                && matches!(network, IpNet::V4(v4) if v4.prefix_len() < 32 && v4.broadcast() == address)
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
/// answers every name. A tunnel that carries the Internet and cannot be the
/// uplink rules a session out: Windows sends direct traffic, and what its own
/// VPN client and WireGuard send to our server, into it. A rule for every name counts whoever wrote it, as
/// Windows follows it. The domains a local network advertises are its
/// adapter's and never a rule.
pub fn conflict(found: &[Found], rules: &NameRules) -> Option<Conflict> {
    if found.iter().any(|found| found.vpn.everything) {
        return Some(Conflict::ExitNode);
    }
    if found
        .iter()
        .any(|found| found.untrusted() && RoutePlan::carries_internet(&found.vpn.destinations))
    {
        return Some(Conflict::OtherInternet);
    }
    let Some(all) = rules.claims().iter().find(|rule| rule.answers_all()) else {
        return rules.unclear_answers_all.then_some(Conflict::OtherDns);
    };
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

    fn installed(driver: &str) -> Origin {
        Origin::Installed {
            driver: driver.into(),
        }
    }

    fn adapter(index: u32, name: &str, kind: u32, driver: Option<&str>) -> Adapter {
        Adapter {
            index,
            name: name.into(),
            guid: format!("{{00000000-0000-0000-0000-0000000000{index:02}}}"),
            kind,
            origin: match driver {
                Some(driver) => installed(driver),
                None if kind == PPP => Origin::Dialled,
                None => Origin::Unidentified,
            },
            ..Default::default()
        }
    }

    /// A rule as `Add-DnsClientNrptRule` writes it, names separated by NUL.
    fn stored(names: &str, servers: &str) -> StoredRule {
        StoredRule {
            version: Some(2),
            names: Some(names.into()),
            servers: Some(servers.into()),
            options: Some(8),
            restriction: Some(String::new()),
            values: [
                "Version",
                "Name",
                "GenericDNSServers",
                "ConfigOptions",
                "IPSECCARestriction",
                "Comment",
                "DisplayName",
            ]
            .map(str::to_owned)
            .into(),
        }
    }

    /// The same, as Windows writes it for a connection a user dialled.
    fn dialled(names: &str, servers: &str) -> StoredRule {
        StoredRule {
            restriction: None,
            values: [
                "Version",
                "Name",
                "GenericDNSServers",
                "ConfigOptions",
                "ProxyType",
                "VPNRequired",
            ]
            .map(str::to_owned)
            .into(),
            ..stored(names, servers)
        }
    }

    const RULE: &str = "{0D1C2B3A-0000-4000-8000-00000000000A}";
    const DIALLED: &str = "VPN_CONNECTION_{0D1C2B3A-0000-4000-8000-00000000000B}";

    /// The table with these rules, by name and server.
    fn table(rules: &[(&str, &str)]) -> NameRules {
        let mut table = NameRules::default();
        for (names, servers) in rules {
            assert!(table.add(NAME_RULES, RULE, &stored(names, servers)));
        }
        table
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
    fn only_an_installed_tunnel_is_keepable() {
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
        let found = find(&adapters, &routes, &NameRules::default());
        assert_eq!(
            found
                .iter()
                .map(|found| (found.vpn.interface.as_str(), found.keepable()))
                .collect::<Vec<_>>(),
            [
                ("Dialled", false),
                ("Lab TAP", true),
                ("Office", true),
                ("Store app", false)
            ]
        );
    }

    const OFFICE: &str = "{0D1C2B3A-0000-4000-8000-000000000001}";
    const OPENVPN: &str = "{0D1C2B3A-0000-4000-8000-000000000002}";
    const TAP: &str = "{0D1C2B3A-0000-4000-8000-000000000003}";
    const NIC: &str = "{0D1C2B3A-0000-4000-8000-000000000004}";
    const HYPER_V: &str = "{0D1C2B3A-0000-4000-8000-000000000005}";
    const MINIPORT: &str = "{0D1C2B3A-0000-4000-8000-000000000006}";

    /// Devices of one computer. WireGuard, Tailscale's Wintun and the network
    /// card have the instance IDs and drivers a Windows 11 lab listed; the
    /// other devices, and every LUID and other GUID, are made up.
    fn devices() -> Vec<Device> {
        [
            (
                r"SWD\WireGuard\{0D1C2B3A-0000-4000-8000-000000000001}",
                OFFICE,
                VIRTUAL,
                1,
                "WireGuard",
            ),
            (
                r"SWD\Wintun\{37217669-42DA-4657-A55B-0D995D328250}",
                TAILSCALE_ADAPTER,
                VIRTUAL,
                2,
                "Wintun",
            ),
            (
                r"SWD\Wintun\{0D1C2B3A-0000-4000-8000-000000000002}",
                OPENVPN,
                VIRTUAL,
                3,
                "Wintun",
            ),
            (r"ROOT\NET\0000", TAP, ETHERNET, 4, r"root\tap0901"),
            (
                r"PCI\VEN_8086&DEV_100E&SUBSYS_001E8086&REV_02\3&0&0&18",
                NIC,
                ETHERNET,
                5,
                r"PCI\VEN_8086&DEV_100E&SUBSYS_001E8086",
            ),
            (r"ROOT\VMS_MP\0000", HYPER_V, ETHERNET, 6, "vms_mp"),
            (
                r"SWD\MSRRAS\MS_NDISWANIP",
                MINIPORT,
                ETHERNET,
                7,
                "ms_ndiswanip",
            ),
        ]
        .map(|(instance, adapter, kind, index, driver)| Device {
            instance: instance.into(),
            adapter: Some(adapter.into()),
            luid: luid(kind, index),
            driver: Some(driver.into()),
        })
        .into()
    }

    fn origin(kind: u32, guid: &str, index: u32, devices: &[Device]) -> Origin {
        Origin::of(kind, guid, luid(kind, index).unwrap(), devices, &[])
    }

    #[test]
    fn an_adapters_origin_is_its_own_device() {
        let devices = devices();
        for (kind, guid, index, expected) in [
            (VIRTUAL, OFFICE, 1, installed("WireGuard")),
            (VIRTUAL, TAILSCALE_ADAPTER, 2, installed("Wintun")),
            (VIRTUAL, OPENVPN, 3, installed("Wintun")),
            (ETHERNET, TAP, 4, installed(r"root\tap0901")),
            (
                ETHERNET,
                NIC,
                5,
                installed(r"PCI\VEN_8086&DEV_100E&SUBSYS_001E8086"),
            ),
            (ETHERNET, HYPER_V, 6, installed("vms_mp")),
            (ETHERNET, MINIPORT, 7, Origin::Dialled),
            // A RAS connection has no device, whatever GUID its entry names.
            (
                PPP,
                "{0D1C2B3A-0000-4000-8000-000000000009}",
                1,
                Origin::Dialled,
            ),
            (PPP, OFFICE, 1, Origin::Dialled),
            // No device, or another adapter's GUID or LUID.
            (
                VIRTUAL,
                "{0D1C2B3A-0000-4000-8000-000000000009}",
                9,
                Origin::Unidentified,
            ),
            (VIRTUAL, OFFICE, 9, Origin::Unidentified),
            (VIRTUAL, OPENVPN, 1, Origin::Unidentified),
            (VIRTUAL, "", 1, Origin::Unidentified),
        ] {
            assert_eq!(
                origin(kind, &guid.to_ascii_lowercase(), index, &devices),
                expected,
                "{kind} {guid} {index}"
            );
        }
        assert_eq!(luid(VIRTUAL, 1), Some(0x0035_0000_0100_0000));
        assert_eq!(luid(0x1_0000, 1), None);
        assert_eq!(luid(VIRTUAL, 0x100_0000), None);
    }

    /// A connection as RAS lists it, for the entry with this GUID.
    fn connection(entry: &str, device: &str) -> RasConnection {
        RasConnection {
            entry: entry.into(),
            device: device.into(),
        }
    }

    #[test]
    fn a_dialled_line_is_told_from_a_dialled_vpn_by_its_device() {
        let judge = |connections: &[RasConnection]| {
            let guid = OFFICE.to_ascii_lowercase();
            Origin::of(PPP, &guid, luid(PPP, 1).unwrap(), &devices(), connections)
        };
        assert_eq!(connection(OFFICE, "PPPOE").line(), Some("PPPoE"));
        assert_eq!(connection(OFFICE, "vpn").line(), None);
        for line in ["PPPoE", "modem", "ISDN"] {
            let connections = [connection(OFFICE, line), connection(TAP, "vpn")];
            assert_eq!(judge(&connections), Origin::Line, "{line}");
        }
        for connections in [
            vec![],
            vec![connection(OFFICE, "vpn")],
            vec![connection(OFFICE, "")],
            vec![connection(OFFICE, "GENERIC")],
            // Another connection's line, and one GUID in two phonebooks.
            vec![connection(TAP, "PPPoE")],
            vec![connection("", "PPPoE")],
            vec![connection(OFFICE, "PPPoE"), connection(OFFICE, "vpn")],
        ] {
            assert_eq!(judge(&connections), Origin::Dialled, "{connections:?}");
        }
        // No other kind of adapter becomes a line.
        let line = [connection(OFFICE, "PPPoE")];
        let of = |index| {
            let luid = luid(VIRTUAL, index).unwrap();
            Origin::of(VIRTUAL, OFFICE, luid, &devices(), &line)
        };
        assert_eq!(of(1), installed("WireGuard"));
        assert_eq!(of(9), Origin::Unidentified);
    }

    #[test]
    fn a_users_tunnel_is_never_the_uplink() {
        let gateway = ip("192.0.2.1");
        let on_link = ip("0.0.0.0");
        let (card, tunnel) = (luid(ETHERNET, 5).unwrap(), luid(PPP, 1).unwrap());
        // The tunnel's default route has the better metric.
        let routes = [(tunnel, on_link), (card, gateway)];
        let nic = installed("pci");
        for (origin, kind, expected) in [
            (Origin::Dialled, PPP, (card, gateway)),
            (Origin::Unidentified, VIRTUAL, (card, gateway)),
            (Origin::Line, PPP, (tunnel, on_link)),
            (installed("wireguard"), VIRTUAL, (tunnel, on_link)),
        ] {
            let uplinks: Vec<u64> = [(card, &nic, ETHERNET), (tunnel, &origin, kind)]
                .into_iter()
                .filter(|(_, origin, kind)| origin.may_be_uplink(*kind))
                .map(|(luid, ..)| luid)
                .collect();
            assert_eq!(uplink(&routes, &uplinks), Some(expected), "{origin:?}");
            // Without another network there is none.
            let alone = uplink(&routes[..1], &uplinks);
            assert_eq!(alone.is_some(), expected.0 == tunnel, "{origin:?}");
        }
        // Nor is an interface that is not listed.
        assert_eq!(uplink(&routes, &[]), None);
    }

    #[test]
    fn a_users_tunnel_that_carries_the_internet_is_found_and_refuses() {
        let card = adapter(1, "Ethernet", ETHERNET, Some("pci"));
        let judge = |origin: Origin, kind, networks: &[&str]| {
            let other = Adapter {
                origin,
                dns: vec![ip("198.51.100.66")],
                ..adapter(3, "Other", kind, None)
            };
            let mut routes = vec![(1, net("0.0.0.0/0")), (1, net("192.0.2.0/24"))];
            routes.extend(networks.iter().map(|network| (3, net(network))));
            let found = find(&[card.clone(), other], &routes, &NameRules::default());
            let refused = conflict(&found, &NameRules::default());
            (found, refused)
        };
        for (origin, kind) in [(Origin::Dialled, PPP), (Origin::Unidentified, VIRTUAL)] {
            for networks in [
                &["0.0.0.0/0"][..],
                &["::/0"],
                &["0.0.0.0/1", "128.0.0.0/1"],
                &["198.51.100.0/24", "0.0.0.0/0"],
            ] {
                let (found, refused) = judge(origin.clone(), kind, networks);
                assert_eq!(found.len(), 1, "{networks:?}");
                assert_eq!(found[0].vpn.interface, "Other");
                assert!(found[0].untrusted() && !found[0].keepable());
                assert!(found[0].servers.is_empty());
                assert_eq!(refused, Some(Conflict::OtherInternet), "{networks:?}");
            }
            // With networks of its own it is only blocked.
            let (found, refused) = judge(origin, kind, &["198.51.100.0/24"]);
            assert!(found[0].untrusted());
            assert_eq!(refused, None);
        }
        // A line, or an administrator's tunnel, is the uplink.
        for (origin, kind) in [(Origin::Line, PPP), (installed("wireguard"), VIRTUAL)] {
            let (found, refused) = judge(origin, kind, &["0.0.0.0/0"]);
            assert!(found.is_empty());
            assert_eq!(refused, None);
        }
    }

    #[test]
    fn our_own_dialled_session_is_no_other_vpn() {
        let (session, wireguard, users) = (
            luid(PPP, 1).unwrap(),
            luid(VIRTUAL, 1).unwrap(),
            luid(PPP, 2).unwrap(),
        );
        let own = [wireguard];
        assert!(ours(session, &Origin::Dialled, Some(session), &own));
        assert!(ours(wireguard, &installed("WireGuard"), None, &own));
        // Another connection is not, nor one that only names our GUID.
        assert!(!ours(users, &Origin::Dialled, Some(session), &own));
        assert!(!ours(session, &Origin::Dialled, None, &own));
        assert!(!ours(wireguard, &Origin::Unidentified, None, &own));

        // Its full-tunnel routes refuse nothing, those of a user's do.
        let routes = [(1, net("0.0.0.0/1")), (1, net("128.0.0.0/1"))];
        let refused = |luid, session| {
            let adapters: Vec<Adapter> = [adapter(1, "MasterVPN", PPP, None)]
                .into_iter()
                .filter(|adapter| !ours(luid, &adapter.origin, session, &own))
                .collect();
            let found = find(&adapters, &routes, &NameRules::default());
            conflict(&found, &NameRules::default())
        };
        assert_eq!(refused(session, Some(session)), None);
        assert_eq!(refused(users, Some(session)), Some(Conflict::OtherInternet));
    }

    #[test]
    fn a_missing_identity_is_neither_dialled_nor_keepable() {
        let office = &devices()[0];
        let judge = |devices: &[Device]| origin(VIRTUAL, OFFICE, 1, devices);
        assert_eq!(judge(&[]), Origin::Unidentified);
        for lacking in [
            Device {
                adapter: None,
                ..office.clone()
            },
            Device {
                luid: None,
                ..office.clone()
            },
            Device {
                driver: None,
                ..office.clone()
            },
            Device {
                driver: Some(String::new()),
                ..office.clone()
            },
        ] {
            assert_eq!(judge(&[lacking]), Origin::Unidentified);
        }
        // MasterVPN's own tunnel is a WireGuard device too: which of the two an
        // adapter is, only its GUID and LUID say.
        let ours = Device {
            instance: r"SWD\WireGuard\{0D1C2B3A-0000-4000-8000-000000000008}".into(),
            adapter: Some("{0D1C2B3A-0000-4000-8000-000000000008}".into()),
            luid: luid(VIRTUAL, 8),
            ..office.clone()
        };
        let both = [ours, office.clone()];
        assert_eq!(judge(&both), installed("WireGuard"));
        assert_eq!(judge(&both[..1]), Origin::Unidentified);
        // Two devices with one adapter: neither is believed. One that has
        // only its GUID takes nothing from the real one.
        let mut other = Device {
            instance: r"SWD\Wintun\{OTHER}".into(),
            driver: Some("Wintun".into()),
            ..office.clone()
        };
        assert_eq!(
            judge(&[office.clone(), other.clone()]),
            Origin::Unidentified
        );
        other.luid = luid(VIRTUAL, 9);
        assert_eq!(judge(&[office.clone(), other]), installed("WireGuard"));

        for kind in [VIRTUAL, ETHERNET, 71, 24, 131] {
            assert_eq!(origin(kind, OFFICE, 8, &[]), Origin::Unidentified);
            let unknown = adapter(2, "Unknown", kind, None);
            assert_eq!(unknown.tunnel(), kind == VIRTUAL);
            assert_eq!(unknown.lacks_device(), [VIRTUAL, ETHERNET].contains(&kind));
        }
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
        let found = find(&[tailscale(), named], &routes, &NameRules::default());
        assert_eq!(found[0].vpn.program, OtherVpnProgram::Tailscale);
        assert_eq!(
            found[0].vpn.destinations,
            [net("100.100.100.100/32"), net("198.51.100.0/24")]
        );
        assert_eq!(found[1].vpn.program, OtherVpnProgram::Unknown);

        // The same GUID without an installed device proves nothing.
        for origin in [Origin::Dialled, Origin::Unidentified] {
            let forged = Adapter {
                origin,
                ..tailscale()
            };
            let found = find(&[forged], &routes, &NameRules::default());
            assert_eq!(found[0].vpn.program, OtherVpnProgram::Unknown);
            assert!(!found[0].keepable());
        }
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
        assert!(find(&[wg.clone()], &idle, &NameRules::default()).is_empty());
        let mut routes = idle.to_vec();
        routes.extend([(2, net("192.0.2.0/25")), (2, net("192.0.2.127/32"))]);
        routes.extend([(2, net("192.0.2.200/31")), (2, net("192.0.2.201/32"))]);
        // A peer's own address stays.
        routes.push((2, net("203.0.113.7/32")));
        assert_eq!(
            find(&[wg], &routes, &NameRules::default())[0]
                .vpn
                .destinations,
            [
                net("192.0.2.0/25"),
                net("192.0.2.200/31"),
                net("203.0.113.7/32")
            ]
        );
    }

    #[test]
    fn name_rules_go_to_the_vpn_that_holds_their_servers() {
        let mut wg = adapter(2, "Office", VIRTUAL, Some("wireguard"));
        wg.dns = vec![ip("198.51.100.53")];
        let routes = [(2, net("198.51.100.0/24")), (5, net("100.64.0.0/10"))];
        let rules = table(&[
            (".corp.example.com\0.example.net", "198.51.100.54"),
            (".Tail.example.ts.net", "100.100.100.100;"),
            (".lan.example.org", "192.0.2.53"),
        ]);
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
    fn no_rule_of_a_dialled_connection_names_a_vpns_names() {
        let office = adapter(2, "Office", VIRTUAL, Some("wireguard"));
        let routes = [(2, net("198.51.100.0/24"))];
        let (names, server) = (".probe.example.com", "198.51.100.66");
        let plain = StoredRule {
            values: stored(names, server).values,
            ..dialled(names, server)
        };
        for (what, key, rule) in [
            ("as Windows writes it", DIALLED, dialled(names, server)),
            ("its key alone", DIALLED, plain),
            (
                "its key in another case",
                &DIALLED.to_ascii_lowercase(),
                stored(names, server),
            ),
            ("its values alone", RULE, dialled(names, server)),
        ] {
            let mut rules = table(&[(".corp.example.com", "198.51.100.53")]);
            assert!(!rules.add(NAME_RULES, key, &rule), "{what}");
            assert_eq!(rules.unclear(), [format!(r"{NAME_RULES}\{key}")], "{what}");
            let found = find(std::slice::from_ref(&office), &routes, &rules);
            assert_eq!(found[0].domains, ["corp.example.com"], "{what}");
            assert_eq!(found[0].servers, [ip("198.51.100.53")], "{what}");
            assert_eq!(conflict(&found, &rules), None, "{what}");
        }
        // An administrator's rule for the same name and server is a claim.
        let found = find(&[office], &routes, &table(&[(names, server)]));
        assert_eq!(found[0].domains, ["probe.example.com"]);
        assert_eq!(found[0].servers, [ip(server)]);
    }

    #[test]
    fn only_an_installed_tunnel_has_names_and_servers() {
        let routes = [(2, net("198.51.100.0/24")), (3, net("198.51.100.0/25"))];
        let rules = table(&[(".corp.example.com", "198.51.100.53")]);
        for (kind, driver, named) in [
            (VIRTUAL, Some("wireguard"), true),
            (VIRTUAL, None, false),
            (PPP, None, false),
        ] {
            let other = Adapter {
                dns: vec![ip("198.51.100.66")],
                suffix: "probe.example.com".into(),
                ..adapter(3, "Other", kind, driver)
            };
            let office = adapter(2, "Office", VIRTUAL, Some("wireguard"));
            let found = find(&[office, other], &routes, &rules);
            assert_eq!(found[0].domains, ["corp.example.com"]);
            assert_eq!(found[1].keepable(), named);
            assert_eq!(found[1].domains.is_empty(), !named, "{kind}");
            assert_eq!(found[1].servers.is_empty(), !named, "{kind}");
        }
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
        let all = |servers: &str| table(&[(".", servers)]);
        let judge = |routes: &[(u32, IpNet)], rules: &NameRules| {
            conflict(&find(&[tailscale()], routes, rules), rules)
        };
        assert_eq!(judge(&nets(&[]), &NameRules::default()), None);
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
        // One that is not understood is nobody's, but Windows follows it.
        let mut unclear = NameRules::default();
        assert!(!unclear.add(NAME_RULES, DIALLED, &dialled(".", "100.100.100.100")));
        assert_eq!(judge(&nets(&[]), &unclear), Some(Conflict::OtherDns));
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

    /// Hand-made shapes, not captured from Windows.
    #[test]
    fn only_a_rule_that_is_understood_in_full_is_a_claim() {
        let text = |text: &str| Some(text.to_owned());
        let plain = StoredRule {
            version: Some(2),
            names: text(".corp.example.com\0host.example.com"),
            servers: text("198.51.100.53; 2001:db8::53"),
            options: Some(8),
            restriction: None,
            values: ["Version", "Name", "GenericDNSServers", "ConfigOptions"]
                .map(str::to_owned)
                .to_vec(),
        };
        let with = |name: &str| {
            let mut values = plain.values.clone();
            values.push(name.to_owned());
            values
        };
        let mut rules = NameRules::default();
        for rule in [
            plain.clone(),
            StoredRule {
                version: Some(1),
                names: text("."),
                ..plain.clone()
            },
            StoredRule {
                values: with("comment"),
                ..plain.clone()
            },
            StoredRule {
                restriction: text(""),
                values: with("IPSECCARestriction"),
                ..plain.clone()
            },
        ] {
            assert!(rules.add(NAME_RULES, RULE, &rule));
        }
        assert_eq!((rules.claims().len(), rules.unclear().len()), (4, 0));
        for (what, rule) in [
            ("nothing in it", StoredRule::default()),
            (
                "names of another type or none",
                StoredRule {
                    names: None,
                    ..plain.clone()
                },
            ),
            (
                "an empty name",
                StoredRule {
                    names: text(""),
                    ..plain.clone()
                },
            ),
            (
                "a name of another kind",
                StoredRule {
                    names: text("*.corp.example.com"),
                    ..plain.clone()
                },
            ),
            (
                "no server list",
                StoredRule {
                    servers: None,
                    ..plain.clone()
                },
            ),
            (
                "no server",
                StoredRule {
                    servers: text("; "),
                    ..plain.clone()
                },
            ),
            (
                "a server that is no address",
                StoredRule {
                    servers: text("198.51.100.53;dns.example.com"),
                    ..plain.clone()
                },
            ),
            (
                "other options too, as with DirectAccess",
                StoredRule {
                    options: Some(12),
                    ..plain.clone()
                },
            ),
            (
                "no options",
                StoredRule {
                    options: None,
                    ..plain.clone()
                },
            ),
            (
                "a later version",
                StoredRule {
                    version: Some(3),
                    ..plain.clone()
                },
            ),
            (
                "another server value",
                StoredRule {
                    values: with("DirectAccessDNSServers"),
                    ..plain.clone()
                },
            ),
            (
                "a restriction",
                StoredRule {
                    restriction: text("CN=example"),
                    values: with("IPSECCARestriction"),
                    ..plain.clone()
                },
            ),
            (
                "a restriction of another type",
                StoredRule {
                    values: with("IPSECCARestriction"),
                    ..plain.clone()
                },
            ),
        ] {
            let mut rules = NameRules::default();
            assert!(!rules.add("a", "b", &rule), "{what}");
            assert!(rules.claims().is_empty(), "{what}");
            assert_eq!(rules.unclear(), [r"a\b"], "{what}");
        }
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
        let found = find(
            &[odd],
            &[(9, net("198.51.100.0/24"))],
            &NameRules::default(),
        );
        assert_eq!(found[0].vpn.interface, "Interface 9");
    }
}
