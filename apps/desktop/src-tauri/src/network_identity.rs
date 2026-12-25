//! Which network this computer is on, for "stay off on trusted networks":
//! every physical link that carries Internet traffic, with its kind, what the
//! operating system calls its network and its gateway's hardware address.
//! Read from local state; at most one empty datagram goes to each gateway, to
//! make this computer look its hardware address up.
use mastervpn_core::{
    model::{NetworkState, TrustBlock, TrustedNetwork},
    policy::RoutePlan,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
    time::Duration,
};

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[path = "network_identity/macos.rs"]
mod macos;
#[cfg(target_os = "linux")]
#[path = "network_identity/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
#[path = "network_identity/own_session.rs"]
mod own_session;
#[cfg(windows)]
#[path = "network_identity/windows.rs"]
mod platform;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
#[path = "network_identity/wlan_profile.rs"]
mod wlan_profile;
/// A phone names its networks only to apps that may know where it is.
#[cfg(mobile)]
mod platform {
    use super::*;

    pub(super) fn links() -> Option<Vec<Link>> {
        None
    }

    pub(super) fn describe(_: &Link) -> (Medium, Option<(String, String)>) {
        (Medium::Unknown, None)
    }

    pub(super) fn hardware_address(_: &Link, _: Ipv4Addr) -> Option<HardwareAddress> {
        None
    }
}

const MAX_NAME: usize = 60;
/// How often, and how far apart, a missing hardware address is read again.
const NEIGHBOUR_READS: u32 = 5;
const NEIGHBOUR_WAIT: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HardwareAddress([u8; 6]);

impl HardwareAddress {
    /// Refuses the all-zero and group addresses, which name no router.
    fn new(bytes: [u8; 6]) -> Option<Self> {
        (bytes != [0; 6] && bytes[0] & 1 == 0).then_some(Self(bytes))
    }

    /// An address that standards hand to any pair of redundant routers: VRRP
    /// (RFC 9568; CARP uses it too), HSRP versions 1 and 2 and for IPv6, and
    /// GLBP. Unrelated networks have the same one.
    fn shared(self) -> bool {
        matches!(
            self.0,
            [0x00, 0x00, 0x5e, 0x00, 0x01 | 0x02, _]
                | [0x00, 0x00, 0x0c, 0x07, 0xac, _]
                | [0x00, 0x00, 0x0c, 0x9f, 0xf0..=0xff, _]
                | [0x00, 0x05, 0x73, 0xa0, 0x00..=0x0f, _]
                | [0x00, 0x07, 0xb4, 0x00..=0x03, _, _]
        )
    }

    /// `02:00:5e:00:53:01`, as Linux and macOS write it.
    #[cfg(any(target_os = "linux", test))]
    fn parse(text: &str) -> Option<Self> {
        let mut bytes = [0; 6];
        let mut parts = text.split(':');
        for byte in &mut bytes {
            let part = parts.next().filter(|part| part.len() == 2)?;
            *byte = u8::from_str_radix(part, 16).ok()?;
        }
        parts.next().is_none().then(|| Self::new(bytes)).flatten()
    }
}

impl std::fmt::Display for HardwareAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// What a link is, and for Wi-Fi whether joining it takes a secret that an
/// imitation lacks: a password, or an enterprise sign-in to a checked server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) enum Medium {
    Wired,
    SecuredWifi,
    UnsecuredWifi,
    UnreadableWifi,
    Unknown,
}

/// One physical link that carries Internet traffic, and the network behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Uplink {
    pub(crate) medium: Medium,
    /// The operating system's identifier of the network, if it has one.
    pub(crate) id: Option<String>,
    pub(crate) name: String,
    pub(crate) gateway: Option<HardwareAddress>,
}

/// What a trusted network is stored and matched as.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TrustKey {
    pub(crate) kind: &'static str,
    /// Empty for a wired network the system has no identifier for.
    pub(crate) id: String,
    pub(crate) gateway: String,
}

impl Uplink {
    /// A gateway's hardware address is public to everyone near it, so a
    /// Wi-Fi network also has to be one that others cannot set up. A wired
    /// one has nothing else.
    pub(crate) fn trust_key(&self) -> Result<TrustKey, TrustBlock> {
        let (kind, id) = match (self.medium, &self.id) {
            (Medium::Wired, id) => ("wired", id.clone().unwrap_or_default()),
            (Medium::SecuredWifi, Some(id)) => ("wifi", id.clone()),
            (Medium::SecuredWifi, None) | (Medium::UnreadableWifi, _) => {
                return Err(TrustBlock::UnreadableWifi);
            }
            (Medium::UnsecuredWifi, _) => return Err(TrustBlock::UnsecuredWifi),
            (Medium::Unknown, _) => return Err(TrustBlock::UnknownLink),
        };
        let gateway = self.gateway.ok_or(TrustBlock::RouterUnknown)?;
        if self.medium == Medium::Wired && gateway.shared() {
            return Err(TrustBlock::SharedRouterAddress);
        }
        Ok(TrustKey {
            kind,
            id,
            gateway: gateway.to_string(),
        })
    }

    fn is_wifi(&self) -> bool {
        !matches!(self.medium, Medium::Wired | Medium::Unknown)
    }
}

/// The networks this computer reaches the Internet through at the moment,
/// the preferred one first; never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) uplinks: Vec<Uplink>,
}

impl Identity {
    /// A key for each uplink: one that cannot be trusted rules out all.
    pub(crate) fn trust_keys(&self) -> Result<Vec<TrustKey>, TrustBlock> {
        self.uplinks.iter().map(Uplink::trust_key).collect()
    }

    /// The network whose change is a move. A link of unknown kind may be that
    /// of the controller's session while it comes up or goes away: untrusted,
    /// but no other network.
    fn preferred(&self, own_left_out: bool) -> Option<&Uplink> {
        self.uplinks
            .iter()
            .find(|uplink| own_left_out || uplink.medium != Medium::Unknown)
    }

    fn name(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        for uplink in &self.uplinks {
            if !names.contains(&uplink.name.as_str()) {
                names.push(&uplink.name);
            }
        }
        names.join(" + ")
    }
}

/// A route outside any recognised VPN. `link` is how the platform names its
/// interface.
struct Route<L> {
    link: L,
    destination: String,
    gateway: Option<IpAddr>,
    metric: u32,
}

/// The links that have a default route or routes to most of the Internet, in
/// either family, the preferred one first, and their IPv4 gateways.
fn internet_links<L: Clone + PartialEq>(routes: &[Route<L>]) -> Vec<(L, Option<Ipv4Addr>)> {
    let mut found: Vec<(L, Option<_>)> = Vec::new();
    for route in routes {
        if found.iter().any(|(link, _)| *link == route.link) {
            continue;
        }
        let own = || routes.iter().filter(|other| other.link == route.link);
        if !RoutePlan::table_carries_internet(own().map(|route| route.destination.as_str())) {
            continue;
        }
        let best = own()
            .filter_map(|route| {
                let (IpAddr::V4(gateway), Some((_, length))) =
                    (route.gateway?, route.destination.split_once('/'))
                else {
                    return None;
                };
                Some((length.parse::<u8>().ok()?, route.metric, gateway))
            })
            .min();
        found.push((route.link.clone(), best));
    }
    found.sort_by_key(|(_, best)| {
        best.map_or((true, 0, 0), |(length, metric, _)| (false, length, metric))
    });
    found
        .into_iter()
        .map(|(link, best)| (link, best.map(|(_, _, gateway)| gateway)))
        .collect()
}

/// A link as the platform reads it.
struct Link {
    interface: String,
    gateway: Option<Ipv4Addr>,
    #[cfg(windows)]
    adapter: platform::Adapter,
}

/// The links to the Internet, `None` when the routes cannot be read, and
/// whether none can be the controller's own.
#[cfg(not(windows))]
fn links() -> (Option<Vec<Link>>, bool) {
    (platform::links(), true)
}

#[cfg(windows)]
fn links() -> (Option<Vec<Link>>, bool) {
    use own_session::{OwnSession, links_beside};
    let session = || {
        let status = tauri::async_runtime::block_on(mastervpn_ipc::client::status());
        status.map_or(OwnSession::Absent, |status| {
            OwnSession::of(&status.connection)
        })
    };
    links_beside(session, platform::links)
}

/// `None` without a link to the Internet, or when the routes cannot be read;
/// and whether none of the links can be the controller's own.
fn read() -> (Option<Identity>, bool) {
    let (links, own_left_out) = links();
    let uplinks: Vec<_> = links.unwrap_or_default().iter().map(uplink).collect();
    let identity = (!uplinks.is_empty()).then_some(Identity { uplinks });
    (identity, own_left_out)
}

fn uplink(link: &Link) -> Uplink {
    let (medium, network) = platform::describe(link);
    let gateway = link.gateway.and_then(|address| {
        platform::hardware_address(link, address).or_else(|| resolve(link, address))
    });
    let (id, name) = match network {
        Some((id, name)) => (Some(id), name),
        None => (None, unnamed(&link.interface, link.gateway)),
    };
    Uplink {
        medium,
        id,
        name: crate::text::printable(&name, MAX_NAME),
        gateway,
    }
}

fn unnamed(interface: &str, gateway: Option<Ipv4Addr>) -> String {
    match gateway {
        Some(gateway) => format!("{interface} · {gateway}"),
        None => interface.into(),
    }
}

/// Right after joining a network its gateway may not be in the neighbour
/// table yet. An empty datagram to its discard port puts it there.
fn resolve(link: &Link, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let _ = socket.send_to(&[], (gateway, 9));
    (0..NEIGHBOUR_READS).find_map(|_| {
        std::thread::sleep(NEIGHBOUR_WAIT);
        platform::hardware_address(link, gateway)
    })
}

/// Remembers the last network, so a change that leaves this computer on the
/// same one (a tunnel coming up, a lease renewal, a short loss of signal) is
/// not taken for joining another.
#[derive(Default)]
pub(crate) struct Tracker(Mutex<Tracked>);

/// The preferred network decides; others only matter for trust.
#[derive(Default)]
struct Tracked {
    last: Option<Uplink>,
    generation: u32,
}

impl Tracked {
    fn observe(&mut self, current: Option<&Uplink>) -> u32 {
        let Some(current) = current else {
            return self.generation;
        };
        match &mut self.last {
            Some(last) if same(last, current) => {
                let known = current.gateway.or(last.gateway);
                *last = Uplink {
                    gateway: known,
                    ..current.clone()
                };
            }
            last => {
                *last = Some(current.clone());
                self.generation += 1;
            }
        }
        self.generation
    }
}

/// Whether two readings can be one network; an unknown part never tells two
/// apart. For trust, `ProfileStore::is_trusted` is stricter.
fn same(a: &Uplink, b: &Uplink) -> bool {
    let routers = match (a.gateway, b.gateway) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    let names = match (&a.id, &b.id) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    routers && names && a.is_wifi() == b.is_wifi()
}

impl Tracker {
    /// The current network and its generation. Blocks for up to a second per
    /// link, and on Windows for the controller's Status.
    pub(crate) fn read(&self) -> (Option<Identity>, u32) {
        let (identity, own_left_out) = read();
        let generation = self
            .0
            .lock()
            .map(|mut tracked| {
                let preferred = |identity: &Identity| identity.preferred(own_left_out).cloned();
                tracked.observe(identity.as_ref().and_then(preferred).as_ref())
            })
            .unwrap_or_default();
        (identity, generation)
    }
}

pub(crate) fn state(
    identity: Option<&Identity>,
    generation: u32,
    trusted: bool,
    trusted_networks: Vec<TrustedNetwork>,
) -> NetworkState {
    NetworkState {
        generation,
        name: identity.map(Identity::name),
        trust_block: identity.and_then(|identity| identity.trust_keys().err()),
        trusted,
        trusted_networks,
    }
}

#[cfg(test)]
pub(crate) fn address_for_tests(last: u8) -> HardwareAddress {
    HardwareAddress([0x02, 0x00, 0x5e, 0x00, 0x53, last])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uplink(medium: Medium, id: Option<&str>, gateway: Option<&str>) -> Uplink {
        Uplink {
            medium,
            id: id.map(str::to_owned),
            name: "Home".into(),
            gateway: gateway.map(|text| HardwareAddress::parse(text).unwrap()),
        }
    }
    fn wired(id: &str, gateway: Option<&str>) -> Uplink {
        uplink(Medium::Wired, Some(id), gateway)
    }
    const ROUTER: Option<&str> = Some("02:00:5e:00:53:01");
    const OTHER: Option<&str> = Some("02:00:5e:00:53:02");

    #[test]
    fn hardware_addresses_are_read_strictly() {
        let address = HardwareAddress::parse("02:00:5E:00:53:0a").unwrap();
        assert_eq!(address.to_string(), "02:00:5e:00:53:0a");
        for refused in [
            "",
            "02:00:5e:00:53",
            "02:00:5e:00:53:01:02",
            "2:0:5e:0:53:1",
            "02:00:5e:00:53:zz",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
        ] {
            assert_eq!(HardwareAddress::parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_network_needs_more_than_what_a_bystander_can_copy() {
        use Medium::*;
        let block = |medium, id, gateway| uplink(medium, id, gateway).trust_key().err();
        assert_eq!(block(Wired, None, ROUTER), None);
        assert_eq!(block(Wired, Some("nm:a"), ROUTER), None);
        assert_eq!(block(SecuredWifi, Some("nm:a"), ROUTER), None);
        for (medium, id, gateway, expected) in [
            (Wired, Some("nm:a"), None, TrustBlock::RouterUnknown),
            (SecuredWifi, Some("nm:a"), None, TrustBlock::RouterUnknown),
            (SecuredWifi, None, ROUTER, TrustBlock::UnreadableWifi),
            (
                UnreadableWifi,
                Some("nm:a"),
                ROUTER,
                TrustBlock::UnreadableWifi,
            ),
            (
                UnsecuredWifi,
                Some("nm:a"),
                ROUTER,
                TrustBlock::UnsecuredWifi,
            ),
            (Unknown, Some("nm:a"), ROUTER, TrustBlock::UnknownLink),
        ] {
            assert_eq!(block(medium, id, gateway), Some(expected), "{medium:?}");
        }
        // The same identifier and router never make a cable of a Wi-Fi network.
        assert_ne!(
            uplink(SecuredWifi, Some("nm:a"), ROUTER).trust_key(),
            wired("nm:a", ROUTER).trust_key()
        );
    }

    #[test]
    fn a_shared_router_address_needs_a_secured_wifi_network() {
        for address in [
            "00:00:5e:00:01:0a",
            "00:00:5e:00:02:0a",
            "00:00:0c:07:ac:01",
            "00:00:0c:9f:f0:01",
            "00:05:73:a0:00:01",
            "00:07:b4:00:01:02",
        ] {
            assert_eq!(
                wired("nm:a", Some(address)).trust_key(),
                Err(TrustBlock::SharedRouterAddress),
                "{address}"
            );
            let wifi = uplink(Medium::SecuredWifi, Some("nm:a"), Some(address));
            assert!(wifi.trust_key().is_ok());
        }
        for address in [
            "00:00:5e:00:53:01",
            "00:00:0c:9f:e0:01",
            "00:07:b4:04:01:02",
        ] {
            assert!(
                wired("nm:a", Some(address)).trust_key().is_ok(),
                "{address}"
            );
        }
    }

    #[test]
    fn one_uplink_that_cannot_be_trusted_rules_out_the_network() {
        let dock = wired("nm:dock", ROUTER);
        let mut cafe = uplink(Medium::UnsecuredWifi, Some("nm:cafe"), OTHER);
        cafe.name = "Cafe".into();
        let both = Identity {
            uplinks: vec![dock.clone(), cafe],
        };
        assert_eq!(both.trust_keys(), Err(TrustBlock::UnsecuredWifi));
        assert_eq!(both.name(), "Home + Cafe");
        let twice = Identity {
            uplinks: vec![dock.clone(), dock],
        };
        assert_eq!(twice.name(), "Home");
    }

    fn route(
        link: &'static str,
        destination: &str,
        gateway: &str,
        metric: u32,
    ) -> Route<&'static str> {
        Route {
            link,
            destination: destination.into(),
            gateway: gateway.parse().ok(),
            metric,
        }
    }

    #[test]
    fn every_link_that_takes_internet_traffic_counts() {
        let dock = route("eth0", "0.0.0.0/0", "192.0.2.1", 100);
        let found = |more: Vec<Route<&'static str>>| {
            let routes: Vec<_> = more
                .into_iter()
                .chain([
                    route("eth0", "0.0.0.0/0", "192.0.2.1", 100),
                    route("eth0", "192.0.2.0/24", "", 100),
                ])
                .collect();
            internet_links(&routes)
        };
        let home = ("eth0", Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(internet_links(&[dock]), [home]);
        assert_eq!(found(vec![]), [home]);
        // On its own network only.
        assert_eq!(
            found(vec![route("wlan0", "198.51.100.0/24", "", 600)]),
            [home]
        );
        let cafe = ("wlan0", Some(Ipv4Addr::new(198, 51, 100, 1)));
        for second in [
            vec![route("wlan0", "0.0.0.0/0", "198.51.100.1", 600)],
            // DHCP option 121: preferred over the dock's default route.
            vec![
                route("wlan0", "0.0.0.0/1", "198.51.100.1", 600),
                route("wlan0", "128.0.0.0/1", "198.51.100.1", 600),
            ],
        ] {
            assert_eq!(found(second), [home, cafe]);
        }
        // A router advertisement beside a trusted IPv4 network.
        assert_eq!(
            found(vec![route("wlan0", "::/0", "fe80::1", 600)]),
            [home, ("wlan0", None)]
        );
        // The preferred link comes first, without a gateway last.
        assert_eq!(
            found(vec![route("wlan0", "0.0.0.0/0", "198.51.100.1", 50)]),
            [cafe, home]
        );
        assert!(internet_links::<&str>(&[]).is_empty());
    }

    #[test]
    fn only_a_different_network_moves_the_generation() {
        let mut tracked = Tracked::default();
        let mut seen = |uplink: &Uplink| tracked.observe(Some(uplink));
        assert_eq!(seen(&wired("nm:a", None)), 1);
        // The hardware address arriving, or being unread once, is no move.
        assert_eq!(seen(&wired("nm:a", ROUTER)), 1);
        assert_eq!(seen(&wired("nm:a", None)), 1);
        // Neither is losing the service that names it.
        assert_eq!(seen(&uplink(Medium::Wired, None, ROUTER)), 1);
        assert_eq!(seen(&wired("nm:a", ROUTER)), 1);
        // The same name behind another router, then another name.
        assert_eq!(seen(&wired("nm:a", OTHER)), 2);
        assert_eq!(seen(&wired("nm:b", OTHER)), 3);
        assert_eq!(seen(&wired("nm:a", ROUTER)), 4);
        // A Wi-Fi network that copies the router, and security unread once.
        assert_eq!(seen(&uplink(Medium::SecuredWifi, None, ROUTER)), 5);
        assert_eq!(seen(&uplink(Medium::UnreadableWifi, None, ROUTER)), 5);
        // Nor is losing the network a move.
        assert_eq!(tracked.observe(None), 5);
        assert_eq!(Tracked::default().observe(None), 0);
    }

    #[test]
    fn a_session_coming_up_or_going_away_is_no_move() {
        let home = uplink(Medium::SecuredWifi, Some("nm:a"), ROUTER);
        let dialled = uplink(Medium::Unknown, Some("nm:b"), None);
        let both = Identity {
            uplinks: vec![dialled.clone(), home.clone()],
        };
        assert_eq!(both.trust_keys(), Err(TrustBlock::UnknownLink));
        assert_eq!(both.preferred(false), Some(&home));
        assert_eq!(both.preferred(true), Some(&dialled));
        let alone = Identity {
            uplinks: vec![dialled],
        };
        assert_eq!(alone.preferred(false), None);
    }

    #[test]
    fn reads_this_computer_without_failing() {
        let tracker = Tracker::default();
        let (identity, generation) = tracker.read();
        assert_eq!(generation, u32::from(identity.is_some()));
    }

    #[test]
    fn the_window_gets_no_identifier_or_hardware_address() {
        let identity = |gateway| Identity {
            uplinks: vec![wired("nm:4d0f9d0e-0000-4000-8000-000000000001", gateway)],
        };
        let known = state(Some(&identity(ROUTER)), 1, false, vec![]);
        assert_eq!(known.trust_block, None);
        let text = serde_json::to_string(&known).unwrap();
        assert!(text.contains("Home"));
        assert!(!text.contains("4d0f9d0e") && !text.contains("5e:00"));
        assert_eq!(
            state(Some(&identity(None)), 1, false, vec![]).trust_block,
            Some(TrustBlock::RouterUnknown)
        );
        assert_eq!(state(None, 1, false, vec![]).name, None);
    }
}
