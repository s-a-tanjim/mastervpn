//! Which network this computer is on, for "stay off on trusted networks":
//! what the operating system calls it and the hardware address of its
//! default gateway. Read from local state; at most one empty datagram goes to
//! the gateway, to make this computer look its hardware address up.
use mastervpn_core::model::{NetworkState, TrustedNetwork};
use std::{net::Ipv4Addr, sync::Mutex, time::Duration};

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[path = "network_identity/macos.rs"]
mod macos;
#[cfg(target_os = "linux")]
#[path = "network_identity/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
#[path = "network_identity/windows.rs"]
mod platform;

/// Stands in where the operating system names no network. The gateway's
/// hardware address alone then identifies it, and never matches a network
/// that was saved with a name of its own.
const GATEWAY_ONLY: &str = "gateway";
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The operating system's identifier, or [`GATEWAY_ONLY`].
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) gateway: Option<HardwareAddress>,
}

/// The default route outside any VPN.
struct Uplink {
    interface: String,
    gateway: Option<Ipv4Addr>,
    #[cfg(windows)]
    adapter: platform::Adapter,
}

/// The network behind the default route; `None` without one.
fn read() -> Option<Identity> {
    let uplink = platform::uplink()?;
    let gateway = uplink.gateway.and_then(|address| {
        platform::hardware_address(&uplink, address).or_else(|| resolve(&uplink, address))
    });
    let (id, name) = platform::network(&uplink).unwrap_or_else(|| {
        (
            GATEWAY_ONLY.into(),
            unnamed(&uplink.interface, uplink.gateway),
        )
    });
    Some(Identity {
        id,
        name: crate::text::printable(&name, MAX_NAME),
        gateway,
    })
}

fn unnamed(interface: &str, gateway: Option<Ipv4Addr>) -> String {
    match gateway {
        Some(gateway) => format!("{interface} · {gateway}"),
        None => interface.into(),
    }
}

/// Right after joining a network its gateway may not be in the neighbour
/// table yet. An empty datagram to its discard port puts it there.
fn resolve(uplink: &Uplink, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let _ = socket.send_to(&[], (gateway, 9));
    (0..NEIGHBOUR_READS).find_map(|_| {
        std::thread::sleep(NEIGHBOUR_WAIT);
        platform::hardware_address(uplink, gateway)
    })
}

/// Remembers the last network, so a change that leaves this computer on the
/// same one (a tunnel coming up, a lease renewal, a short loss of signal) is
/// not taken for joining another.
#[derive(Default)]
pub(crate) struct Tracker(Mutex<Tracked>);

#[derive(Default)]
struct Tracked {
    last: Option<Identity>,
    generation: u32,
}

impl Tracked {
    fn observe(&mut self, current: Option<&Identity>) -> u32 {
        let Some(current) = current else {
            return self.generation;
        };
        match &mut self.last {
            Some(last) if same(last, current) => {
                let known = current.gateway.or(last.gateway);
                *last = Identity {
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
fn same(a: &Identity, b: &Identity) -> bool {
    let routers = match (a.gateway, b.gateway) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    let named = a.id != GATEWAY_ONLY && b.id != GATEWAY_ONLY;
    routers && (!named || a.id == b.id)
}

impl Tracker {
    /// The current network and its generation. Blocks for up to a second.
    pub(crate) fn read(&self) -> (Option<Identity>, u32) {
        let identity = read();
        let generation = self
            .0
            .lock()
            .map(|mut tracked| tracked.observe(identity.as_ref()))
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
        name: identity.map(|identity| identity.name.clone()),
        recognised: identity.is_some_and(|identity| identity.gateway.is_some()),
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

    fn network(id: &str, gateway: Option<&str>) -> Identity {
        Identity {
            id: id.into(),
            name: "Home".into(),
            gateway: gateway.map(|text| HardwareAddress::parse(text).unwrap()),
        }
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
    fn only_a_different_network_moves_the_generation() {
        let mut tracked = Tracked::default();
        assert_eq!(tracked.observe(None), 0);
        assert_eq!(tracked.observe(Some(&network("nm:a", None))), 1);
        // The hardware address arriving, or being unread once, is no move.
        assert_eq!(tracked.observe(Some(&network("nm:a", ROUTER))), 1);
        assert_eq!(tracked.observe(Some(&network("nm:a", None))), 1);
        // Neither is losing the network, or the service that names it.
        assert_eq!(tracked.observe(None), 1);
        assert_eq!(tracked.observe(Some(&network(GATEWAY_ONLY, ROUTER))), 1);
        assert_eq!(tracked.observe(Some(&network("nm:a", ROUTER))), 1);
        // The same name behind another router, then another name.
        assert_eq!(tracked.observe(Some(&network("nm:a", OTHER))), 2);
        assert_eq!(tracked.observe(Some(&network("nm:b", OTHER))), 3);
        assert_eq!(tracked.observe(Some(&network("nm:a", ROUTER))), 4);
    }

    #[test]
    fn reads_this_computer_without_failing() {
        let tracker = Tracker::default();
        let (identity, generation) = tracker.read();
        assert_eq!(generation, u32::from(identity.is_some()));
    }

    #[test]
    fn the_window_gets_no_identifier_or_hardware_address() {
        let identity = network("nm:4d0f9d0e-0000-4000-8000-000000000001", ROUTER);
        let text = serde_json::to_string(&state(Some(&identity), 1, false, vec![])).unwrap();
        assert!(text.contains("Home") && text.contains("\"recognised\":true"));
        assert!(!text.contains("4d0f9d0e") && !text.contains("5e:00"));
        assert!(!state(Some(&network("nm:a", None)), 1, false, vec![]).recognised);
    }
}
