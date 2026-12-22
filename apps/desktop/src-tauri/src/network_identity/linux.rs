//! The kernel's routes, devices and ARP table, and NetworkManager's connection
//! over the system bus. Without NetworkManager only wired networks have an
//! identity.
use super::{HardwareAddress, Link, Medium, Route, internet_links};
use crate::{
    host_network::all_routes,
    system_bus::{self, network_manager},
};
use mastervpn_core::model::{HostOwner, HostRouteKind};
use std::{net::Ipv4Addr, path::Path};

/// Longer chains of bridges, bonds and VLANs are not followed.
const MAX_DEPTH: u32 = 4;

/// Policy rules can send traffic to any table, so all of them count. Session
/// tables and recognised VPN software are left out; an unknown tunnel is not.
pub(super) fn links() -> Option<Vec<Link>> {
    let routes: Vec<_> = all_routes()?
        .into_iter()
        .filter(|route| {
            route.kind == HostRouteKind::Unicast
                && !matches!(
                    route.owner,
                    HostOwner::MasterVpn | HostOwner::Tailscale | HostOwner::Twingate
                )
        })
        .map(|route| Route {
            // Without a name nothing recognises it, which rules out trust.
            link: route.interface.unwrap_or_default(),
            gateway: route.gateway.and_then(|gateway| gateway.parse().ok()),
            destination: route.destination,
            metric: route.metric,
        })
        .collect();
    let links = internet_links(&routes);
    Some(
        links
            .into_iter()
            .map(|(interface, gateway)| Link { interface, gateway })
            .collect(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hardware {
    Ethernet,
    Wifi,
}

/// The hardware under an interface, through bridges, bonds and VLANs. Wi-Fi
/// anywhere below makes it Wi-Fi; virtual ports beside it do not matter.
fn hardware(devices: &Path, interface: &str, depth: u32) -> Option<Hardware> {
    let device = devices.join(interface);
    if interface.is_empty() || depth == 0 {
        return None;
    }
    if device.join("wireless").exists() || device.join("phy80211").exists() {
        return Some(Hardware::Wifi);
    }
    let read = |name: &str| std::fs::read_to_string(device.join(name)).unwrap_or_default();
    // Mobile broadband and Bluetooth can look like Ethernet otherwise.
    let ethernet = read("type").trim() == "1"
        && !read("uevent")
            .lines()
            .any(|line| line.starts_with("DEVTYPE=ww") || line == "DEVTYPE=bluetooth");
    if device.join("device").exists() {
        return ethernet.then_some(Hardware::Ethernet);
    }
    let below: Vec<_> = std::fs::read_dir(&device)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            hardware(devices, name.to_str()?.strip_prefix("lower_")?, depth - 1)
        })
        .collect();
    if below.contains(&Hardware::Wifi) {
        Some(Hardware::Wifi)
    } else {
        below.first().copied()
    }
}

/// NetworkManager's `key-mgmt` values that take a secret or a certificate.
/// `none` is WEP, `ieee8021x` WEP with changing keys, `owe` has no secret.
fn wifi_security(key_management: Option<&str>) -> Medium {
    match key_management {
        Some("wpa-psk" | "sae" | "wpa-eap" | "wpa-eap-suite-b-192") => Medium::SecuredWifi,
        _ => Medium::UnsecuredWifi,
    }
}

/// What the link is, with the identifier and name of the connection active on
/// it. Only NetworkManager tells how a Wi-Fi network is secured.
pub(super) fn describe(link: &Link) -> (Medium, Option<(String, String)>) {
    let bus = system_bus::connect();
    let active = bus.as_ref().and_then(|bus| {
        let path = network_manager::active_connection(bus, &link.interface)?;
        Some((bus, path))
    });
    let network = active.as_ref().and_then(|(bus, path)| {
        let read = |name| network_manager::connection_property(bus, path, name);
        let uuid = uuid::Uuid::parse_str(read("Uuid")?.str()?).ok()?;
        Some((format!("nm:{uuid}"), read("Id")?.str()?.to_owned()))
    });
    let medium = match hardware(Path::new("/sys/class/net"), &link.interface, MAX_DEPTH) {
        Some(Hardware::Ethernet) => Medium::Wired,
        Some(Hardware::Wifi) => active
            .and_then(|(bus, path)| network_manager::wifi_key_management(bus, &path))
            .map_or(Medium::UnreadableWifi, |method| {
                wifi_security(method.as_deref())
            }),
        None => Medium::Unknown,
    };
    (medium, network)
}

pub(super) fn hardware_address(link: &Link, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    neighbour(
        &std::fs::read_to_string("/proc/net/arp").ok()?,
        &link.interface,
        gateway,
    )
}

/// The complete entry for `gateway` on `interface` in `/proc/net/arp`.
fn neighbour(table: &str, interface: &str, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    const COMPLETE: u32 = 0x2;
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [address, _, flags, hardware, _, device] = fields[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
        (device == interface && address.parse() == Ok(gateway) && flags & COMPLETE != 0)
            .then(|| HardwareAddress::parse(hardware))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:5e:00:53:01     *        wlan0
192.0.2.1        0x1         0x2         02:00:5e:00:53:02     *        eth0
192.0.2.7        0x1         0x0         00:00:00:00:00:00     *        wlan0
192.0.2.8        0x1         0x0         02:00:5e:00:53:08     *        wlan0
";

    #[test]
    fn takes_the_gateways_complete_entry_on_the_uplink_only() {
        let read = |interface, last| {
            neighbour(TABLE, interface, Ipv4Addr::new(192, 0, 2, last)).map(|a| a.to_string())
        };
        assert_eq!(read("wlan0", 1).as_deref(), Some("02:00:5e:00:53:01"));
        assert_eq!(read("eth0", 1).as_deref(), Some("02:00:5e:00:53:02"));
        assert_eq!(read("eth1", 1), None);
        assert_eq!(read("wlan0", 9), None);
        // Not answered yet, or no longer valid.
        assert_eq!(read("wlan0", 7), None);
        assert_eq!(read("wlan0", 8), None);
        assert_eq!(neighbour("", "wlan0", Ipv4Addr::new(192, 0, 2, 1)), None);
    }

    #[test]
    fn hardware_is_found_under_virtual_devices() {
        let root = std::env::temp_dir().join(format!("mastervpn-net-{}", uuid::Uuid::new_v4()));
        let device = |name: &str, kind: &str, entries: &[&str]| {
            for entry in entries {
                std::fs::create_dir_all(root.join(name).join(entry)).unwrap();
            }
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("type"), kind).unwrap();
        };
        device("eth0", "1\n", &["device"]);
        device("wlan0", "1\n", &["device", "phy80211"]);
        device("wwan0", "1\n", &["device"]);
        std::fs::write(root.join("wwan0/uevent"), "DEVTYPE=wwan\n").unwrap();
        device("ppp0", "512\n", &[]);
        device("tap0", "1\n", &[]);
        device("br0", "1\n", &["lower_tap0", "lower_eth0"]);
        device("vlan7", "1\n", &["lower_br0"]);
        device("bond0", "1\n", &["lower_eth0", "lower_wlan0"]);
        device("loop0", "1\n", &["lower_loop0"]);
        for (name, expected) in [
            ("eth0", Some(Hardware::Ethernet)),
            ("br0", Some(Hardware::Ethernet)),
            ("vlan7", Some(Hardware::Ethernet)),
            ("wlan0", Some(Hardware::Wifi)),
            ("bond0", Some(Hardware::Wifi)),
            ("wwan0", None),
            ("ppp0", None),
            ("tap0", None),
            ("loop0", None),
            ("gone0", None),
            ("", None),
        ] {
            assert_eq!(hardware(&root, name, MAX_DEPTH), expected, "{name}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_wifi_that_takes_a_secret_is_secured() {
        for method in ["wpa-psk", "sae", "wpa-eap", "wpa-eap-suite-b-192"] {
            assert_eq!(wifi_security(Some(method)), Medium::SecuredWifi);
        }
        for method in [None, Some("none"), Some("owe"), Some("ieee8021x"), Some("")] {
            assert_eq!(wifi_security(method), Medium::UnsecuredWifi, "{method:?}");
        }
    }
}
