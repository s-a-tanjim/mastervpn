//! The kernel's routes, devices and ARP table, and NetworkManager's connection
//! over the system bus. Without NetworkManager only wired networks have an
//! identity.
use super::{HardwareAddress, Link, Medium, Route, internet_links};
use crate::{
    host_network::all_routes,
    system_bus::{self, network_manager},
};
use gio::{glib::Variant, prelude::*};
use mastervpn_core::{
    app_rules::TUNNEL_ONLY_MARK,
    model::{HostOwner, HostRoute, HostRouteKind, HostRouteOrigin},
    other_vpn::{SESSION_TABLE, SESSION_TABLE_MASK},
};
use std::{net::Ipv4Addr, path::Path};

/// Longer chains of bridges, bonds and VLANs are not followed.
const MAX_DEPTH: u32 = 4;

const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";
const NETWORK_MANAGER_PATH: &str = "/org/freedesktop/NetworkManager";

/// Policy rules can send traffic to any table, so all of them count. Session
/// tables and recognised VPN software are left out; an unknown tunnel is not,
/// nor is one that only has a recognised name.
pub(super) fn links() -> Option<Vec<Link>> {
    let mut found = all_routes()?;
    found.retain(|route| route.kind == HostRouteKind::Unicast && !of_session(route));
    let routes: Vec<_> = found
        .iter()
        .map(|route| Route {
            // Without a name nothing recognises it, which rules out trust.
            link: route.interface.clone().unwrap_or_default(),
            gateway: route
                .gateway
                .as_ref()
                .and_then(|gateway| gateway.parse().ok()),
            destination: route.destination.clone(),
            metric: route.metric,
        })
        .collect();
    let mut links = internet_links(&routes);
    links.retain(|(interface, _)| {
        !(recognised(&found, interface) && made_by_administrator(interface).unwrap_or(false))
    });
    Some(
        links
            .into_iter()
            .map(|(interface, gateway)| Link { interface, gateway })
            .collect(),
    )
}

/// A route of the controller's session. Only root can give one this table and
/// protocol; NetworkManager writes its own protocols, whatever the table.
fn of_session(route: &HostRoute) -> bool {
    route.owner == HostOwner::MasterVpn
        && route.origin == HostRouteOrigin::Other
        && (route.table & SESSION_TABLE_MASK == SESSION_TABLE || route.table == TUNNEL_ONLY_MARK)
}

/// Whether an interface goes by the name of other VPN software.
fn recognised(routes: &[HostRoute], interface: &str) -> bool {
    !interface.is_empty()
        && routes
            .iter()
            .filter(|route| route.interface.as_deref() == Some(interface))
            .all(|route| matches!(route.owner, HostOwner::Tailscale | HostOwner::Twingate))
}

/// A connection NetworkManager has up.
struct ActiveConnection {
    vpn: bool,
    /// It only describes an interface that something else set up.
    external: bool,
    interfaces: Vec<String>,
}

/// Whether only an administrator can have made an interface. NetworkManager
/// lets the user at the computer make tunnels under any name; it shows those
/// of its VPN plugins as set up by something else, so while one is up none is
/// known. `None` when it does not say.
fn made_by_administrator(interface: &str) -> Option<bool> {
    let bus = system_bus::connect()?;
    let running = system_bus::call(
        &bus,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        &(NETWORK_MANAGER,).to_variant(),
    )?
    .child_value(0)
    .get::<bool>()?;
    if !running {
        return Some(true);
    }
    let connections = system_bus::property(
        &bus,
        NETWORK_MANAGER,
        NETWORK_MANAGER_PATH,
        NETWORK_MANAGER,
        "ActiveConnections",
    )?
    .iter()
    .map(|path| active_connection(&bus, path.str()?))
    .collect::<Option<Vec<_>>>()?;
    Some(none_made(&connections, interface))
}

fn none_made(connections: &[ActiveConnection], interface: &str) -> bool {
    connections.iter().all(|connection| {
        !connection.vpn
            && (connection.external || !connection.interfaces.iter().any(|name| name == interface))
    })
}

fn active_connection(bus: &gio::DBusConnection, path: &str) -> Option<ActiveConnection> {
    /// `NM_ACTIVATION_STATE_FLAG_EXTERNAL`, of NetworkManager 1.26 and later.
    const EXTERNAL: u32 = 0x80;
    let read = |name| network_manager::connection_property(bus, path, name);
    let device = format!("{NETWORK_MANAGER}.Device");
    let mut interfaces = Vec::new();
    for path in read("Devices")?.iter() {
        for name in ["Interface", "IpInterface"] {
            let value = system_bus::property(bus, NETWORK_MANAGER, path.str()?, &device, name)?;
            interfaces.push(value.str()?.to_owned());
        }
    }
    Some(ActiveConnection {
        vpn: read("Vpn")?.get()?,
        external: read("StateFlags")?.get::<u32>()? & EXTERNAL != 0,
        interfaces,
    })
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

/// By NetworkManager's `key-mgmt` value: `none` is WEP, `ieee8021x` WEP with
/// changing keys, `owe` has no secret. An enterprise network counts only when
/// this computer also checks who it signs in to.
fn wifi_security(key_management: Option<&str>, checks_server: impl Fn() -> bool) -> Medium {
    match key_management {
        Some("wpa-psk" | "sae") => Medium::SecuredWifi,
        Some("wpa-eap" | "wpa-eap-suite-b-192") if checks_server() => Medium::SecuredWifi,
        _ => Medium::UnsecuredWifi,
    }
}

/// Whether the `802-1x` settings of a connection accept only a named server
/// with a certificate of a given authority. Without either, anyone's access
/// point can take the sign-in. Methods that show no certificate do not count.
fn checks_server(settings: &Variant) -> bool {
    let Some(sign_in) = entry(settings, "802-1x") else {
        return false;
    };
    let read = |name| entry(&sign_in, name)?.as_variant();
    let texts = |name| {
        read(name)
            .and_then(|value| value.get::<Vec<String>>())
            .unwrap_or_default()
    };
    let named = |text: &str| text.contains(|letter: char| letter.is_alphanumeric());
    let methods = texts("eap");
    let certificate = !methods.is_empty()
        && methods
            .iter()
            .all(|method| matches!(method.as_str(), "tls" | "ttls" | "peap"));
    let authority = read("ca-cert")
        .and_then(|value| value.get::<Vec<u8>>())
        .is_some_and(|value| value.iter().any(|byte| *byte != 0))
        || read("system-ca-certs").and_then(|value| value.get()) == Some(true);
    let alternatives = texts("altsubject-matches");
    let server = ["domain-suffix-match", "domain-match"]
        .iter()
        .any(|name| read(name).is_some_and(|value| value.str().is_some_and(named)))
        || (!alternatives.is_empty() && alternatives.iter().all(|name| named(name)));
    certificate && authority && server
}

/// The value under `key` in a dictionary with text keys.
fn entry(dictionary: &Variant, key: &str) -> Option<Variant> {
    dictionary
        .iter()
        .find(|entry| entry.child_value(0).str() == Some(key))
        .map(|entry| entry.child_value(1))
}

/// The saved settings behind an active connection, without its secrets.
fn saved_settings(bus: &gio::DBusConnection, connection: &str) -> Option<Variant> {
    let path = network_manager::connection_property(bus, connection, "Connection")?;
    let interface = format!("{NETWORK_MANAGER}.Settings.Connection");
    let settings = system_bus::call(
        bus,
        NETWORK_MANAGER,
        path.str()?,
        &interface,
        "GetSettings",
        &().to_variant(),
    )?;
    Some(settings.child_value(0))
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
            .and_then(|(bus, path)| {
                let method = network_manager::wifi_key_management(bus, &path)?;
                Some(wifi_security(method.as_deref(), || {
                    saved_settings(bus, &path).is_some_and(|settings| checks_server(&settings))
                }))
            })
            .unwrap_or(Medium::UnreadableWifi),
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
    use std::collections::HashMap;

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
        for method in ["wpa-psk", "sae"] {
            assert_eq!(wifi_security(Some(method), || false), Medium::SecuredWifi);
        }
        for method in ["wpa-eap", "wpa-eap-suite-b-192"] {
            assert_eq!(wifi_security(Some(method), || true), Medium::SecuredWifi);
            assert_eq!(wifi_security(Some(method), || false), Medium::UnsecuredWifi);
        }
        for method in [None, Some("none"), Some("owe"), Some("ieee8021x"), Some("")] {
            assert_eq!(
                wifi_security(method, || true),
                Medium::UnsecuredWifi,
                "{method:?}"
            );
        }
    }

    #[test]
    fn an_enterprise_network_counts_only_with_a_checked_server() {
        type Settings = Vec<(&'static str, Variant)>;
        let checks = |sign_in: Settings| {
            let sign_in: HashMap<_, _> = sign_in.into_iter().collect();
            checks_server(&HashMap::from([("802-1x", sign_in)]).to_variant())
        };
        let eap = |methods: &[&str]| ("eap", methods.to_variant());
        let ca = || ("ca-cert", b"file:///etc/ca.pem\0".to_vec().to_variant());
        let system = || ("system-ca-certs", true.to_variant());
        let suffix = |name: &str| ("domain-suffix-match", name.to_variant());
        let peap = || eap(&["peap"]);
        let named = || suffix("radius.example.com");

        assert!(checks(vec![peap(), ca(), named()]));
        assert!(checks(vec![eap(&["ttls", "tls"]), system(), named()]));
        let full = ("domain-match", "radius.example.com".to_variant());
        assert!(checks(vec![peap(), system(), full]));
        let alternative = |names: &[&str]| ("altsubject-matches", names.to_variant());
        assert!(checks(vec![
            peap(),
            ca(),
            alternative(&["DNS:radius.example.com"])
        ]));

        for refused in [
            vec![],
            vec![peap()],
            vec![peap(), ca()],
            vec![peap(), named()],
            vec![ca(), named()],
            vec![eap(&[]), ca(), named()],
            // Any one of them that shows no certificate is enough to refuse.
            vec![eap(&["pwd"]), ca(), named()],
            vec![eap(&["peap", "leap"]), ca(), named()],
            vec![peap(), ("ca-cert", vec![0u8].to_variant()), named()],
            vec![peap(), ("system-ca-certs", false.to_variant()), named()],
            vec![peap(), ca(), suffix("")],
            vec![peap(), ca(), alternative(&[""])],
            // A part of the subject, which anyone's certificate can have.
            vec![peap(), ca(), ("subject-match", "radius".to_variant())],
        ] {
            assert!(!checks(refused.clone()), "{refused:?}");
        }
        assert!(!checks_server(
            &HashMap::<&str, HashMap<&str, Variant>>::new().to_variant()
        ));
    }

    fn route(interface: &str, table: u32, origin: HostRouteOrigin, owner: HostOwner) -> HostRoute {
        HostRoute {
            destination: "0.0.0.0/0".into(),
            kind: HostRouteKind::Unicast,
            gateway: None,
            interface: Some(interface.into()),
            table,
            metric: 0,
            origin,
            owner,
        }
    }

    #[test]
    fn a_session_is_told_by_its_routes_not_by_its_interfaces_name() {
        use HostOwner::MasterVpn;
        use HostRouteOrigin::{Other, Static};
        let table = SESSION_TABLE | 0x12;
        assert!(of_session(&route("mvpn0", table, Other, MasterVpn)));
        assert!(of_session(&route(
            "mvpn0",
            TUNNEL_ONLY_MARK,
            Other,
            MasterVpn
        )));
        for named_alike in [
            route("mvpn9", 254, Static, MasterVpn),
            route("mvpn9", 254, Other, MasterVpn),
            route("mvpn9", table, Static, MasterVpn),
        ] {
            assert!(!of_session(&named_alike));
        }
    }

    #[test]
    fn a_vpns_name_counts_only_on_what_an_administrator_made() {
        use HostRouteOrigin::Static;
        let routes = [
            route("tailscale0", 52, Static, HostOwner::Tailscale),
            route("eth0", 52, Static, HostOwner::Tailscale),
            route("eth0", 254, Static, HostOwner::Static),
        ];
        assert!(recognised(&routes, "tailscale0"));
        assert!(!recognised(&routes, "eth0"));
        assert!(!recognised(&routes, ""));

        let connection = |interface: &str, external, vpn| ActiveConnection {
            vpn,
            external,
            interfaces: vec![interface.into()],
        };
        let made = |connections: &[_]| !none_made(connections, "tailscale0");
        assert!(!made(&[]));
        assert!(!made(&[
            connection("eth0", false, false),
            connection("tailscale0", true, false)
        ]));
        assert!(made(&[connection("tailscale0", false, false)]));
        // A plugin's tunnel looks like any other program's.
        assert!(made(&[
            connection("eth0", false, true),
            connection("tailscale0", true, false)
        ]));
    }
}
