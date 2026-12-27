//! The kernel's routing and ARP tables, through `sysctl`. The Wi-Fi name
//! needs the Location permission, which MasterVPN does not ask for, so only
//! wired networks have an identity: their gateway's hardware address.
//! UNVERIFIED on a real Mac.
use super::{HardwareAddress, Route, internet_links};
#[cfg(target_os = "macos")]
use super::{Link, Medium};
#[cfg(target_os = "macos")]
use crate::routing_socket::{dump, interface_name};
use crate::{
    host_network::unscoped_route,
    routing_socket::{self, AF_INET, AF_LINK},
};
use mastervpn_core::model::HostRouteKind;
use std::net::Ipv4Addr;

const RTF_LLINFO: i32 = 0x400;

/// The routes of physical interfaces. While a VPN holds the default route the
/// physical one is left only to sockets bound to its interface; such routes
/// count when there is no other. Tunnels are left out: macOS names every one
/// `utun`, so ours, a recognised and an unknown one look the same.
fn internet_routes(
    dump: &[u8],
    physical: impl Fn(u16) -> Option<String>,
) -> Vec<(String, Option<Ipv4Addr>)> {
    let messages = routing_socket::messages(dump);
    let through = |wanted: bool| {
        let routes: Vec<_> = messages
            .iter()
            .filter_map(|message| unscoped_route(message, &physical))
            .filter(|(route, scoped)| *scoped == wanted && route.kind == HostRouteKind::Unicast)
            .filter_map(|(route, _)| {
                Some(Route {
                    link: route.interface?,
                    destination: route.destination,
                    gateway: route.gateway.and_then(|gateway| gateway.parse().ok()),
                    metric: route.metric,
                })
            })
            .collect();
        internet_links(&routes)
    };
    let shared = through(false);
    if shared.is_empty() {
        through(true)
    } else {
        shared
    }
}

/// The IPv4 neighbours: interface, address and hardware address.
fn neighbours(dump: &[u8]) -> Vec<(u16, Ipv4Addr, HardwareAddress)> {
    routing_socket::messages(dump)
        .iter()
        .filter_map(|message| {
            // sockaddr_dl: name length at 5, address length at 6, data at 8.
            let link = message.gateway;
            let start = 8 + usize::from(*link.get(5)?);
            let bytes = link.get(start..start + usize::from(*link.get(6)?))?;
            let hardware = HardwareAddress::new(bytes.try_into().ok()?)?;
            (link[1] == AF_LINK).then_some((
                message.interface,
                ipv4(message.destination)?,
                hardware,
            ))
        })
        .collect()
}

fn ipv4(address: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = address.get(4..8)?.try_into().ok()?;
    (address[1] == AF_INET).then(|| octets.into())
}

/// Tunnels and loopback never identify a network.
fn is_physical(interface: &str) -> bool {
    !["utun", "ppp", "ipsec", "gif", "stf", "lo"]
        .iter()
        .any(|virtual_name| interface.starts_with(virtual_name))
}

#[cfg(target_os = "macos")]
pub(super) fn links() -> Option<Vec<Link>> {
    let table = dump(0, libc::NET_RT_DUMP, 0)?;
    let links = internet_routes(&table, |index| {
        interface_name(index).filter(|name| is_physical(name))
    });
    Some(
        links
            .into_iter()
            .map(|(interface, gateway)| Link { interface, gateway })
            .collect(),
    )
}

#[cfg(target_os = "macos")]
pub(super) fn hardware_address(link: &Link, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    neighbours(&dump(libc::AF_INET, libc::NET_RT_FLAGS, RTF_LLINFO)?)
        .into_iter()
        .find(|(index, address, _)| {
            *address == gateway
                && interface_name(*index).as_deref() == Some(link.interface.as_str())
        })
        .map(|(_, _, hardware)| hardware)
}

/// Neither the network nor its security is readable for Wi-Fi.
#[cfg(target_os = "macos")]
pub(super) fn describe(link: &Link) -> (Medium, Option<(String, String)>) {
    use system_configuration::network_configuration::{SCNetworkInterfaceType, get_interfaces};
    let kind = get_interfaces()
        .iter()
        .find(|interface| {
            interface
                .bsd_name()
                .is_some_and(|name| name == link.interface.as_str())
        })
        .and_then(|interface| interface.interface_type());
    let medium = match kind {
        Some(SCNetworkInterfaceType::Ethernet) => Medium::Wired,
        Some(SCNetworkInterfaceType::IEEE80211) => Medium::UnreadableWifi,
        _ => Medium::Unknown,
    };
    (medium, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing_socket::{
        HEADER, RTF_GATEWAY, RTF_IFSCOPE,
        fixture::{inet, link, message},
    };

    const ROUTER: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01];

    fn physical(index: u16) -> Option<String> {
        let name = ["lo0", "en0", "utun4", "en1"][usize::from(index) - 1];
        is_physical(name).then(|| name.into())
    }

    const UP: i32 = 0x1;

    #[test]
    fn finds_every_physical_link_to_the_internet() {
        let any = || inet([0; 4]);
        let mask = |first: u8| vec![5, 0, 0, 0, first];
        let tunnel = message(3, UP | RTF_GATEWAY, &[any(), inet([10, 8, 0, 1])]);
        let home = message(2, UP | RTF_GATEWAY, &[any(), inet([192, 0, 2, 1])]);
        let bound = message(
            4,
            UP | RTF_GATEWAY | RTF_IFSCOPE,
            &[any(), inet([198, 51, 100, 1])],
        );
        let en0 = ("en0".into(), Some(Ipv4Addr::new(192, 0, 2, 1)));
        let en1 = ("en1".into(), Some(Ipv4Addr::new(198, 51, 100, 1)));
        let found = |parts: &[&Vec<u8>]| {
            let table: Vec<u8> = parts.iter().flat_map(|part| part.iter().copied()).collect();
            internet_routes(&table, physical)
        };
        assert_eq!(found(&[&tunnel, &bound, &home]), std::slice::from_ref(&en0));
        // A VPN took the default route.
        assert_eq!(found(&[&tunnel, &bound]), std::slice::from_ref(&en1));
        let half = |first: u8| {
            message(
                4,
                UP | RTF_GATEWAY,
                &[inet([first, 0, 0, 0]), inet([198, 51, 100, 1]), mask(0x80)],
            )
        };
        assert_eq!(found(&[&home, &half(0), &half(128)]), [en0, en1]);
    }

    #[test]
    fn finds_neighbours_with_a_hardware_address() {
        let table = [
            message(2, RTF_LLINFO, &[inet([192, 0, 2, 9]), link("", &[])]),
            message(4, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en1", &[2; 6])]),
            message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]),
        ]
        .concat();
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            neighbours(&table),
            [
                (4, gateway, HardwareAddress::new([2; 6]).unwrap()),
                (2, gateway, HardwareAddress::new(ROUTER).unwrap()),
            ]
        );
    }

    #[test]
    fn damaged_messages_are_skipped_without_reading_past_them() {
        let good = message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]);
        assert_eq!(neighbours(&good).len(), 1);
        for cut in 0..good.len() {
            assert!(neighbours(&good[..cut]).is_empty(), "{cut}");
        }
        // Lengths inside the message that point past its end.
        for at in [HEADER, HEADER + 16, HEADER + 16 + 6] {
            let mut bad = good.clone();
            bad[at] = 250;
            assert!(neighbours(&bad).is_empty());
            assert_eq!(neighbours(&[bad, good.clone()].concat()).len(), 1);
        }
        assert!(neighbours(&[0; 200]).is_empty());
        assert!(internet_routes(&[0; 200], physical).is_empty());
    }
}
