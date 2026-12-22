//! The kernel's routing and ARP tables, through `sysctl`. The Wi-Fi name
//! needs the Location permission, which MasterVPN does not ask for, so a
//! network is known by its gateway's hardware address alone.
//! UNVERIFIED on a real Mac.
use super::HardwareAddress;
#[cfg(target_os = "macos")]
use super::Uplink;
use crate::routing_socket::{self, AF_INET, AF_LINK, Message, RTF_GATEWAY, RTF_IFSCOPE};
#[cfg(target_os = "macos")]
use crate::routing_socket::{dump, interface_name};
use std::net::Ipv4Addr;

const RTF_LLINFO: i32 = 0x400;

/// One IPv4 route: where it leads and what it goes through.
#[derive(Debug, PartialEq, Eq)]
struct Route {
    interface: u16,
    scoped: bool,
    destination: Ipv4Addr,
    via: Via,
}

#[derive(Debug, PartialEq, Eq)]
enum Via {
    Gateway(Ipv4Addr),
    Hardware(HardwareAddress),
}

fn routes(dump: &[u8]) -> Vec<Route> {
    routing_socket::messages(dump)
        .iter()
        .filter_map(route)
        .collect()
}

fn route(message: &Message) -> Option<Route> {
    let gateway = message.gateway;
    let via = match gateway[1] {
        AF_INET => Via::Gateway(ipv4(gateway)?),
        AF_LINK => {
            // sockaddr_dl: name length at 5, address length at 6, data at 8.
            let start = 8 + usize::from(*gateway.get(5)?);
            let length = usize::from(*gateway.get(6)?);
            let bytes = gateway.get(start..start + length)?;
            Via::Hardware(HardwareAddress::new(bytes.try_into().ok()?)?)
        }
        _ => return None,
    };
    Some(Route {
        interface: message.interface,
        scoped: message.flags & RTF_IFSCOPE != 0,
        destination: ipv4(message.destination)?,
        via,
    })
}

fn ipv4(address: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = address.get(4..8)?.try_into().ok()?;
    (address[1] == AF_INET).then(|| octets.into())
}

/// The default route of a physical interface; the unscoped one first.
fn default_route(
    routes: &[Route],
    physical: impl Fn(u16) -> Option<String>,
) -> Option<(String, Ipv4Addr)> {
    let mut candidates: Vec<_> = routes
        .iter()
        .filter(|route| route.destination.is_unspecified())
        .filter_map(|route| match route.via {
            Via::Gateway(gateway) => Some((route.scoped, physical(route.interface)?, gateway)),
            Via::Hardware(_) => None,
        })
        .collect();
    candidates.sort_by_key(|(scoped, ..)| *scoped);
    candidates
        .into_iter()
        .next()
        .map(|(_, interface, gateway)| (interface, gateway))
}

fn neighbour(
    routes: &[Route],
    gateway: Ipv4Addr,
    on: impl Fn(u16) -> bool,
) -> Option<HardwareAddress> {
    routes.iter().find_map(|route| match route.via {
        Via::Hardware(address) if route.destination == gateway && on(route.interface) => {
            Some(address)
        }
        _ => None,
    })
}

/// Tunnels and loopback never identify a network.
fn is_physical(interface: &str) -> bool {
    !["utun", "ppp", "ipsec", "gif", "stf", "lo"]
        .iter()
        .any(|virtual_name| interface.starts_with(virtual_name))
}

/// The IPv4 routes that carry one of `flags`.
#[cfg(target_os = "macos")]
fn flagged(flags: i32) -> Option<Vec<u8>> {
    dump(libc::AF_INET, libc::NET_RT_FLAGS, flags)
}

#[cfg(target_os = "macos")]
pub(super) fn uplink() -> Option<Uplink> {
    let (interface, gateway) = default_route(&routes(&flagged(RTF_GATEWAY)?), |index| {
        interface_name(index).filter(|name| is_physical(name))
    })?;
    Some(Uplink {
        interface,
        gateway: Some(gateway),
    })
}

#[cfg(target_os = "macos")]
pub(super) fn hardware_address(uplink: &Uplink, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    neighbour(&routes(&flagged(RTF_LLINFO)?), gateway, |index| {
        interface_name(index).as_deref() == Some(uplink.interface.as_str())
    })
}

#[cfg(target_os = "macos")]
pub(super) fn network(_: &Uplink) -> Option<(String, String)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing_socket::{
        HEADER,
        fixture::{inet, link, message},
    };

    const ROUTER: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01];

    fn physical(index: u16) -> Option<String> {
        let name = ["lo0", "en0", "utun4", "en1"][usize::from(index) - 1];
        is_physical(name).then(|| name.into())
    }

    #[test]
    fn finds_the_physical_default_route_and_its_routers_hardware_address() {
        let any = inet([0; 4]);
        let table = routes(
            &[
                message(3, RTF_GATEWAY, &[any.clone(), inet([10, 8, 0, 1])]),
                message(
                    4,
                    RTF_GATEWAY | RTF_IFSCOPE,
                    &[any.clone(), inet([198, 51, 100, 1])],
                ),
                message(2, RTF_GATEWAY, &[any, inet([192, 0, 2, 1]), vec![0; 4]]),
            ]
            .concat(),
        );
        assert_eq!(table.len(), 3);
        assert_eq!(
            default_route(&table, physical),
            Some(("en0".into(), Ipv4Addr::new(192, 0, 2, 1)))
        );
        let neighbours = routes(
            &[
                message(2, RTF_LLINFO, &[inet([192, 0, 2, 9]), link("", &[])]),
                message(4, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en1", &[2; 6])]),
                message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]),
            ]
            .concat(),
        );
        let found = neighbour(&neighbours, Ipv4Addr::new(192, 0, 2, 1), |index| index == 2);
        assert_eq!(found, HardwareAddress::new(ROUTER));
        assert_eq!(
            neighbour(&neighbours, Ipv4Addr::new(192, 0, 2, 9), |_| true),
            None
        );
    }

    #[test]
    fn damaged_messages_are_skipped_without_reading_past_them() {
        let good = message(2, RTF_GATEWAY, &[inet([0; 4]), inet([192, 0, 2, 1])]);
        assert_eq!(routes(&good).len(), 1);
        for cut in 0..good.len() {
            assert!(routes(&good[..cut]).is_empty(), "{cut}");
        }
        // Lengths inside the message that point past its end.
        for at in [HEADER, HEADER + 16] {
            let mut bad = good.clone();
            bad[at] = 255;
            assert!(routes(&bad).is_empty());
        }
        let mut bad = message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]);
        bad[HEADER + 16 + 6] = 250;
        assert!(routes(&[bad, good].concat()).len() == 1);
        assert!(routes(&[0; 200]).is_empty());
    }
}
