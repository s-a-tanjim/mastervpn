//! Which routes a session gets on Windows, and where to ask whether Windows
//! follows them. Compiled on every platform so its tests run on Linux;
//! `windows/net.rs` and `windows/route_check.rs` make the calls.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::remote_access_windows::without_own_addresses;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The routes made for a session's `destinations`. A route for everything
/// becomes its two halves: beside the default route of a dialled line (PPPoE)
/// Windows does not follow ours, whatever the metrics, and a longer prefix
/// always wins. None ends at one of this computer's `own` addresses
/// ([`without_own_addresses`]).
pub fn laid(destinations: &[IpNet], own: &[IpAddr]) -> Vec<IpNet> {
    let routes: Vec<IpNet> = destinations
        .iter()
        .flat_map(|destination| match destination.prefix_len() {
            0 => destination
                .subnets(1)
                .expect("everything has two halves")
                .collect(),
            _ => vec![*destination],
        })
        .collect();
    without_own_addresses(&routes, own)
}

/// Whether a session whose interface is to have `addresses` did not set
/// `address` on it. Windows gives every interface a link-local one of its own.
pub fn foreign_address(address: IpAddr, addresses: &[IpNet]) -> bool {
    !link_local(address) && !addresses.iter().any(|own| own.addr() == address)
}

/// Whether `route` on the session's interface is neither one of those `made`
/// for it nor one that Windows adds with an address or to every interface.
pub fn foreign_route(route: &IpNet, made: &[IpNet], addresses: &[IpNet]) -> bool {
    let of_an_address = addresses.iter().any(|own| {
        *route == own.trunc()
            || *route == IpNet::from(own.addr())
            || *route == IpNet::from(own.broadcast())
    });
    let everywhere = link_local(route.addr()) && route.prefix_len() >= 10
        || match route {
            IpNet::V4(route) => {
                (route.addr().is_multicast() && route.prefix_len() >= 4)
                    || (route.addr().is_broadcast() && route.prefix_len() == 32)
            }
            IpNet::V6(route) => route.addr().is_multicast() && route.prefix_len() >= 8,
        };
    !made.contains(route) && !of_an_address && !everywhere
}

fn link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

/// Addresses that Windows may treat apart from its routes: this host,
/// loopback, link-local, multicast and reserved ones, and all IPv6 that is
/// neither global nor unique local.
const SPECIAL: [&str; 12] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/3",
    "::/3",
    "4000::/2",
    "8000::/2",
    "c000::/3",
    "e000::/4",
    "f000::/5",
    "f800::/6",
    "fe00::/7",
];

/// An address of one family that only one of the session's `made` routes can
/// rightly carry, in the widest that has one. `tunnel` and `elsewhere` are the
/// routing table on the session's interface and on all others.
///
/// A more specific route of anything else's rules an address out: a local
/// network, a kept VPN, a learned address, the server. So does an equal one,
/// except for half of a family: no network is that wide, and a session that
/// loses it carries nothing. `None`: there is no such address.
pub fn probe(made: &[IpNet], tunnel: &[IpNet], elsewhere: &[IpNet], ipv6: bool) -> Option<IpAddr> {
    let special = SPECIAL.map(|network| network.parse::<IpNet>().expect("constant network"));
    let mut candidates: Vec<&IpNet> = made
        .iter()
        .filter(|route| {
            route.addr().is_ipv6() == ipv6
                && route.prefix_len() < route.max_prefix_len()
                // One that is gone is another check's to report.
                && tunnel.contains(route)
        })
        .collect();
    candidates.sort_by_key(|route| route.prefix_len());
    candidates.into_iter().find_map(|route| {
        let more_specific = |other: &&IpNet| other.prefix_len() > route.prefix_len();
        let rival =
            |other: &&IpNet| more_specific(other) || (*other == route && route.prefix_len() > 1);
        let taken: Vec<IpNet> = special
            .iter()
            .chain(tunnel.iter().filter(more_specific))
            .chain(elsewhere.iter().filter(rival))
            .filter(|other| route.contains(*other) || other.contains(route))
            .copied()
            .collect();
        first_outside(route, &taken)
    })
}

/// The first address of `network` that is in none of `taken`.
fn first_outside(network: &IpNet, taken: &[IpNet]) -> Option<IpAddr> {
    let mut address = network.network();
    while let Some(within) = taken.iter().find(|other| other.contains(&address)) {
        address = match within.broadcast() {
            IpAddr::V4(last) => Ipv4Addr::from(u32::from(last).checked_add(1)?).into(),
            IpAddr::V6(last) => Ipv6Addr::from(u128::from(last).checked_add(1)?).into(),
        };
        if !network.contains(&address) {
            return None;
        }
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_access_windows::without_host;

    fn nets(texts: &[&str]) -> Vec<IpNet> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn what_the_session_did_not_set_on_its_interface_is_foreign() {
        let addresses = nets(&["10.8.0.2/24", "2001:db8:8::2/128"]);
        let made = nets(&["0.0.0.0/1", "128.0.0.0/1", "192.0.2.7/32"]);
        for own in [
            "0.0.0.0/1",
            "192.0.2.7/32",
            "10.8.0.0/24",
            "10.8.0.2/32",
            "10.8.0.255/32",
            "2001:db8:8::2/128",
            // On every interface of Windows.
            "224.0.0.0/4",
            "255.255.255.255/32",
            "169.254.0.0/16",
            "169.254.9.1/32",
            "fe80::/64",
            "fe80::9/128",
            "ff00::/8",
        ] {
            assert!(
                !foreign_route(&own.parse().unwrap(), &made, &addresses),
                "{own}"
            );
        }
        for foreign in [
            "0.0.0.0/0",
            "::/0",
            "192.0.2.0/24",
            "192.0.2.8/32",
            "2001:db8:8::/64",
            "255.0.0.0/8",
            "224.0.0.0/3",
            "f000::/4",
            "fe00::/7",
        ] {
            assert!(
                foreign_route(&foreign.parse().unwrap(), &made, &addresses),
                "{foreign}"
            );
        }
        for (held, foreign) in [
            ("10.8.0.2", false),
            ("2001:db8:8::2", false),
            ("169.254.9.1", false),
            ("fe80::9", false),
            ("10.8.0.3", true),
            ("2001:db8:9::2", true),
        ] {
            assert_eq!(foreign_address(address(held), &addresses), foreign);
        }
    }

    const EVERYTHING: [&str; 2] = ["0.0.0.0/0", "::/0"];
    const HALVES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

    #[test]
    fn a_route_for_everything_is_laid_as_two_halves() {
        assert_eq!(laid(&nets(&EVERYTHING), &[]), nets(&HALVES));
        assert_eq!(laid(&nets(&["::/0"]), &[]), nets(&HALVES[2..]));
        let split = nets(&["10.8.0.0/24", "192.0.2.7/32", "2001:db8::/32"]);
        assert_eq!(laid(&split, &[]), split);
    }

    #[test]
    fn halves_stay_whole_beside_this_computers_addresses() {
        let own = ["127.0.0.1", "::1", "192.0.2.10", "2001:db8::10"].map(address);
        assert_eq!(laid(&nets(&EVERYTHING), &own), nets(&HALVES));
    }

    #[test]
    fn a_family_without_the_servers_address_is_halved_too() {
        let server = address("203.0.113.7");
        let routes = laid(&without_host(&nets(&EVERYTHING), server), &[]);
        assert!(routes.iter().all(|route| route.prefix_len() > 0));
        assert!(!routes.iter().any(|route| route.contains(&server)));
        assert!(routes.ends_with(&nets(&HALVES[2..])));
    }

    #[test]
    fn carving_an_own_address_out_of_everything_leaves_the_rest() {
        // The server's neighbour: its part would end at an own address.
        let (server, own) = (address("192.0.2.2"), address("192.0.2.3"));
        let routes = laid(&without_host(&nets(&["0.0.0.0/0"]), server), &[own]);
        for left_out in [server, own] {
            assert!(!routes.iter().any(|route| route.contains(&left_out)));
        }
        for kept in ["1.0.0.0", "192.0.2.1", "192.0.2.4", "255.255.255.255"].map(address) {
            assert_eq!(routes.iter().filter(|r| r.contains(&kept)).count(), 1);
        }
    }

    fn probed(made: &[&str], elsewhere: &[&str], ipv6: bool) -> Option<IpAddr> {
        probe(&nets(made), &nets(made), &nets(elsewhere), ipv6)
    }

    #[test]
    fn a_full_tunnel_is_probed_whatever_other_default_routes_there_are() {
        for elsewhere in [&EVERYTHING[..], &HALVES, &[]] {
            assert_eq!(probed(&HALVES, elsewhere, false), Some(address("1.0.0.0")));
            assert_eq!(probed(&HALVES, elsewhere, true), Some(address("2000::")));
        }
        assert_eq!(probed(&HALVES[..2], &EVERYTHING, true), None);
    }

    #[test]
    fn a_more_specific_route_elsewhere_is_never_probed() {
        let elsewhere = ["1.0.0.0/8", "2.0.0.0/32", "0.0.0.0/0", "2000::/16"];
        assert_eq!(probed(&HALVES, &elsewhere, false), Some(address("2.0.0.1")));
        assert_eq!(probed(&HALVES, &elsewhere, true), Some(address("2001::")));
    }

    #[test]
    fn a_split_tunnel_is_probed_only_where_no_other_network_is() {
        let made = ["10.8.0.0/24", "10.9.0.0/16"];
        assert_eq!(
            probed(&made, &["0.0.0.0/0"], false),
            Some(address("10.9.0.0"))
        );
        // The same network elsewhere, and one inside: the next route's turn.
        let lan = ["10.9.0.0/16", "10.8.0.0/25"];
        assert_eq!(probed(&made, &lan, false), Some(address("10.8.0.128")));
        let all = ["10.9.0.0/16", "10.8.0.0/25", "10.8.0.128/25"];
        assert_eq!(probed(&made, &all, false), None);
    }

    #[test]
    fn what_windows_treats_apart_is_not_probed() {
        // Host routes, link-local and multicast networks.
        let made = ["192.0.2.7/32", "169.254.0.0/16", "239.0.0.0/8", "fe80::/64"];
        assert_eq!(probed(&made, &[], false), None);
        assert_eq!(probed(&made, &[], true), None);
        assert_eq!(probed(&["fd00::/8"], &[], true), Some(address("fd00::")));
    }

    #[test]
    fn a_route_that_is_gone_and_the_tunnels_own_addresses_are_not_probed() {
        let made = nets(&["10.8.0.0/24"]);
        assert_eq!(probe(&made, &[], &[], false), None);
        let tunnel = nets(&["10.8.0.0/24", "10.8.0.0/32", "10.8.0.255/32"]);
        assert_eq!(probe(&made, &tunnel, &[], false), Some(address("10.8.0.1")));
    }
}
