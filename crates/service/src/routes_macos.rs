//! What a session's own link holds on macOS, read from `ifconfig` and
//! `netstat -rn`. Compiled for tests on every host; `macos/net.rs` runs the
//! commands. NOT YET RUN on a Mac: the listings are from documentation.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What a session put on its link.
#[derive(Clone, Copy)]
pub(crate) struct Expected<'a> {
    pub addresses: &'a [IpAddr],
    /// The routes made, as the kernel holds them.
    pub routes: &'a [IpNet],
    /// What charon negotiated: it makes the routes, for all or part of these.
    pub negotiated: &'a [IpNet],
}

/// Whether `ifconfig <link>` shows an address that is none of `expected`. macOS
/// may give the link a link-local one of its own.
pub(crate) fn has_foreign_address(shown: &str, expected: &[IpAddr]) -> bool {
    shown.lines().any(|line| {
        let mut words = line.split_whitespace();
        if !matches!(words.next(), Some("inet" | "inet6")) {
            return false;
        }
        let address = words
            .next()
            .and_then(|text| text.split('%').next()?.parse::<IpAddr>().ok());
        address.is_none_or(|address| !link_local(address) && !expected.contains(&address))
    })
}

/// What macOS routes over the link by itself for the addresses `ifconfig <link>`
/// shows: the other end of each, and the network of an IPv6 one.
pub(crate) fn follow_addresses(shown: &str) -> Vec<IpNet> {
    shown.lines().filter_map(follows).collect()
}

fn follows(line: &str) -> Option<IpNet> {
    if let Some((_, peer)) = line.split_once(" --> ") {
        let peer: IpAddr = peer.split_whitespace().next()?.parse().ok()?;
        return Some(peer.into());
    }
    let (address, length) = line
        .trim_start()
        .strip_prefix("inet6 ")?
        .split_once(" prefixlen ")?;
    let address: Ipv6Addr = address.parse().ok()?;
    let length = length.split_whitespace().next()?.parse().ok()?;
    Some(Ipv6Net::new(address, length).ok()?.trunc().into())
}

/// The destinations `netstat -rn -f <family>` lists on `link` that are neither
/// `expected` nor macOS' own: an address's, those that `follow` the addresses,
/// link-local, multicast and broadcast ones. An error is one that cannot be read.
pub(crate) fn foreign_routes(
    listing: &str,
    ipv4: bool,
    link: &str,
    expected: Expected<'_>,
    follow: &[IpNet],
) -> Result<Vec<IpNet>, String> {
    let mut foreign = Vec::new();
    for line in listing.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Destination Gateway Flags Netif [Expire]
        let [destination, _gateway, flags, interface, ..] = fields[..] else {
            continue;
        };
        // One cloned for a host from a route that is listed too, or one that
        // only sockets bound to the link follow.
        if interface != link || flags.contains(['W', 'I']) {
            continue;
        }
        let route = parse_destination(destination, flags.contains('H'), ipv4)
            .ok_or_else(|| format!("unreadable route {destination:?}"))?;
        let own = follow.contains(&route)
            || route.prefix_len() == route.max_prefix_len()
                && expected.addresses.contains(&route.addr());
        let made = expected.routes.contains(&route)
            || expected
                .negotiated
                .iter()
                .any(|network| network.contains(&route));
        if !own && !made && !on_every_link(&route) {
            foreign.push(route);
        }
    }
    Ok(foreign)
}

fn link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

fn on_every_link(route: &IpNet) -> bool {
    let address = route.addr();
    match address {
        IpAddr::V4(broadcast) if broadcast.is_broadcast() => route.prefix_len() == 32,
        IpAddr::V4(_) => address.is_multicast() && route.prefix_len() >= 4,
        IpAddr::V6(_) if address.is_multicast() => route.prefix_len() >= 8,
        IpAddr::V6(_) => link_local(address) && route.prefix_len() >= 10,
    }
}

/// A destination as `netstat` writes it: without the zeroes that end an IPv4
/// network, without the length of a classful one, and with the link of a
/// link-local one.
fn parse_destination(text: &str, host: bool, ipv4: bool) -> Option<IpNet> {
    let (network, length) = match text.split_once('/') {
        Some((network, length)) => (network, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let network = network.split('%').next()?;
    if !ipv4 {
        if network == "default" {
            return Some(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).ok()?.into());
        }
        let address = network.parse::<Ipv6Addr>().ok()?;
        return Some(Ipv6Net::new(address, length.unwrap_or(128)).ok()?.into());
    }
    if network == "default" {
        return Some(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).ok()?.into());
    }
    let mut octets = [0; 4];
    let mut given = 0;
    for part in network.split('.') {
        *octets.get_mut(usize::from(given))? = part.parse().ok()?;
        given += 1;
    }
    let length = match length {
        Some(length) => length,
        None if host || given == 4 => 32,
        None => given * 8,
    };
    Some(Ipv4Net::new(octets.into(), length).ok()?.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn nets(texts: &[&str]) -> Vec<IpNet> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    const LINK: &str = "\
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00
\tinet6 fe80::9%utun4 prefixlen 64 scopeid 0x14
\tinet6 2001:db8:8::2 prefixlen 128
";

    #[test]
    fn an_address_the_session_did_not_set_is_foreign() {
        let own = [ip("10.8.0.2"), ip("2001:db8:8::2")];
        assert!(!has_foreign_address(LINK, &own));
        assert!(has_foreign_address(LINK, &own[..1]));
        let more = format!("{LINK}\tinet6 2001:db8:9::2 prefixlen 64 autoconf\n");
        assert!(has_foreign_address(&more, &own));
        assert!(has_foreign_address("\tinet nonsense\n", &own));
        assert_eq!(
            follow_addresses(LINK),
            nets(&["10.8.0.1/32", "2001:db8:8::2/128"])
        );
        assert_eq!(
            follow_addresses("\tinet6 2001:db8:8::2 prefixlen 64\n"),
            nets(&["2001:db8:8::/64"])
        );
    }

    #[test]
    fn a_route_nobody_made_is_foreign_on_the_link_alone() {
        let own = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
default            link#20            UCSIg               utun4
0/1                link#20            UScg                utun4
128.0/1            link#20            USc                 utun4
10.8.0.1           10.8.0.2           UH                  utun4
198.51.100.7       link#20            UHW3I               utun4
198.51.100.9       link#20            UHS                 utun4
203.0.113          192.0.2.1          UGSc                  en0
224.0.0/4          link#20            UmCS                utun4
255.255.255.255/32 link#20            UCS                 utun4
";
        let made = nets(&["0.0.0.0/1", "128.0.0.0/1", "198.51.100.9/32"]);
        let addresses = [ip("10.8.0.2"), ip("2001:db8:8::2")];
        let expected = Expected {
            addresses: &addresses,
            routes: &made,
            negotiated: &[],
        };
        let found = |line: &str| {
            let listing = format!("{own}{line}\n");
            foreign_routes(&listing, true, "utun4", expected, &follow_addresses(LINK))
        };
        assert_eq!(found(""), Ok(vec![]));
        for (line, network) in [
            ("default link#20 UScg utun4", "0.0.0.0/0"),
            ("192.0.2 link#20 USc utun4", "192.0.2.0/24"),
            ("10 link#20 USc utun4", "10.0.0.0/8"),
            ("172.16/12 link#20 USc utun4", "172.16.0.0/12"),
            // As an ICMP redirect leaves one.
            ("192.0.2.53 10.8.0.1 UGHD utun4", "192.0.2.53/32"),
        ] {
            assert_eq!(found(line), Ok(nets(&[network])), "{line}");
        }
        assert!(found("nonsense link#20 USc utun4").is_err());

        let six = |line: &str| {
            let listing = format!(
                "2001:db8:8::2 link#20 UHL lo0\nfe80::%utun4/64 fe80::9%utun4 UcI utun4\n\
                 fe80::%utun4/64 fe80::9%utun4 Uc utun4\nff00::/8 fe80::9%utun4 UmC utun4\n{line}\n"
            );
            let follow = nets(&["2001:db8:8::/64"]);
            foreign_routes(&listing, false, "utun4", expected, &follow)
        };
        assert_eq!(six(""), Ok(vec![]));
        assert_eq!(six("2001:db8:8::/64 link#20 UC utun4"), Ok(vec![]));
        assert_eq!(six("default fe80::1%utun4 UGc utun4"), Ok(nets(&["::/0"])));
        assert_eq!(
            six("2001:db8:9::/64 link#20 UC utun4"),
            Ok(nets(&["2001:db8:9::/64"]))
        );
    }

    #[test]
    fn charon_may_route_any_part_of_what_it_negotiated() {
        let negotiated = nets(&["10.0.0.0/8"]);
        let expected = Expected {
            addresses: &[],
            routes: &[],
            negotiated: &negotiated,
        };
        let listing = "10.9/16 link#20 USc utun4\n0/1 link#20 USc utun4\n";
        assert_eq!(
            foreign_routes(listing, true, "utun4", expected, &[]),
            Ok(nets(&["0.0.0.0/1"]))
        );
    }
}
