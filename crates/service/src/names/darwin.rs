//! The macOS names host's pure parts, tested on any platform: pf table
//! commands, `pfctl -T show` and `netstat -rn` listings, this computer's own
//! resolvers as the dynamic store lists them, and how one batch of
//! [`Work`](super::forwarder::Work) splits into tables and routes. Phones read
//! their network's resolvers with [`ordinary`] too.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use super::state::DirectServer;
use mastervpn_core::domain::Placement;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};

/// Tunnel-ruled addresses (routed or held): blocked off the tunnel.
pub(crate) const TUNNEL_TABLE: &str = "mvpn_tunnel";
/// Direct-ruled addresses: passed outside the tunnel.
pub(crate) const DIRECT_TABLE: &str = "mvpn_direct";
/// This computer's own DNS servers under split DNS.
pub(crate) const DNS_TABLE: &str = "mvpn_dns";

/// The forwarder's address: a fixed lo0 alias, so a restarted controller or
/// "restore networking" removes exactly this one. Inside
/// [`FORWARDER_RANGE`](super::state::FORWARDER_RANGE).
pub(crate) const LISTEN: Ipv4Addr = Ipv4Addr::new(127, 77, 77, 53);

/// Addresses per `pfctl -T add|delete`, to bound one command line.
const CHUNK: usize = 256;

/// At most this many of this computer's own DNS servers, as on Linux.
const MAX_SERVERS: usize = 16;
/// At most this many of this computer's search domains, as on Linux.
const MAX_NAMES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableVerb {
    Add,
    Delete,
}

/// `pfctl` arguments that add or delete `addresses` in one of the anchor's
/// tables, in bounded chunks. Nothing for no addresses.
pub(crate) fn table_commands(
    anchor: &str,
    table: &str,
    verb: TableVerb,
    addresses: &[IpAddr],
) -> Vec<Vec<String>> {
    let verb = match verb {
        TableVerb::Add => "add",
        TableVerb::Delete => "delete",
    };
    addresses
        .chunks(CHUNK)
        .map(|chunk| {
            let mut args: Vec<String> = ["-a", anchor, "-t", table, "-T", verb]
                .iter()
                .map(|word| (*word).to_owned())
                .collect();
            args.extend(chunk.iter().map(IpAddr::to_string));
            args
        })
        .collect()
}

/// The file `pfctl -T replace -f` reads: one address a line.
pub(crate) fn table_file(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(|address| format!("{address}\n"))
        .collect()
}

/// `pfctl -t T -T show`: one address a line, indented. Anything else (a
/// network, a negated entry, a warning) is not ours and is kept as a mismatch
/// by returning `None`.
pub(crate) fn parse_table(listing: &str) -> Option<BTreeSet<IpAddr>> {
    let mut found = BTreeSet::new();
    for line in listing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        found.insert(line.parse().ok()?);
    }
    Some(found)
}

/// Host routes in `netstat -rn` output, by destination: the interface each
/// leaves by. Network routes, the default route and headers are skipped.
pub(crate) fn parse_host_routes(listing: &str) -> BTreeMap<IpAddr, String> {
    let mut routes = BTreeMap::new();
    for line in listing.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Destination Gateway Flags Netif [Expire]
        let [destination, _gateway, flags, interface, ..] = fields[..] else {
            continue;
        };
        if !flags.contains('H') || destination.contains('/') {
            continue;
        }
        let destination = destination.split('%').next().unwrap_or(destination);
        if let Ok(address) = destination.parse::<IpAddr>() {
            routes.insert(address, interface.to_owned());
        }
    }
    routes
}

/// This computer's own DNS servers and search domains, from the primary
/// service's DNS entry in the dynamic store. Link-local servers keep the
/// primary interface; loopback, unspecified and multicast servers (a local
/// resolver of someone else's) are skipped.
pub(crate) fn ordinary(
    servers: &[String],
    search: &[String],
    domain: Option<&str>,
    interface: &str,
    index: u32,
) -> (Vec<DirectServer>, Vec<String>) {
    let mut found: Vec<DirectServer> = Vec::new();
    for text in servers {
        let text = text.trim();
        let text = text.split('%').next().unwrap_or(text);
        let Ok(address) = text.parse::<IpAddr>() else {
            continue;
        };
        if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
            continue;
        }
        let server = DirectServer {
            address,
            index,
            interface: interface.to_owned(),
        };
        if !found.contains(&server) && found.len() < MAX_SERVERS {
            found.push(server);
        }
    }
    let mut names: Vec<String> = search
        .iter()
        .map(String::as_str)
        .chain(domain)
        .map(|name| name.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty() && name.len() <= 253)
        .collect();
    names.sort();
    names.dedup();
    names.truncate(MAX_NAMES);
    (found, names)
}

/// One batch's additions, as the host installs them: the tables first, then
/// routes.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Additions {
    /// Into the tunnel table: routed and held addresses.
    pub protected: Vec<IpAddr>,
    /// Host routes into the tunnel.
    pub routed: Vec<IpAddr>,
    /// Into the direct table, then host routes around the tunnel.
    pub direct: Vec<IpAddr>,
}

pub(crate) fn additions(add: &[(IpAddr, Placement)]) -> Additions {
    let mut result = Additions::default();
    for (address, placement) in add {
        match placement {
            Placement::Tunnel => {
                result.protected.push(*address);
                result.routed.push(*address);
            }
            Placement::Held => result.protected.push(*address),
            Placement::Direct => result.direct.push(*address),
            Placement::Unchanged | Placement::Blocked => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn table_commands_name_the_anchor_and_stay_bounded() {
        assert!(table_commands("a", TUNNEL_TABLE, TableVerb::Add, &[]).is_empty());
        let one = table_commands(
            "com.apple/250.mastervpn",
            DIRECT_TABLE,
            TableVerb::Delete,
            &[ip("192.0.2.7"), ip("2001:db8::7")],
        );
        assert_eq!(
            one,
            [[
                "-a",
                "com.apple/250.mastervpn",
                "-t",
                "mvpn_direct",
                "-T",
                "delete",
                "192.0.2.7",
                "2001:db8::7"
            ]]
        );
        let many: Vec<IpAddr> = (0..600u32)
            .map(|n| ip(&format!("2001:db8::{n:x}")))
            .collect();
        let commands = table_commands("a", TUNNEL_TABLE, TableVerb::Add, &many);
        assert_eq!(
            commands
                .iter()
                .map(|args| args.len() - 6)
                .collect::<Vec<_>>(),
            [256, 256, 88]
        );
        assert_eq!(commands[2].last().unwrap(), "2001:db8::257");
        assert_eq!(
            table_file(&[ip("192.0.2.1"), ip("2001:db8::1")]),
            "192.0.2.1\n2001:db8::1\n"
        );
    }

    #[test]
    fn table_listings_hold_only_addresses() {
        assert_eq!(parse_table(""), Some(BTreeSet::new()));
        assert_eq!(
            parse_table("   192.0.2.1\n   2001:db8::1\n\n"),
            Some(BTreeSet::from([ip("192.0.2.1"), ip("2001:db8::1")]))
        );
        assert_eq!(parse_table("   192.0.2.0/24\n"), None);
        assert_eq!(parse_table(" ! 192.0.2.1\n"), None);
    }

    #[test]
    fn netstat_host_routes_are_read_by_destination() {
        let listing = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
0/1                link#20            UScg                utun4
127.0.0.1          127.0.0.1          UH                    lo0
192.0.2/24         link#6             UCS                   en0
198.51.100.7       link#20            UHS                 utun4
198.51.100.9       192.0.2.1          UGHS                  en0

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::1%en0                             UGcg                  en0
2001:db8::5                             link#20                                 UHS                 utun4
fe80::1%lo0                             link#1                                  UHLI                  lo0
";
        let routes = parse_host_routes(listing);
        assert_eq!(
            routes.get(&ip("198.51.100.7")).map(String::as_str),
            Some("utun4")
        );
        assert_eq!(
            routes.get(&ip("198.51.100.9")).map(String::as_str),
            Some("en0")
        );
        assert_eq!(
            routes.get(&ip("2001:db8::5")).map(String::as_str),
            Some("utun4")
        );
        assert_eq!(routes.get(&ip("fe80::1")).map(String::as_str), Some("lo0"));
        assert!(!routes.contains_key(&ip("192.0.2.0")));
        assert_eq!(routes.len(), 5);
    }

    #[test]
    fn ordinary_servers_skip_local_resolvers_and_keep_the_link() {
        let (servers, names) = ordinary(
            &[
                "192.0.2.53".into(),
                "fe80::1%en0".into(),
                "127.0.0.1".into(),
                "192.0.2.53".into(),
                "not an address".into(),
                "ff02::fb".into(),
            ],
            &["Lan.".into(), "corp.example".into(), "".into()],
            Some("lan"),
            "en0",
            6,
        );
        assert_eq!(
            servers,
            [
                DirectServer {
                    address: ip("192.0.2.53"),
                    index: 6,
                    interface: "en0".into()
                },
                DirectServer {
                    address: ip("fe80::1"),
                    index: 6,
                    interface: "en0".into()
                },
            ]
        );
        assert_eq!(names, ["corp.example", "lan"]);
    }

    #[test]
    fn a_batch_protects_before_it_routes_and_holds_without_a_route() {
        let add = [
            (ip("203.0.113.1"), Placement::Tunnel),
            (ip("203.0.113.2"), Placement::Held),
            (ip("198.51.100.3"), Placement::Direct),
            (ip("2001:db8::4"), Placement::Blocked),
            (ip("198.51.100.5"), Placement::Unchanged),
        ];
        assert_eq!(
            additions(&add),
            Additions {
                protected: vec![ip("203.0.113.1"), ip("203.0.113.2")],
                routed: vec![ip("203.0.113.1")],
                direct: vec![ip("198.51.100.3")],
            }
        );
    }

    #[test]
    fn the_listen_address_is_a_forwarder_address() {
        assert!(super::super::state::is_forwarder_address(IpAddr::V4(
            LISTEN
        )));
    }
}
