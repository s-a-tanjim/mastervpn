//! Other VPN software on macOS. A tunnel is a `utun`, an `ipsec` (macOS' own
//! IKEv2) or a `ppp` link, unless System Configuration says the link is a
//! PPPoE or modem line ([`Uplinks`]). The number says nothing about its owner,
//! and only root or an entitled network extension makes one, so a tunnel is
//! told by its routes alone and never named.
use super::{Conflict, Detected, Link, LinkRoute, MAIN_TABLE, OtherVpnProgram, too_wide};
use crate::policy::RoutePlan;
use ipnet::IpNet;
use std::{collections::BTreeSet, fs, io, net::IpAddr};

/// By the name alone, so a PPPoE or modem line counts too.
pub fn is_tunnel(interface: &str) -> bool {
    ["utun", "ipsec", "ppp"]
        .iter()
        .filter_map(|kind| interface.strip_prefix(kind))
        .any(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// A network service as System Configuration describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    /// `InterfaceName` of its `IPv4`, `IPv6` and `PPP` state.
    pub links: Vec<String>,
    /// `Type` and `SubType` of its configured `Interface`.
    pub kind: Option<String>,
    pub subtype: Option<String>,
}

/// The `ppp` links that are this Mac's line to the Internet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uplinks(BTreeSet<String>);

impl Uplinks {
    /// A link counts only if every service that names it dials PPPoE or a
    /// modem. Without a service, or with a type that could not be read, it
    /// stays a tunnel.
    pub fn of(services: &[Service]) -> Self {
        let dials = |service: &&Service| {
            service.kind.as_deref() == Some("PPP")
                && matches!(service.subtype.as_deref(), Some("PPPoE" | "PPPSerial"))
        };
        let (lines, others): (Vec<_>, Vec<_>) = services.iter().partition(dials);
        let links = |services: Vec<&Service>| -> BTreeSet<String> {
            services
                .into_iter()
                .flat_map(|service| service.links.iter().cloned())
                .collect()
        };
        let others = links(others);
        Self(
            links(lines)
                .into_iter()
                .filter(|link| link.starts_with("ppp") && !others.contains(link))
                .collect(),
        )
    }

    /// [`is_tunnel`], but for these links.
    pub fn is_tunnel(&self, interface: &str) -> bool {
        is_tunnel(interface) && !self.0.contains(interface)
    }
}

/// The tunnels among `links` with networks of their own. Unlike on Linux one
/// that carries the Internet is listed, as too wide: a session needs the
/// physical default route, so it is no uplink. `routes` leave out those of
/// [`Uplinks`].
pub fn detect(links: &[Link], routes: &[LinkRoute]) -> Vec<Detected> {
    let mut found: Vec<Detected> = links
        .iter()
        .filter(|link| link.tunnel && is_tunnel(&link.name))
        .filter_map(|link| {
            let networks: Vec<IpNet> = routes
                .iter()
                .filter(|route| route.table == MAIN_TABLE && route.index == link.index)
                .map(|route| route.destination.trunc())
                .filter(|prefix| !super::link_scope(prefix))
                .collect();
            let destinations = IpNet::aggregate(&networks);
            (!destinations.is_empty()).then(|| Detected {
                index: link.index,
                interface: link.name.clone(),
                program: OtherVpnProgram::Unknown,
                everything: false,
                too_wide: too_wide(&destinations),
                destinations,
            })
        })
        .collect();
    found.sort_by(|left, right| left.interface.cmp(&right.interface));
    found
}

/// A route of the table macOS uses for traffic no socket bound elsewhere.
pub fn route(index: u32, destination: IpNet) -> LinkRoute {
    LinkRoute {
        table: MAIN_TABLE,
        index,
        destination,
    }
}

/// The networks on tunnels in a `netstat -rn` listing of one family, with their
/// interface. `None` when a tunnel's route cannot be read, so that none is ever
/// overlooked.
pub fn listed_routes(listing: &str, ipv4: bool, uplinks: &Uplinks) -> Option<Vec<(String, IpNet)>> {
    let mut found = Vec::new();
    for line in listing.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Destination Gateway Flags Netif [Expire]
        let [destination, gateway, flags, interface, ..] = fields[..] else {
            continue;
        };
        // `I`: only sockets bound to the interface. `W`: a copy of a network's
        // route for one peer.
        if !uplinks.is_tunnel(interface) || flags.contains(['I', 'W']) {
            continue;
        }
        let network = listed_network(destination, flags.contains('H'), ipv4)?;
        // A tunnel's own address is its own gateway.
        let own = network.prefix_len() == network.max_prefix_len()
            && gateway.parse() == Ok(network.addr());
        if !own {
            found.push((interface.to_owned(), network));
        }
    }
    Some(found)
}

/// `netstat` leaves out an IPv4 network's trailing zero octets, and its length
/// when that is the address class's.
fn listed_network(text: &str, host: bool, ipv4: bool) -> Option<IpNet> {
    if text == "default" {
        let all = if ipv4 { "0.0.0.0/0" } else { "::/0" };
        return all.parse().ok();
    }
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    // A link-local address names its interface.
    let address = address.split('%').next()?;
    if !ipv4 {
        let address: IpAddr = address.parse().ok()?;
        return IpNet::new(address, length.unwrap_or(128)).ok();
    }
    let mut octets = [0u8; 4];
    let given: Vec<&str> = address.split('.').collect();
    if given.len() > octets.len() || (host && given.len() != octets.len()) {
        return None;
    }
    for (octet, text) in octets.iter_mut().zip(given) {
        *octet = text.parse().ok()?;
    }
    let length = length.unwrap_or(match octets[0] {
        _ if host => 32,
        0..=127 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => 32,
    });
    IpNet::new(IpAddr::from(octets), length).ok()
}

/// The first VPN that takes this Mac's Internet traffic.
fn takes_all(found: &[Detected]) -> Option<&Detected> {
    found
        .iter()
        .find(|vpn| RoutePlan::carries_internet(&vpn.destinations))
}

/// DNS servers as a network service or a file in `/etc/resolver` lists them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolver {
    pub interface: Option<String>,
    pub servers: Vec<IpAddr>,
    /// The domains it is asked for; empty text is every name.
    pub domains: Vec<String>,
}

impl Resolver {
    /// Whether it is `vpn`'s: it names its tunnel or, naming no interface, has
    /// a server inside its networks. One on another interface never is: whoever
    /// runs that VPN chooses the servers and domains it hands out.
    pub fn belongs_to(&self, vpn: &Detected) -> bool {
        match &self.interface {
            Some(interface) => *interface == vpn.interface,
            None => self.asks_inside(vpn),
        }
    }

    fn asks_inside(&self, vpn: &Detected) -> bool {
        self.servers.iter().any(|server| {
            vpn.destinations
                .iter()
                .any(|network| network.contains(server))
        })
    }

    pub fn answers_all(&self) -> bool {
        self.domains
            .iter()
            .any(|name| name.trim_matches('.').is_empty())
    }
}

/// A network service's DNS servers. Without `matched` domains only a tunnel's
/// own service counts, by its `search` domains and, when it is the `primary`
/// one, for every name: this Mac's ordinary servers may lie behind a VPN. What
/// a local network advertises is `search` domains and never `matched` ones.
pub fn service_resolver(
    interface: Option<String>,
    servers: Vec<IpAddr>,
    matched: Vec<String>,
    search: Vec<String>,
    primary: bool,
    uplinks: &Uplinks,
) -> Option<Resolver> {
    let domains = if !matched.is_empty() {
        matched
    } else if interface
        .as_deref()
        .is_some_and(|name| uplinks.is_tunnel(name))
    {
        let all = primary.then(String::new);
        search.into_iter().chain(all).collect()
    } else {
        return None;
    };
    Some(Resolver {
        interface,
        servers,
        domains,
    })
}

const RESOLVER_FILES: &str = "/etc/resolver";
/// Files read before giving up, and the most bytes one may have.
const MAX_FILES: usize = 1024;
const MAX_FILE_SIZE: u64 = 64 * 1024;

/// Every file of `/etc/resolver`, where only root writes.
pub fn resolver_files() -> io::Result<Vec<Resolver>> {
    let files = match fs::read_dir(RESOLVER_FILES) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for (count, file) in files.enumerate() {
        let file = file?;
        let about = fs::metadata(file.path())?;
        if !about.is_file() {
            continue;
        }
        if count >= MAX_FILES || about.len() > MAX_FILE_SIZE {
            return Err(io::Error::other("/etc/resolver holds too much"));
        }
        let text = String::from_utf8_lossy(&fs::read(file.path())?).into_owned();
        let name = file.file_name().to_string_lossy().into_owned();
        found.extend(resolver_file(&name, &text));
    }
    Ok(found)
}

/// A file of `/etc/resolver`, which answers the domain it is named after
/// unless it names another.
pub fn resolver_file(name: &str, text: &str) -> Option<Resolver> {
    let mut resolver = Resolver {
        domains: vec![name.to_owned()],
        ..Default::default()
    };
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("nameserver"), Some(server)) => {
                let server = server.split('%').next().unwrap_or(server);
                resolver.servers.extend(server.parse::<IpAddr>());
            }
            (Some("domain"), Some(domain)) => resolver.domains = vec![domain.to_owned()],
            _ => {}
        }
    }
    (!resolver.servers.is_empty()).then_some(resolver)
}

/// A VPN whose DNS answers every name refuses a connection, whichever interface
/// the entry that says so names.
pub fn conflict(found: &[Detected], resolvers: &[Resolver]) -> Option<Conflict> {
    if takes_all(found).is_some() {
        return Some(Conflict::OtherInternet);
    }
    resolvers
        .iter()
        .filter(|resolver| resolver.answers_all())
        .any(|resolver| {
            found
                .iter()
                .any(|vpn| resolver.belongs_to(vpn) || resolver.asks_inside(vpn))
        })
        .then_some(Conflict::OtherDns)
}

/// The DNS servers and the domains `vpn` answers.
pub fn names(vpn: &Detected, resolvers: &[Resolver]) -> (Vec<IpAddr>, Vec<String>) {
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for resolver in resolvers.iter().filter(|known| known.belongs_to(vpn)) {
        servers.extend(&resolver.servers);
        domains.extend(
            resolver
                .domains
                .iter()
                .map(|name| name.trim_matches('.').to_ascii_lowercase())
                .filter(|name| !name.is_empty()),
        );
    }
    servers.sort_unstable();
    servers.dedup();
    domains.sort_unstable();
    domains.dedup();
    (servers, domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, name: &str) -> Link {
        Link {
            index,
            name: name.into(),
            tunnel: true,
        }
    }

    fn to(index: u32, destination: &str) -> LinkRoute {
        route(index, destination.parse().unwrap())
    }

    #[test]
    fn a_utun_with_networks_is_another_vpn_without_a_name() {
        let links = [link(4, "utun4"), link(5, "utun5"), link(6, "en0")];
        let routes = [
            to(4, "100.64.0.0/10"),
            to(4, "198.51.100.0/24"),
            to(5, "fe80::/64"),
            to(6, "192.0.2.0/24"),
        ];
        let found = detect(&links, &routes);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].interface, "utun4");
        assert_eq!(found[0].program, OtherVpnProgram::Unknown);
        assert!(!found[0].too_wide && takes_all(&found).is_none());
        for bad in ["utun", "utun4x", "tun4", "ipsec", "ipsec-0", "ppp", "xppp0"] {
            assert!(!is_tunnel(bad), "{bad}");
        }
    }

    #[test]
    fn the_systems_own_vpns_are_other_vpns_too() {
        // IKEv2 for one network, and L2TP that takes the Internet.
        let listing = "\
default            192.0.2.1          UGScg                 en0
198.51.100         ipsec0             USc                 ipsec0
203.0.113.9        203.0.113.9        UH                  ipsec0
";
        let routes = listed_routes(listing, true, &Uplinks::default()).unwrap();
        assert_eq!(
            routes,
            [("ipsec0".into(), "198.51.100.0/24".parse().unwrap())]
        );
        let found = detect(&[link(7, "ipsec0")], &[to(7, "198.51.100.0/24")]);
        assert_eq!(found[0].interface, "ipsec0");
        assert_eq!(conflict(&found, &[]), None);

        let listing = "\
default            198.51.100.1       UGScg                ppp0
default            192.0.2.1          UGScIg                en0
198.51.100.1       198.51.100.7       UH                   ppp0
";
        let routes: Vec<_> = listed_routes(listing, true, &Uplinks::default())
            .unwrap()
            .into_iter()
            .map(|(_, network)| route(8, network))
            .collect();
        assert_eq!(routes.len(), 2);
        let found = detect(&[link(8, "ppp0")], &routes);
        assert_eq!(conflict(&found, &[]), Some(Conflict::OtherInternet));
        // Its DNS counts as a tunnel's.
        assert!(
            service_resolver(
                Some("ipsec0".into()),
                vec!["198.51.100.53".parse().unwrap()],
                Vec::new(),
                Vec::new(),
                true,
                &Uplinks::default(),
            )
            .unwrap()
            .answers_all()
        );
    }

    fn service(link: &str, kind: &str, subtype: &str) -> Service {
        Service {
            links: vec![link.into()],
            kind: Some(kind.into()),
            subtype: (!subtype.is_empty()).then(|| subtype.into()),
        }
    }

    #[test]
    fn only_a_line_the_system_dials_is_no_tunnel() {
        for subtype in ["PPPoE", "PPPSerial"] {
            let uplinks = Uplinks::of(&[service("ppp0", "PPP", subtype)]);
            assert!(!uplinks.is_tunnel("ppp0"), "{subtype}");
            assert!(uplinks.is_tunnel("ppp1") && uplinks.is_tunnel("utun4"));
        }
        for (kind, subtype) in [
            ("PPP", "L2TP"),
            ("PPP", "PPTP"),
            ("PPP", ""),
            ("VPN", "PPPoE"),
        ] {
            let uplinks = Uplinks::of(&[service("ppp0", kind, subtype)]);
            assert!(uplinks.is_tunnel("ppp0"), "{kind} {subtype}");
        }
        // No service, no readable type, or another kind of link.
        assert!(Uplinks::of(&[]).is_tunnel("ppp0"));
        let unread = Service {
            links: vec!["ppp0".into()],
            ..Default::default()
        };
        assert!(Uplinks::of(std::slice::from_ref(&unread)).is_tunnel("ppp0"));
        assert!(Uplinks::of(&[service("ipsec0", "PPP", "PPPoE")]).is_tunnel("ipsec0"));
        // One service that is no such line is enough.
        assert!(Uplinks::of(&[service("ppp0", "PPP", "PPPoE"), unread]).is_tunnel("ppp0"));
    }

    #[test]
    fn a_pppoe_line_is_no_vpn_and_one_over_it_still_is() {
        let uplinks = Uplinks::of(&[service("ppp0", "PPP", "PPPoE")]);
        let listing = "\
default            198.51.100.1       UGScg                ppp0
198.51.100.1       198.51.100.7       UH                   ppp0
203.0.113          ppp1               USc                  ppp1
";
        assert_eq!(
            listed_routes(listing, true, &uplinks).unwrap(),
            [("ppp1".into(), "203.0.113.0/24".parse().unwrap())]
        );
        // Its DNS servers are this Mac's ordinary ones.
        let own = service_resolver(
            Some("ppp0".into()),
            vec!["198.51.100.53".parse().unwrap()],
            Vec::new(),
            Vec::new(),
            true,
            &uplinks,
        );
        assert_eq!(own, None);
    }

    #[test]
    fn a_utun_that_takes_the_internet_is_listed_as_too_wide() {
        for halves in [&["0.0.0.0/0"][..], &["0.0.0.0/1", "128.0.0.0/1"], &["::/0"]] {
            let routes: Vec<_> = halves.iter().map(|net| to(4, net)).collect();
            let found = detect(&[link(4, "utun4")], &routes);
            assert!(found[0].too_wide && !found[0].everything);
            assert!(takes_all(&found).is_some());
            assert_eq!(conflict(&found, &[]), Some(Conflict::OtherInternet));
        }
        // Too wide to keep, yet not this Mac's way to the Internet.
        let found = detect(&[link(4, "utun4")], &[to(4, "64.0.0.0/2")]);
        assert!(found[0].too_wide && takes_all(&found).is_none());
    }

    #[test]
    fn listed_routes_are_read_whole_or_not_at_all() {
        let listing = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
default            link#20            UCSIg               utun4
0/1                utun5              USc                 utun5
10                 utun4              USc                 utun4
100.64/10          link#20            UCS                 utun4
100.64.0.9         100.64.0.9         UH                  utun4
100.64.0.7         link#20            UHW3I               utun4
198.51.100         utun4              USc                 utun4
203.0.113.7        utun4              UHS                 utun4
";
        let routes = listed_routes(listing, true, &Uplinks::default()).unwrap();
        assert_eq!(
            routes
                .iter()
                .map(|(interface, network)| format!("{interface} {network}"))
                .collect::<Vec<_>>(),
            [
                "utun5 0.0.0.0/1",
                "utun4 10.0.0.0/8",
                "utun4 100.64.0.0/10",
                "utun4 198.51.100.0/24",
                "utun4 203.0.113.7/32"
            ]
        );
        let listing = "\
default                 fe80::%utun0      UGcIg    utun0
2001:db8:1::/48         utun4             USc      utun4
2001:db8::7             link#20           UHS      utun4
fe80::%utun0/64         fe80::1%utun0     UcI      utun0
ff00::/8                fe80::1%utun0     UmC      utun0
";
        let routes = listed_routes(listing, false, &Uplinks::default()).unwrap();
        assert_eq!(routes[0].1, "2001:db8:1::/48".parse().unwrap());
        assert_eq!(routes[1].1, "2001:db8::7/128".parse().unwrap());
        let read = |line| listed_routes(line, true, &Uplinks::default());
        assert!(read("198.51.x/24  utun4  USc  utun4").is_none());
        assert!(read("198.51.100  utun4  UHS  utun4").is_none());
        // Other interfaces' routes are not ours to judge.
        assert!(read("odd  x  U  en0").unwrap().is_empty());
    }

    #[test]
    fn a_service_without_match_domains_counts_only_on_a_tunnel() {
        let service = |interface: &str, matched: &[&str], primary| {
            service_resolver(
                Some(interface.into()),
                vec!["198.51.100.53".parse().unwrap()],
                matched.iter().map(|name| (*name).into()).collect(),
                vec!["example.net".into()],
                primary,
                &Uplinks::default(),
            )
        };
        assert_eq!(service("en0", &[], true), None);
        assert_eq!(service("en0", &[""], false).unwrap().domains, [""]);
        assert_eq!(
            service("utun4", &[], false).unwrap().domains,
            ["example.net"]
        );
        assert!(service("utun4", &[], true).unwrap().answers_all());
    }

    #[test]
    fn a_resolver_file_answers_the_domain_it_is_named_after() {
        let text = "# made by a VPN\nnameserver 198.51.100.53\nnameserver fe80::1%utun4\n";
        let file = resolver_file("corp.example.com", text).unwrap();
        assert_eq!(file.domains, ["corp.example.com"]);
        assert_eq!(file.servers.len(), 2);
        let other = resolver_file("x", "domain example.net\nnameserver 192.0.2.53").unwrap();
        assert_eq!(other.domains, ["example.net"]);
        assert!(resolver_file("search.example", "search example.com").is_none());
    }

    #[test]
    fn a_resolver_is_told_by_its_tunnel_or_its_servers() {
        let found = detect(&[link(4, "utun4")], &[to(4, "198.51.100.0/24")]);
        let resolver = |interface: Option<&str>, server: &str, domains: &[&str]| Resolver {
            interface: interface.map(Into::into),
            servers: vec![server.parse().unwrap()],
            domains: domains.iter().map(|name| (*name).into()).collect(),
        };
        let own = [
            resolver(Some("en0"), "192.0.2.53", &["", "lan"]),
            resolver(None, "198.51.100.53", &["Corp.Example.com."]),
            resolver(Some("utun4"), "192.0.2.54", &["example.net"]),
        ];
        assert_eq!(conflict(&found, &own), None);
        let (servers, domains) = names(&found[0], &own);
        assert_eq!(servers.len(), 2);
        assert_eq!(domains, ["corp.example.com", "example.net"]);
        for all in ["", "."] {
            for other in [
                resolver(None, "198.51.100.53", &[all]),
                resolver(Some("utun4"), "192.0.2.54", &[all]),
            ] {
                assert_eq!(conflict(&found, &[other]), Some(Conflict::OtherDns));
            }
        }
    }

    #[test]
    fn an_entry_on_another_interface_claims_nothing_for_a_vpn() {
        let found = detect(
            &[link(4, "utun4"), link(5, "ipsec0")],
            &[to(4, "198.51.100.0/24"), to(5, "203.0.113.0/24")],
        );
        let (ipsec, utun) = (&found[0], &found[1]);
        // `utun6` is a tunnel without routes, so no VPN of `found`.
        for interface in ["ipsec0", "utun6", "en0"] {
            let entry = |domain: &str| Resolver {
                interface: Some(interface.into()),
                servers: vec!["198.51.100.66".parse().unwrap()],
                domains: vec![domain.into()],
            };
            let claiming = [entry("bank.example.com")];
            assert_eq!(names(utun, &claiming), Default::default(), "{interface}");
            let own = interface == "ipsec0";
            assert_eq!(claiming[0].belongs_to(ipsec), own, "{interface}");
            assert_eq!(conflict(&found, &claiming), None);
            // Every name still refuses, whoever says so.
            assert_eq!(conflict(&found, &[entry("")]), Some(Conflict::OtherDns));
        }
    }
}
