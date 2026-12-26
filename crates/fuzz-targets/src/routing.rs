use crate::input::Input;
use ipnet::IpNet;
use mastervpn_core::{
    app_rules::{AppMode, AppRules},
    domain::{
        AutomaticNames, DomainExit, DomainPattern, DomainRules,
        lookup::{BLOCKED_ID, LookupRoutes, LookupTarget, NETWORK_ID, TUNNEL_ID},
        normalize_query_name, reverse_network,
    },
    model::DnsChoice,
    other_vpn::{
        Detected, Link, LinkRoute, MAX_INTERFACE, MAX_PREFIXES, OtherVpnProgram, TAILSCALE_TABLE,
        detect, macos, registry_name, takes_internet, valid_interface, windows,
    },
    policy::{RoutePlan, RouteSelection, is_local_address},
};
use mastervpn_ipc::DomainSelection;
use std::net::IpAddr;

/// A name under `name` that no other pattern is likely to hold.
fn below(name: &str) -> String {
    format!("mvpn-fuzz.{name}")
}

fn assert_pattern(pattern: &DomainPattern) {
    let name = pattern.name();
    assert_eq!(normalize_query_name(name).as_deref(), Some(name));
    assert!(name.parse::<IpAddr>().is_err());
    assert_eq!(
        DomainPattern::parse_rule(&pattern.to_string()).as_ref(),
        Ok(pattern)
    );
    assert!(pattern.matches(&below(name)));
}

/// Input: the routing map of a connect request, as the JSON array
/// `[domains, destinations, dns]`.
pub fn connect_map(data: &[u8]) -> bool {
    let Ok((domains, destinations, dns)) =
        serde_json::from_slice::<(DomainSelection, Vec<String>, DnsChoice)>(data)
    else {
        return false;
    };
    let rules = DomainRules::compile(&domains.tunnel, &domains.direct, &domains.fixed);
    let lookups = LookupRoutes::compile(&dns);
    let selection = RouteSelection::from_request(Some(&destinations), !domains.tunnel.is_empty());
    let (Ok(rules), Ok(lookups), Ok(RouteSelection::Include(networks))) =
        (rules, lookups, selection)
    else {
        return false;
    };
    for (patterns, exit) in [
        (rules.tunnel(), DomainExit::Tunnel),
        (rules.direct(), DomainExit::Direct),
    ] {
        for pattern in patterns {
            assert_pattern(pattern);
            assert_eq!(rules.exit_for(&below(pattern.name())), Some(exit));
        }
    }
    for assignment in &dns.assignments {
        let target = match assignment.resolver.as_str() {
            TUNNEL_ID => LookupTarget::Tunnel,
            NETWORK_ID => LookupTarget::Network,
            BLOCKED_ID => LookupTarget::Blocked,
            id => LookupTarget::Custom(
                lookups
                    .resolvers()
                    .iter()
                    .position(|resolver| resolver.id == id)
                    .unwrap(),
            ),
        };
        for text in &assignment.patterns {
            let pattern = DomainPattern::parse_rule(text).unwrap();
            assert_pattern(&pattern);
            let wired = lookups.wired(&rules, &below(pattern.name()));
            assert_eq!(wired, Some(Some(target)));
        }
    }
    let Ok(plan) = RoutePlan::from_destinations(&networks) else {
        return false;
    };
    let Ok(plan) = lookups.route(plan, rules.fixed(), &[], &[], |_| true) else {
        return false;
    };
    let within = |networks: &[IpNet], server: IpAddr| {
        networks.iter().any(|network| network.contains(&server))
    };
    for server in lookups.servers(DomainExit::Tunnel) {
        assert!(within(plan.destinations(), server));
    }
    for server in lookups.servers(DomainExit::Direct) {
        assert!(!(within(rules.fixed(), server) && within(networks.as_slice(), server)));
    }
    true
}

/// Input: domains, one a line, that a VPN server, a network's DHCP server or
/// another VPN claims.
pub fn claimed_names(data: &[u8]) -> bool {
    let claims: Vec<String> = String::from_utf8_lossy(data)
        .split('\n')
        .map(str::to_owned)
        .collect();
    let names = AutomaticNames::new(&claims, &claims);
    // Only a network's own list may hold a single label.
    assert!(
        names
            .vpn()
            .iter()
            .all(|pattern| pattern.name().contains('.'))
    );
    for pattern in names.vpn() {
        assert_pattern(pattern);
        assert_eq!(
            names.exit_for(&below(pattern.name())),
            Some(DomainExit::Tunnel)
        );
        if registry_name(pattern.name()) {
            assert_eq!(pattern.name().matches('.').count(), 1);
        }
        if let Some(network) = reverse_network(pattern.name()) {
            assert_eq!(network, network.trunc());
        }
    }
    for pattern in names.network() {
        assert!(names.exit_for(&below(pattern.name())).is_some());
    }
    !names.vpn().is_empty()
}

fn route(input: &mut Input) -> Option<LinkRoute> {
    let table = match input.u8() {
        0 => 254,
        1 => TAILSCALE_TABLE,
        other => u32::from(other),
    };
    let index = u32::from(input.u8());
    let length = input.u8();
    // The high bit is the family; a routing table holds no longer prefix.
    let address = if length & 0x80 == 0 {
        IpAddr::from(input.array::<4>())
    } else {
        IpAddr::from(input.array::<16>())
    };
    // A dump may carry host bits; `detect` has to drop them.
    let bits = if address.is_ipv4() { 33 } else { 129 };
    let destination = IpNet::new(address, (length & 0x7f) % bits).ok()?;
    Some(LinkRoute {
        table,
        index,
        destination,
    })
}

/// Input: what other programs set up, as each system lists it. In bytes:
/// whether Tailscale's rules are complete, the links, then routes to the end.
/// The same input is also a `netstat` listing and a file of `/etc/resolver`
/// on macOS, and an NRPT rule's servers on the first line with its names below
/// on Windows.
pub fn other_vpns(data: &[u8]) -> bool {
    let mut input = Input::new(data);
    let tailscale = input.u8() & 1 == 1;
    let links: Vec<Link> = (0..input.u8() % 16)
        .map(|_| {
            let index = u32::from(input.u8());
            let tunnel = input.u8() & 1 == 1;
            let length = usize::from(input.u8() % 20);
            Link {
                index,
                tunnel,
                name: String::from_utf8_lossy(input.take(length)).into_owned(),
            }
        })
        .collect();
    let mut routes = Vec::new();
    while !input.is_empty() {
        routes.extend(route(&mut input));
    }
    let found = detect(&links, &routes, tailscale);
    assert!(found.is_sorted_by(|left, right| left.interface <= right.interface));
    for vpn in &found {
        assert!(valid_interface(&vpn.interface));
        assert!(
            links
                .iter()
                .any(|link| link.tunnel && link.index == vpn.index && link.name == vpn.interface)
        );
        assert_eq!(vpn.destinations, IpNet::aggregate(&vpn.destinations));
        // Only networks the link itself routes.
        assert!(vpn.destinations.iter().all(|network| {
            routes
                .iter()
                .any(|route| route.index == vpn.index && network.contains(&route.destination))
        }));
        if vpn.program == OtherVpnProgram::Tailscale {
            assert!(tailscale);
        } else {
            assert!(!vpn.everything && !RoutePlan::carries_internet(&vpn.destinations));
        }
        assert_pinnable(vpn);
    }
    let text = String::from_utf8_lossy(data);
    let on_macos = macos_vpns(&links, &routes, &text);
    let on_windows = windows_vpns(&links, &routes, &text, tailscale);
    !found.is_empty() || on_macos || on_windows
}

/// What a session may leave reachable is few networks and not the Internet.
fn assert_pinnable(vpn: &Detected) {
    if !vpn.everything && !vpn.too_wide {
        assert!((1..=MAX_PREFIXES).contains(&vpn.destinations.len()));
        assert!(!takes_internet(&vpn.destinations));
    }
}

fn macos_vpns(links: &[Link], routes: &[LinkRoute], text: &str) -> bool {
    let mut found = macos::detect(links, routes);
    // This Mac dials its line to the Internet as ppp0.
    let uplinks = macos::Uplinks::of(&[macos::Service {
        links: vec!["ppp0".into()],
        kind: Some("PPP".into()),
        subtype: Some("PPPoE".into()),
    }]);
    for ipv4 in [true, false] {
        let listed = macos::listed_routes(text, ipv4, &uplinks).unwrap_or_default();
        assert!(
            listed
                .iter()
                .all(|(name, _)| name != "ppp0" && uplinks.is_tunnel(name))
        );
        let links: Vec<Link> = (1..)
            .zip(&listed)
            .map(|(index, (name, _))| Link {
                index,
                name: name.clone(),
                tunnel: true,
            })
            .collect();
        let routes: Vec<LinkRoute> = (1..)
            .zip(&listed)
            .map(|(index, (_, network))| macos::route(index, *network))
            .collect();
        found.extend(macos::detect(&links, &routes));
    }
    for vpn in &found {
        assert!(macos::is_tunnel(&vpn.interface));
        assert_eq!(vpn.destinations, IpNet::aggregate(&vpn.destinations));
        assert_pinnable(vpn);
    }
    let resolver = macos::resolver_file("example.com", text);
    if let Some(resolver) = &resolver {
        assert!(!resolver.servers.is_empty() && resolver.domains.len() == 1);
    }
    !found.is_empty() || resolver.is_some()
}

/// The links as adapters: tunnels of every origin.
fn windows_vpns(links: &[Link], routes: &[LinkRoute], text: &str, tailscale: bool) -> bool {
    let (servers, names) = text.split_once('\n').unwrap_or((text, ""));
    let stored = windows::StoredRule {
        version: Some(2),
        names: Some(names.replace('\n', "\0")),
        servers: Some(servers.to_owned()),
        options: Some(8),
        ..Default::default()
    };
    let rule = stored.rule();
    let mut rules = windows::NameRules::default();
    let claims = rules.add(windows::NAME_RULES, "rule", &stored);
    if let Some(rule) = &rule {
        assert!(!rule.servers.is_empty() && rule.names.iter().all(|name| !name.is_empty()));
    }
    let adapters: Vec<windows::Adapter> = links
        .iter()
        .map(|link| windows::Adapter {
            index: link.index,
            name: link.name.clone(),
            guid: if tailscale {
                "{37217669-42DA-4657-A55B-0D995D328250}".into()
            } else {
                String::new()
            },
            // IF_TYPE_PROP_VIRTUAL, or IF_TYPE_PPP.
            kind: if link.tunnel { 53 } else { 23 },
            origin: match (link.tunnel, link.index % 2) {
                (false, _) => windows::Origin::Dialled,
                (true, 0) => windows::Origin::Installed {
                    driver: "wintun".into(),
                },
                (true, _) => windows::Origin::Unidentified,
            },
            addresses: routes
                .first()
                .map(|route| route.destination.addr())
                .into_iter()
                .collect(),
            dns: rule.iter().flat_map(|rule| rule.servers.clone()).collect(),
            suffix: link.name.clone(),
        })
        .collect();
    let routes: Vec<(u32, IpNet)> = routes
        .iter()
        .map(|route| (route.index, route.destination))
        .collect();
    let found = windows::find(&adapters, &routes, &rules);
    for other in &found {
        let name = &other.vpn.interface;
        assert!((1..=MAX_INTERFACE).contains(&name.len()) && !name.contains(char::is_control));
        assert!(!name.to_ascii_lowercase().starts_with("mastervpn"));
        // One that may be anyone's is never taken for Tailscale's.
        assert!(other.keepable() || other.vpn.program != OtherVpnProgram::Tailscale);
        assert!(other.keepable() || (other.domains.is_empty() && other.servers.is_empty()));
        for domain in &other.domains {
            assert!(!domain.is_empty() && domain.trim_matches('.') == domain);
        }
        assert_pinnable(&other.vpn);
    }
    !found.is_empty() || claims
}

/// Input: a session's app rules as JSON, as its journal keeps them. Accepted
/// ones name an ordinary user and leave a tunnel-only app no public address.
pub fn app_rules(data: &[u8]) -> bool {
    let Ok(rules) = serde_json::from_slice::<AppRules>(data) else {
        return false;
    };
    if !rules.valid() {
        return false;
    }
    assert!(rules.user != 0);
    assert!(rules.mode == AppMode::TunnelOnly || rules.local.is_empty());
    for network in &rules.local {
        assert!(is_local_address(network.network()) && is_local_address(network.broadcast()));
    }
    assert_eq!(
        AppRules::new(rules.mode, rules.user, &rules.local).as_ref(),
        Some(&rules)
    );
    true
}
