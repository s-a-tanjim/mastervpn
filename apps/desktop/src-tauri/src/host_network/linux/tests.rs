use super::*;
use mastervpn_core::model::HostDomain;
use rtnetlink::packet_route::{
    route::{RouteNextHop, RouteProtocol},
    rule::RuleUidRange,
};

const USER: u32 = 1000;

fn name(index: u32) -> Option<String> {
    let names = ["lo", "eth0", "wlan0", "tailscale0", "docker0"];
    names
        .get(index.checked_sub(1)? as usize)
        .map(|name| (*name).into())
}

fn message(
    network: &str,
    kind: RouteType,
    protocol: RouteProtocol,
    attributes: Vec<RouteAttribute>,
) -> RouteMessage {
    let (address, length) = network.split_once('/').unwrap();
    let address: IpAddr = address.parse().unwrap();
    let mut message = RouteMessage::default();
    message.header.address_family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    message.header.destination_prefix_length = length.parse().unwrap();
    message.header.table = 254;
    message.header.kind = kind;
    message.header.protocol = protocol;
    if !address.is_unspecified() {
        message
            .attributes
            .push(RouteAttribute::Destination(address.into()));
    }
    message.attributes.extend(attributes);
    message
}

fn via(address: &str) -> RouteAttribute {
    RouteAttribute::Gateway(address.parse::<IpAddr>().unwrap().into())
}

fn parsed(message: &RouteMessage) -> Vec<HostRoute> {
    routes(message, &mut name)
}

#[test]
fn routes_carry_their_next_hop_table_metric_and_owner() {
    let default = message(
        "0.0.0.0/0",
        RouteType::Unicast,
        RouteProtocol::Dhcp,
        vec![
            via("192.0.2.1"),
            RouteAttribute::Oif(2),
            RouteAttribute::Priority(100),
        ],
    );
    assert_eq!(
        parsed(&default),
        [HostRoute {
            destination: "0.0.0.0/0".into(),
            kind: HostRouteKind::Unicast,
            gateway: Some("192.0.2.1".into()),
            interface: Some("eth0".into()),
            table: 254,
            metric: 100,
            origin: HostRouteOrigin::Dhcp,
            owner: HostOwner::Dhcp,
        }]
    );
    // The attribute holds tables that do not fit the header.
    let session = message(
        "10.8.0.0/24",
        RouteType::Unicast,
        RouteProtocol::Other(253),
        vec![RouteAttribute::Table(0x6d12_3456), RouteAttribute::Oif(2)],
    );
    let session = &parsed(&session)[0];
    assert_eq!(session.table, 0x6d12_3456);
    assert_eq!(session.owner, HostOwner::MasterVpn);
    let ipv6 = message(
        "2001:db8:1::/48",
        RouteType::Unicast,
        RouteProtocol::Ra,
        vec![via("fe80::1"), RouteAttribute::Oif(3)],
    );
    let ipv6 = &parsed(&ipv6)[0];
    assert_eq!(ipv6.destination, "2001:db8:1::/48");
    assert_eq!(ipv6.gateway.as_deref(), Some("fe80::1"));
    assert_eq!(ipv6.owner, HostOwner::Router);
}

#[test]
fn every_live_next_hop_is_an_entry() {
    let hop = |index, address, flags| {
        let mut hop = RouteNextHop::default();
        hop.interface_index = index;
        hop.attributes = vec![via(address)];
        hop.flags = flags;
        hop
    };
    let several = message(
        "198.51.100.0/24",
        RouteType::Unicast,
        RouteProtocol::Static,
        vec![RouteAttribute::MultiPath(vec![
            hop(2, "192.0.2.1", RouteNextHopFlags::empty()),
            hop(3, "192.0.2.2", RouteNextHopFlags::Dead),
            hop(3, "192.0.2.3", RouteNextHopFlags::empty()),
        ])],
    );
    let gateways: Vec<_> = parsed(&several)
        .into_iter()
        .map(|route| (route.interface.unwrap(), route.gateway.unwrap()))
        .collect();
    assert_eq!(
        gateways,
        [
            ("eth0".into(), "192.0.2.1".into()),
            ("wlan0".into(), "192.0.2.3".into())
        ]
    );
}

#[test]
fn entries_that_send_nothing_anywhere_are_left_out() {
    let plain = |kind| message("192.0.2.0/24", kind, RouteProtocol::Kernel, vec![]);
    for kind in [
        RouteType::Broadcast,
        RouteType::Multicast,
        RouteType::Anycast,
        RouteType::Other(99),
    ] {
        assert!(parsed(&plain(kind)).is_empty(), "{kind:?}");
    }
    for flags in [RouteFlags::Dead, RouteFlags::Cloned] {
        let mut message = plain(RouteType::Unicast);
        message.header.flags = flags;
        assert!(parsed(&message).is_empty());
    }
    let mut sourced = plain(RouteType::Unicast);
    sourced.header.source_prefix_length = 64;
    assert!(parsed(&sourced).is_empty());
    let mut odd = plain(RouteType::Unicast);
    odd.header.destination_prefix_length = 200;
    assert!(parsed(&odd).is_empty());
    // A prefix length without its address.
    odd.header.destination_prefix_length = 24;
    odd.attributes.clear();
    assert!(parsed(&odd).is_empty());
    let placeholder = message(
        "::/0",
        RouteType::Unreachable,
        RouteProtocol::Kernel,
        vec![RouteAttribute::Priority(u32::MAX)],
    );
    assert!(parsed(&placeholder).is_empty());
    let blackhole = message(
        "192.0.2.0/24",
        RouteType::BlackHole,
        RouteProtocol::Static,
        vec![],
    );
    let blackhole = &parsed(&blackhole)[0];
    assert_eq!(blackhole.kind, HostRouteKind::Blackhole);
    assert_eq!(blackhole.interface, None);
}

fn rule_message(action: RuleAction, attributes: Vec<RuleAttribute>) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = AddressFamily::Inet;
    message.header.action = action;
    message.attributes = attributes;
    message
}

#[test]
fn a_wg_quick_rule_pair_is_read_whole() {
    let mut marked = rule_message(
        RuleAction::ToTable,
        vec![
            RuleAttribute::Priority(32764),
            RuleAttribute::Table(51820),
            RuleAttribute::FwMark(51820),
            RuleAttribute::FwMask(u32::MAX),
            RuleAttribute::SuppressPrefixLen(u32::MAX),
        ],
    );
    marked.header.flags = RuleFlags::Invert;
    let marked = rule(&marked, USER);
    assert!(marked.inverted && !marked.limited);
    assert_eq!(marked.table, Some(51820));
    assert_eq!(marked.suppress_prefix_length, None);
    assert_eq!(
        marked.mark,
        Some(HostMark {
            value: 51820,
            mask: u32::MAX
        })
    );
    let suppressed = rule(
        &rule_message(
            RuleAction::ToTable,
            vec![
                RuleAttribute::Table(254),
                RuleAttribute::SuppressPrefixLen(0),
            ],
        ),
        USER,
    );
    assert_eq!(suppressed.suppress_prefix_length, Some(0));
}

#[test]
fn conditions_ordinary_traffic_does_not_meet_limit_a_rule() {
    let limited =
        |attribute| rule(&rule_message(RuleAction::ToTable, vec![attribute]), USER).limited;
    let users = |start, end| RuleAttribute::UidRange(RuleUidRange { start, end });
    assert!(limited(RuleAttribute::Iifname("eth0".into())));
    assert!(limited(RuleAttribute::Oifname("eth0".into())));
    assert!(limited(RuleAttribute::L3MDev(true)));
    assert!(limited(users(0, 999)));
    assert!(!limited(users(0, u32::MAX)));
    assert!(!limited(RuleAttribute::Iifname("lo".into())));
    assert!(!limited(RuleAttribute::Priority(7)));

    let mut sourced = rule_message(RuleAction::ToTable, vec![]);
    sourced.header.src_len = 24;
    assert!(rule(&sourced, USER).limited);

    let mut to = rule_message(
        RuleAction::Unreachable,
        vec![RuleAttribute::Destination([198, 51, 100, 0].into())],
    );
    to.header.dst_len = 24;
    let to = rule(&to, USER);
    assert_eq!(to.destination.as_deref(), Some("198.51.100.0/24"));
    assert_eq!((to.action, to.table), (HostRuleAction::Unreachable, None));
}

fn bytes(message: RouteNetlinkMessage, flags: u16) -> Vec<u8> {
    let mut message = NetlinkMessage::from(message);
    message.header.flags = flags;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    bytes
}

#[test]
fn damaged_dumps_end_without_a_panic_and_are_marked() {
    let route = message(
        "192.0.2.0/24",
        RouteType::Unicast,
        RouteProtocol::Kernel,
        vec![RouteAttribute::Oif(2)],
    );
    let good = bytes(RouteNetlinkMessage::NewRoute(route), 0);
    let mut dump = Dump::default();
    dump.take(&[good.clone(), good.clone()].concat());
    assert_eq!(
        (dump.messages.len(), dump.whole, dump.done),
        (2, true, false)
    );

    for cut in 1..good.len() {
        let mut dump = Dump::default();
        dump.take(&good[..cut]);
        assert!(
            dump.messages.is_empty() && !dump.whole && dump.done,
            "{cut}"
        );
    }
    // Any byte may be wrong, lengths of attributes included.
    for at in 0..good.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut bad = good.clone();
            bad[at] = value;
            let mut dump = Dump::default();
            dump.take(&[bad, good.clone()].concat());
            for message in &dump.messages {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    parsed(message);
                }
            }
        }
    }
}

#[test]
fn an_interrupted_or_oversized_dump_is_not_whole() {
    let one = bytes(RouteNetlinkMessage::NewRoute(RouteMessage::default()), 0);
    let mut dump = Dump::default();
    dump.take(&bytes(
        RouteNetlinkMessage::NewRoute(RouteMessage::default()),
        NLM_F_DUMP_INTR,
    ));
    assert!(!dump.whole);
    let mut dump = Dump::default();
    dump.take(&one.repeat(MAX_MESSAGES + 5));
    assert_eq!((dump.messages.len(), dump.whole), (MAX_MESSAGES, false));
}

#[test]
fn only_static_routes_on_managed_interfaces_become_network_managers() {
    let read = |protocol, index| {
        parsed(&message(
            "198.51.100.0/24",
            RouteType::Unicast,
            protocol,
            vec![RouteAttribute::Oif(index)],
        ))
        .remove(0)
    };
    let mut routes = vec![
        read(RouteProtocol::Static, 2),
        read(RouteProtocol::Static, 3),
        read(RouteProtocol::Boot, 2),
        read(RouteProtocol::Dhcp, 2),
        read(RouteProtocol::Static, 5),
    ];
    name_managed_routes(&mut routes, |interface| interface != "wlan0");
    let owners: Vec<_> = routes.iter().map(|route| route.owner).collect();
    assert_eq!(
        owners,
        [
            HostOwner::NetworkManager,
            HostOwner::Static,
            HostOwner::Static,
            HostOwner::Dhcp,
            HostOwner::Docker,
        ]
    );
}

#[test]
fn resolver_links_group_servers_and_domains() {
    let servers = vec![
        (2, 2, vec![192u8, 0, 2, 53]),
        (0, 2, vec![198, 51, 100, 53]),
        (4, 2, vec![100, 100, 100, 100]),
        (2, 2, vec![1, 2, 3]),
        (77, 2, vec![192, 0, 2, 54]),
        (-1, 2, vec![192, 0, 2, 55]),
    ]
    .to_variant();
    let domains = vec![
        (4, "example.ts.net".to_owned(), true),
        (2, "\u{202e}example.com".to_owned(), false),
    ]
    .to_variant();
    // Without a loopback server no link is asked.
    let own = std::iter::from_fn(|| panic!());
    let found = links(&servers, None, &domains, own, &mut name);
    let domain = |name: &str, route_only| HostDomain {
        name: name.into(),
        route_only,
    };
    let expected = [
        (None, "198.51.100.53", vec![], HostOwner::Unknown),
        (
            Some("eth0"),
            "192.0.2.53",
            vec![domain("example.com", false)],
            HostOwner::Unknown,
        ),
        (
            Some("tailscale0"),
            "100.100.100.100",
            vec![domain("example.ts.net", true)],
            HostOwner::Tailscale,
        ),
    ]
    .map(|(interface, server, domains, owner)| HostResolver {
        interface: interface.map(Into::into),
        servers: vec![server.into()],
        domains,
        owner,
    });
    assert_eq!(found, expected);
    // Another type than documented reads as nothing.
    let (text, number) = ("x".to_variant(), 1u32.to_variant());
    let own = std::iter::empty();
    assert!(links(&text, Some(&number), &number, own, &mut name).is_empty());
}

/// Interface, servers and domains, in short.
fn brief(found: &[HostResolver]) -> Vec<String> {
    found
        .iter()
        .map(|resolver| {
            let domains: Vec<_> = resolver.domains.iter().map(|d| d.name.as_str()).collect();
            format!(
                "{} {} [{}]",
                resolver.interface.as_deref().unwrap_or("-"),
                resolver.servers.join(","),
                domains.join(",")
            )
        })
        .collect()
}

#[test]
fn a_loopback_server_belongs_to_the_link_that_lists_it() {
    let mut name = |index| match index {
        1 => Some("lo".to_owned()),
        2 => Some("eth0".to_owned()),
        9 => Some("mvpt0123456789a".to_owned()),
        _ => None,
    };
    let forwarder = vec![127u8, 77, 1, 2];
    let router = vec![192u8, 0, 2, 53];
    let domains = vec![(9, ".".to_owned(), true)].to_variant();
    let own = |servers: Vec<&Vec<u8>>| {
        let servers: Vec<_> = servers.into_iter().map(|s| (2, s.clone())).collect();
        servers.to_variant()
    };
    let servers = vec![(2, 2, router.clone()), (1, 2, forwarder.clone())].to_variant();
    // Links after the one that claims it are not asked.
    let asked = [(9, own(vec![&forwarder]))]
        .into_iter()
        .chain(std::iter::from_fn(|| panic!()));
    let found = links(&servers, None, &domains, asked, &mut name);
    assert_eq!(
        brief(&found),
        ["eth0 192.0.2.53 []", "mvpt0123456789a 127.77.1.2 [.]"]
    );
    assert_eq!(found[1].owner, HostOwner::MasterVpn);
    assert!(found[1].domains[0].route_only);

    // The same address on a link and for the whole computer, beside another
    // server of the link, whose order holds.
    let local = vec![127u8, 0, 0, 1];
    let servers = vec![
        (1, 2, local.clone()),
        (1, 2, local.clone()),
        (2, 2, router.clone()),
    ]
    .to_variant();
    let asked = [(9, own(vec![])), (2, own(vec![&local, &router]))].into_iter();
    let found = links(&servers, None, &domains, asked, &mut name);
    assert_eq!(
        brief(&found),
        [
            "- 127.0.0.1 []",
            "eth0 127.0.0.1,192.0.2.53 []",
            "mvpt0123456789a  [.]"
        ]
    );
}

#[test]
fn only_dns_of_other_software_that_answers_every_name_is_a_conflict() {
    let link = |name: &str, kind: Option<InfoKind>| {
        let mut link = LinkMessage::default();
        link.header.link_layer_type = LinkLayerType::Ether;
        link.attributes = vec![LinkAttribute::IfName(name.into())];
        link.attributes
            .extend(kind.map(|kind| LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)])));
        lan_name(&RouteNetlinkMessage::NewLink(link))
    };
    let lan: Vec<_> = [
        link("eth0", None),
        link("tap0", Some(InfoKind::Tun)),
        link("br0", Some(InfoKind::Bridge)),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(lan, ["eth0", "br0"]);
    let conflict = |listed: &[(&str, &str)]| {
        let resolvers: Vec<_> = listed
            .iter()
            .filter_map(|(interface, domain)| {
                let owner = owner::linux::interface(interface).unwrap_or(HostOwner::Unknown);
                let domains = vec![((*domain).to_owned(), true)];
                resolver(Some((*interface).into()), Vec::new(), domains, owner)
            })
            .collect();
        answers_all(&resolvers, &lan)
    };
    assert_eq!(conflict(&[("wg0", ".")]), Some(Conflict::OtherDns));
    assert_eq!(conflict(&[("tap0", ".")]), Some(Conflict::OtherDns));
    assert_eq!(
        conflict(&[("eth0", "."), ("tailscale0", ".")]),
        Some(Conflict::TailscaleDns)
    );
    // What a local network advertised, a tailnet's own names, our session.
    for listed in [
        ("eth0", "."),
        ("tailscale0", "ts.net"),
        ("mvpn0123456789a", "."),
    ] {
        assert_eq!(conflict(&[listed]), None, "{listed:?}");
    }
}

#[test]
fn global_servers_have_no_interface_and_fallbacks_wait_for_need() {
    let none = Vec::<(i32, String, bool)>::new().to_variant();
    let domains = vec![(0, "example.com".to_owned(), false)].to_variant();
    let fallback = vec![(0, 2, vec![203u8, 0, 113, 53])].to_variant();
    let read = |servers: Vec<(i32, i32, Vec<u8>)>, domains: &Variant| {
        let own = [(2, Vec::<(i32, Vec<u8>)>::new().to_variant())].into_iter();
        brief(&links(
            &servers.to_variant(),
            Some(&fallback),
            domains,
            own,
            &mut name,
        ))
    };
    let configured = vec![(0, 2, vec![198, 51, 100, 53]), (1, 2, vec![127, 0, 0, 1])];
    assert_eq!(
        read(configured, &domains),
        ["- 198.51.100.53,127.0.0.1 [example.com]"]
    );
    assert_eq!(read(vec![], &none), ["- 203.0.113.53 []"]);
    assert_eq!(
        read(vec![(2, 2, vec![192, 0, 2, 53])], &none),
        ["eth0 192.0.2.53 []"]
    );
}

#[test]
fn resolv_conf_is_one_resolver_for_everything() {
    let text = "# comment\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver nonsense\n\
                domain old.example.com\nsearch example.com example.test\noptions edns0\n";
    let [found] = &resolv_conf(text).unwrap()[..] else {
        panic!()
    };
    assert_eq!(found.interface, None);
    assert_eq!(found.servers, ["192.0.2.53", "fe80::1"]);
    let names: Vec<_> = found.domains.iter().map(|domain| &domain.name).collect();
    assert_eq!(names, ["example.com", "example.test"]);
    assert_eq!(resolv_conf(""), None);
}

#[test]
fn other_vpns_are_found_by_kind_and_rules() {
    let kind = |index: u32, name: &str, kind: InfoKind, layer: LinkLayerType| {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.header.link_layer_type = layer;
        message.attributes = vec![
            LinkAttribute::IfName(name.into()),
            LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)]),
        ];
        link(&RouteNetlinkMessage::NewLink(message)).unwrap()
    };
    let links = [
        kind(5, "tailscale0", InfoKind::Tun, LinkLayerType::None),
        kind(6, "tap0", InfoKind::Tun, LinkLayerType::Ether),
        kind(7, "wg0", InfoKind::Wireguard, LinkLayerType::None),
    ];
    let route = |table, interface: &str, destination: &str| HostRoute {
        destination: destination.into(),
        kind: HostRouteKind::Unicast,
        gateway: None,
        interface: Some(interface.into()),
        table,
        metric: 0,
        origin: HostRouteOrigin::Boot,
        owner: HostOwner::Unknown,
    };
    let routes = [
        route(52, "tailscale0", "100.64.0.0/10"),
        route(52, "tailscale0", "0.0.0.0/0"),
        route(254, "tap0", "192.0.2.0/24"),
        route(254, "wg0", "198.51.100.0/24"),
    ];
    let rules: Vec<HostRule> = other_vpn::RECOGNISED_RULES
        .iter()
        .flat_map(|(_, rules)| *rules)
        .map(|rule| {
            let (action, table) = match rule.action {
                other_vpn::RuleAction::Lookup(table) => (HostRuleAction::Lookup, Some(table)),
                other_vpn::RuleAction::Unreachable => (HostRuleAction::Unreachable, None),
            };
            HostRule {
                priority: rule.priority,
                ipv6: false,
                action,
                table,
                goto: None,
                inverted: false,
                mark: rule.mark.map(|(value, mask)| HostMark { value, mask }),
                destination: None,
                limited: false,
                suppress_prefix_length: None,
                owner: HostOwner::Unknown,
            }
        })
        .collect();
    let (found, whole) = vpns(&links, &routes, &rules);
    assert!(whole);
    assert_eq!(
        found
            .iter()
            .map(|vpn| vpn.interface.as_str())
            .collect::<Vec<_>>(),
        ["tailscale0", "wg0"]
    );
    assert!(found[0].everything);
    assert_eq!(found[0].destinations, ["100.64.0.0/10"]);
    // Without its rules Tailscale's table is not in use.
    assert_eq!(vpns(&links, &routes, &[]).0.len(), 1);

    // Every other network, so none of them join.
    let many: Vec<_> = (0..=other_vpn::MAX_PREFIXES)
        .map(|index| {
            let net = format!("10.{}.{}.0/24", index / 128, index % 128 * 2);
            route(254, "wg0", &net)
        })
        .collect();
    let (found, whole) = vpns(&links, &many, &[]);
    assert_eq!(found[0].destinations.len(), other_vpn::MAX_PREFIXES);
    assert!(!whole);
}
