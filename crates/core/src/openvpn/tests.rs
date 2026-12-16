use super::*;
use abi::{Address, Dns, Route};

fn raw(value: &str) -> Ip {
    let mut result = Ip::default();
    match value.parse::<IpAddr>().unwrap() {
        IpAddr::V4(address) => {
            result.family = 4;
            result.bytes[..4].copy_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            result.family = 6;
            result.bytes = address.octets();
        }
    }
    result
}

fn fixture() -> TunOffer {
    let mut offer = TunOffer {
        generation: 7,
        state: 2,
        mtu: 1400,
        route_metric: -1,
        allow_ipv4: 1,
        allow_ipv6: 1,
        remote: raw("198.51.100.1"),
        address_count: 2,
        route_count: 2,
        dns_count: 2,
        ..TunOffer::default()
    };
    offer.addresses[0] = Address {
        local: raw("10.8.0.2"),
        prefix: 24,
        gateway: raw("10.8.0.1"),
        net30: 0,
    };
    offer.addresses[1] = Address {
        local: raw("fd00::2"),
        prefix: 64,
        gateway: raw("fd00::1"),
        net30: 0,
    };
    offer.routes[0] = Route {
        network: raw("10.0.0.0"),
        prefix: 8,
        metric: -1,
        exclude: 0,
    };
    offer.routes[1] = Route {
        network: raw("fd00::"),
        prefix: 8,
        metric: 30,
        exclude: 0,
    };
    offer.dns[0] = Dns {
        address: raw("10.8.0.1"),
        priority: 10,
    };
    offer.dns[1] = Dns {
        address: raw("fd00::1"),
        priority: -1,
    };
    offer
}

fn compile(offer: &TunOffer, routes: &[&str]) -> Result<TunPlan, TunPolicyError> {
    TunPlan::compile(
        offer,
        &routes
            .iter()
            .map(|route| route.parse().unwrap())
            .collect::<Vec<_>>(),
        "198.51.100.1".parse().unwrap(),
    )
}
fn split(offer: &TunOffer) -> Result<TunPlan, TunPolicyError> {
    compile(offer, &["10.0.0.0/8", "fd00::/8"])
}

#[test]
fn owned_split_plan_keeps_generation_addresses_and_priority_ordered_dns() {
    let mut offer = fixture();
    let plan = split(&offer).unwrap();
    offer.addresses[0].local = raw("192.0.2.5");
    offer.generation = 8;
    assert_ne!(plan.generation(), offer.generation);
    assert_ne!(
        plan.addresses()[0].address.addr(),
        ip(offer.addresses[0].local).unwrap()
    );
    assert_eq!(plan.generation(), 7);
    assert_eq!(plan.mtu(), 1400);
    assert_eq!(plan.remote(), "198.51.100.1".parse::<IpAddr>().unwrap());
    assert_eq!(plan.addresses()[0].address.to_string(), "10.8.0.2/24");
    assert_eq!(
        plan.addresses()[0].gateway,
        Some("10.8.0.1".parse().unwrap())
    );
    assert_eq!(
        plan.dns().servers(),
        &[
            "fd00::1".parse::<IpAddr>().unwrap(),
            "10.8.0.1".parse().unwrap()
        ]
    );
    assert_eq!(plan.destinations().len(), 2);
}

#[test]
fn full_tunnel_requires_explicit_dual_stack_selection_and_addresses() {
    let mut offer = fixture();
    offer.redirect_ipv4 = 1;
    offer.redirect_ipv6 = 1;
    offer.redirect_flags = 1 | 2 | 16 | 256 | 512;
    // A narrower selection inside the redirect stays split.
    assert_eq!(split(&offer).unwrap().destinations().len(), 2);
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert!(
        plan.destinations()
            .iter()
            .all(|route| route.prefix_len() == 0)
    );
    assert!(plan.carries(true) && plan.carries(false));
}

#[test]
fn an_ipv4_only_server_carries_the_ipv4_part_and_leaves_ipv6_to_be_blocked() {
    // Like VPN Gate: one IPv4 address, redirect-gateway for IPv4, no IPv6.
    let mut offer = fixture();
    offer.address_count = 1;
    offer.route_count = 0;
    offer.redirect_ipv4 = 1;
    offer.redirect_flags = 1 | 2 | 256;
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert_eq!(
        plan.destinations(),
        &["0.0.0.0/0".parse::<IpNet>().unwrap()]
    );
    assert!(plan.carries(true) && !plan.carries(false));
    // The IPv6 resolver is unreachable through this tunnel, so it is skipped.
    assert_eq!(
        plan.dns().servers(),
        &["10.8.0.1".parse::<IpAddr>().unwrap()]
    );
    // A selection with nothing the tunnel can carry is still refused.
    assert_eq!(
        compile(&offer, &["::/0"]).err(),
        Some(PolicyError::AddressFamily.into())
    );
    // An IPv6 address without any IPv6 route does not carry IPv6 either.
    offer.address_count = 2;
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert!(!plan.carries(false));
    // Without a reachable resolver in a carried family, DNS is still required.
    offer.dns[0] = offer.dns[1];
    offer.dns_count = 1;
    assert_eq!(
        compile(&offer, &["0.0.0.0/0", "::/0"]).err(),
        Some(PolicyError::DnsRequired.into())
    );
}

#[test]
fn the_selection_decides_the_routes_whatever_the_server_offers() {
    let mut offer = fixture();
    let destinations = |offer: &TunOffer, selected: &[&str]| {
        compile(offer, selected)
            .unwrap()
            .destinations()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    // Narrower than offered: exactly the user's destinations, none unoffered.
    let narrowed = compile(&offer, &["10.8.0.0/16", "fd00::/8"]).unwrap();
    assert_eq!(
        destinations(&offer, &["10.8.0.0/16", "fd00::/8"]),
        ["10.8.0.0/16", "fd00::/8"]
    );
    assert_eq!(narrowed.unoffered(), None);
    // Inside a redirect-gateway, a selection can leave a local network out.
    offer.redirect_ipv4 = 1;
    offer.redirect_flags = 1 | 2 | 256;
    let without_lan = ["0.0.0.0/1", "128.0.0.0/2", "193.0.0.0/8", "fd00::/8"];
    let plan = compile(&offer, &without_lan).unwrap();
    assert_eq!((plan.destinations().len(), plan.unoffered()), (4, None));
    offer.redirect_ipv4 = 0;
    offer.redirect_flags = 0;
    // Wider than offered: kept whole and counted, never clipped or refused.
    for (selected, count) in [
        (["10.0.0.0/7", "fd00::/8"], "1 IPv4 and 0 IPv6"),
        (["10.8.0.0/16", "fc00::/7"], "0 IPv4 and 1 IPv6"),
        (["0.0.0.0/0", "::/0"], "1 IPv4 and 1 IPv6"),
    ] {
        assert_eq!(destinations(&offer, &selected), selected);
        let note = compile(&offer, &selected).unwrap().unoffered().unwrap();
        assert!(note.contains(count), "{note}");
        assert!(!note.contains("10.") && !note.contains("::"), "{note}");
    }
    assert!(compile(&offer, &[]).unwrap().destinations().is_empty());
    // Offered routes are compared as coverage: two /9s offer the user's /8.
    offer.routes[0].prefix = 9;
    assert!(split(&offer).unwrap().unoffered().is_some());
    offer.route_count = 3;
    offer.routes[2] = Route {
        network: raw("10.128.0.0"),
        prefix: 9,
        metric: 20,
        exclude: 0,
    };
    assert_eq!(split(&offer).unwrap().unoffered(), None);
    offer.routes[2].exclude = 1;
    assert_eq!(split(&offer).err(), Some(TunPolicyError::Unsupported));
    offer.routes[2].exclude = 0;
    offer.routes[2].network = raw("10.128.0.1");
    assert_eq!(split(&offer).err(), Some(TunPolicyError::Malformed));
}

#[test]
fn everything_through_a_server_that_pushes_only_its_own_networks() {
    // An office server: one IPv4 address, routes to its networks, no
    // redirect-gateway. The map sends everything but the LAN through it.
    let mut offer = fixture();
    offer.address_count = 1;
    offer.route_count = 1;
    let selected = [
        "0.0.0.0/1",
        "128.0.0.0/2",
        "192.0.0.0/9",
        "192.128.0.0/11",
        "192.160.0.0/13",
        "192.169.0.0/16",
        "192.170.0.0/15",
        "192.172.0.0/14",
        "192.176.0.0/12",
        "192.192.0.0/10",
        "193.0.0.0/8",
        "194.0.0.0/7",
        "196.0.0.0/6",
        "200.0.0.0/5",
        "208.0.0.0/4",
        "224.0.0.0/3",
        "::/0",
    ];
    let plan = compile(&offer, &selected).unwrap();
    // All of the selected IPv4 is routed; IPv6 is left for the caller to block.
    assert!(plan.carries(true) && !plan.carries(false));
    assert_eq!(plan.destinations().len(), selected.len() - 1);
    assert!(
        plan.destinations()
            .iter()
            .all(|route| route.addr().is_ipv4())
    );
    assert!(plan.unoffered().unwrap().contains("16 IPv4 and 0 IPv6"));
    assert_eq!(
        plan.dns().servers(),
        &["10.8.0.1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn a_server_that_pushes_no_route_carries_the_families_it_addresses() {
    // The profile's own redirect-gateway is left out on import, so such a
    // server offers nothing and the selection is all there is.
    let mut offer = fixture();
    offer.route_count = 0;
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert!(plan.carries(true) && plan.carries(false));
    assert_eq!(plan.destinations().len(), 2);
    assert!(plan.unoffered().is_some());
    // A names-only map routes nothing itself, so nothing is unoffered.
    let names_only = compile(&offer, &[]).unwrap();
    assert!(names_only.destinations().is_empty());
    assert_eq!(names_only.unoffered(), None);
    // A family without an address is still not carried.
    offer.address_count = 1;
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert!(plan.carries(true) && !plan.carries(false));
    assert_eq!(
        compile(&offer, &["fd00::/8"]).err(),
        Some(PolicyError::AddressFamily.into())
    );
    // Routes for one family only: the other is not carried, address or not.
    offer.address_count = 2;
    offer.route_count = 1;
    let plan = compile(&offer, &["0.0.0.0/0", "::/0"]).unwrap();
    assert!(plan.carries(true) && !plan.carries(false));
}

#[test]
fn only_complete_pending_offers_are_reviewable() {
    for state in [0, 1, 3, 4, 5, 6, 7, 8, 9, u32::MAX] {
        let offer = TunOffer { state, ..fixture() };
        assert_eq!(split(&offer).err(), Some(TunPolicyError::NotPending));
    }
    for offer in [
        TunOffer {
            generation: 0,
            ..fixture()
        },
        TunOffer {
            error: 1,
            ..fixture()
        },
    ] {
        assert_eq!(split(&offer).err(), Some(TunPolicyError::NotPending));
    }
}

#[test]
fn ffi_bounds_flags_addresses_and_metrics_are_revalidated() {
    let changes: &[fn(&mut TunOffer)] = &[
        |o| o.address_count = 0,
        |o| o.address_count = u32::MAX,
        |o| o.route_count = u32::MAX,
        |o| o.dns_count = u32::MAX,
        |o| o.mtu = 575,
        |o| o.mtu = 9001,
        |o| o.mtu = 1279,
        |o| o.route_metric = -2,
        |o| o.routes[0].metric = 1_000_001,
        |o| o.allow_ipv4 = 2,
        |o| o.allow_ipv6 = u32::MAX,
        |o| o.allow_local_dns = 2,
        |o| o.redirect_ipv4 = 2,
        |o| o.redirect_ipv6 = 2,
        |o| o.routes[0].exclude = 2,
        |o| o.addresses[0].net30 = 2,
        |o| o.addresses[0].prefix = 256,
        |o| o.addresses[1].prefix = 129,
        |o| o.routes[0].prefix = 33,
        |o| o.remote.bytes[4] = 1,
        |o| o.remote.family = 5,
        |o| o.dns[0].priority = 128,
        |o| o.dns[0].address.family = 0,
        |o| o.addresses[0].gateway.family = 0,
        |o| o.redirect_ipv4 = 1,
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut offer = fixture();
        change(&mut offer);
        assert_eq!(
            split(&offer).err(),
            Some(TunPolicyError::Malformed),
            "mutation {index}"
        );
    }
}

#[test]
fn negotiated_mtu_reaches_the_plan_within_family_bounds() {
    // A profile's tun-mtu (1280..=1500) or a pushed one arrives as offer.mtu.
    for mtu in [1280, 1360, 1500, 9000] {
        let offer = TunOffer { mtu, ..fixture() };
        assert_eq!(split(&offer).unwrap().mtu(), mtu as u16);
    }
    // IPv4-only tunnels may go below the IPv6 minimum; dual-stack may not.
    let mut ipv4 = fixture();
    ipv4.address_count = 1;
    for mtu in [576, 1279] {
        let offer = TunOffer { mtu, ..ipv4 };
        assert_eq!(compile(&offer, &["10.0.0.0/8"]).unwrap().mtu(), mtu as u16);
        let offer = TunOffer { mtu, ..fixture() };
        assert_eq!(split(&offer).err(), Some(TunPolicyError::Malformed));
    }
}

#[test]
fn local_dns_permission_is_accepted_without_relaxing_the_plan() {
    // Ordinary servers omit block-outside-dns, so Core offers allow_local_dns = 1.
    let mut offer = fixture();
    let strict = split(&offer).unwrap();
    offer.allow_local_dns = 1;
    let permissive = split(&offer).unwrap();
    assert_eq!(permissive.dns(), strict.dns());
    assert_eq!(permissive.addresses(), strict.addresses());
}

#[test]
fn bypass_flags_topology_and_missing_family_blocks_are_rejected() {
    for bits in [4, 8, 32, 64, 128, 1024, 1 << 16, 1 << 31, 1, 2] {
        let offer = TunOffer {
            redirect_flags: bits,
            ..fixture()
        };
        assert_eq!(split(&offer).err(), Some(TunPolicyError::Unsupported));
    }
    let mut offer = fixture();
    offer.address_count = 1;
    offer.route_count = 1;
    offer.dns_count = 1;
    assert!(compile(&offer, &["10.0.0.0/8"]).is_ok());
    offer.allow_ipv6 = 0;
    assert_eq!(
        compile(&offer, &["10.0.0.0/8"]).err(),
        Some(TunPolicyError::Unsupported)
    );
}

#[test]
fn endpoint_gateway_and_tunnel_addresses_cannot_be_substituted() {
    let offer = fixture();
    assert_eq!(
        TunPlan::compile(
            &offer,
            &["10.0.0.0/8".parse().unwrap()],
            "198.51.100.2".parse().unwrap()
        )
        .err(),
        Some(TunPolicyError::Endpoint)
    );
    for address in [
        "127.0.0.2",
        "0.0.0.0",
        "224.0.0.1",
        "169.254.1.1",
        "10.8.0.0",
        "10.8.0.255",
    ] {
        let mut offer = fixture();
        offer.addresses[0].local = raw(address);
        assert_eq!(
            split(&offer).err(),
            Some(PolicyError::InvalidAddress.into())
        );
    }
    for gateway in ["10.8.0.2", "10.9.0.1", "10.8.0.0", "10.8.0.255", "fd00::1"] {
        let mut offer = fixture();
        offer.addresses[0].gateway = raw(gateway);
        assert_eq!(
            split(&offer).err(),
            Some(PolicyError::InvalidAddress.into())
        );
    }
    let mut offer = fixture();
    offer.addresses[1] = offer.addresses[0];
    assert_eq!(
        split(&offer).err(),
        Some(PolicyError::InvalidAddress.into())
    );
    offer = fixture();
    offer.addresses[0].local = raw("198.51.100.1");
    offer.addresses[0].gateway = raw("198.51.100.2");
    assert_eq!(
        split(&offer).err(),
        Some(PolicyError::InvalidAddress.into())
    );
    let address = &mut offer.addresses[0];
    std::mem::swap(&mut address.local, &mut address.gateway);
    assert_eq!(
        split(&offer).err(),
        Some(PolicyError::InvalidAddress.into())
    );
}

#[test]
fn dns_outside_the_selection_is_left_to_route_local_fallback_is_refused_and_duplicates_keep_priority_order()
 {
    let mut offer = fixture();
    // The plan's destinations stay the selection: the caller routes resolvers
    // outside it through the tunnel (RoutePlan::with_resolvers).
    offer.dns[0].address = raw("192.0.2.53");
    let plan = split(&offer).unwrap();
    assert!(
        plan.dns()
            .servers()
            .contains(&"192.0.2.53".parse().unwrap())
    );
    assert_eq!(
        plan.destinations(),
        split(&fixture()).unwrap().destinations()
    );
    for dns in ["127.0.0.53", "fe80::1", "::ffff:10.8.0.1"] {
        offer.dns[0].address = raw(dns);
        assert_eq!(
            split(&offer).err(),
            Some(PolicyError::DnsUnreachable.into())
        );
    }
    offer.dns_count = 0;
    assert_eq!(split(&offer).err(), Some(PolicyError::DnsRequired.into()));
    offer = fixture();
    offer.dns[2] = offer.dns[0];
    offer.dns[2].priority = -2;
    offer.dns_count = 3;
    assert_eq!(
        split(&offer).unwrap().dns().servers(),
        &[
            "10.8.0.1".parse::<IpAddr>().unwrap(),
            "fd00::1".parse().unwrap()
        ]
    );
}

#[test]
fn user_policy_has_independent_size_limits() {
    // A names-only map selects nothing; the caller routes the resolvers.
    let names_only = compile(&fixture(), &[]).unwrap();
    assert!(names_only.destinations().is_empty());
    assert!(!names_only.dns().servers().is_empty());
    let selected = vec!["10.0.0.0/8"; MAX_DESTINATIONS + 1];
    assert_eq!(
        compile(&fixture(), &selected).err(),
        Some(PolicyError::DestinationLimit.into())
    );
}

fn net30_offer() -> TunOffer {
    // An OpenVPN 2.x reply without topology (VPN Gate): ifconfig 10.234.187.33
    // 10.234.187.34, redirect-gateway def1 and two pushed DNS servers.
    let mut offer = fixture();
    offer.address_count = 1;
    offer.addresses[0] = Address {
        local: raw("10.234.187.33"),
        prefix: 30,
        gateway: raw("10.234.187.34"),
        net30: 1,
    };
    offer.route_count = 0;
    offer.redirect_ipv4 = 1;
    offer.redirect_flags = 1 | 2 | 16 | 256;
    offer.dns[0] = Dns {
        address: raw("10.234.254.254"),
        priority: 0,
    };
    offer.dns[1] = Dns {
        address: raw("8.8.8.8"),
        priority: 1,
    };
    offer
}

#[test]
fn net30_is_an_ipv4_slash_30_with_its_peer_as_gateway() {
    let plan = compile(&net30_offer(), &["0.0.0.0/0"]).unwrap();
    assert_eq!(
        plan.addresses(),
        [TunnelAddress {
            address: "10.234.187.33/30".parse().unwrap(),
            gateway: Some("10.234.187.34".parse().unwrap()),
        }]
    );
    assert_eq!(plan.destinations(), ["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    // One selected address: both pushed resolvers lie outside it and are kept.
    let narrow = compile(&net30_offer(), &["192.0.2.7/32"]).unwrap();
    assert_eq!(
        narrow.destinations(),
        ["192.0.2.7/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(narrow.dns().servers().len(), 2);
    let shapes: [fn(&mut TunOffer); 3] = [
        |o| o.addresses[0].prefix = 29,
        |o| o.addresses[0].gateway = Ip::default(),
        |o| {
            o.addresses[0].local = raw("fd00::2");
            o.addresses[0].prefix = 30;
            o.addresses[0].gateway = raw("fd00::1");
        },
    ];
    for (index, change) in shapes.iter().enumerate() {
        let mut offer = net30_offer();
        change(&mut offer);
        assert_eq!(
            compile(&offer, &["0.0.0.0/0"]).err(),
            Some(TunPolicyError::Malformed),
            "shape {index}"
        );
    }
    // The peer must be the other host of the same /30.
    for gateway in [
        "10.234.187.38",
        "10.234.187.35",
        "10.234.187.32",
        "10.234.187.33",
    ] {
        let mut offer = net30_offer();
        offer.addresses[0].gateway = raw(gateway);
        assert!(compile(&offer, &["0.0.0.0/0"]).is_err(), "{gateway}");
    }
    let mut offer = net30_offer();
    offer.addresses[0].local = raw("10.234.187.35");
    assert!(compile(&offer, &["0.0.0.0/0"]).is_err(), "broadcast local");
}

#[test]
fn chosen_dns_servers_replace_the_servers_and_must_be_carried() {
    let with = |offer: &TunOffer, routes: &[&str], dns: &[&str]| {
        TunPlan::compile_with_dns(
            offer,
            &routes
                .iter()
                .map(|route| route.parse().unwrap())
                .collect::<Vec<_>>(),
            "198.51.100.1".parse().unwrap(),
            &dns.iter()
                .map(|dns| dns.parse().unwrap())
                .collect::<Vec<_>>(),
        )
    };
    let mut offer = fixture();
    offer.dns_count = 0;
    // A server that assigns none needs servers of the user's own.
    assert_eq!(
        with(&offer, &["10.0.0.0/8", "fd00::/8"], &[]).err(),
        Some(PolicyError::DnsRequired.into())
    );
    let plan = with(
        &fixture(),
        &["10.0.0.0/8", "fd00::/8"],
        &["192.0.2.53", "2001:db8::53"],
    )
    .unwrap();
    assert_eq!(
        plan.dns().servers(),
        &[
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse().unwrap()
        ]
    );
    // A family the tunnel does not carry is skipped; none left is refused.
    offer.address_count = 1;
    offer.route_count = 0;
    offer.redirect_ipv4 = 1;
    offer.redirect_flags = 1 | 2 | 256;
    let full = ["0.0.0.0/0", "::/0"];
    let plan = with(&offer, &full, &["192.0.2.53", "2001:db8::53"]).unwrap();
    assert_eq!(
        plan.dns().servers(),
        &["192.0.2.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        with(&offer, &full, &["2001:db8::53"]).err(),
        Some(PolicyError::DnsRequired.into())
    );
    assert_eq!(
        with(&offer, &full, &["127.0.0.1"]).err(),
        Some(PolicyError::DnsUnreachable.into())
    );
}

#[test]
fn the_servers_domains_are_read_and_must_be_terminated() {
    let mut offer = fixture();
    offer.domain_count = 2;
    offer.domains[0][..13].copy_from_slice(b"corp.example\0");
    offer.domains[1][..4].copy_from_slice(b"lan\0");
    assert_eq!(split(&offer).unwrap().domains(), ["corp.example", "lan"]);
    assert!(split(&fixture()).unwrap().domains().is_empty());
    offer.domains[1] = [b'a'; 256];
    assert_eq!(split(&offer).err(), Some(TunPolicyError::Malformed));
    offer.domains[1][..3].copy_from_slice(b"\xff\xfe\0");
    assert_eq!(split(&offer).err(), Some(TunPolicyError::Malformed));
    offer.domain_count = 65;
    assert_eq!(split(&offer).err(), Some(TunPolicyError::Malformed));
}
