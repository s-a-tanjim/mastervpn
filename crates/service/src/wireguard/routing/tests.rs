use super::*;

fn accepted<'a>(rules: impl Iterator<Item = &'a RuleMessage>, ipsec_idle: bool) -> bool {
    foreign_rules(rules, ipsec_idle).is_some()
}

#[test]
fn requires_complete_unique_standard_rules_during_running_verification() {
    let rules: Vec<_> = [(0, 255), (32766, 254), (32767, 253)]
        .into_iter()
        .map(|(priority, table)| {
            let mut rule = RuleMessage::default();
            rule.header.family = AddressFamily::Inet;
            rule.header.action = RuleAction::ToTable;
            rule.header.table = table;
            rule.attributes.push(RuleAttribute::Priority(priority));
            rule
        })
        .collect();
    assert!(accepted(rules.iter(), false));
    assert!(!accepted(rules[1..].iter(), false));
    assert!(!accepted(rules[..1].iter(), false));
    assert!(!accepted(rules.iter().chain(rules[..1].iter()), false));
}

#[test]
fn tolerates_strongswans_rule_only_while_its_table_is_empty() {
    let rule = |priority, table: u32, mark: Option<u32>| {
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet;
        rule.header.action = RuleAction::ToTable;
        if table < 256 {
            rule.header.table = table as u8;
        }
        rule.attributes.push(RuleAttribute::Table(table));
        rule.attributes.push(RuleAttribute::Priority(priority));
        if let Some(mark) = mark {
            rule.attributes.push(RuleAttribute::FwMark(mark));
        }
        rule
    };
    let mut rules: Vec<_> = [(0, 255), (32766, 254), (32767, 253)]
        .into_iter()
        .map(|(priority, table)| rule(priority, table, None))
        .collect();
    rules.push(rule(220, 220, None));
    assert!(accepted(rules.iter(), true));
    assert!(!accepted(rules.iter(), false));
    // Any other shape of rule 220 is still foreign.
    rules.pop();
    rules.push(rule(220, 220, Some(1)));
    assert!(!accepted(rules.iter(), true));
    rules.pop();
    rules.push(rule(220, 221, None));
    assert!(!accepted(rules.iter(), true));

    let mut route = RouteMessage::default();
    route.header.table = 220;
    assert!(!ipsec_idle(&[route]));
    assert!(ipsec_idle(&[]));
}

#[test]
fn address_verification_distinguishes_pending_dad_from_missing_or_failed_addresses() {
    let expected = [
        "10.8.0.2/24".parse::<ipnet::IpNet>().unwrap(),
        "fdc0::2/64".parse().unwrap(),
    ];
    let messages: Vec<_> = expected
        .iter()
        .map(|address| {
            let mut message = AddressMessage::default();
            message.header.index = 42;
            message.header.family = address_family(address.addr());
            message.header.prefix_len = address.prefix_len();
            message.attributes.push(if address.addr().is_ipv4() {
                AddressAttribute::Local(address.addr())
            } else {
                AddressAttribute::Address(address.addr())
            });
            message
        })
        .collect();
    assert_eq!(check_addresses(&messages, 42, &expected, false), Ok(()));
    assert_eq!(
        check_addresses(&messages, 99, &expected, false),
        Err(EngineError::RoutingVerification)
    );
    assert_eq!(
        check_addresses(&messages[..1], 42, &expected, false),
        Err(EngineError::RoutingVerification)
    );
    // One nobody set, such as from a router advertisement; the same on another
    // link is none of the tunnel's.
    for added in ["2001:db8::7/64", "fe80::1/64", "10.8.0.2/32"] {
        let added: ipnet::IpNet = added.parse().unwrap();
        let mut more = messages.clone();
        let mut message = messages[usize::from(added.addr().is_ipv6())].clone();
        message.header.prefix_len = added.prefix_len();
        message.attributes = vec![if added.addr().is_ipv4() {
            AddressAttribute::Local(added.addr())
        } else {
            AddressAttribute::Address(added.addr())
        }];
        more.push(message);
        assert_eq!(
            check_addresses(&more, 42, &expected, false),
            Err(EngineError::RoutingVerification),
            "{added}"
        );
        more.last_mut().unwrap().header.index = 43;
        assert_eq!(check_addresses(&more, 42, &expected, false), Ok(()));
        // Unless the tunnel's end may connect to it: whatever its prefix, it
        // is the address of something else.
        let shared = expected
            .iter()
            .any(|address| address.addr() == added.addr());
        assert_eq!(
            check_addresses(&more, 42, &expected, true).is_err(),
            shared,
            "{added}"
        );
    }
    assert_eq!(check_addresses(&messages, 42, &expected, true), Ok(()));
    let mut pending = messages.clone();
    pending[1]
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Tentative));
    assert_eq!(
        check_addresses(&pending, 42, &expected, false),
        Err(EngineError::AddressNotReady)
    );
    pending[1].attributes.pop();
    pending[1].attributes.push(AddressAttribute::Flags(
        AddressFlags::Tentative | AddressFlags::Dadfailed,
    ));
    assert_eq!(
        check_addresses(&pending, 42, &expected, false),
        Err(EngineError::RoutingVerification)
    );
}

#[test]
fn generated_rules_bypass_only_the_exact_transport_mark() {
    let table = table_id(Uuid::parse_str("11111111-2222-4333-8444-555555abcdef").unwrap()).get();
    // Journal schema 2 must recover the same table and selectors after upgrade.
    assert_eq!(table, 0x6dab_cdef);
    for (_, family) in families() {
        let rule = rule_message(family, table);
        assert!(rule.attributes.contains(&RuleAttribute::Priority(10_000)));
        assert!(
            rule.attributes
                .contains(&RuleAttribute::Protocol(RouteProtocol::Other(253)))
        );
        assert!(owns_rule(&rule, table));
        assert!(!owns_rule(&rule, table + 1));
        let mut changed = rule.clone();
        changed.header.flags = RuleFlags::empty();
        assert!(!owns_rule(&changed, table));
        let mut changed = rule.clone();
        changed.attributes.push(RuleAttribute::FwMask(0));
        assert!(!owns_rule(&changed, table));
        let mut changed = rule;
        changed
            .attributes
            .push(RuleAttribute::Iifname("foreign".into()));
        assert!(!owns_rule(&changed, table));
    }
}

#[test]
fn recognizes_only_unrestricted_default_system_rules() {
    for (priority, table) in [(0, 255), (32766, 254), (32767, 253)] {
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet;
        rule.header.action = RuleAction::ToTable;
        rule.header.table = table;
        rule.attributes = vec![
            RuleAttribute::Priority(priority),
            RuleAttribute::Protocol(RouteProtocol::Kernel),
            RuleAttribute::SuppressPrefixLen(u32::MAX),
        ];
        assert!(RuleView::parse(&rule).unwrap().is_default(&rule));
        let mut changed = rule.clone();
        changed.attributes.push(RuleAttribute::FwMark(0));
        assert!(!RuleView::parse(&changed).unwrap().is_default(&changed));
        let mut changed = rule.clone();
        changed.header.src_len = 24;
        assert!(RuleView::parse(&changed).is_none());
        let mut changed = rule;
        changed.attributes.push(RuleAttribute::SuppressIfGroup(0));
        assert!(RuleView::parse(&changed).is_none());
    }
}

#[test]
fn verifies_exact_route_destinations_and_rejects_gateway_or_owner_changes() {
    let table = table_id(Uuid::new_v4()).get();
    for (address, prefix) in [
        ("0.0.0.0", 0),
        ("10.0.0.0", 8),
        ("::", 0),
        ("2001:db8::", 64),
    ] {
        let address: IpAddr = address.parse().unwrap();
        let route = route_message(42, table, address, prefix).unwrap();
        assert!(matches_route(&route, 42, table, address, prefix));
        assert!(!matches_route(&route, 99, table, address, prefix));
        assert!(!matches_route(&route, 42, table + 1, address, prefix));
        let mut changed = route.clone();
        changed
            .attributes
            .push(RouteAttribute::Gateway(address.into()));
        assert!(!matches_route(&changed, 42, table, address, prefix));
        if prefix == 0 {
            let mut omitted = route;
            omitted
                .attributes
                .retain(|attribute| !matches!(attribute, RouteAttribute::Destination(_)));
            assert!(matches_route(&omitted, 42, table, address, prefix));
        }
    }
}

#[test]
fn blocked_routes_are_owned_unreachable_entries_that_never_match_a_tunnel_route() {
    let table = table_id(Uuid::new_v4()).get();
    let address: IpAddr = "8000::".parse().unwrap();
    let route = blocked_route_message(table, address, 2).unwrap();
    assert_eq!(route.header.kind, RouteType::Unreachable);
    assert!(owns_blocked_route(&route, table));
    assert!(!owns_blocked_route(&route, table + 1));
    assert!(matches_blocked_route(&route, table, address, 2));
    assert!(!matches_blocked_route(&route, table, address, 3));
    assert!(!matches_route(&route, 1, table, address, 2));
    // The kernel reports IPv6 unreachable routes on loopback; any other device is foreign.
    let mut reported = route.clone();
    reported.attributes.push(RouteAttribute::Oif(1));
    assert!(matches_blocked_route(&reported, table, address, 2));
    let mut moved = route.clone();
    moved.attributes.push(RouteAttribute::Oif(42));
    assert!(!matches_blocked_route(&moved, table, address, 2));
    // A tunnel route in the same table is never taken for a blocked one, or removed as one.
    let tunnel = route_message(42, table, address, 2).unwrap();
    assert!(!owns_blocked_route(&tunnel, table));
    let mut foreign = route;
    foreign.header.protocol = RouteProtocol::Static;
    assert!(!owns_blocked_route(&foreign, table));
}

#[test]
fn blocked_ipv4_leads_to_the_tunnel_and_blocked_ipv6_is_unreachable() {
    let nets = |values: &[&str]| -> Vec<IpNet> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    };
    let selected = |values: &[&str], ipv4, ipv6| {
        RoutePlan::from_destinations(&nets(values))
            .unwrap()
            .carried_by(ipv4, ipv6)
            .unwrap()
    };
    let nothing = Yield::default();
    let table = table_id(Uuid::new_v4()).get();

    // Both families whole, through a tunnel that carries only IPv6.
    let plan = selected(&["0.0.0.0/0", "::/0"], false, true);
    let refused = uncarried_ipv4(&plan);
    assert!(!refused.is_empty());
    let holds = |address: &str| {
        let address: IpAddr = address.parse().unwrap();
        refused.iter().any(|prefix| prefix.contains(&address))
    };
    assert!(holds("203.0.113.7") && holds("192.0.2.1"));
    assert!(!holds("169.254.1.1") && !holds("224.0.0.251"));
    let routed = tunnel_routes(&plan, &nothing);
    assert_eq!(routed, [nets(&["::/0"]), refused.clone()].concat());
    assert!(unreachable_routes(&plan, &nothing).is_empty());
    assert!(routes_ipv4(&plan));
    assert!(needs_rule(&plan, false, AddressFamily::Inet));

    // The table must hold them as tunnel routes; an unreachable one, as older
    // sessions had, fails the check and is still cleaned up.
    let wanted = Wanted {
        expected: &refused,
        blocked: &[],
        tunnel: &[],
        direct: &[],
        handed_back: &[],
    };
    let mut routes: Vec<_> = refused
        .iter()
        .map(|prefix| route_message(42, table, prefix.addr(), prefix.prefix_len()).unwrap())
        .collect();
    let matches = |routes: &[RouteMessage]| {
        table_matches(&routes.iter().collect::<Vec<_>>(), Some(42), table, &wanted)
    };
    assert!(matches(&routes));
    routes[0] = blocked_route_message(table, refused[0].addr(), refused[0].prefix_len()).unwrap();
    assert!(!matches(&routes));
    assert!(outlives_link(&routes[0], table));
    assert!(!outlives_link(&routes[1], table));

    // A partial map: only what it selects is refused.
    let plan = selected(&["198.51.100.0/24", "2001:db8::/32"], false, true);
    assert_eq!(uncarried_ipv4(&plan), nets(&["198.51.100.0/24"]));
    assert_eq!(
        tunnel_routes(&plan, &nothing),
        nets(&["2001:db8::/32", "198.51.100.0/24"])
    );
    // What another VPN keeps goes back to the main table.
    let yielded = Yield {
        networks: nets(&["198.51.100.0/24"]),
        resolvers: Vec::new(),
    };
    assert_eq!(tunnel_routes(&plan, &yielded), nets(&["2001:db8::/32"]));

    // An IPv4-only tunnel: blocked IPv6 has nothing of its own to receive.
    let plan = selected(&["0.0.0.0/0", "::/0"], true, false);
    assert!(uncarried_ipv4(&plan).is_empty());
    assert_eq!(tunnel_routes(&plan, &nothing), nets(&["0.0.0.0/0"]));
    assert_eq!(unreachable_routes(&plan, &nothing), plan.blocked());
    assert!(!plan.blocked().is_empty());

    // No IPv4 in the table, no need of loose reverse-path filtering.
    let plan = RoutePlan::from_destinations(&nets(&["2001:db8::/32"])).unwrap();
    assert!(!routes_ipv4(&plan));
}

#[tokio::test]
async fn incomplete_or_excessive_inspection_never_counts_as_an_empty_table() {
    fn item() -> NetlinkMessage<RouteNetlinkMessage> {
        let mut message =
            NetlinkMessage::from(RouteNetlinkMessage::NewRule(RuleMessage::default()));
        message.header.flags = NLM_F_MULTIPART;
        message
    }
    fn done() -> NetlinkMessage<RouteNetlinkMessage> {
        NetlinkMessage::new(Default::default(), NetlinkPayload::Done(Default::default()))
    }
    fn decode(message: RouteNetlinkMessage) -> Option<usize> {
        if matches!(message, RouteNetlinkMessage::NewRule(_)) {
            Some(1)
        } else {
            None
        }
    }
    assert!(
        collect_dump(futures_util::stream::iter([done()]), decode, |_| true)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        collect_dump(futures_util::stream::iter([item(), done()]), decode, |_| {
            true
        })
        .await
        .unwrap(),
        [1]
    );
    let mut interrupted = done();
    interrupted.header.flags |= NLM_F_DUMP_INTR;
    let mut failed = done();
    if let NetlinkPayload::Done(value) = &mut failed.payload {
        value.code = -libc::ENOSPC;
    }
    for messages in [
        vec![],
        vec![item()],
        vec![item(), interrupted],
        vec![item(), failed],
        vec![done(), item()],
    ] {
        assert_eq!(
            collect_dump(futures_util::stream::iter(messages), decode, |_| true)
                .await
                .unwrap_err(),
            EngineError::Netlink
        );
    }
    let stream = futures_util::stream::iter((0..MAX_INSPECTED + 1).map(|_| item()).chain([done()]));
    assert_eq!(
        collect_dump(stream, decode, |_| true).await.unwrap_err(),
        EngineError::RoutingConflict
    );
}

/// The verification before routes were indexed: every wanted route asks
/// every dumped route.
fn reference_matches(routes: &[RouteMessage], index: u32, table: u32, wanted: &Wanted) -> bool {
    routes.len()
        == wanted.expected.len()
            + wanted.blocked.len()
            + wanted.tunnel.len()
            + wanted.direct.len()
            + wanted.handed_back.len()
        && wanted.tunnel.iter().all(|address| {
            routes
                .iter()
                .any(|route| matches_route(route, index, table, **address, host_length(**address)))
        })
        && wanted.direct.iter().all(|address| {
            routes
                .iter()
                .any(|route| matches_throw_route(route, table, **address))
        })
        && wanted.expected.iter().all(|prefix| {
            routes
                .iter()
                .any(|route| matches_route(route, index, table, prefix.addr(), prefix.prefix_len()))
        })
        && wanted.blocked.iter().all(|prefix| {
            routes.iter().any(|route| {
                matches_blocked_route(route, table, prefix.addr(), prefix.prefix_len())
            })
        })
}

struct Family {
    expected: Vec<ipnet::IpNet>,
    blocked: Vec<ipnet::IpNet>,
    tunnel: Vec<IpAddr>,
    direct: Vec<IpAddr>,
}

impl Family {
    fn new(expected: &[&str], blocked: &[&str], tunnel: &[&str], direct: &[&str]) -> Self {
        Self {
            expected: expected
                .iter()
                .map(|value| value.parse().unwrap())
                .collect(),
            blocked: blocked.iter().map(|value| value.parse().unwrap()).collect(),
            tunnel: tunnel.iter().map(|value| value.parse().unwrap()).collect(),
            direct: direct.iter().map(|value| value.parse().unwrap()).collect(),
        }
    }

    fn routes(&self, index: u32, table: u32) -> Vec<RouteMessage> {
        let mut routes = Vec::new();
        for prefix in &self.expected {
            routes.push(route_message(index, table, prefix.addr(), prefix.prefix_len()).unwrap());
        }
        for prefix in &self.blocked {
            routes.push(blocked_route_message(table, prefix.addr(), prefix.prefix_len()).unwrap());
        }
        for address in &self.tunnel {
            routes.push(route_message(index, table, *address, host_length(*address)).unwrap());
        }
        for address in &self.direct {
            routes.push(throw_route_message(table, IpNet::from(*address)).unwrap());
        }
        routes
    }

    fn check(&self, routes: &[RouteMessage], index: u32, table: u32) -> (bool, bool) {
        let tunnel: Vec<_> = self.tunnel.iter().collect();
        let direct: Vec<_> = self.direct.iter().collect();
        let wanted = Wanted {
            expected: &self.expected,
            blocked: &self.blocked,
            tunnel: &tunnel,
            direct: &direct,
            handed_back: &[],
        };
        (
            table_matches(
                &routes.iter().collect::<Vec<_>>(),
                Some(index),
                table,
                &wanted,
            ),
            reference_matches(routes, index, table, &wanted),
        )
    }
}

#[test]
fn indexed_route_verification_accepts_and_refuses_exactly_what_the_pairwise_check_did() {
    let table = table_id(Uuid::new_v4()).get();
    let index = 42;
    let families = [
        Family::new(
            &["0.0.0.0/0", "10.0.0.0/8"],
            &[],
            &["203.0.113.5", "203.0.113.6"],
            &["198.51.100.7"],
        ),
        Family::new(
            &["2001:db8::/64"],
            &["8000::/2", "::/0"],
            &["2001:db8:1::5"],
            &["2001:db8:2::7"],
        ),
    ];
    type Mutation = fn(&mut Vec<RouteMessage>, u32, u32);
    let cases: Vec<(&str, bool, Mutation)> = vec![
        ("exact", true, |_, _, _| {}),
        ("missing", false, |routes, _, _| {
            routes.pop();
        }),
        ("extra", false, |routes, _, _| {
            routes.push(routes[0].clone());
        }),
        ("duplicate instead of another", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last] = routes[0].clone();
        }),
        ("reversed order", true, |routes, _, _| routes.reverse()),
        ("other device", false, |routes, _, table| {
            let address = routes[0].header.address_family;
            let host = if address == AddressFamily::Inet {
                "203.0.113.5".parse().unwrap()
            } else {
                "2001:db8:1::5".parse().unwrap()
            };
            let position = routes
                .iter()
                .position(|route| matches_route(route, 42, table, host, host_length(host)))
                .unwrap();
            routes[position] = route_message(99, table, host, host_length(host)).unwrap();
        }),
        (
            "default reported without destination",
            true,
            |routes, _, _| {
                for route in routes.iter_mut() {
                    if route.header.destination_prefix_length == 0 {
                        route.attributes.retain(|attribute| {
                            !matches!(attribute, RouteAttribute::Destination(_))
                        });
                    }
                }
            },
        ),
        ("host route without destination", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last]
                .attributes
                .retain(|attribute| !matches!(attribute, RouteAttribute::Destination(_)));
        }),
        ("gateway on a throw route", false, |routes, _, _| {
            let last = routes.len() - 1;
            let address = if routes[last].header.address_family == AddressFamily::Inet {
                "192.0.2.1".parse::<IpAddr>().unwrap()
            } else {
                "fe80::1".parse::<IpAddr>().unwrap()
            };
            routes[last]
                .attributes
                .push(RouteAttribute::Gateway(address.into()));
        }),
        ("throw turned unreachable", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last].header.kind = RouteType::Unreachable;
        }),
        ("tunnel turned throw", false, |routes, _, table| {
            let position = routes
                .iter()
                .position(|route| route.header.kind == RouteType::Unicast)
                .unwrap();
            let address =
                match routes[position]
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        RouteAttribute::Destination(RouteAddress::Inet(value)) => {
                            Some(IpAddr::V4(*value))
                        }
                        RouteAttribute::Destination(RouteAddress::Inet6(value)) => {
                            Some(IpAddr::V6(*value))
                        }
                        _ => None,
                    }) {
                    Some(address) => address,
                    None => return,
                };
            routes[position] = throw_route_message(table, IpNet::from(address)).unwrap();
        }),
        (
            "loopback device on detached routes",
            true,
            |routes, _, _| {
                for route in routes.iter_mut() {
                    if route.header.kind != RouteType::Unicast {
                        route.attributes.push(RouteAttribute::Oif(1));
                    }
                }
            },
        ),
        ("other device on a detached route", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last].attributes.push(RouteAttribute::Oif(7));
        }),
        ("repeated attribute", false, |routes, _, _| {
            routes[0].attributes.push(RouteAttribute::Priority(METRIC));
        }),
        ("other metric", false, |routes, _, _| {
            let last = routes.len() - 1;
            for attribute in &mut routes[last].attributes {
                if let RouteAttribute::Priority(value) = attribute {
                    *value += 1;
                }
            }
        }),
        ("other family header", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last].header.address_family =
                if routes[last].header.address_family == AddressFamily::Inet {
                    AddressFamily::Inet6
                } else {
                    AddressFamily::Inet
                };
        }),
        ("wider host route", false, |routes, _, _| {
            let last = routes.len() - 1;
            routes[last].header.destination_prefix_length -= 1;
        }),
        ("other table", false, |routes, _, table| {
            let last = routes.len() - 1;
            for attribute in &mut routes[last].attributes {
                if let RouteAttribute::Table(value) = attribute {
                    *value = table + 1;
                }
            }
        }),
        ("foreign protocol", false, |routes, _, _| {
            routes[0].header.protocol = RouteProtocol::Static;
        }),
    ];
    for family in &families {
        for (name, accepted, mutate) in &cases {
            let mut routes = family.routes(index, table);
            mutate(&mut routes, index, table);
            let (indexed, pairwise) = family.check(&routes, index, table);
            assert_eq!(indexed, pairwise, "{name}");
            assert_eq!(indexed, *accepted, "{name}");
        }
    }
}

#[test]
fn route_verification_scales_with_learned_plus_dumped_routes() {
    let table = table_id(Uuid::new_v4()).get();
    let index = 42;
    let host = |offset: u32| std::net::Ipv4Addr::from(0x0b00_0000 + offset).to_string();
    let tunnel: Vec<_> = (0..4096).map(host).collect();
    let direct: Vec<_> = (4096..8000).map(host).collect();
    let tunnel: Vec<_> = tunnel.iter().map(String::as_str).collect();
    let direct: Vec<_> = direct.iter().map(String::as_str).collect();
    let family = Family::new(&["10.8.0.0/24"], &[], &tunnel, &direct);
    let mut routes = family.routes(index, table);
    let begun = std::time::Instant::now();
    assert!(family.check_indexed(&routes, index, table));
    // The pairwise check took seconds here in debug builds.
    assert!(
        begun.elapsed() < Duration::from_millis(500),
        "{:?}",
        begun.elapsed()
    );
    let last = routes.len() - 1;
    routes[last] = throw_route_message(table, "192.0.2.1/32".parse().unwrap()).unwrap();
    assert!(!family.check_indexed(&routes, index, table));
}

impl Family {
    fn check_indexed(&self, routes: &[RouteMessage], index: u32, table: u32) -> bool {
        let tunnel: Vec<_> = self.tunnel.iter().collect();
        let direct: Vec<_> = self.direct.iter().collect();
        table_matches(
            &routes.iter().collect::<Vec<_>>(),
            Some(index),
            table,
            &Wanted {
                expected: &self.expected,
                blocked: &self.blocked,
                tunnel: &tunnel,
                direct: &direct,
                handed_back: &[],
            },
        )
    }
}

fn default_rules(family: AddressFamily) -> Vec<RuleMessage> {
    [(0, 255), (32766, 254), (32767, 253)]
        .into_iter()
        .map(|(priority, table)| foreign_rule(family, priority, table, None))
        .collect()
}

/// A rule as the kernel lists one that software added: every attribute
/// spelled out.
fn foreign_rule(
    family: AddressFamily,
    priority: u32,
    table: u32,
    mark: Option<(u32, u32)>,
) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.family = family;
    rule.header.action = RuleAction::ToTable;
    rule.header.table = table as u8;
    rule.attributes = vec![
        RuleAttribute::Table(table),
        RuleAttribute::SuppressPrefixLen(u32::MAX),
        RuleAttribute::Priority(priority),
        RuleAttribute::Protocol(RouteProtocol::Boot),
    ];
    if let Some((mark, mask)) = mark {
        rule.attributes.push(RuleAttribute::FwMark(mark));
        rule.attributes.push(RuleAttribute::FwMask(mask));
    }
    rule
}

fn tailscale_rules(family: AddressFamily) -> Vec<RuleMessage> {
    let bypass = Some((0x80000, 0xff0000));
    let mut unreachable = foreign_rule(family, 5250, 0, bypass);
    unreachable.header.action = RuleAction::Unreachable;
    vec![
        foreign_rule(family, 5210, 254, bypass),
        foreign_rule(family, 5230, 253, bypass),
        unreachable,
        foreign_rule(family, 5270, 52, None),
    ]
}

#[test]
fn tailscales_exact_rules_are_accepted_and_one_altered_field_is_not() {
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let mut rules = default_rules(family);
        rules.extend(tailscale_rules(family));
        let foreign = foreign_rules(rules.iter(), true).unwrap();
        assert!(holds_tailscale(&foreign));
        // During a session a part of them, as while tailscaled restarts, is
        // still recognised; before one it is not its set.
        let part = foreign_rules(rules[..rules.len() - 1].iter(), true).unwrap();
        assert!(!holds_tailscale(&part));

        type Alter = fn(&mut RuleMessage);
        let alterations: [Alter; 7] = [
            |rule| rule.header.flags = RuleFlags::Invert,
            |rule| rule.header.action = RuleAction::Blackhole,
            |rule| rule.header.dst_len = 8,
            |rule| rule.header.tos = 4,
            |rule| rule.attributes.push(RuleAttribute::Iifname("eth0".into())),
            |rule| {
                rule.attributes
                    .retain(|a| !matches!(a, RuleAttribute::Priority(_)));
                rule.attributes.push(RuleAttribute::Priority(5271));
            },
            |rule| {
                rule.attributes
                    .retain(|a| !matches!(a, RuleAttribute::FwMark(_) | RuleAttribute::FwMask(_)));
                rule.attributes.push(RuleAttribute::FwMark(0x80000));
                rule.attributes.push(RuleAttribute::FwMask(u32::MAX));
            },
        ];
        for position in 3..rules.len() {
            for alter in &alterations {
                let mut changed = rules.clone();
                alter(&mut changed[position]);
                assert!(!accepted(changed.iter(), true), "rule {position}");
            }
        }
        // An unknown rule beside them refuses, as it always did.
        rules.push(foreign_rule(family, 100, 100, None));
        assert!(!accepted(rules.iter(), true));
    }
}

fn unicast(table: u32, index: u32, destination: &str) -> RouteMessage {
    let prefix: IpNet = destination.parse().unwrap();
    RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(prefix.addr(), prefix.prefix_len())
        .unwrap()
        .table_id(table)
        .output_interface(index)
        .build()
}

fn dumped(
    routes: impl IntoIterator<Item = RouteMessage>,
) -> impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>> {
    let listed = routes.into_iter().map(|route| {
        let mut message = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(route));
        message.header.flags = NLM_F_MULTIPART;
        message
    });
    let done = NetlinkMessage::new(Default::default(), NetlinkPayload::Done(Default::default()));
    futures_util::stream::iter(listed.chain([done]).collect::<Vec<_>>())
}

fn route_of(message: RouteNetlinkMessage) -> Option<RouteMessage> {
    match message {
        RouteNetlinkMessage::NewRoute(route) => Some(route),
        _ => None,
    }
}

/// 256 selected networks and hints about 40 destinations, listed as a kernel
/// without strict checking does: every hint once for every route.
#[tokio::test]
async fn path_mtu_hints_neither_count_nor_hide_a_foreign_route() {
    let table = table_id(Uuid::new_v4()).get();
    let expected: Vec<IpNet> = (0..=255)
        .map(|network| format!("10.1.{network}.0/24").parse().unwrap())
        .collect();
    let (mut listed, mut owned) = (Vec::new(), Vec::new());
    for prefix in &expected {
        let route = route_message(42, table, prefix.addr(), prefix.prefix_len()).unwrap();
        listed.push(route.clone());
        owned.push(route);
        listed.extend((1..=40).map(|host| {
            let mut hint = unicast(table, 42, &format!("10.1.0.{host}/32"));
            hint.header.flags = RouteFlags::Cloned;
            hint
        }));
    }
    assert!(listed.len() > MAX_INSPECTED);
    let wanted = Wanted {
        expected: &expected,
        blocked: &[],
        tunnel: &[],
        direct: &[],
        handed_back: &[],
    };
    let matches = |routes: &[RouteMessage]| {
        table_matches(&routes.iter().collect::<Vec<_>>(), Some(42), table, &wanted)
    };
    let routes = collect_dump(dumped(listed.clone()), route_of, configured)
        .await
        .unwrap();
    assert_eq!(routes, owned);
    assert!(matches(&routes));

    let foreign = unicast(table, 7, "10.1.3.4/32");
    listed.insert(5000, foreign.clone());
    let routes = collect_dump(dumped(listed), route_of, configured)
        .await
        .unwrap();
    assert!(routes.contains(&foreign) && !matches(&routes));
}

#[tokio::test]
async fn cleanup_finds_its_routes_among_more_than_a_check_would_read() {
    let table = table_id(Uuid::new_v4()).get();
    let owned = throw_route_message(table, "198.51.100.0/24".parse().unwrap()).unwrap();
    let others = (0..=MAX_INSPECTED).map(|_| unicast(MAIN_TABLE, 2, "192.0.2.0/24"));
    let listed: Vec<_> = others.chain([owned.clone()]).collect();
    assert_eq!(
        collect_dump(dumped(listed.clone()), route_of, configured)
            .await
            .unwrap_err(),
        EngineError::RoutingConflict
    );
    let found = collect_dump(dumped(listed), route_of, |route| {
        outlives_link(route, table)
    })
    .await;
    assert_eq!(found.unwrap(), [owned]);
}

/// The kernel refuses a dump request it does not accept in full once strict
/// checking is on. Reads only.
#[tokio::test]
async fn every_dump_passes_the_kernels_strict_checking() {
    let (mut connection, handle, _) = rtnetlink::new_connection_with_strict_check().unwrap();
    connection.set_forward_done(true);
    let connection = tokio::spawn(connection);
    let (_cancel, cancelled) = watch::channel(false);
    let kernel = LinuxRoutes::new(handle, cancelled);
    for (version, family) in families() {
        kernel.rules(version, true).await.unwrap();
        kernel.routes(family, true).await.unwrap();
    }
    assert!(!kernel.dump_links().await.unwrap().is_empty());
    // Loopback has an address, so the listing was read to its end.
    assert_eq!(
        kernel.verify_addresses(1, &[], false).await,
        Err(EngineError::RoutingVerification)
    );
    connection.abort();
}

fn tunnel_link(index: u32, name: &str, kind: InfoKind) -> LinkMessage {
    let mut link = LinkMessage::default();
    link.header.index = index;
    link.header.link_layer_type = LinkLayerType::None;
    link.attributes = vec![
        LinkAttribute::IfName(name.into()),
        LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)]),
    ];
    link
}

#[test]
fn a_local_network_is_a_real_adapter_or_a_kind_that_passes_one_on() {
    let ethernet = |kind: Option<InfoKind>| {
        let mut link = LinkMessage::default();
        link.header.link_layer_type = LinkLayerType::Ether;
        // The name says nothing.
        link.attributes = vec![LinkAttribute::IfName("tailscale0".into())];
        link.attributes
            .extend(kind.map(|kind| LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)])));
        link
    };
    for kind in [None, Some(InfoKind::Bridge), Some(InfoKind::Veth)] {
        assert!(is_lan(&ethernet(kind.clone())), "{kind:?}");
    }
    assert!(!is_lan(&ethernet(Some(InfoKind::Tun))));
    assert!(!is_lan(&tunnel_link(7, "eth0", InfoKind::Wireguard)));
}

#[test]
fn an_exit_node_conflicts_and_other_tunnels_are_found() {
    let mut rules = default_rules(AddressFamily::Inet);
    rules.extend(tailscale_rules(AddressFamily::Inet));
    let mut inventory = Inventory {
        rules,
        routes: vec![
            unicast(254, 2, "0.0.0.0/0"),
            unicast(52, 5, "100.64.0.0/10"),
            unicast(52, 5, "2001:db8:5::/48"),
            unicast(254, 7, "198.51.100.0/24"),
        ],
    };
    let mut tap = tunnel_link(8, "tap0", InfoKind::Tun);
    tap.header.link_layer_type = LinkLayerType::Ether;
    let links: Vec<_> = [
        tunnel_link(5, "tailscale0", InfoKind::Tun),
        tunnel_link(7, "wg0", InfoKind::Wireguard),
        tap,
    ]
    .iter()
    .map(link_view)
    .collect();
    assert!(!links[2].tunnel);
    let found = inventory.other_vpns(&links);
    assert_eq!(
        found.iter().map(|vpn| &vpn.interface).collect::<Vec<_>>(),
        ["tailscale0", "wg0"]
    );
    assert_eq!(found[0].destinations.len(), 2);
    assert_eq!(inventory.exit_node(), Ok(()));
    for parts in [
        &["::/0"][..],
        &["2000::/3"],
        &["0.0.0.0/1", "128.0.0.0/1"],
        &["0.0.0.0/1", "128.0.0.0/2"],
    ] {
        let kept = inventory.routes.len();
        for part in parts {
            inventory.routes.push(unicast(52, 5, part));
        }
        assert_eq!(inventory.exit_node(), Err(EngineError::TailscaleExitNode));
        assert!(inventory.other_vpns(&links)[0].everything);
        inventory.routes.truncate(kept);
    }
    // Every private range is still a tailnet's own.
    for own in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"] {
        inventory.routes.push(unicast(52, 5, own));
    }
    assert_eq!(inventory.exit_node(), Ok(()));
}

#[test]
fn only_the_kernels_own_routes_may_join_the_sessions_on_its_link() {
    let route = |table: u32, kind, protocol, destination: &str| {
        let mut route = unicast(table, 7, destination);
        route.header.kind = kind;
        route.header.protocol = protocol;
        route
    };
    let kernel = RouteProtocol::Kernel;
    for (kind, destination) in [
        (RouteType::Local, "10.8.0.2/32"),
        (RouteType::Broadcast, "10.8.0.255/32"),
        (RouteType::Local, "fdc0::2/128"),
        (RouteType::Anycast, "fdc0::/128"),
        (RouteType::Multicast, "ff00::/8"),
        // As kernels before 5.7 list it.
        (RouteType::Unicast, "ff00::/8"),
    ] {
        assert!(
            follows_an_address(&route(LOCAL_TABLE, kind, kernel, destination)),
            "{destination}"
        );
        assert!(!follows_an_address(&route(
            MAIN_TABLE,
            kind,
            kernel,
            destination
        )));
    }
    // What a router advertisement adds, and what a program might.
    for (table, protocol, destination) in [
        (MAIN_TABLE, RouteProtocol::Ra, "::/0"),
        (MAIN_TABLE, kernel, "2001:db8::/64"),
        (MAIN_TABLE, kernel, "fe80::/64"),
        (MAIN_TABLE, RouteProtocol::Boot, "10.9.0.0/16"),
        (LOCAL_TABLE, RouteProtocol::Boot, "10.9.0.0/16"),
    ] {
        let added = route(table, RouteType::Unicast, protocol, destination);
        assert!(!follows_an_address(&added), "{destination}");
        assert!(leaves_by(&added, 7) && !leaves_by(&added, 8));
    }
    let mut shared = unicast(MAIN_TABLE, 3, "10.9.0.0/16");
    let mut hop = rtnetlink::packet_route::route::RouteNextHop::default();
    hop.interface_index = 7;
    shared.attributes.push(RouteAttribute::MultiPath(vec![hop]));
    assert!(leaves_by(&shared, 7) && leaves_by(&shared, 3));
}

#[test]
fn a_yielded_network_leaves_the_tunnel_table_but_the_sessions_resolver_stays() {
    let nets = |values: &[&str]| -> Vec<IpNet> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    };
    let plan =
        RoutePlan::from_destinations(&nets(&["10.0.0.0/8", "198.51.100.0/25", "203.0.113.0/24"]))
            .unwrap();
    let yielded = Yield {
        networks: nets(&["198.51.100.0/24"]),
        resolvers: vec![
            "198.51.100.53".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
        ],
    };
    assert_eq!(
        yielded.destinations(&plan),
        nets(&["10.0.0.0/8", "203.0.113.0/24", "198.51.100.53/32"])
    );
    assert_eq!(yielded.thrown(), nets(&["198.51.100.0/24"]));
    // Without other VPNs the table is exactly the plan's.
    assert_eq!(Yield::default().destinations(&plan), plan.destinations());

    let table = table_id(Uuid::new_v4()).get();
    let destinations = yielded.destinations(&plan);
    let handed_back = yielded.thrown();
    let mut routes: Vec<_> = destinations
        .iter()
        .map(|net| route_message(42, table, net.addr(), net.prefix_len()).unwrap())
        .collect();
    routes.push(throw_route_message(table, handed_back[0]).unwrap());
    let wanted = Wanted {
        expected: &destinations,
        blocked: &[],
        tunnel: &[],
        direct: &[],
        handed_back: &handed_back,
    };
    let matches = |routes: &[RouteMessage]| {
        table_matches(&routes.iter().collect::<Vec<_>>(), Some(42), table, &wanted)
    };
    assert!(matches(&routes));
    // Cleanup owns the thrown network like any throw route.
    assert!(owns_blocked_route(routes.last().unwrap(), table));
    routes.last_mut().unwrap().header.kind = RouteType::Unreachable;
    assert!(!matches(&routes));
}

#[test]
fn a_sessions_mark_is_never_one_of_tailscales_or_mullvads() {
    for id in [0x0008_1234u128, 0x0004_0000] {
        assert!(taken(table_id(Uuid::from_u128(id)).get()));
    }
    let mullvad = Uuid::from_u128((MULLVAD_MARK & !SESSION_TABLE_MASK).into());
    assert_eq!(table_id(mullvad).get(), MULLVAD_MARK);
    assert!(taken(MULLVAD_MARK));
    assert!(!taken(MULLVAD_MARK + 1));
    assert!(!taken(table_id(Uuid::from_u128(0x0018_0000)).get()));
    for _ in 0..2000 {
        assert!(!taken(table_id(session_id()).get()));
    }
}

#[test]
fn an_added_resolvers_link_is_the_main_tables_best_route_and_never_a_vpns() {
    let route = |destination: &str, table: u8, index: u32, metric: Option<u32>| {
        let destination: IpNet = destination.parse().unwrap();
        let mut route = RouteMessage::default();
        route.header.address_family = address_family(destination.addr());
        route.header.destination_prefix_length = destination.prefix_len();
        route.header.table = table;
        route.header.kind = RouteType::Unicast;
        if destination.prefix_len() > 0 {
            route
                .attributes
                .push(RouteAttribute::Destination(match destination.addr() {
                    IpAddr::V4(address) => RouteAddress::Inet(address),
                    IpAddr::V6(address) => RouteAddress::Inet6(address),
                }));
        }
        route.attributes.push(RouteAttribute::Oif(index));
        route
            .attributes
            .extend(metric.map(RouteAttribute::Priority));
        route
    };
    let routes = [
        route("0.0.0.0/0", 254, 3, Some(600)),
        route("0.0.0.0/0", 254, 2, Some(100)),
        route("198.51.100.0/24", 254, 4, None),
        // Another VPN's network, and this session's own table.
        route("203.0.113.0/24", 254, 7, None),
        route("192.0.2.0/24", 77, 42, None),
        route("2001:db8::/32", 254, 5, None),
    ];
    let link = |address: &str| physical_link(&routes, address.parse().unwrap(), &[42, 7]);
    assert_eq!(link("192.0.2.53"), Some(2));
    assert_eq!(link("198.51.100.53"), Some(4));
    assert_eq!(link("203.0.113.53"), Some(2));
    assert_eq!(link("2001:db8::53"), Some(5));
    assert_eq!(link("2001:db9::53"), None);
}

/// One family's rules and routes for `apps`, as the kernel would list them.
fn app_state(family: AddressFamily, apps: &AppRoutes) -> (Vec<RuleMessage>, Vec<RouteMessage>) {
    let rules = apps
        .mode
        .rules()
        .iter()
        .map(|rule| app_rule_message(family, rule))
        .collect();
    let mut routes = Vec::new();
    if apps.mode == AppMode::TunnelOnly {
        let default = default_network(family);
        routes.push(last_route_message(default).unwrap());
        for network in apps.thrown(family) {
            routes.push(throw_route_message(APP_TABLE, *network).unwrap());
        }
        if apps.carries(family) {
            routes.push(route_message(42, APP_TABLE, default.addr(), 0).unwrap());
        }
    }
    (rules, routes)
}

fn app_routes(mode: AppMode, ipv6: bool) -> AppRoutes {
    AppRoutes {
        mode,
        ipv4: true,
        ipv6,
        thrown: vec![
            "192.168.1.0/24".parse().unwrap(),
            "fd00:1::/64".parse().unwrap(),
        ],
    }
}

#[test]
fn rules_and_table_for_apps_must_be_exactly_the_sessions() {
    let table = table_id(Uuid::from_u128(7)).get();
    for (_, family) in families() {
        for mode in [AppMode::Direct, AppMode::TunnelOnly] {
            for ipv6 in [true, false] {
                let apps = app_routes(mode, ipv6);
                let (rules, routes) = app_state(family, &apps);
                let matches = |rules: &[RuleMessage], routes: &[RouteMessage]| {
                    apps_match(rules, routes, Some(42), family, Some(&apps))
                };
                assert!(matches(&rules, &routes));
                assert!(!matches(&rules[1..], &routes));
                assert!(
                    !apps_match(&rules, &routes, Some(43), family, Some(&apps)) || routes.len() < 3
                );
                for left_out in 0..routes.len() {
                    let mut fewer = routes.clone();
                    fewer.remove(left_out);
                    assert!(!matches(&rules, &fewer));
                }
                // A link that is gone took the tunnel's route and no other.
                let left: Vec<_> = routes
                    .iter()
                    .filter(|route| outlives_link(route, table))
                    .cloned()
                    .collect();
                let without_link =
                    |routes: &[_]| apps_match(&rules, routes, None, family, Some(&apps));
                assert!(without_link(&left));
                assert_eq!(without_link(&routes), left.len() == routes.len());
                assert_eq!(
                    without_link(&left[..left.len().saturating_sub(1)]),
                    left.is_empty()
                );
                // A session without app rules has none of it.
                assert_eq!(
                    apps_match(&[], &routes, Some(42), family, None),
                    mode == AppMode::Direct
                );
                // Cleanup knows each rule, and each route that outlives the link.
                assert!(rules.iter().all(|rule| of_session(rule, table)));
                let left = routes.iter().filter(|route| outlives_link(route, table));
                let tunnel = usize::from(mode == AppMode::TunnelOnly && apps.carries(family));
                assert_eq!(left.count(), routes.len() - tunnel);
            }
        }
    }
}

#[test]
fn a_tunnel_without_ipv6_gives_a_tunnel_only_app_none() {
    let (_, routes) = app_state(
        AddressFamily::Inet6,
        &app_routes(AppMode::TunnelOnly, false),
    );
    assert!(
        routes
            .iter()
            .all(|route| route.header.kind != RouteType::Unicast)
    );
    assert!(routes.iter().any(|route| {
        route.header.kind == RouteType::Unreachable && route.header.destination_prefix_length == 0
    }));
}

#[test]
fn rules_for_apps_are_foreign_without_their_session_and_exact() {
    let family = AddressFamily::Inet;
    for mode in [AppMode::Direct, AppMode::TunnelOnly] {
        let mut rules = default_rules(family);
        for rule in mode.rules() {
            rules.push(app_rule_message(family, rule));
        }
        assert!(!accepted(rules.iter(), true));
        assert!(accepted(
            rules.iter().filter(|rule| !owns_app_rule(rule, mode)),
            true
        ));
        // Another program's rule with our mark is not ours.
        let mut other = app_rule_message(family, &mode.rules()[0]);
        for attribute in &mut other.attributes {
            if let RuleAttribute::Protocol(protocol) = attribute {
                *protocol = RouteProtocol::Static;
            }
        }
        assert!(!of_session(&other, 7));
        let mut inverted = app_rule_message(family, &mode.rules()[0]);
        inverted.header.flags = RuleFlags::Invert;
        assert!(!owns_app_rule(&inverted, mode));
    }
}

#[test]
fn only_the_sessions_own_helper_route_is_its_rule() {
    let table = table_id(Uuid::from_u128(7)).get();
    let route = HelperRoute {
        uid: 990,
        server: "203.0.113.10".parse().unwrap(),
    };
    let foreign = |expected, present: HelperRoute| {
        let mut rules = default_rules(AddressFamily::Inet);
        rules.push(present.message());
        !accepted(
            rules
                .iter()
                .filter(|rule| !session_rule(rule, table, expected, None)),
            true,
        )
    };
    assert!(!foreign(Some(route), route));
    // An engine without such a helper has none.
    assert!(foreign(None, route));
    for other in [
        HelperRoute { uid: 0, ..route },
        HelperRoute {
            server: "203.0.113.11".parse().unwrap(),
            ..route
        },
    ] {
        assert!(foreign(Some(route), other));
    }
}

#[test]
fn a_helpers_route_is_recognised_only_as_it_was_made() {
    type Alter = fn(&mut RuleMessage);
    let route = HelperRoute {
        uid: 990,
        server: "203.0.113.10".parse().unwrap(),
    };
    let rule = route.message();
    assert_eq!(HelperRoute::read(&rule), Some(route));
    assert!(of_session(&rule, 1234));
    // Before the session's rule, or the helper's packets would enter the tunnel.
    assert!(
        rule.attributes
            .contains(&RuleAttribute::Priority(PRIORITY - 1))
    );
    // Unlisted, it is another program's rule and stops a session.
    let mut rules = default_rules(AddressFamily::Inet);
    assert!(accepted(rules.iter(), true));
    rules.push(rule.clone());
    assert!(!accepted(rules.iter(), true));
    let alterations: [Alter; 7] = [
        |rule| rule.header.dst_len = 24,
        |rule| rule.header.flags = RuleFlags::Invert,
        |rule| rule.header.action = RuleAction::Unreachable,
        |rule| rule.attributes[1] = RuleAttribute::Table(100),
        |rule| rule.attributes[2] = RuleAttribute::Priority(PRIORITY),
        |rule| {
            rule.attributes[3] = RuleAttribute::UidRange(RuleUidRange { start: 0, end: 990 });
        },
        |rule| rule.attributes.push(RuleAttribute::FwMark(1)),
    ];
    for (index, alter) in alterations.iter().enumerate() {
        let mut altered = rule.clone();
        alter(&mut altered);
        assert_eq!(HelperRoute::read(&altered), None, "{index}");
    }
}

#[test]
fn an_interface_filters_by_the_larger_of_its_own_value_and_that_of_all() {
    let root = std::env::temp_dir().join(format!("mastervpn-rp-filter-{}", Uuid::new_v4()));
    let set = |name: &str, value: u8| {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("rp_filter"), format!("{value}\n")).unwrap();
    };
    let results: Vec<_> = [(0, 0), (1, 2), (2, 1), (2, 2), (1, 1), (0, 1), (1, 0)]
        .into_iter()
        .map(|(all, link)| {
            set("all", all);
            // The strict one is found among others.
            set("eth0", 2);
            set("eth1", link);
            // Neither decides for an existing link.
            set("default", 1);
            set("lo", 1);
            refuse_strict_filtering(&root)
        })
        .collect();
    fs::remove_dir_all(&root).unwrap();
    let strict = Err(EngineError::ReversePathFiltering);
    assert_eq!(results[..4], [Ok(()); 4]);
    assert_eq!(results[4..], [strict; 3]);
}
