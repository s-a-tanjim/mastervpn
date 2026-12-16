use super::*;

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
    assert!(standard_rules(rules.iter(), false));
    assert!(!standard_rules(rules[1..].iter(), false));
    assert!(!standard_rules(rules[..1].iter(), false));
    assert!(!standard_rules(
        rules.iter().chain(rules[..1].iter()),
        false
    ));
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
    assert!(standard_rules(rules.iter(), true));
    assert!(!standard_rules(rules.iter(), false));
    // Any other shape of rule 220 is still foreign.
    rules.pop();
    rules.push(rule(220, 220, Some(1)));
    assert!(!standard_rules(rules.iter(), true));
    rules.pop();
    rules.push(rule(220, 221, None));
    assert!(!standard_rules(rules.iter(), true));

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
    assert_eq!(check_addresses(&messages, 42, &expected), Ok(()));
    assert_eq!(
        check_addresses(&messages, 99, &expected),
        Err(EngineError::RoutingVerification)
    );
    assert_eq!(
        check_addresses(&messages[..1], 42, &expected),
        Err(EngineError::RoutingVerification)
    );
    let mut pending = messages.clone();
    pending[1]
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Tentative));
    assert_eq!(
        check_addresses(&pending, 42, &expected),
        Err(EngineError::AddressNotReady)
    );
    pending[1].attributes.pop();
    pending[1].attributes.push(AddressAttribute::Flags(
        AddressFlags::Tentative | AddressFlags::Dadfailed,
    ));
    assert_eq!(
        check_addresses(&pending, 42, &expected),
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
        collect_dump(futures_util::stream::iter([done()]), decode)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        collect_dump(futures_util::stream::iter([item(), done()]), decode)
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
            collect_dump(futures_util::stream::iter(messages), decode)
                .await
                .unwrap_err(),
            EngineError::Netlink
        );
    }
    let stream = futures_util::stream::iter((0..MAX_INSPECTED + 1).map(|_| item()).chain([done()]));
    assert_eq!(
        collect_dump(stream, decode).await.unwrap_err(),
        EngineError::RoutingConflict
    );
}

/// The verification before routes were indexed: every wanted route asks
/// every dumped route.
fn reference_matches(routes: &[RouteMessage], index: u32, table: u32, wanted: &Wanted) -> bool {
    routes.len()
        == wanted.expected.len() + wanted.blocked.len() + wanted.tunnel.len() + wanted.direct.len()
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
            routes.push(throw_route_message(table, *address).unwrap());
        }
        routes
    }

    fn check(&self, routes: &[RouteMessage], index: u32, table: u32) -> (bool, bool) {
        let expected: Vec<_> = self.expected.iter().collect();
        let blocked: Vec<_> = self.blocked.iter().collect();
        let tunnel: Vec<_> = self.tunnel.iter().collect();
        let direct: Vec<_> = self.direct.iter().collect();
        let wanted = Wanted {
            expected: &expected,
            blocked: &blocked,
            tunnel: &tunnel,
            direct: &direct,
        };
        (
            table_matches(routes, index, table, &wanted),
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
            routes[position] = throw_route_message(table, address).unwrap();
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
    routes[last] = throw_route_message(table, "192.0.2.1".parse().unwrap()).unwrap();
    assert!(!family.check_indexed(&routes, index, table));
}

impl Family {
    fn check_indexed(&self, routes: &[RouteMessage], index: u32, table: u32) -> bool {
        let expected: Vec<_> = self.expected.iter().collect();
        let blocked: Vec<_> = self.blocked.iter().collect();
        let tunnel: Vec<_> = self.tunnel.iter().collect();
        let direct: Vec<_> = self.direct.iter().collect();
        table_matches(
            routes,
            index,
            table,
            &Wanted {
                expected: &expected,
                blocked: &blocked,
                tunnel: &tunnel,
                direct: &direct,
            },
        )
    }
}
