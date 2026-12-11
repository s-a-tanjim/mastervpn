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
    assert!(standard_rules(rules.iter()));
    assert!(!standard_rules(rules[1..].iter()));
    assert!(!standard_rules(rules[..1].iter()));
    assert!(!standard_rules(rules.iter().chain(rules[..1].iter())));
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
