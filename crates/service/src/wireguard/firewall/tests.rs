use super::*;
use mastervpn_core::policy::RoutePlan;
use std::cell::{Cell, RefCell};

fn policy() -> GuardPolicy {
    GuardPolicy {
        destinations: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        blocked: Vec::new(),
        endpoints: vec!["192.0.2.2:51820".parse().unwrap()],
        dns: None,
        transport: None,
        domains: None,
        reject_local_dns: true,
        prefix_sets: true,
        accounting: true,
        remote: None,
        other_vpns: Vec::new(),
        sign_in: None,
        app_rules: None,
        tunnel_addresses: vec!["10.8.0.2".parse().unwrap()],
        uncarried: Vec::new(),
        resolver_user: None,
        wireguard_link: None,
        incoming: false,
    }
}

#[tokio::test]
async fn openvpn_guards_bind_exact_tcp_udp_targets_and_block_dns_before_tun() {
    use mastervpn_core::openvpn::profile::OpenVpnProfile;
    for (host, protocol) in [("198.51.100.1", "udp"), ("2001:db8::1", "tcp6-client")] {
        let profile = OpenVpnProfile::parse(
            include_str!("../../../../../experiments/openvpn/fixture.ovpn")
                .replace("198.51.100.1", host)
                .replace("proto udp", &format!("proto {protocol}"))
                .into(),
        )
        .unwrap();
        let target = profile.remotes()[0].numeric_target().unwrap();
        let routes = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
        let policy = GuardPolicy::openvpn(&routes, &target).unwrap();
        let id = Uuid::new_v4();
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        let objects = firewall.nft.objects.borrow().clone();
        let rules: Vec<_> = objects
            .iter()
            .filter_map(|o| o.get("rule"))
            .filter(|rule| rule["chain"] == CHAIN)
            .collect();
        let transports: Vec<_> = rules
            .iter()
            .filter(|r| r["comment"].as_str().unwrap().ends_with(":transport"))
            .collect();
        assert_eq!(transports.len(), 1);
        assert_eq!(
            transports[0]["expr"],
            json!([
                equal(meta("mark"), json!(routing::table_id(id).get())),
                equal(payload(if target.address().is_ipv4() { "ip" } else { "ip6" }, "daddr"), json!(host)),
                equal(payload(if protocol == "udp" { "udp" } else { "tcp" }, "dport"), json!(1194)), {"accept": null}
            ])
        );
        assert_eq!(
            rules
                .iter()
                .filter(|r| r["comment"].as_str().unwrap().ends_with(":dns"))
                .count(),
            8
        );
        assert!(
            !rules
                .iter()
                .any(|r| r["comment"].as_str().unwrap().ends_with(":tunnel"))
        );
        drop(objects);
        let dns = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
        let negotiated = policy.clone().with_dns(dns).unwrap();
        // Nor is a tunnel admitted without its address.
        assert_eq!(
            firewall.permit(id, &negotiated, 42).await,
            Err(EngineError::InvalidConfiguration)
        );
        let negotiated = negotiated
            .with_tunnel_addresses(&["10.8.0.2/24".parse().unwrap()])
            .unwrap();
        // Known addresses are guarded at once, and nothing else is changed.
        let before_tunnel = negotiated.objects(id, None);
        assert!(has_address_chain(&before_tunnel));
        assert!(
            policy
                .objects(id, None)
                .iter()
                .all(|object| before_tunnel.contains(object))
        );
        // A server may assign a resolver outside the selection; the session
        // routes it through the tunnel and the guard's objects do not change.
        let outside: DnsPlan = serde_json::from_value(json!({"servers": ["192.0.2.53"]})).unwrap();
        let routed = policy.clone().with_dns(outside.clone()).unwrap();
        assert_eq!(policy.objects(id, None), routed.objects(id, None));
        assert!(
            policy
                .clone()
                .with_dns(serde_json::from_value(json!({"servers": ["127.0.0.53"]})).unwrap())
                .is_err()
        );
        // WireGuard resolvers come from the profile and must be selected.
        let wireguard = GuardPolicy::compile(&routes, &[target.address()]).unwrap();
        assert!(wireguard.with_dns(outside).is_err());
        firewall.block(id, &negotiated, None).await.unwrap();
        firewall.permit(id, &negotiated, 42).await.unwrap();
        let objects = negotiated.objects(id, Some(42));
        let tunnel = objects
            .iter()
            .find(|object| {
                object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|s| s.ends_with(":tunnel"))
            })
            .unwrap();
        assert_eq!(
            tunnel["rule"]["expr"],
            json!([
                equal(meta("oif"), json!(42)),
                equal(meta("oifname"), json!(super::super::openvpn::tun_name(id))),
                {"accept": null}
            ])
        );
        firewall.block(id, &negotiated, Some(42)).await.unwrap();
        let mut changed = policy.clone();
        changed.transport = Some(if protocol == "udp" {
            TransportProtocol::Tcp
        } else {
            TransportProtocol::Udp
        });
        assert_eq!(
            firewall.verify(id, &changed, None).await,
            Err(EngineError::FirewallVerification)
        );
        firewall.release(id).await.unwrap();
    }
    assert!(
        serde_json::to_value(policy())
            .unwrap()
            .get("transport")
            .is_none()
    );
}

#[derive(Default)]
pub(in crate::wireguard) struct FakeNft {
    pub(super) objects: RefCell<Vec<Value>>,
    next_handle: Cell<u64>,
    pub(super) lose_ack: Cell<bool>,
    pub(in crate::wireguard) reject: Cell<bool>,
    /// What `check` was asked, and an error for it to answer with.
    checked: RefCell<Vec<Value>>,
    unsupported: Cell<Option<EngineError>>,
    listings: RefCell<Vec<String>>,
    /// An index the next listing of a table still shows by the name of its
    /// link, which is gone by the time the name is looked up.
    pub(super) link_going: Cell<Option<u32>>,
}

/// No interface of this name exists.
const GONE: &str = "mvpp-gone";

/// `objects` as nft lists them while the link `index` is called `name`.
fn named(mut objects: Vec<Value>, index: u32, name: &str) -> Vec<Value> {
    for object in &mut objects {
        let Some(rule) = object.get_mut("rule") else {
            continue;
        };
        let expressions = rule["expr"].as_array_mut().unwrap();
        for condition in expressions
            .iter_mut()
            .filter_map(|expression| expression.get_mut("match"))
        {
            let interface = condition["left"] == meta("oif") || condition["left"] == meta("iif");
            if interface && condition["right"] == index {
                condition["right"] = json!(name);
            }
        }
    }
    objects
}

impl Nft for FakeNft {
    async fn check(&self, commands: Value) -> Result<(), EngineError> {
        self.checked.borrow_mut().push(commands);
        self.unsupported.take().map_or(Ok(()), Err)
    }

    async fn list(&self, listing: Listing<'_>, _: bool) -> Result<Vec<u8>, EngineError> {
        self.listings.borrow_mut().push(format!("{listing:?}"));
        let objects = self.objects.borrow();
        let kept: Vec<_> = match listing {
            Listing::Tables => objects
                .iter()
                .filter(|object| object.get("table").is_some())
                .cloned()
                .collect(),
            Listing::Flowtables => objects
                .iter()
                .filter(|object| object.get("flowtable").is_some())
                .cloned()
                .collect(),
            Listing::Table(family, name) => {
                let kept: Vec<_> = objects
                    .iter()
                    .filter(|object| {
                        let (kind, value) = object.as_object().unwrap().iter().next().unwrap();
                        value["family"] == family
                            && value[if kind == "table" { "name" } else { "table" }] == name
                    })
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    // nft fails for a table that does not exist.
                    return Err(EngineError::FirewallVerification);
                }
                match self.link_going.take() {
                    Some(index) => named(kept, index, GONE),
                    None => kept,
                }
            }
            Listing::Counters(name) => {
                if !objects.iter().any(|object| object["table"]["name"] == name) {
                    return Err(EngineError::FirewallVerification);
                }
                objects
                    .iter()
                    .filter(|object| object["counter"]["table"] == name)
                    .cloned()
                    .collect()
            }
        };
        Ok(serde_json::to_vec(&json!({"nftables": kept})).unwrap())
    }

    async fn run(&self, commands: Value, _: bool) -> Result<Vec<u8>, EngineError> {
        {
            if self.reject.replace(false) {
                return Err(EngineError::FirewallVerification);
            }
            let mut objects = self.objects.borrow().clone();
            for command in commands["nftables"].as_array().unwrap() {
                if let Some(delete) = command.get("delete") {
                    let handle = delete["table"]["handle"].as_u64().unwrap();
                    let family = &delete["table"]["family"];
                    let table = objects
                        .iter()
                        .map(|value| &value["table"])
                        .find(|table| table["handle"] == handle && table["family"] == *family)
                        .ok_or(EngineError::FirewallVerification)?["name"]
                        .clone();
                    objects.retain(|value| {
                        !value.as_object().unwrap().values().any(|value| {
                            value["family"] == *family
                                && (value["table"] == table || value["name"] == table)
                        })
                    });
                } else if let Some(element) = command["add"].get("element") {
                    let set = objects
                        .iter_mut()
                        .find(|value| {
                            value["set"]["table"] == element["table"]
                                && value["set"]["name"] == element["name"]
                        })
                        .ok_or(EngineError::FirewallVerification)?;
                    let mut listed = set["set"]["elem"].as_array().cloned().unwrap_or_default();
                    listed.extend(element["elem"].as_array().unwrap().iter().cloned());
                    set["set"]["elem"] = json!(listed);
                } else {
                    let exclusive = command.get("create");
                    let mut object = exclusive.or_else(|| command.get("add")).unwrap().clone();
                    if exclusive.is_some()
                        && objects.iter().any(|value| {
                            value["table"]["name"].is_string()
                                && value["table"]["name"] == object["table"]["name"]
                                && value["table"]["family"] == object["table"]["family"]
                        })
                    {
                        return Err(EngineError::FirewallConflict);
                    }
                    let handle = self.next_handle.get() + 1;
                    self.next_handle.set(handle);
                    object.as_object_mut().unwrap().values_mut().next().unwrap()["handle"] =
                        json!(handle);
                    // nft lists a counter with its values.
                    if let Some(counter) = object.get_mut("counter") {
                        counter["packets"] = json!(0);
                        counter["bytes"] = json!(0);
                    }
                    objects.push(object);
                }
            }
            *self.objects.borrow_mut() = objects;
            if self.lose_ack.replace(false) {
                return Err(EngineError::Timeout);
            }
        }
        Ok(serde_json::to_vec(&json!({"nftables": *self.objects.borrow()})).unwrap())
    }
}

#[tokio::test]
async fn guard_survives_interface_lifetime_and_releases_only_explicitly() {
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    let policy = policy();
    firewall.arm(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    assert!(firewall.verify(id, &policy, Some(42)).await.is_err());
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    assert!(!firewall.nft.objects.borrow().is_empty());
    firewall.release(id).await.unwrap();
    firewall.release(id).await.unwrap();
    assert!(firewall.nft.objects.borrow().is_empty());
}

#[tokio::test]
async fn a_kernel_without_the_guards_matches_is_told_from_a_failed_guard() {
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    firewall.supported(id).await.unwrap();
    let asked = firewall.nft.checked.borrow()[0].to_string();
    for needed in [r#""family":"arp""#, r#""fib""#, r#""ct""#] {
        assert!(asked.contains(needed), "{needed}");
    }
    for (answer, reported) in [
        (
            EngineError::FirewallVerification,
            EngineError::FirewallUnsupported,
        ),
        (EngineError::Cancelled, EngineError::Cancelled),
    ] {
        firewall.nft.unsupported.set(Some(answer));
        assert_eq!(firewall.supported(id).await, Err(reported));
    }
    // Nothing was installed for it.
    assert!(firewall.nft.objects.borrow().is_empty());
}

#[tokio::test]
async fn failed_or_uncertain_transactions_preserve_protection_and_foreign_state() {
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    let policy = policy();
    let foreign = json!({"table": {"family": "inet", "name": "unrelated", "handle": 1234}});
    firewall.nft.objects.borrow_mut().push(foreign.clone());
    firewall.arm(id, &policy).await.unwrap();
    firewall.nft.reject.set(true);
    assert!(firewall.permit(id, &policy, 42).await.is_err());
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.nft.lose_ack.set(true);
    assert_eq!(
        firewall.permit(id, &policy, 42).await,
        Err(EngineError::Timeout)
    );
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.nft.lose_ack.set(true);
    firewall.release(id).await.unwrap();
    assert_eq!(*firewall.nft.objects.borrow(), vec![foreign]);
}

#[tokio::test]
async fn refuses_changed_rules_dormant_tables_and_flow_offload() {
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    let policy = policy();
    firewall.arm(id, &policy).await.unwrap();
    let clean = firewall.nft.objects.borrow().clone();
    for mutation in 0..3 {
        let mut objects = clean.clone();
        match mutation {
            0 => objects[0]["table"]["flags"] = json!(["dormant"]),
            1 => {
                let last = objects
                    .iter()
                    .rposition(|object| object.get("rule").is_some())
                    .unwrap();
                objects[last]["rule"]["expr"] = json!([{"accept": null}]);
            }
            _ => objects
                .push(json!({"flowtable": {"family": "inet", "table": "foreign", "name": "fast"}})),
        }
        *firewall.nft.objects.borrow_mut() = objects.clone();
        assert!(firewall.verify(id, &policy, None).await.is_err());
        assert!(firewall.permit(id, &policy, 42).await.is_err());
        assert_eq!(*firewall.nft.objects.borrow(), objects);
    }
}

struct Packet {
    destination: std::net::IpAddr,
    interface: u32,
    mark: u32,
    udp_port: u16,
    tcp_port: u16,
    uid: u32,
    /// The connection mark of its flow.
    flow: u32,
}

fn interface_name(index: u32) -> Option<&'static str> {
    match index {
        1 => Some("lo"),
        // tailscale0 is index 5 at Connect; a restarted daemon's is 8.
        5 | 8 => Some("tailscale0"),
        7 => Some("wg0"),
        _ => None,
    }
}

/// `None` for a real adapter, on which a match on the kind fails either way.
fn interface_kind(index: u32) -> Option<&'static str> {
    match index {
        3 => Some("bridge"),
        5 | 8 => Some("tun"),
        7 => Some("wireguard"),
        9 => Some("ppp"),
        _ => None,
    }
}

// A small evaluator of the emitted match/drop/accept subset checks packet-policy
// examples independently of kernel availability. Native qualification is separate.
fn allowed(policy: &GuardPolicy, id: Uuid, index: Option<u32>, packet: Packet) -> bool {
    allowed_with(policy, id, index, packet, &DomainElements::default())
}

fn allowed_with(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    packet: Packet,
    sets: &DomainElements,
) -> bool {
    passes(policy, id, index, &packet, sets, CHAIN)
}

fn passes(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    packet: &Packet,
    sets: &DomainElements,
    chain: &str,
) -> bool {
    for object in policy.objects(id, index) {
        let Some(rule) = object.get("rule").filter(|rule| rule["chain"] == chain) else {
            continue;
        };
        let mut matched = true;
        for statement in rule["expr"].as_array().unwrap() {
            if let Some(condition) = statement.get("match") {
                let left = &condition["left"];
                let right = &condition["right"];
                if *left == meta("oifkind") {
                    matched &= interface_kind(packet.interface)
                        .is_some_and(|kind| (right == kind) == (condition["op"] == "=="));
                    continue;
                }
                // No packet here is IPsec's, or answers another.
                if left.get("ipsec").is_some()
                    || left.get("rt").is_some()
                    || *condition == answers()["match"]
                {
                    matched = false;
                    continue;
                }
                let matches = if let Some(meta) = left.get("meta") {
                    match meta["key"].as_str().unwrap() {
                        "oifname" => {
                            interface_name(packet.interface).is_some_and(|name| right == name)
                        }
                        "skuid" => right == packet.uid,
                        "oif" => right == packet.interface,
                        "mark" => right == packet.mark,
                        "nfproto" => right == if packet.destination.is_ipv4() { 2 } else { 10 },
                        "l4proto" => {
                            (right == libc::IPPROTO_UDP && packet.udp_port != 0)
                                || (right == libc::IPPROTO_TCP && packet.tcp_port != 0)
                        }
                        _ => panic!("Unexpected meta match"),
                    }
                } else if let Some(masked) = left.get("&") {
                    assert_eq!(masked[0], meta("mark"));
                    right == packet.mark & masked[1].as_u64().unwrap() as u32
                } else if *left == connection_mark() {
                    right == packet.flow
                } else if *condition == local_source()["match"] {
                    // Every sender of these packets uses an address of its own.
                    true
                } else {
                    let payload = &left["payload"];
                    match (
                        payload["protocol"].as_str().unwrap(),
                        payload["field"].as_str().unwrap(),
                    ) {
                        ("ip" | "ip6", "daddr") => {
                            let family = payload["protocol"]
                                == if packet.destination.is_ipv4() {
                                    "ip"
                                } else {
                                    "ip6"
                                };
                            family
                                && if let Some(prefix) = right.get("prefix") {
                                    format!(
                                        "{}/{}",
                                        prefix["addr"].as_str().unwrap(),
                                        prefix["len"]
                                    )
                                    .parse::<IpNet>()
                                    .unwrap()
                                    .contains(&packet.destination)
                                } else if let Some(name) =
                                    right.as_str().and_then(|text| text.strip_prefix('@'))
                                {
                                    if let Some((_, _, networks)) = policy
                                        .other_vpn_sets()
                                        .iter()
                                        .find(|(set, _, _)| set == name)
                                    {
                                        networks
                                            .iter()
                                            .any(|network| network.contains(&packet.destination))
                                    } else if name == UNCARRIED_SET {
                                        policy
                                            .uncarried
                                            .iter()
                                            .any(|prefix| prefix.contains(&packet.destination))
                                    } else if PREFIX_SETS.contains(&name) {
                                        policy.prefix_sets().iter().any(|(set, _, prefixes)| {
                                            *set == name
                                                && prefixes.iter().any(|prefix| {
                                                    prefix.contains(&packet.destination)
                                                })
                                        })
                                    } else if name.starts_with("domain_direct") {
                                        sets.direct.contains(&packet.destination)
                                    } else if name.starts_with("direct_dns")
                                        || name.starts_with("sign_in_dns")
                                    {
                                        sets.resolvers.contains(&packet.destination)
                                    } else {
                                        sets.tunnel.contains(&packet.destination)
                                    }
                                } else {
                                    right.as_str() == Some(packet.destination.to_string().as_str())
                                }
                        }
                        ("udp", "dport") => packet.udp_port != 0 && right == packet.udp_port,
                        ("tcp", "dport") => packet.tcp_port != 0 && right == packet.tcp_port,
                        // Every query here comes from a port of a program's.
                        ("udp", "sport") => (packet.udp_port != 0) != (condition["op"] == "!="),
                        ("tcp", "sport") => (packet.tcp_port != 0) != (condition["op"] == "!="),
                        ("ip6", "hoplimit") | ("icmpv6", "type") => false,
                        _ => panic!("Unexpected payload match"),
                    }
                };
                matched &= matches == (condition["op"] == "==");
            } else if matched && statement.get("accept").is_some() {
                return true;
            } else if matched
                && (statement.get("drop").is_some() || statement.get("reject").is_some())
            {
                return false;
            }
        }
    }
    true
}

#[test]
fn protects_both_families_and_requires_the_exact_transport_exception() {
    let id = Uuid::new_v4();
    for destination in ["203.0.113.7", "2001:db8::7"] {
        for (index, output, expected) in [
            (None, 2, false),
            (Some(42), 2, false),
            (Some(42), 42, true),
            (None, 42, false),
        ] {
            assert_eq!(
                allowed(
                    &policy(),
                    id,
                    index,
                    Packet {
                        destination: destination.parse().unwrap(),
                        interface: output,
                        mark: 0,
                        udp_port: 0,
                        tcp_port: 0,
                        uid: 1000,
                        flow: 0,
                    }
                ),
                expected
            );
        }
    }
    for (destination, mark, port, expected) in [
        ("192.0.2.2", routing::table_id(id).get(), 51820, true),
        ("192.0.2.2", 0, 51820, false),
        ("192.0.2.2", routing::table_id(id).get(), 53, false),
        ("192.0.2.3", routing::table_id(id).get(), 51820, false),
    ] {
        assert_eq!(
            allowed(
                &policy(),
                id,
                None,
                Packet {
                    destination: destination.parse().unwrap(),
                    interface: 2,
                    mark,
                    udp_port: port,
                    tcp_port: 0,
                    uid: 1000,
                    flow: 0,
                }
            ),
            expected
        );
    }
    let mut split = policy();
    split.destinations = vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()];
    for (destination, expected) in [
        ("10.2.0.1", false),
        ("fd00::1", false),
        ("203.0.113.7", true),
        ("2001:db8::1", true),
    ] {
        assert_eq!(
            allowed(
                &split,
                id,
                None,
                Packet {
                    destination: destination.parse().unwrap(),
                    interface: 2,
                    mark: 0,
                    udp_port: 0,
                    tcp_port: 0,
                    uid: 1000,
                    flow: 0,
                }
            ),
            expected
        );
    }
}

#[test]
fn journal_policy_and_firewall_output_are_bounded_and_validated() {
    for input in [
        b"{}".as_slice(),
        b"{\"nftables\":{}}",
        b"{\"nftables\":[{}]}",
        b"{\"nftables\":[{\"error\":{}}]}",
        b"{\"nftables\":[{\"table\":null}]}",
        b"{\"nftables\":[{\"metainfo\":{\"json_schema_version\":2}}]}",
        b"{\"nftables\":[],\"extra\":true}",
    ] {
        assert!(Snapshot::read(input).is_err());
    }
    assert!(Snapshot::read(&vec![b' '; MAX_DOCUMENT + 1]).is_err());
    let mut invalid = policy();
    invalid.destinations = vec!["10.1.2.3/8".parse().unwrap()];
    assert!(invalid.validate().is_err());
    invalid = policy();
    invalid.endpoints[0] = "0.0.0.0:51820".parse().unwrap();
    assert!(invalid.validate().is_err());
}

#[test]
fn resolves_nft_interface_names_to_kernel_indices_without_confusing_numeric_names() {
    for (name, resolved, expected) in [
        ("mvpn-test", Some(42), 42),
        ("42", Some(77), 77),
        ("42", None, 42),
    ] {
        let mut expression = equal(meta("oif"), json!(name));
        normalize_interface_index(&mut expression, |_| resolved).unwrap();
        assert_eq!(expression, equal(meta("oif"), json!(expected)));
    }
    let mut missing = equal(meta("oif"), json!("missing-interface"));
    assert_eq!(
        normalize_interface_index(&mut missing, |_| None),
        Err(EngineError::FirewallVerification)
    );
    // The counting chains' input interfaces, as nft 1.0.9 lists them.
    let mut tunnel = equal(meta("iif"), json!("mvpn-test"));
    normalize_interface_index(&mut tunnel, |_| Some(42)).unwrap();
    assert_eq!(tunnel, equal(meta("iif"), json!(42)));
    let unset = |right: Value| json!({"match": {"op": "!=", "left": meta("iif"), "right": right}});
    let mut forwarded = unset(json!("0"));
    normalize_interface_index(&mut forwarded, |_| None).unwrap();
    assert_eq!(forwarded, unset(json!(0)));
    // An interface really named "0" is not the absent one.
    let mut named = unset(json!("0"));
    normalize_interface_index(&mut named, |_| Some(7)).unwrap();
    assert_eq!(named, unset(json!(7)));
    // Index 0 means nothing anywhere else.
    for mut zero in [
        equal(meta("iif"), json!("0")),
        equal(meta("oif"), json!("0")),
    ] {
        assert_eq!(
            normalize_interface_index(&mut zero, |_| None),
            Err(EngineError::FirewallVerification)
        );
    }
}

/// The counting chains as nft 1.0.9 lists them (captured from a kernel):
/// counters with their values and handles, interface indices as names and
/// `iif != 0` with its 0 as a string.
#[tokio::test]
async fn counting_chains_verify_as_nft_lists_them() {
    let id = Uuid::new_v4();
    let policy = policy();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    // "lo" stands in for the tunnel: its index resolves in any namespace.
    let lo = 1;
    firewall.permit(id, &policy, lo).await.unwrap();
    for object in firewall.nft.objects.borrow_mut().iter_mut() {
        let Some(rule) = object
            .get_mut("rule")
            .filter(|rule| rule["chain"] == SENT_CHAIN || rule["chain"] == RECEIVED_CHAIN)
        else {
            if let Some(counter) = object.get_mut("counter") {
                counter["packets"] = json!(4);
                counter["bytes"] = json!(644);
            }
            continue;
        };
        for statement in rule["expr"].as_array_mut().unwrap() {
            let Some(condition) = statement.get_mut("match") else {
                continue;
            };
            if condition["left"] == meta("oif") || condition["left"] == meta("iif") {
                condition["right"] = if condition["op"] == "!=" {
                    json!("0")
                } else {
                    json!("lo")
                };
            }
        }
    }
    let listed = firewall.nft.objects.borrow().clone();
    let forwarded = listed
        .iter()
        .find(|object| {
            object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.ends_with(":forwarded"))
        })
        .unwrap();
    assert_eq!(
        forwarded["rule"]["expr"][0],
        json!({"match": {"op": "!=", "left": {"meta": {"key": "iif"}}, "right": "0"}})
    );
    firewall.verify(id, &policy, Some(lo)).await.unwrap();
    assert_eq!(firewall.direct_counters(id).await, Ok(Some((644, 644))));
    firewall.release(id).await.unwrap();
}

#[test]
fn global_dns_blocks_bypassed_dns_transports_in_split_mode() {
    use mastervpn_core::{
        config::parse_profile,
        policy::{DnsPlan, RoutePlan, RouteSelection},
    };
    let profile = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(
        &profile.wireguard,
        RouteSelection::Include(vec!["10.8.0.0/24".parse().unwrap()]),
    )
    .unwrap();
    let dns = DnsPlan::compile(&profile.wireguard, &routes).unwrap();
    let guard = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()])
        .unwrap()
        .with_dns(dns)
        .unwrap();
    let id = Uuid::new_v4();
    for destination in ["192.0.2.53", "2001:db8::53"] {
        for port in [53, 853, 5353, 5355] {
            for tcp in [false, true] {
                for (output, expected) in [(2, false), (42, true)] {
                    assert_eq!(
                        allowed(
                            &guard,
                            id,
                            Some(42),
                            Packet {
                                destination: destination.parse().unwrap(),
                                interface: output,
                                mark: 0,
                                udp_port: if tcp { 0 } else { port },
                                tcp_port: if tcp { port } else { 0 },
                                uid: 1000,
                                flow: 0,
                            }
                        ),
                        expected
                    );
                }
            }
        }
    }
    assert!(allowed(
        &guard,
        id,
        None,
        Packet {
            destination: "192.0.2.80".parse().unwrap(),
            interface: 2,
            mark: 0,
            udp_port: 0,
            tcp_port: 443,
            uid: 1000,
            flow: 0,
        }
    ));
}

#[test]
fn ipv4_only_plans_block_ipv6_except_the_link_the_tunnel_and_the_transport() {
    let plan =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "fd00::/8".parse().unwrap()])
            .unwrap();
    let guard = GuardPolicy::compile(&plan, &["[2001:db8::2]:51820".parse().unwrap()]).unwrap();
    let id = Uuid::new_v4();
    let mark = routing::table_id(id).get();
    let packet = |destination: &str, interface, mark, udp_port| Packet {
        destination: destination.parse().unwrap(),
        interface,
        mark,
        udp_port,
        tcp_port: 0,
        uid: 1000,
        flow: 0,
    };
    for (destination, interface, mark, port, expected) in [
        // Public IPv6, NAT64 and ULA outside the selection never leave directly.
        ("2a00:1450::1", 2, 0, 443, false),
        ("64:ff9b::808:808", 2, 0, 443, false),
        ("fc00::1", 2, 0, 443, false),
        // A selected IPv6 destination goes through the tunnel only.
        ("fd00::5", 42, 0, 443, true),
        ("fd00::5", 2, 0, 443, false),
        // The link keeps working: link-local and multicast (DHCPv6) stay open.
        ("fe80::1", 2, 0, 443, true),
        ("ff02::1:2", 2, 0, 547, true),
        // The marked transport to an IPv6 server is still allowed.
        ("2001:db8::2", 2, mark, 51820, true),
        ("2001:db8::2", 2, 0, 51820, false),
    ] {
        assert_eq!(
            allowed(
                &guard,
                id,
                Some(42),
                packet(destination, interface, mark, port)
            ),
            expected,
            "{destination} via {interface}"
        );
    }
    // Journals keep the blocked set; records written before it read as empty.
    let saved: GuardPolicy = serde_json::from_str(&serde_json::to_string(&guard).unwrap()).unwrap();
    assert_eq!(saved, guard);
    let legacy: GuardPolicy =
        serde_json::from_str(&serde_json::to_string(&policy()).unwrap()).unwrap();
    assert!(legacy.blocked.is_empty());
    assert!(
        !serde_json::to_string(&policy())
            .unwrap()
            .contains("blocked")
    );
}

fn domain_policy(destinations: &[&str]) -> GuardPolicy {
    let routes = RoutePlan::from_destinations(
        &destinations
            .iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let rules = mastervpn_core::domain::DomainRules::compile(
        &["example.com".into()],
        &["video.test".into()],
        &[],
    )
    .unwrap();
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()])
        .unwrap()
        .with_dns(dns)
        .unwrap()
        .with_domains(rules, "127.77.4.9".parse().unwrap())
        .unwrap()
        .with_tunnel_addresses(&["10.8.0.2/32".parse().unwrap()])
        .unwrap()
}

fn packet(destination: &str, interface: u32, udp_port: u16) -> Packet {
    Packet {
        destination: destination.parse().unwrap(),
        interface,
        mark: 0,
        udp_port,
        tcp_port: 0,
        uid: 1000,
        flow: 0,
    }
}

#[test]
fn domain_sets_protect_tunnel_answers_and_release_direct_ones_but_never_dns() {
    let id = Uuid::new_v4();
    let sets = DomainElements {
        tunnel: vec![
            "203.0.113.5".parse().unwrap(),
            "2001:db8::5".parse().unwrap(),
        ],
        direct: vec!["10.20.0.7".parse().unwrap()],
        ..Default::default()
    };
    // Everything else direct: a learned tunnel address is dropped off-tunnel.
    let split = domain_policy(&["10.8.0.0/24"]);
    assert!(!allowed_with(
        &split,
        id,
        Some(42),
        packet("203.0.113.5", 2, 0),
        &sets
    ));
    assert!(!allowed_with(
        &split,
        id,
        Some(42),
        packet("2001:db8::5", 2, 0),
        &sets
    ));
    assert!(allowed_with(
        &split,
        id,
        Some(42),
        packet("203.0.113.5", 42, 0),
        &sets
    ));
    assert!(allowed_with(
        &split,
        id,
        Some(42),
        packet("203.0.113.6", 2, 0),
        &sets
    ));
    // Everything else tunneled: a learned direct address may leave directly,
    // but DNS to it stays blocked and its neighbours stay protected.
    let full = domain_policy(&["0.0.0.0/0", "::/0"]);
    assert!(allowed_with(
        &full,
        id,
        Some(42),
        packet("10.20.0.7", 2, 0),
        &sets
    ));
    assert!(!allowed_with(
        &full,
        id,
        Some(42),
        packet("10.20.0.7", 2, 53),
        &sets
    ));
    assert!(!allowed_with(
        &full,
        id,
        Some(42),
        packet("10.20.0.8", 2, 0),
        &sets
    ));
    // resolved reaches the forwarder through the loopback device.
    assert!(allowed_with(
        &full,
        id,
        Some(42),
        packet("127.77.4.9", 1, 53),
        &sets
    ));
    // The link's resolver points only at the forwarder; the guard keeps the
    // profile servers it relays to.
    assert_eq!(
        full.link_dns().unwrap().servers(),
        ["127.77.4.9".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(
        full.dns().unwrap().servers(),
        ["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    // Only per-session forwarder loopback addresses are accepted.
    let rules = full.domains().unwrap().rules().clone();
    for listen in ["127.0.0.53", "127.77.4.0", "10.8.0.2", "::1"] {
        assert!(
            full.clone()
                .with_domains(rules.clone(), listen.parse().unwrap())
                .is_err()
        );
    }
}

#[tokio::test]
async fn domain_sets_keep_learned_addresses_through_reinstalls_and_recovery() {
    let id = Uuid::new_v4();
    let policy = domain_policy(&["0.0.0.0/0", "::/0"]);
    let live = |elements: DomainElements| Firewall {
        nft: FakeNft::default(),
        elements: Some(elements),
    };
    let mut firewall = live(DomainElements::default());
    firewall.arm(id, &policy).await.unwrap();
    let sets: Vec<_> = firewall
        .nft
        .objects
        .borrow()
        .iter()
        .filter_map(|object| object.get("set").map(|set| set["name"].clone()))
        .collect();
    assert_eq!(sets.len(), 4);
    let comments: Vec<String> = policy
        .objects(id, Some(42))
        .iter()
        .filter_map(|object| object.get("rule"))
        .map(|rule| {
            rule["comment"]
                .as_str()
                .unwrap()
                .rsplit(':')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    let position = |tag: &str| comments.iter().position(|comment| comment == tag).unwrap();
    assert!(position("dns") < position("domain-direct"));
    assert!(position("domain-direct") < position("protected"));
    assert!(position("protected") < position("domain-protected"));

    let learned = DomainElements {
        tunnel: vec!["2001:db8::5".parse().unwrap()],
        direct: vec![
            "198.51.100.7".parse().unwrap(),
            "198.51.100.8".parse().unwrap(),
        ],
        ..Default::default()
    };
    firewall.add_elements(id, &policy, &learned).await.unwrap();
    // The live session must match exactly; recovery accepts what is there.
    assert!(firewall.verify(id, &policy, None).await.is_err());
    firewall.elements = Some(learned.clone());
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    // A reinstall after tunnel loss keeps every learned address.
    firewall.nft.objects.borrow_mut().retain(|object| {
        object
            .get("rule")
            .is_none_or(|rule| !rule["comment"].as_str().unwrap().ends_with(":tunnel"))
    });
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    let recovery = Firewall {
        nft: FakeNft {
            objects: firewall.nft.objects.clone(),
            ..FakeNft::default()
        },
        elements: None,
    };
    recovery.verify(id, &policy, None).await.unwrap();
    recovery.release(id).await.unwrap();
    assert!(recovery.nft.objects.borrow().is_empty());

    // Policies without domain rules refuse element changes.
    assert!(
        firewall
            .add_elements(id, &super::tests::policy(), &learned)
            .await
            .is_err()
    );
    // Journals record the rules and listen address, never learned addresses.
    let text = serde_json::to_string(&policy).unwrap();
    assert!(text.contains("example.com") && !text.contains("198.51.100.7"));
    assert_eq!(serde_json::from_str::<GuardPolicy>(&text).unwrap(), policy);
    assert_eq!(
        serde_json::from_str::<GuardPolicy>(
            &serde_json::to_string(&super::tests::policy()).unwrap()
        )
        .unwrap()
        .domains(),
        None
    );
}

#[tokio::test]
async fn domain_guard_is_owned_whatever_order_nft_lists_sets_and_chains() {
    let id = Uuid::new_v4();
    let policy = domain_policy(&["0.0.0.0/0", "::/0"]);
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: Some(DomainElements::default()),
    };
    firewall.arm(id, &policy).await.unwrap();
    // nft 1.1.6 lists a table's chain before its sets; 1.0.9 the reverse.
    let chain_first = |objects: &mut Vec<Value>| {
        let at = objects
            .iter()
            .position(|object| object.get("chain").is_some())
            .unwrap();
        let chain = objects.remove(at);
        objects.insert(1, chain);
    };
    chain_first(&mut firewall.nft.objects.borrow_mut());
    assert!(firewall.nft.objects.borrow()[2].get("set").is_some());
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.block(id, &policy, None).await.unwrap();
    chain_first(&mut firewall.nft.objects.borrow_mut());

    // Rule order decides what is dropped, so it must still match exactly.
    let swapped = FakeNft {
        objects: RefCell::new(firewall.nft.objects.borrow().clone()),
        ..FakeNft::default()
    };
    {
        let mut objects = swapped.objects.borrow_mut();
        let rules: Vec<_> = (0..objects.len())
            .filter(|at| objects[*at].get("rule").is_some())
            .collect();
        objects.swap(rules[0], rules[rules.len() - 1]);
    }
    let swapped = Firewall {
        nft: swapped,
        elements: None,
    };
    assert!(swapped.verify(id, &policy, None).await.is_err());
    // Release still removes it: the table's name is this session's alone.
    swapped.release(id).await.unwrap();
    assert!(swapped.nft.objects.borrow().is_empty());

    let recovery = Firewall {
        nft: FakeNft {
            objects: firewall.nft.objects.clone(),
            ..FakeNft::default()
        },
        elements: None,
    };
    recovery.release(id).await.unwrap();
    assert!(recovery.nft.objects.borrow().is_empty());
}

#[tokio::test]
async fn a_large_foreign_ruleset_is_never_read() {
    let nft = FakeNft::default();
    let foreign: Vec<Value> = std::iter::once(
        json!({"table": {"family": "inet", "name": "other", "handle": 9000}}),
    )
    .chain((0..MAX_OBJECTS * 2).map(|position| {
        json!({"rule": {"family": "inet", "table": "other", "chain": "c", "handle": position + 9001,
                "expr": [{"accept": null}]}})
    }))
    .collect();
    nft.next_handle.set(100_000);
    *nft.objects.borrow_mut() = foreign;
    let firewall = Firewall {
        nft,
        elements: None,
    };
    let id = Uuid::new_v4();
    let policy = policy();
    firewall.arm(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.release(id).await.unwrap();
    let listings = firewall.nft.listings.borrow();
    assert!(listings.iter().all(|listing| !listing.contains("other")));
}

#[test]
fn local_dns_is_refused_at_once_but_never_more_than_postrouting_drops() {
    let id = Uuid::new_v4();
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    let wireguard = policy().with_dns(dns).unwrap();
    let routes = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
    let target = mastervpn_core::openvpn::profile::OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .replace("1194", "53")
            .into(),
    )
    .unwrap()
    .remotes()[0]
        .numeric_target()
        .unwrap();
    let openvpn = GuardPolicy::openvpn(&routes, &target).unwrap();
    let mut refused = 0;
    for policy in [&wireguard, &openvpn, &domain_policy(&["0.0.0.0/0"])] {
        for index in [None, Some(42)] {
            for destination in [
                "192.0.2.2",
                "198.51.100.1",
                "203.0.113.9",
                "10.8.0.1",
                "2001:db8::5",
            ] {
                for interface in [1, 2, 42] {
                    for mark in [0, routing::table_id(id).get()] {
                        for (udp_port, tcp_port) in
                            [(53, 0), (0, 53), (853, 0), (0, 443), (5355, 0), (51820, 0)]
                        {
                            let packet = Packet {
                                destination: destination.parse().unwrap(),
                                interface,
                                mark,
                                udp_port,
                                tcp_port,
                                uid: 1000,
                                flow: 0,
                            };
                            let sets = DomainElements::default();
                            if !passes(policy, id, index, &packet, &sets, LOCAL_CHAIN) {
                                refused += 1;
                                assert!(!passes(policy, id, index, &packet, &sets, CHAIN));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(refused > 0);
    // Old journals have no such chain, and their guards still verify.
    let mut legacy = serde_json::to_value(&wireguard).unwrap();
    legacy.as_object_mut().unwrap().remove("rejectLocalDns");
    let legacy: GuardPolicy = serde_json::from_value(legacy).unwrap();
    assert!(legacy.objects(id, None).iter().all(|object| {
        object["chain"]["name"] != LOCAL_CHAIN && object["rule"]["chain"] != LOCAL_CHAIN
    }));
}

#[tokio::test]
async fn split_prefixes_are_one_set_lookup_and_listing_forms_do_not_matter() {
    let prefixes: Vec<IpNet> = (0..200u32)
        .map(|n| {
            format!("10.{}.{}.0/24", n / 100, (n % 100) * 2)
                .parse()
                .unwrap()
        })
        .chain(["2001:db8::/48".parse().unwrap()])
        .collect();
    let routes = RoutePlan::from_destinations(&prefixes).unwrap();
    let policy = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()]).unwrap();
    let id = Uuid::new_v4();
    let objects = policy.objects(id, None);
    let protected = objects
        .iter()
        .filter(|object| {
            object["rule"]["comment"]
                .as_str()
                .is_some_and(|tag| tag.ends_with(":protected"))
        })
        .count();
    assert_eq!(protected, 2);
    // nft may list adjacent or merged contents differently.
    let forms = [
        json!([{"prefix": {"addr": "198.51.100.0", "len": 25}}, {"prefix": {"addr": "198.51.100.128", "len": 25}}]),
        json!([{"prefix": {"addr": "198.51.100.0", "len": 24}}]),
        json!([{"range": ["198.51.100.0", "198.51.100.255"]}]),
        json!([{"range": ["198.51.100.0", "198.51.100.9"]}, {"elem": {"val": "198.51.100.10"}}, {"range": ["198.51.100.11", "198.51.100.255"]}]),
    ];
    for form in &forms {
        assert_eq!(
            coverage(form, true).unwrap(),
            coverage(&forms[0], true).unwrap()
        );
    }
    assert!(coverage(&json!(["2001:db8::1"]), true).is_err());
    assert!(coverage(&json!([{"range": ["198.51.100.9", "198.51.100.1"]}]), true).is_err());
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    // One address taken out of the protected set is a changed guard.
    for object in firewall.nft.objects.borrow_mut().iter_mut() {
        if object["set"]["name"] == "protected4" {
            object["set"]["elem"][0] = json!({"range": ["10.0.0.1", "10.0.0.255"]});
        }
    }
    assert_eq!(
        firewall.verify(id, &policy, None).await,
        Err(EngineError::FirewallVerification)
    );
}

#[test]
fn guards_recorded_before_prefix_sets_keep_their_rules() {
    let routes = RoutePlan::from_destinations(&[
        "10.0.0.0/8".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ])
    .unwrap();
    let policy = GuardPolicy::compile(&routes, &["192.0.2.2:51820".parse().unwrap()]).unwrap();
    let mut legacy = serde_json::to_value(&policy).unwrap();
    assert_eq!(legacy["prefixSets"], true);
    legacy.as_object_mut().unwrap().remove("prefixSets");
    let legacy: GuardPolicy = serde_json::from_value(legacy).unwrap();
    let id = Uuid::new_v4();
    let objects = legacy.objects(id, None);
    assert!(objects.iter().all(|object| object.get("set").is_none()));
    assert_eq!(
        objects
            .iter()
            .filter(|object| object["rule"]["comment"]
                .as_str()
                .is_some_and(|tag| tag.ends_with(":protected")))
            .count(),
        2
    );
}

#[tokio::test]
async fn expired_direct_addresses_leave_both_direct_sets_in_one_batch() {
    let ruled = domain_policy(&["0.0.0.0/0", "::/0"]);
    let id = Uuid::new_v4();
    let none = DomainElements::default();
    assert_eq!(element_commands("delete", id, &ruled, &none).unwrap(), None);
    let removed = DomainElements {
        tunnel: Vec::new(),
        direct: vec![
            "198.51.100.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ],
        ..Default::default()
    };
    let table = table_name(id);
    assert_eq!(
        element_commands("delete", id, &ruled, &removed).unwrap(),
        Some(json!({"nftables": [
            {"delete": {"element": {"family": "inet", "table": table,
                "name": "domain_direct4", "elem": ["198.51.100.7"]}}},
            {"delete": {"element": {"family": "inet", "table": table,
                "name": "domain_direct6", "elem": ["2001:db8::7"]}}},
        ]}))
    );
    assert_eq!(
        element_commands("delete", id, &policy(), &removed),
        Err(EngineError::InvalidConfiguration)
    );
}

/// The rules that refuse this computer's own DNS, by protocol and port.
fn refusals(objects: &mut [Value]) -> Vec<(String, u64, &mut Value)> {
    objects
        .iter_mut()
        .filter_map(|object| object.get_mut("rule"))
        .filter(|rule| {
            let comment = rule["comment"].as_str().unwrap_or_default();
            rule["chain"] == LOCAL_CHAIN && comment.ends_with(":dns")
        })
        .map(|rule| {
            assert_eq!(rule["expr"].as_array().unwrap().len(), 3);
            assert_eq!(rule["expr"][0], local_source());
            let port = &rule["expr"][1]["match"];
            let protocol = port["left"]["payload"]["protocol"].as_str().unwrap();
            let protocol = protocol.to_owned();
            let port = port["right"].as_u64().unwrap();
            (protocol, port, &mut rule["expr"][2])
        })
        .collect()
}

#[test]
fn every_state_resets_dns_over_tcp_and_answers_the_rest_with_icmp() {
    let id = Uuid::new_v4();
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    let policy = policy().with_dns(dns).unwrap();
    let mut window = policy.clone();
    window.sign_in = Some(window_resolver());
    for (policy, index) in [
        (&policy, None),
        (&policy, Some(42)),
        (&window, None),
        (&beside(true, true, &["0.0.0.0/0", "::/0"]), Some(42)),
        (&beside(false, false, &["0.0.0.0/0", "::/0"]), None),
        (&domain_policy(&["0.0.0.0/0", "::/0"]), Some(42)),
    ] {
        let mut objects = policy.objects(id, index);
        let refusals = refusals(&mut objects);
        assert_eq!(refusals.len(), DNS_PORTS.len());
        for (protocol, port, refusal) in refusals {
            // As nft lists them: no l4proto match, the ICMP code as a number.
            let expected = if protocol == "tcp" && [53, 853].contains(&port) {
                json!({"reject": {"type": "tcp reset"}})
            } else {
                json!({"reject": {"type": "icmpx", "expr": 1}})
            };
            assert_eq!(*refusal, expected, "{protocol} {port}");
        }
    }
}

#[tokio::test]
async fn the_dns_refusal_verifies_with_its_code_listed_by_number_or_name() {
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    let policy = policy().with_dns(dns).unwrap();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    firewall.arm(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    for (_, _, refusal) in refusals(&mut firewall.nft.objects.borrow_mut()) {
        if refusal["reject"]["type"] == "icmpx" {
            refusal["reject"]["expr"] = json!("port-unreachable");
        }
    }
    firewall.verify(id, &policy, None).await.unwrap();
}

#[tokio::test]
async fn a_guard_that_refuses_dns_over_tcp_with_icmp_is_replaced() {
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    let policy = policy().with_dns(dns).unwrap();
    // What an older build journaled is all that recovery has.
    let journal = serde_json::to_value(&policy).unwrap();
    let policy: GuardPolicy = serde_json::from_value(journal).unwrap();
    for index in [None, Some(42)] {
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        let id = Uuid::new_v4();
        firewall.arm(id, &policy).await.unwrap();
        if let Some(index) = index {
            firewall.permit(id, &policy, index).await.unwrap();
        }
        for (_, _, refusal) in refusals(&mut firewall.nft.objects.borrow_mut()) {
            *refusal = json!({"reject": {"type": "icmpx", "expr": 1}});
        }
        assert!(firewall.verify(id, &policy, index).await.is_err());
        firewall.block(id, &policy, index).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        firewall.release(id).await.unwrap();
        assert!(firewall.nft.objects.borrow().is_empty());
    }
}

#[test]
fn the_default_ipsec_policy_number_nft_lists_is_not_a_change() {
    let written = json!({"match": {"op": "==", "left": {"ipsec": {"key": "reqid", "dir": "out"}}, "right": 77}});
    let mut listed = written.clone();
    listed["match"]["left"]["ipsec"]["spnum"] = json!(0);
    normalize_ipsec_policy_number(&mut listed);
    assert_eq!(listed, written);
    // Any other policy number is a different rule.
    let mut other = written.clone();
    other["match"]["left"]["ipsec"]["spnum"] = json!(1);
    normalize_ipsec_policy_number(&mut other);
    assert_ne!(other, written);
    // Expressions without an ipsec match are untouched.
    let mut accept = json!({"accept": null});
    normalize_ipsec_policy_number(&mut accept);
    assert_eq!(accept, json!({"accept": null}));
}

#[tokio::test]
async fn a_changed_guard_is_replaced_by_block_and_removed_by_release() {
    let id = Uuid::new_v4();
    let policy = policy();
    for change in 0..3 {
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.permit(id, &policy, 42).await.unwrap();
        let table = table_name(id);
        {
            let mut objects = firewall.nft.objects.borrow_mut();
            match change {
                // A protecting rule deleted.
                0 => {
                    let at = objects
                        .iter()
                        .rposition(|object| object["rule"]["chain"] == CHAIN)
                        .unwrap();
                    objects.remove(at);
                }
                // A rule added in front that lets everything out.
                1 => objects.insert(
                    2,
                    json!({"rule": {"family": "inet", "table": table, "chain": CHAIN,
                        "handle": 900, "expr": [{"accept": null}]}}),
                ),
                // An object the guard never makes.
                _ => objects.push(
                    json!({"counter": {"family": "inet", "table": table, "name": "c", "handle": 901}}),
                ),
            }
        }
        assert!(firewall.verify(id, &policy, Some(42)).await.is_err());
        // Blocking restores the exact guard, without the tunnel exception.
        firewall.block(id, &policy, Some(42)).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        assert_eq!(
            firewall
                .nft
                .objects
                .borrow()
                .iter()
                .filter(|object| object.get("table").is_some())
                .count(),
            FAMILIES.len()
        );
        // A changed table is released too.
        firewall.nft.objects.borrow_mut().push(
            json!({"rule": {"family": "inet", "table": table, "chain": CHAIN,
                "handle": 902, "expr": [{"accept": null}]}}),
        );
        firewall.release(id).await.unwrap();
        assert!(firewall.nft.objects.borrow().is_empty());
    }
}

#[test]
fn split_dns_lets_only_the_forwarders_marked_sockets_reach_this_computers_resolvers() {
    let id = Uuid::new_v4();
    let mark = routing::table_id(id).get();
    let sets = DomainElements {
        resolvers: vec!["192.168.1.1".parse().unwrap(), "fe80::1".parse().unwrap()],
        ..Default::default()
    };
    let plain = domain_policy(&["0.0.0.0/0", "::/0"]);
    let split = plain.clone().with_split_dns(true).unwrap();
    let query = |destination: &str, mark: u32, udp_port: u16, tcp_port: u16| Packet {
        destination: destination.parse().unwrap(),
        interface: 2,
        mark,
        udp_port,
        tcp_port,
        uid: 0,
        flow: 0,
    };
    for chain in [CHAIN, LOCAL_CHAIN] {
        for (udp, tcp) in [(53, 0), (0, 53)] {
            for server in ["192.168.1.1", "fe80::1"] {
                assert!(passes(
                    &split,
                    id,
                    Some(42),
                    &query(server, mark, udp, tcp),
                    &sets,
                    chain
                ));
                // A user program's socket stays blocked even with the mark set.
                let mut user = query(server, mark, udp, tcp);
                user.uid = 1000;
                assert!(!passes(&split, id, Some(42), &user, &sets, chain));
                // Without the session's mark, or without split DNS, DNS stays blocked.
                assert!(!passes(
                    &split,
                    id,
                    Some(42),
                    &query(server, 0, udp, tcp),
                    &sets,
                    chain
                ));
                assert!(!passes(
                    &plain,
                    id,
                    Some(42),
                    &query(server, mark, udp, tcp),
                    &sets,
                    chain
                ));
            }
            // Another server, even marked, stays blocked.
            assert!(!passes(
                &split,
                id,
                Some(42),
                &query("192.168.1.2", mark, udp, tcp),
                &sets,
                chain
            ));
        }
        // Only port 53: DNS over TLS and other traffic to the server stay protected.
        assert!(!passes(
            &split,
            id,
            Some(42),
            &query("192.168.1.1", mark, 853, 0),
            &sets,
            chain
        ));
    }
    assert!(!allowed_with(
        &split,
        id,
        Some(42),
        query("192.168.1.1", mark, 0, 443),
        &sets
    ));

    // The resolver sets exist only under split DNS.
    let names = |policy: &GuardPolicy| -> Vec<String> {
        policy
            .objects(id, None)
            .iter()
            .filter_map(|object| object["set"]["name"].as_str().map(str::to_owned))
            .collect()
    };
    assert!(names(&split).contains(&"direct_dns4".to_owned()));
    assert!(
        !names(&plain)
            .iter()
            .any(|name| name.starts_with("direct_dns"))
    );
    assert_eq!(
        element_commands("add", id, &plain, &sets),
        Err(EngineError::InvalidConfiguration)
    );
    let table = table_name(id);
    assert_eq!(
        element_commands("add", id, &split, &sets).unwrap(),
        Some(json!({"nftables": [
            {"add": {"element": {"family": "inet", "table": table,
                "name": "direct_dns4", "elem": ["192.168.1.1"]}}},
            {"add": {"element": {"family": "inet", "table": table,
                "name": "direct_dns6", "elem": ["fe80::1"]}}},
        ]}))
    );
    // Split DNS needs domain sets; journals without the field read as off.
    assert_eq!(
        policy().with_split_dns(true).unwrap_err(),
        EngineError::InvalidConfiguration
    );
    let journal = serde_json::to_value(&plain).unwrap();
    assert!(!journal.to_string().contains("split"));
    let restored: GuardPolicy =
        serde_json::from_value(serde_json::to_value(&split).unwrap()).unwrap();
    assert_eq!(restored, split);

    // Each pass names the forwarder's socket, a listed server and port 53.
    let rules: Vec<Value> = split
        .objects(id, Some(42))
        .into_iter()
        .filter(|object| object.to_string().contains("@direct_dns"))
        .collect();
    assert_eq!(rules.len(), 8);
    for (rule, protocol) in rules.iter().zip(["udp", "tcp"].into_iter().cycle()) {
        let set = rule["rule"]["expr"][2]["match"]["right"].as_str().unwrap();
        let family = if set == "@direct_dns4" { "ip" } else { "ip6" };
        assert_eq!(
            rule["rule"]["expr"],
            json!([
                equal(meta("mark"), json!(mark)),
                equal(meta("skuid"), json!(0)),
                equal(payload(family, "daddr"), json!(set)),
                equal(payload(protocol, "dport"), json!(53)),
                {"accept": null}
            ])
        );
    }

    // An older journal's guard is still recognized: the mark alone.
    let mut older = serde_json::to_value(&split).unwrap();
    older["domains"].as_object_mut().unwrap().remove("rootOnly");
    let older: GuardPolicy = serde_json::from_value(older).unwrap();
    assert_ne!(older, split);
    let rules = older.objects(id, Some(42));
    let pass = rules
        .iter()
        .find(|object| object.to_string().contains("@direct_dns4"))
        .unwrap();
    assert_eq!(pass["rule"]["expr"].as_array().unwrap().len(), 4);
}

/// One packet as the counting chains see it.
struct Counted {
    /// The other end: the destination of a sent packet, the source of a
    /// received one.
    peer: &'static str,
    /// The interface it leaves or arrives on; 1 is loopback.
    interface: u32,
    mark: u32,
    tcp: bool,
    port: u16,
    /// Sent only: a routed packet names the interface it came in on.
    input: Option<u32>,
}

/// The counter a packet adds to in `chain`, if any, by the rules' own
/// matches; a return ends counting.
fn counted(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    chain: &str,
    packet: &Counted,
) -> Option<String> {
    let peer: std::net::IpAddr = packet.peer.parse().unwrap();
    for object in policy.objects(id, index) {
        let Some(rule) = object.get("rule").filter(|rule| rule["chain"] == chain) else {
            continue;
        };
        let mut counter = None;
        let mut matched = true;
        for statement in rule["expr"].as_array().unwrap() {
            if let Some(condition) = statement.get("match") {
                let (left, right) = (&condition["left"], &condition["right"]);
                let equal = if let Some(meta) = left.get("meta") {
                    match meta["key"].as_str().unwrap() {
                        "oifname" | "iifname" => (packet.interface == 1) == (right == "lo"),
                        // In postrouting, the interface a routed packet came in on.
                        "iif" if chain == SENT_CHAIN => {
                            packet.input.is_some_and(|input| right == input)
                        }
                        "oif" | "iif" => right == packet.interface,
                        "mark" => right == packet.mark,
                        key => panic!("Unexpected meta match {key}"),
                    }
                } else {
                    let payload = &left["payload"];
                    match payload["field"].as_str().unwrap() {
                        "daddr" | "saddr" => {
                            (payload["protocol"] == "ip") == peer.is_ipv4()
                                && right.as_str() == Some(packet.peer)
                        }
                        "dport" | "sport" => {
                            (payload["protocol"] == "tcp") == packet.tcp && right == packet.port
                        }
                        field => panic!("Unexpected payload match {field}"),
                    }
                };
                matched &= match condition["op"].as_str().unwrap() {
                    "==" => equal,
                    // A missing input interface fails any comparison.
                    "!=" => !input_missing(left, packet, chain) && !equal,
                    op => panic!("Unexpected operator {op}"),
                };
            } else if let Some(name) = statement.get("counter") {
                if matched {
                    counter = Some(name.as_str().unwrap().to_owned());
                }
            } else if statement.get("return").is_some() {
                if matched {
                    return counter;
                }
            } else {
                panic!("A counting chain holds only matches, counters and return");
            }
        }
        if matched && counter.is_some() {
            return counter;
        }
    }
    None
}

fn input_missing(left: &Value, packet: &Counted, chain: &str) -> bool {
    left["meta"]["key"] == "iif" && chain == SENT_CHAIN && packet.input.is_none()
}

#[test]
fn counting_splits_transport_from_direct_and_never_counts_the_tunnel_loopback_or_routed_packets() {
    let id = Uuid::new_v4();
    let mark = routing::table_id(id).get();
    let mut wireguard = policy();
    wireguard
        .endpoints
        .push("[2001:db8::2]:51820".parse().unwrap());
    let routes = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
    let target = mastervpn_core::openvpn::profile::OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp-client")
            .into(),
    )
    .unwrap()
    .remotes()[0]
        .numeric_target()
        .unwrap();
    let openvpn = GuardPolicy::openvpn(&routes, &target).unwrap();
    let packet = |peer, interface, mark, tcp, port, input| Counted {
        peer,
        interface,
        mark,
        tcp,
        port,
        input,
    };
    let cases: [(&GuardPolicy, Counted, Option<&str>, Option<&str>); 9] = [
        // The VPN's own packets to and from its server, either family.
        (
            &wireguard,
            packet("192.0.2.2", 2, mark, false, 51820, None),
            Some(TRANSPORT_SENT),
            Some(TRANSPORT_RECEIVED),
        ),
        (
            &wireguard,
            packet("2001:db8::2", 2, mark, false, 51820, None),
            Some(TRANSPORT_SENT),
            Some(TRANSPORT_RECEIVED),
        ),
        // WireGuard's encrypted packets still name the tunnel as input.
        (
            &wireguard,
            packet("192.0.2.2", 2, mark, false, 51820, Some(42)),
            Some(TRANSPORT_SENT),
            Some(TRANSPORT_RECEIVED),
        ),
        // The same server reached by another program is direct traffic.
        (
            &wireguard,
            packet("192.0.2.2", 2, 0, false, 51820, None),
            Some(DIRECT_SENT),
            Some(TRANSPORT_RECEIVED),
        ),
        (
            &wireguard,
            packet("198.51.100.7", 2, 0, true, 443, None),
            Some(DIRECT_SENT),
            Some(DIRECT_RECEIVED),
        ),
        (
            &wireguard,
            packet("198.51.100.7", 42, 0, true, 443, None),
            None,
            None,
        ),
        (
            &wireguard,
            packet("127.0.0.1", 1, 0, true, 443, None),
            None,
            None,
        ),
        // A routed packet counts nowhere, as received ones never reach input.
        (
            &wireguard,
            packet("198.51.100.7", 2, 0, true, 443, Some(3)),
            None,
            Some(DIRECT_RECEIVED),
        ),
        // OpenVPN over TCP: segments and acknowledgements alike.
        (
            &openvpn,
            packet("198.51.100.1", 2, mark, true, 1194, None),
            Some(TRANSPORT_SENT),
            Some(TRANSPORT_RECEIVED),
        ),
    ];
    for (policy, packet, sent, received) in cases {
        assert_eq!(
            counted(policy, id, Some(42), SENT_CHAIN, &packet).as_deref(),
            sent,
            "{}",
            packet.peer
        );
        assert_eq!(
            counted(policy, id, Some(42), RECEIVED_CHAIN, &packet).as_deref(),
            received,
            "{}",
            packet.peer
        );
    }
    // The protocol must match: UDP to the TCP server's port is direct.
    let udp = packet("198.51.100.1", 2, mark, false, 1194, None);
    assert_eq!(
        counted(&openvpn, id, Some(42), SENT_CHAIN, &udp).as_deref(),
        Some(DIRECT_SENT)
    );
    // Before the tunnel exists everything else off loopback is direct.
    let early = packet("198.51.100.7", 42, 0, true, 443, None);
    assert_eq!(
        counted(&wireguard, id, None, SENT_CHAIN, &early).as_deref(),
        Some(DIRECT_SENT)
    );
}

#[test]
fn counting_chains_never_change_a_verdict_and_count_sent_traffic_after_the_guard() {
    let id = Uuid::new_v4();
    for policy in [policy(), domain_policy(&["0.0.0.0/0"])] {
        let objects = policy.objects(id, Some(42));
        let chain = |name: &str| {
            objects
                .iter()
                .find_map(|object| object.get("chain").filter(|chain| chain["name"] == name))
                .unwrap()
                .clone()
        };
        let egress = chain(CHAIN);
        let sent = chain(SENT_CHAIN);
        assert_eq!(
            (sent["hook"].as_str(), sent["policy"].as_str()),
            (Some("postrouting"), Some("accept"))
        );
        // Later than the egress chain: what it drops is never counted.
        assert!(sent["prio"].as_i64() > egress["prio"].as_i64());
        let received = chain(RECEIVED_CHAIN);
        assert_eq!(
            (received["hook"].as_str(), received["policy"].as_str()),
            (Some("input"), Some("accept"))
        );
        for object in &objects {
            let Some(rule) = object
                .get("rule")
                .filter(|rule| rule["chain"] == SENT_CHAIN || rule["chain"] == RECEIVED_CHAIN)
            else {
                continue;
            };
            for statement in rule["expr"].as_array().unwrap() {
                let kind = statement.as_object().unwrap().keys().next().unwrap();
                assert!(
                    matches!(kind.as_str(), "match" | "counter" | "return"),
                    "{kind}"
                );
            }
        }
        // Each counter is declared once and the rules name only those. The
        // chains of the tunnel's address bring their own.
        let declared: Vec<_> = objects
            .iter()
            .filter_map(|object| object["counter"]["name"].as_str())
            .collect();
        assert_eq!(declared[..COUNTERS.len()], COUNTERS);
    }
    // Guards recorded before counting have none, and still verify as such.
    let mut legacy = serde_json::to_value(policy()).unwrap();
    assert_eq!(legacy["accounting"], true);
    legacy.as_object_mut().unwrap().remove("accounting");
    let legacy: GuardPolicy = serde_json::from_value(legacy).unwrap();
    assert!(legacy.objects(id, Some(42)).iter().all(|object| {
        !COUNTERS
            .iter()
            .any(|name| object["counter"]["name"] == *name)
            && object["chain"]["name"] != SENT_CHAIN
            && object["chain"]["name"] != RECEIVED_CHAIN
            && object["rule"]["chain"] != SENT_CHAIN
    }));
}

#[tokio::test]
async fn counters_verify_whatever_they_hold_and_are_read_in_one_listing() {
    let id = Uuid::new_v4();
    let policy = policy();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    let values = [
        (DIRECT_RECEIVED, 9_007_199_254_740_993_u64),
        (DIRECT_SENT, 1234),
        (TRANSPORT_RECEIVED, 5),
        (TRANSPORT_SENT, 6),
        (ARRIVALS_DROPPED, 7),
        (REQUESTS_DROPPED, 8),
        (SOURCES_REFUSED, 9),
        (SOURCES_DROPPED, 10),
        (ADDRESSES_DROPPED, 11),
        (UNASKED_DROPPED, 12),
    ];
    for object in firewall.nft.objects.borrow_mut().iter_mut() {
        if let Some(counter) = object.get_mut("counter") {
            let (_, bytes) = values
                .iter()
                .find(|(name, _)| counter["name"] == *name)
                .unwrap();
            counter["bytes"] = json!(bytes);
            counter["packets"] = json!(bytes / 100);
        }
    }
    // Counting traffic does not make the guard differ.
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    firewall.nft.listings.borrow_mut().clear();
    assert_eq!(
        firewall.direct_counters(id).await,
        Ok(Some((9_007_199_254_740_993, 1234)))
    );
    assert_eq!(
        *firewall.nft.listings.borrow(),
        [format!("Counters({:?})", table_name(id))]
    );
    let clean = firewall.nft.objects.borrow().clone();
    let counter_at = |objects: &[Value], name: &str| {
        objects
            .iter()
            .position(|object| object["counter"]["name"] == name)
            .unwrap()
    };
    for change in 0..5 {
        let mut objects = clean.clone();
        match change {
            // A counter removed.
            0 => {
                let at = counter_at(&objects, DIRECT_SENT);
                objects.remove(at);
            }
            // A counter whose value is not a count.
            1 => {
                let at = counter_at(&objects, DIRECT_SENT);
                objects[at]["counter"]["bytes"] = json!("many");
            }
            // A counter renamed.
            2 => {
                let at = counter_at(&objects, DIRECT_SENT);
                objects[at]["counter"]["name"] = json!("other");
            }
            // A counting rule that no longer stops at the transport.
            3 => {
                let rule = objects
                    .iter_mut()
                    .find(|object| {
                        object["rule"]["chain"] == SENT_CHAIN
                            && object["rule"]["comment"]
                                .as_str()
                                .unwrap()
                                .ends_with(":transport")
                    })
                    .unwrap();
                rule["rule"]["expr"].as_array_mut().unwrap().pop();
            }
            // A counter's values on a rule are not a named counter.
            _ => {
                let rule = objects
                    .iter_mut()
                    .find(|object| {
                        object["rule"]["chain"] == RECEIVED_CHAIN
                            && object["rule"]["comment"]
                                .as_str()
                                .unwrap()
                                .ends_with(":direct")
                    })
                    .unwrap();
                rule["rule"]["expr"] = json!([{"counter": {"packets": 1, "bytes": 2}}]);
            }
        }
        *firewall.nft.objects.borrow_mut() = objects;
        assert!(
            firewall.verify(id, &policy, Some(42)).await.is_err(),
            "{change}"
        );
        match change {
            0 | 2 => assert_eq!(firewall.direct_counters(id).await, Ok(None)),
            1 => assert!(firewall.direct_counters(id).await.is_err()),
            _ => {}
        }
    }
    firewall.release(id).await.unwrap();
    // No table, no reading: the sample just has no figures.
    assert!(firewall.direct_counters(id).await.is_err());
    // A guard recorded before counting has nothing to read.
    let mut legacy = policy.clone();
    legacy.accounting = false;
    firewall.arm(id, &legacy).await.unwrap();
    assert_eq!(firewall.direct_counters(id).await, Ok(None));
    firewall.release(id).await.unwrap();
}

mod remote_access {
    use super::*;

    const SERVER: &str = "203.0.113.10";

    fn plan() -> RoutePlan {
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap()
    }

    fn ike() -> Vec<SocketAddr> {
        vec![
            format!("{SERVER}:500").parse().unwrap(),
            format!("{SERVER}:4500").parse().unwrap(),
        ]
    }

    fn remote(link: &str, reqid: Option<u32>, helpers: Vec<HelperTransport>) -> GuardRemote {
        GuardRemote {
            link: link.into(),
            reqid,
            helpers,
        }
    }

    fn rules<'a>(objects: &'a [Value], chain: &str) -> Vec<&'a Value> {
        objects
            .iter()
            .filter_map(|object| object.get("rule"))
            .filter(|rule| rule["chain"] == chain)
            .collect()
    }

    fn tagged<'a>(rules: &[&'a Value], tag: &str) -> Vec<&'a Value> {
        rules
            .iter()
            .copied()
            .filter(|rule| {
                rule["comment"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!(":{tag}"))
            })
            .collect()
    }

    fn position(rules: &[&Value], tag: &str) -> usize {
        rules
            .iter()
            .position(|rule| {
                rule["comment"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!(":{tag}"))
            })
            .unwrap()
    }

    #[test]
    fn ikev2_allows_marked_ike_and_our_sa_and_checks_the_link_name() {
        let id = Uuid::new_v4();
        let policy = GuardPolicy::remote_access(
            &plan(),
            &ike(),
            remote("mvpi0123456789a", Some(77), vec![]),
        )
        .unwrap();
        let objects = policy.objects(id, Some(9));
        let egress = rules(&objects, CHAIN);
        let transports = tagged(&egress, "transport");
        assert_eq!(transports.len(), 2);
        for (rule, port) in transports.iter().zip([500, 4500]) {
            assert_eq!(
                rule["expr"],
                json!([
                    equal(meta("mark"), json!(routing::table_id(id).get())),
                    equal(payload("ip", "daddr"), json!(SERVER)),
                    equal(payload("udp", "dport"), json!(port)),
                    {"accept": null}
                ])
            );
        }
        let ipsec = tagged(&egress, "ipsec");
        assert_eq!(
            ipsec[0]["expr"],
            json!([
                {"match": {"op": "==", "left": {"ipsec": {"key": "reqid", "dir": "out"}}, "right": 77}},
                {"accept": null}
            ])
        );
        // Our SA's plaintext is accepted before off-tunnel DNS is dropped,
        // and both before the protected drop.
        assert!(position(&egress, "ipsec") < position(&egress, "dns"));
        assert!(position(&egress, "dns") < position(&egress, "protected"));
        let tunnel = tagged(&egress, "tunnel");
        assert_eq!(
            tunnel[0]["expr"],
            json!([
                equal(meta("oif"), json!(9)),
                equal(meta("oifname"), json!("mvpi0123456789a")),
                {"accept": null}
            ])
        );
        // DNS is dropped before the server assigns any.
        assert_eq!(tagged(&egress, "dns").len(), 8);
        assert!(rules(&objects, MARK_CHAIN).is_empty());
        assert!(
            !objects
                .iter()
                .any(|o| o.get("chain").is_some_and(|c| c["name"] == MARK_CHAIN))
        );
    }

    #[test]
    fn l2tp_marks_xl2tpd_but_accepts_its_packets_only_once_encrypted() {
        let id = Uuid::new_v4();
        let l2tp: SocketAddrV4 = format!("{SERVER}:1701").parse().unwrap();
        let policy = GuardPolicy::remote_access(
            &plan(),
            &ike(),
            remote(
                "mvpp0123456789a",
                Some(78),
                vec![HelperTransport::L2tp(l2tp)],
            ),
        )
        .unwrap();
        let objects = policy.objects(id, Some(9));
        let egress = rules(&objects, CHAIN);
        // Never accepted by port: only our SA's reqid takes it, and what the
        // SA did not take is dropped before anything else could accept it.
        let to_l2tp: Vec<_> = egress
            .iter()
            .filter(|rule| {
                rule["expr"]
                    .as_array()
                    .unwrap()
                    .contains(&equal(payload("udp", "dport"), json!(1701)))
            })
            .collect();
        assert_eq!(to_l2tp.len(), 1);
        let clear = tagged(&egress, "l2tp-clear");
        assert_eq!(
            clear[0]["expr"],
            json!([
                equal(payload("ip", "daddr"), json!(SERVER)),
                equal(payload("udp", "dport"), json!(1701)),
                {"drop": null}
            ])
        );
        assert_eq!(
            position(&egress, "l2tp-clear"),
            position(&egress, "ipsec") + 1
        );
        assert!(position(&egress, "l2tp-clear") < position(&egress, "tunnel"));
        let marks = rules(&objects, MARK_CHAIN);
        assert_eq!(marks.len(), 1);
        assert_eq!(
            marks[0]["expr"],
            json!([
                equal(payload("ip", "daddr"), json!(SERVER)),
                equal(payload("udp", "dport"), json!(1701)),
                {"mangle": {"key": meta("mark"), "value": routing::table_id(id).get()}}
            ])
        );
        let chain = objects
            .iter()
            .find_map(|o| o.get("chain").filter(|c| c["name"] == MARK_CHAIN))
            .unwrap();
        assert_eq!(chain["type"], "route");
        assert_eq!(chain["hook"], "output");
        assert_eq!(chain["prio"], -150);
    }

    #[test]
    fn pptp_needs_no_udp_endpoint_and_accepts_only_roots_marked_control_and_gre() {
        let id = Uuid::new_v4();
        let server: Ipv4Addr = SERVER.parse().unwrap();
        let policy = GuardPolicy::remote_access(
            &plan(),
            &[],
            remote(
                "mvpp0123456789a",
                None,
                vec![
                    HelperTransport::PptpControl(SocketAddrV4::new(server, 1723)),
                    HelperTransport::Gre(server),
                ],
            ),
        )
        .unwrap();
        let objects = policy.objects(id, None);
        let egress = rules(&objects, CHAIN);
        let transports = tagged(&egress, "transport");
        assert_eq!(transports.len(), 2);
        assert_eq!(
            transports[0]["expr"],
            json!([
                equal(meta("mark"), json!(routing::table_id(id).get())),
                equal(payload("ip", "daddr"), json!(SERVER)),
                equal(payload("tcp", "dport"), json!(1723)),
                equal(meta("skuid"), json!(0)),
                {"accept": null}
            ])
        );
        assert_eq!(transports[1]["expr"][2], equal(meta("l4proto"), json!(GRE)));
        assert!(tagged(&egress, "ipsec").is_empty());
        assert_eq!(rules(&objects, MARK_CHAIN).len(), 2);
        // Both directions of both helpers count as the VPN's transport.
        assert_eq!(tagged(&rules(&objects, SENT_CHAIN), "transport").len(), 2);
        let received = rules(&objects, RECEIVED_CHAIN);
        let received = tagged(&received, "transport");
        assert_eq!(
            received[0]["expr"][1],
            equal(payload("tcp", "sport"), json!(1723))
        );
    }

    #[test]
    fn sstp_accepts_only_roots_marked_connection_and_marks_nobody_elses() {
        let id = Uuid::new_v4();
        let endpoint: SocketAddrV4 = format!("{SERVER}:8443").parse().unwrap();
        let policy = |endpoint| {
            GuardPolicy::remote_access(
                &plan(),
                &[],
                remote(
                    "mvpp0123456789a",
                    None,
                    vec![HelperTransport::Sstp(endpoint)],
                ),
            )
        };
        let objects = policy(endpoint).unwrap().objects(id, None);
        let egress = rules(&objects, CHAIN);
        let transports = tagged(&egress, "transport");
        assert_eq!(transports.len(), 1);
        assert_eq!(
            transports[0]["expr"],
            json!([
                equal(meta("mark"), json!(routing::table_id(id).get())),
                equal(payload("ip", "daddr"), json!(SERVER)),
                equal(payload("tcp", "dport"), json!(8443)),
                equal(meta("skuid"), json!(0)),
                {"accept": null}
            ])
        );
        assert!(
            !objects
                .iter()
                .any(|o| o.get("chain").is_some_and(|c| c["name"] == MARK_CHAIN))
        );
        assert_eq!(tagged(&rules(&objects, SENT_CHAIN), "transport").len(), 1);
        let received = rules(&objects, RECEIVED_CHAIN);
        assert_eq!(
            tagged(&received, "transport")[0]["expr"][1],
            equal(payload("tcp", "sport"), json!(8443))
        );
        assert!(policy(format!("{SERVER}:0").parse().unwrap()).is_err());
        // On a DNS port it is not refused early either.
        for (port, passes) in [(853, 1), (8443, 0)] {
            let policy = policy(format!("{SERVER}:{port}").parse().unwrap()).unwrap();
            let objects = policy.objects(id, None);
            assert_eq!(
                tagged(&rules(&objects, LOCAL_CHAIN), "transport").len(),
                passes,
                "{port}"
            );
        }
    }

    #[test]
    fn openconnect_is_known_by_its_user_and_never_by_a_mark() {
        let id = Uuid::new_v4();
        let to = |uid, port| UserAddress {
            uid,
            address: SocketAddrV4::new(SERVER.parse().unwrap(), port),
        };
        let policy = |helpers| {
            GuardPolicy::remote_access(&plan(), &[], remote("mvpp0123456789a", None, helpers))
        };
        let both = policy(vec![
            HelperTransport::OpenConnectTls(to(990, 8443)),
            HelperTransport::OpenConnectDtls(to(990, 443)),
        ])
        .unwrap();
        let objects = both.objects(id, None);
        let egress = rules(&objects, CHAIN);
        let transports = tagged(&egress, "transport");
        let expected = [("tcp", 8443), ("udp", 443)].map(|(protocol, port)| {
            json!([
                equal(meta("skuid"), json!(990)),
                equal(payload("ip", "daddr"), json!(SERVER)),
                equal(payload(protocol, "dport"), json!(port)),
                {"accept": null}
            ])
        });
        assert!(transports.iter().map(|rule| &rule["expr"]).eq(&expected));
        assert!(rules(&objects, MARK_CHAIN).is_empty());
        let sent = rules(&objects, SENT_CHAIN);
        assert_eq!(
            tagged(&sent, "transport")[0]["expr"][0],
            equal(meta("skuid"), json!(990))
        );
        // Nothing else of that user's leaves, wherever a later rule would let
        // everyone go; before the tunnel, with it, and in a sign-in window.
        for index in [None, Some(42)] {
            let objects = both.objects(id, index);
            let egress = rules(&objects, CHAIN);
            let egress = &egress[usize::from(index.is_none())..];
            assert!(egress[..2].iter().eq(&tagged(egress, "transport")));
            assert!(egress[2..4].iter().eq(&tagged(egress, "helper")));
            assert_eq!(
                egress[2]["expr"],
                json!([
                    equal(meta("skuid"), json!(990)),
                    equal(meta("oifname"), json!("lo")),
                    equal(payload("ip6", "daddr"), json!("::1")),
                    equal(payload("tcp", "sport"), json!(29786)),
                    equal(json!({"ct": {"key": "direction"}}), json!(1)),
                    {"accept": null}
                ])
            );
            assert_eq!(
                egress[3]["expr"],
                json!([
                    equal(meta("skuid"), json!(990)),
                    {"counter": HELPER_DROPPED},
                    {"drop": null}
                ])
            );
        }
        // A server on a DNS port is reached by that user alone.
        let dns = policy(vec![HelperTransport::OpenConnectTls(to(990, 853))]).unwrap();
        let objects = dns.objects(id, None);
        let local = rules(&objects, LOCAL_CHAIN);
        assert_eq!(
            tagged(&local, "transport")[0]["expr"][0],
            equal(meta("skuid"), json!(990))
        );
        for (uid, port) in [(0, 443), (990, 0)] {
            assert!(policy(vec![HelperTransport::OpenConnectTls(to(uid, port))]).is_err());
        }
    }

    #[test]
    fn nothing_leaves_by_the_dialled_link_until_the_session_adopts_it() {
        let id = Uuid::new_v4();
        let server: Ipv4Addr = SERVER.parse().unwrap();
        let split = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
        let l2tp = HelperTransport::L2tp(SocketAddrV4::new(server, 1701));
        let pptp = vec![
            HelperTransport::PptpControl(SocketAddrV4::new(server, 1723)),
            HelperTransport::Gre(server),
        ];
        for (endpoints, reqid, helpers) in [(ike(), Some(78), vec![l2tp]), (Vec::new(), None, pptp)]
        {
            let session = remote("mvpp0123456789a", reqid, helpers);
            let mut policy = GuardPolicy::remote_access(&split, &endpoints, session).unwrap();
            // The evaluator's name for interface 7.
            let link = "wg0";
            policy.remote.as_mut().unwrap().link = link.into();
            let objects = policy.objects(id, None);
            let egress = rules(&objects, CHAIN);
            // The first rule of all, whatever the family or the sender.
            assert_eq!(position(&egress, "unadopted"), 0);
            assert_eq!(tagged(&egress, "unadopted").len(), 1);
            assert_eq!(
                egress[0]["expr"],
                json!([equal(meta("oifname"), json!(link)), {"drop": null}])
            );
            for destination in ["198.51.100.7", "2001:db8::7"] {
                let to = |interface| packet(destination, interface, 443);
                assert!(!allowed(&policy, id, None, to(7)), "{destination}");
                assert!(allowed(&policy, id, None, to(2)), "{destination}");
                assert!(allowed(&policy, id, Some(7), to(7)), "{destination}");
            }
            // The carrier goes by the uplink, and never into its own link.
            let carrier = |interface| {
                let (udp_port, tcp_port) = if reqid.is_some() { (500, 0) } else { (0, 1723) };
                Packet {
                    mark: routing::table_id(id).get(),
                    uid: 0,
                    tcp_port,
                    ..packet(SERVER, interface, udp_port)
                }
            };
            assert!(allowed(&policy, id, None, carrier(2)));
            assert!(!allowed(&policy, id, None, carrier(7)));
            let adopted = policy.objects(id, Some(7));
            assert!(tagged(&rules(&adopted, CHAIN), "unadopted").is_empty());
        }
        // The other engines make their own link.
        let policy = GuardPolicy::compile(&split, &["203.0.113.10:51820".parse().unwrap()]);
        let objects = policy.unwrap().objects(id, None);
        assert!(tagged(&rules(&objects, CHAIN), "unadopted").is_empty());
    }

    #[test]
    fn openconnects_user_reaches_its_server_alone_where_everyone_goes_direct() {
        let id = Uuid::new_v4();
        let split = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
        let helper = HelperTransport::OpenConnectTls(UserAddress {
            uid: 990,
            address: SocketAddrV4::new(SERVER.parse().unwrap(), 443),
        });
        let session = remote("mvpp0123456789a", None, vec![helper]);
        let policy = GuardPolicy::remote_access(&split, &[], session).unwrap();
        for index in [None, Some(42)] {
            let passes = |uid, destination, interface, port| {
                let sent = Packet {
                    uid,
                    udp_port: 0,
                    tcp_port: port,
                    ..packet(destination, interface, port)
                };
                allowed(&policy, id, index, sent)
            };
            assert!(passes(990, SERVER, 2, 443));
            assert!(!passes(990, SERVER, 2, 8443));
            for destination in ["203.0.113.7", "192.168.1.9", "2001:db8::7"] {
                assert!(passes(1000, destination, 2, 443), "{destination}");
                // Whatever the protocol: no port here is one without.
                for port in [0, 443] {
                    assert!(!passes(990, destination, 2, port), "{destination}");
                }
            }
            assert!(!passes(990, "10.1.2.3", 42, 443));
            assert!(!passes(990, "127.0.0.1", 1, 631));
            assert!(!passes(990, "::1", 1, 631));
            assert!(passes(1000, "::1", 1, 631));
        }
    }

    #[test]
    fn refuses_bad_links_missing_transports_and_mixing_with_openvpn() {
        for link in [
            "mvpn0123456789a",
            "mvpi0123456789",
            "mvpi0123456789A",
            "eth0",
        ] {
            assert!(
                GuardPolicy::remote_access(&plan(), &ike(), remote(link, None, vec![])).is_err(),
                "{link}"
            );
        }
        assert!(
            GuardPolicy::remote_access(&plan(), &[], remote("mvpi0123456789a", None, vec![]))
                .is_err()
        );
        let unspecified = HelperTransport::Gre(Ipv4Addr::UNSPECIFIED);
        assert!(
            GuardPolicy::remote_access(
                &plan(),
                &[],
                remote("mvpp0123456789a", None, vec![unspecified])
            )
            .is_err()
        );
        let mut mixed =
            GuardPolicy::remote_access(&plan(), &ike(), remote("mvpi0123456789a", None, vec![]))
                .unwrap();
        mixed.transport = Some(TransportProtocol::Udp);
        assert!(mixed.validate().is_err());
    }

    #[test]
    fn journals_keep_the_remote_part_and_older_ones_read_without_it() {
        let policy = GuardPolicy::remote_access(
            &plan(),
            &ike(),
            remote(
                "mvpp0123456789a",
                Some(5),
                vec![HelperTransport::L2tp(
                    format!("{SERVER}:1701").parse().unwrap(),
                )],
            ),
        )
        .unwrap();
        let text = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<GuardPolicy>(&text).unwrap(), policy);
        let older = serde_json::to_string(&super::policy()).unwrap();
        assert!(!older.contains("remote"));
        assert!(
            serde_json::from_str::<GuardPolicy>(&older)
                .unwrap()
                .remote
                .is_none()
        );
        // Server-assigned DNS: like OpenVPN, the DNS metadata can be dropped.
        assert!(policy.transport_only().is_ok());
    }

    #[tokio::test]
    async fn arms_and_verifies_against_the_listing() {
        let id = Uuid::new_v4();
        let server: Ipv4Addr = SERVER.parse().unwrap();
        let policy = GuardPolicy::remote_access(
            &plan(),
            &[],
            remote(
                "mvpp0123456789a",
                None,
                vec![
                    HelperTransport::PptpControl(SocketAddrV4::new(server, 1723)),
                    HelperTransport::Gre(server),
                ],
            ),
        )
        .unwrap();
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
    }
}

fn other_vpn(
    index: u32,
    interface: &str,
    program: OtherVpnProgram,
    reachable: Option<(&[&str], &[&str])>,
) -> OtherVpn {
    OtherVpn {
        index,
        luid: 0,
        guid: String::new(),
        untrusted: false,
        generation: None,
        interface: interface.into(),
        program,
        reachable: reachable.map(|(networks, resolvers)| crate::other_vpns::Reachable {
            networks: networks.iter().map(|n| n.parse().unwrap()).collect(),
            resolvers: resolvers.iter().map(|r| r.parse().unwrap()).collect(),
        }),
        domains: vec!["corp.example.com".into()],
    }
}

fn beside(tailscale: bool, wireguard: bool, destinations: &[&str]) -> GuardPolicy {
    let tailnet: (&[&str], &[&str]) =
        (&["100.64.0.0/10", "2001:db8:52::/48"], &["100.100.100.100"]);
    let lab: (&[&str], &[&str]) = (&["198.51.100.0/24"], &["198.51.100.53"]);
    domain_policy(destinations)
        .with_other_vpns(vec![
            other_vpn(
                5,
                "tailscale0",
                OtherVpnProgram::Tailscale,
                tailscale.then_some(tailnet),
            ),
            other_vpn(7, "wg0", OtherVpnProgram::Unknown, wireguard.then_some(lab)),
        ])
        .unwrap()
}

#[test]
fn a_reachable_vpn_takes_only_what_it_was_pinned_with() {
    let id = Uuid::new_v4();
    let passes = |policy: &GuardPolicy, destination: &str, interface: u32| {
        allowed(policy, id, Some(42), packet(destination, interface, 443))
    };
    for destinations in [&["0.0.0.0/0", "::/0"][..], &["10.0.0.0/8"]] {
        let open = beside(true, true, destinations);
        assert!(passes(&open, "100.64.1.2", 5));
        assert!(passes(&open, "2001:db8:52::2", 5));
        assert!(passes(&open, "198.51.100.9", 7));
        // A network it takes later, another VPN's, and an interface that
        // came back under the same name.
        assert!(!passes(&open, "203.0.113.9", 5));
        assert!(!passes(&open, "198.51.100.9", 5));
        assert!(!passes(&open, "100.64.1.2", 8));
        // Off: nothing leaves through it, in a split session either.
        let closed = beside(false, false, destinations);
        assert!(!passes(&closed, "100.64.1.2", 5));
        assert!(!passes(&closed, "198.51.100.9", 7));
        // One switch opens one VPN.
        let one = beside(false, true, destinations);
        assert!(!passes(&one, "100.64.1.2", 5));
        assert!(passes(&one, "198.51.100.9", 7));
    }
    // Renamed, it keeps its index and stays blocked in a split session.
    let mut renamed = beside(true, false, &["10.0.0.0/8"]);
    assert!(!passes(&renamed, "203.0.113.9", 5));
    renamed.other_vpns[0].interface = "before".into();
    assert!(!passes(&renamed, "203.0.113.9", 5));
    assert!(!passes(&renamed, "100.64.1.2", 5));
    assert!(passes(&renamed, "203.0.113.9", 2));
    // The same holds for an interface made later that is given the index of one
    // that is gone: its rules still stand, and without its name only the drop
    // matches. One with neither is ordinary: a full tunnel drops it.
    let mut gone = beside(true, true, &["10.0.0.0/8"]);
    gone.other_vpns[1].interface = "gone".into();
    assert!(!passes(&gone, "198.51.100.9", 7) && !passes(&gone, "203.0.113.9", 7));
    assert!(!passes(&gone, "10.0.0.9", 99) && passes(&gone, "203.0.113.9", 99));
    assert!(!passes(
        &beside(true, true, &["0.0.0.0/0"]),
        "203.0.113.9",
        99
    ));
    // The networks stay protected on the physical interface.
    assert!(!passes(
        &beside(true, true, &["0.0.0.0/0"]),
        "100.64.1.2",
        2
    ));
    // A name rule cannot widen it.
    let sets = DomainElements {
        direct: vec!["203.0.113.9".parse().unwrap()],
        ..Default::default()
    };
    let open = beside(true, true, &["0.0.0.0/0"]);
    let to = |interface| packet("203.0.113.9", interface, 443);
    assert!(allowed_with(&open, id, Some(42), to(2), &sets));
    assert!(!allowed_with(&open, id, Some(42), to(5), &sets));
}

#[test]
fn tailscaleds_packets_need_its_mark_and_root() {
    let id = Uuid::new_v4();
    let outer = |mark, uid, udp_port, tcp_port| Packet {
        destination: "203.0.113.7".parse().unwrap(),
        interface: 2,
        mark,
        udp_port,
        tcp_port,
        uid,
        flow: 0,
    };
    let open = beside(true, false, &["0.0.0.0/0", "::/0"]);
    for (udp, tcp) in [(41641, 0), (0, 443)] {
        // Tailscale owns only its byte of the mark.
        for mark in [0x80000, 0x1200_0000 | 0x80000 | 0x34] {
            assert!(allowed(&open, id, Some(42), outer(mark, 0, udp, tcp)));
            assert!(!allowed(&open, id, Some(42), outer(mark, 1000, udp, tcp)));
        }
        for mark in [0, 0x40000, 0xc0000] {
            assert!(!allowed(&open, id, Some(42), outer(mark, 0, udp, tcp)));
        }
        // Blocked, or only another program's VPN reachable: no exception.
        for policy in [
            beside(false, false, &["0.0.0.0/0", "::/0"]),
            beside(false, true, &["0.0.0.0/0", "::/0"]),
        ] {
            assert!(!allowed(&policy, id, Some(42), outer(0x80000, 0, udp, tcp)));
        }
    }
    // Neither DNS nor anything but TCP and UDP.
    assert!(!allowed(&open, id, Some(42), outer(0x80000, 0, 53, 0)));
    assert!(!allowed(&open, id, Some(42), outer(0x80000, 0, 0, 853)));
    assert!(!allowed(&open, id, Some(42), outer(0x80000, 0, 0, 0)));

    // By the rules themselves: every accept that looks at Tailscale's mark
    // also asks for root's socket.
    let mut found = 0;
    for object in open.objects(id, Some(42)) {
        let rule = object["rule"]["expr"].to_string();
        if rule.contains("16711680") && rule.contains("accept") {
            found += 1;
            assert!(rule.contains(&equal(meta("skuid"), json!(0)).to_string()));
        }
    }
    assert_eq!(found, 2);
}

#[test]
fn another_vpns_resolver_is_asked_only_by_the_forwarder_on_its_link() {
    let id = Uuid::new_v4();
    let mark = routing::table_id(id).get();
    let query = |destination: &str, interface, mark, uid, udp_port, tcp_port| Packet {
        destination: destination.parse().unwrap(),
        interface,
        mark,
        udp_port,
        tcp_port,
        uid,
        flow: 0,
    };
    let sets = DomainElements::default();
    let open = beside(true, true, &["0.0.0.0/0", "::/0"]);
    let closed = beside(false, false, &["0.0.0.0/0", "::/0"]);
    for chain in [CHAIN, LOCAL_CHAIN] {
        let ask = |policy: &GuardPolicy, packet: Packet| {
            passes(policy, id, Some(42), &packet, &sets, chain)
        };
        for (udp, tcp) in [(53, 0), (0, 53)] {
            let (magic, lab) = ("100.100.100.100", "198.51.100.53");
            assert!(ask(&open, query(magic, 5, mark, 0, udp, tcp)));
            assert!(ask(&open, query(lab, 7, mark, 0, udp, tcp)));
            // Any other socket, link, server or port.
            assert!(!ask(&open, query(magic, 5, 0, 1000, udp, tcp)));
            assert!(!ask(&open, query(magic, 5, mark, 1000, udp, tcp)));
            assert!(!ask(&open, query(lab, 2, mark, 0, udp, tcp)));
            assert!(!ask(&open, query("198.51.100.54", 7, mark, 0, udp, tcp)));
            assert!(!ask(&closed, query(magic, 5, mark, 0, udp, tcp)));
            // tailscaled passes a tailnet's split names on, as root.
            assert!(ask(&open, query("100.64.0.9", 5, 0, 0, udp, tcp)));
            assert!(!ask(&open, query("198.51.100.54", 7, 0, 0, udp, tcp)));
            assert!(!ask(&open, query("203.0.113.9", 5, 0, 0, udp, tcp)));
        }
        assert!(!ask(&open, query("100.100.100.100", 5, mark, 0, 853, 0)));
    }
}

#[tokio::test]
async fn other_vpns_verify_by_coverage_and_survive_the_journal() {
    let id = Uuid::new_v4();
    let policy = beside(true, true, &["0.0.0.0/0", "::/0"]);
    let restored: GuardPolicy =
        serde_json::from_value(serde_json::to_value(&policy).unwrap()).unwrap();
    assert_eq!(restored, policy);
    let without = domain_policy(&["0.0.0.0/0", "::/0"]);
    assert!(
        !serde_json::to_string(&without)
            .unwrap()
            .contains("otherVpns")
    );

    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    let set = |objects: &mut Vec<Value>, elements: Value| {
        objects
            .iter_mut()
            .find(|object| object["set"]["name"] == "other_vpn0_4")
            .unwrap()["set"]["elem"] = elements;
    };
    set(
        &mut firewall.nft.objects.borrow_mut(),
        json!([{"range": ["100.64.0.0", "100.127.255.255"]}]),
    );
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    set(
        &mut firewall.nft.objects.borrow_mut(),
        json!([{"prefix": {"addr": "100.0.0.0", "len": 8}}]),
    );
    assert!(firewall.verify(id, &policy, Some(42)).await.is_err());
    // A changed guard is replaced whole, and released whole.
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.release(id).await.unwrap();

    let twice = |vpn: OtherVpn| policy.clone().with_other_vpns(vec![vpn.clone(), vpn]);
    assert!(twice(other_vpn(5, "wg1", OtherVpnProgram::Unknown, None)).is_err());
    for bad in [
        other_vpn(5, "mvpn0", OtherVpnProgram::Unknown, None),
        other_vpn(5, "wg*", OtherVpnProgram::Unknown, None),
        other_vpn(
            5,
            "wg1",
            OtherVpnProgram::Unknown,
            Some((&["0.0.0.0/0"], &[])),
        ),
    ] {
        assert!(policy.clone().with_other_vpns(vec![bad]).is_err());
    }
}

#[test]
fn a_tunnel_resolver_inside_another_vpn_gets_lookups_and_nothing_else() {
    let id = Uuid::new_v4();
    let dns = |servers: Value| serde_json::from_value(json!({"servers": servers})).unwrap();
    let mut open = beside(true, true, &["0.0.0.0/0", "::/0"]);
    open.dns = Some(dns(json!(["198.51.100.7", "2001:db8:52::7", "10.8.0.1"])));
    let sent = |policy: &GuardPolicy, destination: &str, udp_port, tcp_port| {
        let packet = Packet {
            destination: destination.parse().unwrap(),
            interface: 42,
            mark: 0,
            udp_port,
            tcp_port,
            uid: 1000,
            flow: 0,
        };
        allowed(policy, id, Some(42), packet)
    };
    for server in ["198.51.100.7", "2001:db8:52::7"] {
        assert!(sent(&open, server, 53, 0) && sent(&open, server, 0, 53));
        assert!(!sent(&open, server, 0, 443));
        assert!(!sent(&open, server, 853, 0));
        assert!(!sent(&open, server, 0, 0));
    }
    // One outside those networks, and every other address, keep the tunnel;
    // so does a resolver in a VPN that is blocked.
    assert!(sent(&open, "10.8.0.1", 0, 443));
    assert!(sent(&open, "203.0.113.9", 0, 443));
    let mut closed = beside(false, false, &["0.0.0.0/0", "::/0"]);
    closed.dns = open.dns.clone();
    assert!(sent(&closed, "198.51.100.7", 0, 443));
}

/// Where a sign-in window's own resolver listens in these tests.
fn window_resolver() -> IpAddr {
    "127.77.3.4".parse().unwrap()
}

/// As nft prints it: its JSON has a space after every colon and comma, and
/// each object a handle.
fn listed_bytes(objects: &[Value]) -> usize {
    objects
        .iter()
        .map(|object| {
            let text = object.to_string();
            text.len()
                + text.matches([':', ',']).count()
                + r#", "handle": 18446744073709551615"#.len()
        })
        .sum()
}

#[test]
fn the_largest_guard_can_be_listed_and_released() {
    use crate::other_vpns::{MAX_DOMAINS, MAX_RESOLVERS, Reachable};
    use mastervpn_core::{
        domain::{MAX_LEARNED, MAX_RETIRED},
        other_vpn::{MAX_ALLOWED, MAX_PREFIXES},
    };
    // Addresses and prefixes that print at full length, and never merge.
    let address = |space: u32, n: u32| -> IpAddr {
        format!(
            "2001:db8:{space:04x}:1111:1111:1111:{:04x}:{:04x}",
            0x1111 + (n >> 12),
            0x1000 + (n & 0xfff) * 4
        )
        .parse()
        .unwrap()
    };
    let networks = |space: u32, count: usize| -> Vec<IpNet> {
        let all = (0..count as u32)
            .map(|n| IpNet::new(address(space, n), 127).unwrap())
            .collect();
        IpNet::aggregate(&all)
    };
    let dns = |space: u32| -> Vec<IpAddr> { (0..16).map(|n| address(space, n)).collect() };
    let mut policy = domain_policy(&["10.0.0.0/8"]);
    policy.destinations = networks(0x1000, MAX_ROUTES);
    policy.blocked = networks(0x1001, MAX_DESTINATIONS);
    policy.tunnel_addresses = (0..MAX_TUNNEL_ADDRESSES as u32)
        .map(|n| address(0x1003, n))
        .collect();
    policy.endpoints = (0..64)
        .map(|n| SocketAddr::new(address(0x1002, n), 51820))
        .collect();
    // Assigned after the guard is armed, so they may lie anywhere.
    policy.remote = Some(GuardRemote {
        link: "mvpi0123456789a".into(),
        reqid: Some(u32::MAX),
        helpers: Vec::new(),
    });
    policy.dns = Some(serde_json::from_value(json!({"servers": dns(0x2000)})).unwrap());
    policy.domains.as_mut().unwrap().split = true;
    policy.resolver_user = Some(u32::MAX);
    let vpns = (0..MAX_FOUND as u32)
        .map(|n| OtherVpn {
            index: u32::MAX - n,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: format!("interface-{n:05}"),
            program: OtherVpnProgram::Tailscale,
            reachable: (n < MAX_ALLOWED as u32).then(|| Reachable {
                networks: networks(0x2000 + n, MAX_PREFIXES),
                resolvers: (0..MAX_RESOLVERS as u32)
                    .map(|r| address(0x2000 + n, r))
                    .collect(),
            }),
            domains: vec!["corp.example.com".into(); MAX_DOMAINS],
        })
        .collect();
    let policy = policy.with_other_vpns(vpns).unwrap();
    assert_eq!(policy.resolvers_in_other_vpns().count(), 16);

    let id = Uuid::new_v4();
    let mut objects = policy.objects(id, Some(u32::MAX));
    // The most the forwarder's sets hold: every learned address, every
    // retired one, and more direct resolvers than any network has.
    let sets = DomainElements {
        direct: Vec::new(),
        tunnel: (0..(MAX_LEARNED + MAX_RETIRED) as u32)
            .map(|n| address(0x3000, n))
            .collect(),
        resolvers: (0..1024).map(|n| address(0x3001, n)).collect(),
    };
    let commands = element_commands("add", id, &policy, &sets)
        .unwrap()
        .unwrap();
    objects.extend(commands["nftables"].as_array().unwrap().iter().cloned());
    assert!(objects.len() < MAX_OBJECTS / 2, "{} objects", objects.len());
    let bytes = listed_bytes(&objects);
    assert!(bytes < MAX_DOCUMENT * 3 / 4, "{bytes} bytes");
}

#[test]
fn a_sign_in_window_opens_https_to_its_sites_and_lookups_for_its_own_sockets() {
    let id = Uuid::new_v4();
    let mark = routing::table_id(id).get();
    let ordinary = beside(true, false, &["0.0.0.0/0", "::/0"]);
    let window = ordinary.signing_in(window_resolver());
    // The evaluator reads the window's sites from `tunnel`.
    let sets = DomainElements {
        tunnel: vec![
            "203.0.113.9".parse().unwrap(),
            "2001:db8::9".parse().unwrap(),
        ],
        resolvers: vec!["192.0.2.53".parse().unwrap()],
        ..Default::default()
    };
    let to = |destination: &str, interface: u32, tcp_port: u16, udp_port: u16| Packet {
        destination: destination.parse().unwrap(),
        interface,
        mark: 0,
        flow: 0,
        udp_port,
        tcp_port,
        uid: 1000,
    };
    let passes =
        |policy: &GuardPolicy, packet: Packet| allowed_with(policy, id, None, packet, &sets);
    for site in ["203.0.113.9", "2001:db8::9"] {
        assert!(passes(&window, to(site, 2, 443, 0)));
        // Another port, QUIC, DNS, and another VPN's interface stay blocked.
        assert!(!passes(&window, to(site, 2, 80, 0)));
        assert!(!passes(&window, to(site, 2, 0, 443)));
        assert!(!passes(&window, to(site, 2, 53, 0)));
        assert!(!passes(&window, to(site, 5, 443, 0)));
        assert!(!passes(&window, to(site, 7, 443, 0)));
    }
    assert!(!passes(&window, to("203.0.113.10", 2, 443, 0)));
    let lookup = |mark, uid| Packet {
        mark,
        uid,
        ..to("192.0.2.53", 2, 0, 53)
    };
    assert!(passes(&window, lookup(mark, 0)));
    assert!(!passes(&window, lookup(mark, 1000)));
    assert!(!passes(&window, lookup(0, 0)));
    let other = |destination: &str, udp_port| Packet {
        mark,
        uid: 0,
        ..to(destination, 2, 0, udp_port)
    };
    assert!(!passes(&window, other("192.0.2.54", 53)));
    assert!(!passes(&window, other("192.0.2.53", 853)));
    // The early refusal agrees with the guard.
    for (packet, open) in [(lookup(mark, 0), true), (lookup(0, 0), false)] {
        assert_eq!(
            super::tests::passes(&window, id, None, &packet, &sets, LOCAL_CHAIN),
            open
        );
    }
    // Without a window there is no such rule, and the journal never has one.
    assert!(!passes(&ordinary, to("203.0.113.9", 2, 443, 0)));
    assert!(!passes(&ordinary, lookup(mark, 0)));
    assert_eq!(
        serde_json::to_value(&window).unwrap(),
        serde_json::to_value(&ordinary).unwrap()
    );
}

#[tokio::test]
async fn a_sign_in_window_holds_only_its_own_ending_passes_and_leaves_the_guard_as_it_was() {
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    let id = Uuid::new_v4();
    let policy = beside(false, false, &["0.0.0.0/0", "::/0"]);
    let window = Duration::from_millis(90_500);
    let passes = sign_in::Passes::new(window_resolver(), vec!["192.0.2.53".parse().unwrap()]);
    // Only a verified blocking guard is ever opened.
    assert!(
        firewall
            .open_sign_in(id, &policy, &passes, window)
            .await
            .is_err()
    );
    firewall.arm(id, &policy).await.unwrap();
    firewall
        .open_sign_in(id, &policy, &passes, window)
        .await
        .unwrap();
    firewall.verify_sign_in(id, &policy, &passes).await.unwrap();
    assert!(firewall.verify(id, &policy, None).await.is_err());
    let sites: Vec<IpAddr> = vec![
        "203.0.113.9".parse().unwrap(),
        "2001:db8::9".parse().unwrap(),
    ];
    firewall
        .admit_sign_in(id, &passes, &sites, window)
        .await
        .unwrap();
    firewall.verify_sign_in(id, &policy, &passes).await.unwrap();
    let elements = |name: &str| {
        let objects = firewall.nft.objects.borrow();
        let set = objects.iter().find(|object| object["set"]["name"] == name);
        set.unwrap()["set"]["elem"].clone()
    };
    assert_eq!(
        elements("sign_in4"),
        json!([{"elem": {"val": "203.0.113.9", "timeout": 90}}])
    );
    assert_eq!(
        elements("sign_in_dns4"),
        json!([{"elem": {"val": "192.0.2.53", "timeout": 90}}])
    );
    // Nothing is added once the time is up.
    assert_eq!(
        firewall
            .admit_sign_in(id, &passes, &sites, Duration::ZERO)
            .await,
        Err(EngineError::Timeout)
    );
    // nft 1.1 lists the sets' only flag bare.
    let open = firewall.nft.objects.borrow().clone();
    for object in firewall.nft.objects.borrow_mut().iter_mut() {
        if object["set"]["flags"] == json!(["timeout"]) {
            object["set"]["flags"] = json!("timeout");
        }
    }
    firewall.verify_sign_in(id, &policy, &passes).await.unwrap();
    // An address nobody admitted, one that would never leave, and a set that
    // holds something else are changes to the guard.
    for element in [
        json!({"elem": {"val": "198.51.100.7", "timeout": 90}}),
        json!("203.0.113.9"),
        json!({"elem": {"val": "192.0.2.53", "timeout": 90}}),
        json!({"elem": {"val": {"prefix": {"addr": "0.0.0.0", "len": 0}}, "timeout": 90}}),
    ] {
        *firewall.nft.objects.borrow_mut() = open.clone();
        for object in firewall.nft.objects.borrow_mut().iter_mut() {
            if object["set"]["name"] == "sign_in4" {
                object["set"]["elem"] = json!([element]);
            }
        }
        assert!(firewall.verify_sign_in(id, &policy, &passes).await.is_err());
    }
    *firewall.nft.objects.borrow_mut() = open.clone();
    let plain = |firewall: &Firewall<FakeNft>| {
        let objects = firewall.nft.objects.borrow().clone();
        !objects
            .iter()
            .any(|object| sign_in::is_set(&object["set"]["name"]))
    };
    // The end of a window, and of one a stopped controller left.
    firewall.block(id, &policy, None).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    assert!(plain(&firewall));
    *firewall.nft.objects.borrow_mut() = open;
    firewall.end_left_sign_in(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    assert!(plain(&firewall));
    // One that also holds what no guard does, which could hide a window.
    let foreign = json!({"map": {"family": INET, "table": table_name(id), "name": "added",
        "type": "ipv4_addr", "map": "verdict"}});
    firewall.nft.objects.borrow_mut().push(foreign);
    firewall.end_left_sign_in(id, &policy).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    // A connected session's guard is not this function's business.
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.end_left_sign_in(id, &policy).await.unwrap();
    firewall.verify(id, &policy, Some(42)).await.unwrap();
}

fn set_apart(mode: AppMode, local: &[&str], destinations: &[&str]) -> GuardPolicy {
    let local: Vec<IpNet> = local.iter().map(|net| net.parse().unwrap()).collect();
    beside(true, false, destinations)
        .with_app_rules(AppRules::new(mode, 1000, &local))
        .unwrap()
}

#[test]
fn local_links_are_the_kinds_that_pass_a_local_network_on() {
    use mastervpn_core::other_vpn::lan_link;
    // What leaves encrypted by another program's IPsec goes to its server.
    let id = Uuid::new_v4();
    let dropped = |local: &[&str]| -> Vec<Value> {
        set_apart(AppMode::TunnelOnly, local, &["10.0.0.0/8"])
            .objects(id, Some(42))
            .iter()
            .filter(|object| object["rule"]["comment"] == format!("mastervpn:{id}:app-other-link"))
            .map(|object| object["rule"]["expr"].clone())
            .collect()
    };
    assert!(dropped(&[]).is_empty());
    let dropped = dropped(&["192.168.1.0/24"]);
    // `rt ipsec exists`: also for an SA whose reqid is 0.
    assert_eq!(
        dropped[1],
        json!([
            equal(meta("mark"), json!(TUNNEL_ONLY_MARK)),
            {"match": {"op": "==", "left": {"rt": {"key": "ipsec"}}, "right": true}},
            {"drop": null}
        ])
    );
    // The kinds the rule spares are the ones that count as local elsewhere.
    let spared: Vec<&str> = dropped[0]
        .as_array()
        .unwrap()
        .iter()
        .filter(|part| part["match"]["left"] == meta("oifkind"))
        .map(|part| part["match"]["right"].as_str().unwrap())
        .collect();
    for kind in [
        "bond",
        "bridge",
        "dsa",
        "ipvlan",
        "ipvtap",
        "macsec",
        "macvlan",
        "macvtap",
        "team",
        "veth",
        "vlan",
        "dummy",
        "geneve",
        "gre",
        "gretap",
        "ipip",
        "ppp",
        "sit",
        "tun",
        "vti",
        "vxlan",
        "wireguard",
        "xfrm",
    ] {
        assert_eq!(spared.contains(&kind), lan_link(true, Some(kind)), "{kind}");
    }
}

fn from_app(destination: &str, interface: u32, mark: u32, flow: u32) -> Packet {
    Packet {
        mark,
        flow,
        uid: 1000,
        ..packet(destination, interface, 443)
    }
}

/// The connection mark the guard gives a packet's flow.
fn noted(policy: &GuardPolicy, id: Uuid, mark: u32, uid: u32) -> Option<u32> {
    let objects = policy.objects(id, Some(42));
    let rule = objects
        .iter()
        .filter_map(|object| object.get("rule"))
        .find(|rule| rule["chain"] == APP_CHAIN)?;
    let [marked, user, note] = &rule["expr"].as_array().unwrap()[..] else {
        panic!("one rule notes flows");
    };
    (*marked == equal(meta("mark"), json!(mark)) && *user == equal(meta("skuid"), json!(uid)))
        .then(|| note["mangle"]["value"].as_u64().unwrap() as u32)
}

#[test]
fn a_direct_app_leaves_only_in_a_flow_of_the_sessions_user() {
    let id = Uuid::new_v4();
    let flow = flow_mark(id);
    let policy = set_apart(AppMode::Direct, &[], &["0.0.0.0/0", "::/0"]);
    assert_eq!(noted(&policy, id, DIRECT_MARK, 1000), Some(flow));
    assert_eq!(noted(&policy, id, DIRECT_MARK, 1001), None);
    assert_eq!(noted(&policy, id, 0, 1000), None);
    let passes = |packet| allowed(&policy, id, Some(42), packet);
    for destination in ["203.0.113.7", "2001:db8::7"] {
        assert!(passes(from_app(destination, 2, DIRECT_MARK, flow)));
        // Not before the tunnel is up, nor while it is made again.
        assert!(!allowed(
            &policy,
            id,
            None,
            from_app(destination, 2, DIRECT_MARK, flow)
        ));
        // The app closed its socket: the packet has the flow, no user.
        assert!(passes(Packet {
            uid: u32::MAX,
            ..from_app(destination, 2, DIRECT_MARK, flow)
        }));
        // The mark alone, the flow alone, and another session's flow.
        assert!(!passes(from_app(destination, 2, DIRECT_MARK, 0)));
        assert!(!passes(from_app(destination, 2, 0, flow)));
        assert!(!passes(from_app(destination, 2, DIRECT_MARK, flow ^ 1)));
        assert!(!passes(from_app(destination, 2, TUNNEL_ONLY_MARK, flow)));
        // Never through the tunnel, nor a VPN left blocked.
        assert!(!passes(from_app(destination, 42, DIRECT_MARK, flow)));
        assert!(!passes(from_app(destination, 7, DIRECT_MARK, flow)));
    }
    // Its own DNS stays inside.
    for port in [53, 853] {
        assert!(!passes(Packet {
            udp_port: port,
            ..from_app("203.0.113.53", 2, DIRECT_MARK, flow)
        }));
    }
    // Another connection's flows get another mark.
    assert_eq!(flow & !FLOW_BITS, APP_MARK);
    assert_ne!(flow_mark(Uuid::from_u128(1)), flow_mark(Uuid::from_u128(2)));
}

#[test]
fn a_tunnel_only_app_leaves_through_the_tunnel_or_to_the_local_network() {
    let id = Uuid::new_v4();
    let policy = set_apart(AppMode::TunnelOnly, &["192.168.1.0/24"], &["10.0.0.0/8"]);
    assert_eq!(noted(&policy, id, DIRECT_MARK, 1000), None);
    let app = |destination, interface| from_app(destination, interface, TUNNEL_ONLY_MARK, 0);
    let passes = |index, packet| allowed(&policy, id, index, packet);
    // Everyone else goes direct in this session.
    assert!(passes(Some(42), from_app("203.0.113.7", 2, 0, 0)));
    for index in [None, Some(42)] {
        assert!(!passes(index, app("203.0.113.7", 2)));
        assert!(!passes(index, app("2001:db8::7", 2)));
        assert!(passes(index, app("192.168.1.9", 2)));
        assert!(!passes(index, app("192.168.2.9", 2)));
    }
    assert!(passes(Some(42), app("203.0.113.7", 42)));
    // Another VPN left reachable takes its networks from everyone else only:
    // Tailscale's own rules come before the app's, so the route may lead there.
    for index in [None, Some(42)] {
        assert!(passes(index, from_app("100.64.1.2", 5, 0, 0)));
        assert!(!passes(index, app("100.64.1.2", 5)));
    }
    // Nor is a local network reached over another VPN's interface.
    assert!(!passes(Some(42), app("192.168.1.9", 5)));
    // Nor over the link of a VPN started since, whatever kind it is, while a
    // bridge is one of this computer's own.
    for index in [None, Some(42)] {
        assert!(!passes(index, app("192.168.1.9", 8)));
        assert!(!passes(index, app("192.168.1.9", 9)));
        assert!(passes(index, app("192.168.1.9", 3)));
        assert!(passes(index, from_app("192.168.1.9", 9, 0, 0)));
    }
    // A name wired direct moves everyone else only.
    let sets = DomainElements {
        direct: vec!["203.0.113.7".parse().unwrap()],
        ..Default::default()
    };
    assert!(!allowed_with(
        &policy,
        id,
        Some(42),
        app("203.0.113.7", 2),
        &sets
    ));
}

#[tokio::test]
async fn app_rules_verify_and_survive_the_journal() {
    for mode in [AppMode::Direct, AppMode::TunnelOnly] {
        let id = Uuid::new_v4();
        let policy = set_apart(mode, &["192.168.1.0/24", "fd00:1::/64"], &["10.0.0.0/8"]);
        let restored: GuardPolicy =
            serde_json::from_value(serde_json::to_value(&policy).unwrap()).unwrap();
        assert_eq!(restored, policy);
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.permit(id, &policy, 42).await.unwrap();
        firewall.verify(id, &policy, Some(42)).await.unwrap();
        // A guard without them is another guard.
        let without = policy.clone().with_app_rules(None).unwrap();
        assert!(firewall.verify(id, &without, Some(42)).await.is_err());
        assert!(
            !serde_json::to_string(&without)
                .unwrap()
                .contains("appRules")
        );
        firewall.block(id, &policy, Some(42)).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        firewall.release(id).await.unwrap();
    }
    let mut root = serde_json::to_value(set_apart(AppMode::Direct, &[], &["10.0.0.0/8"])).unwrap();
    root["appRules"]["user"] = json!(0);
    let root: GuardPolicy = serde_json::from_value(root).unwrap();
    assert!(root.validate().is_err());
}

#[tokio::test]
async fn a_sign_in_window_opens_nothing_more_to_apps_set_apart() {
    let id = Uuid::new_v4();
    let flow = flow_mark(id);
    // The evaluator reads the window's sites from `tunnel`.
    let sets = DomainElements {
        tunnel: vec!["203.0.113.9".parse().unwrap()],
        resolvers: vec!["192.0.2.53".parse().unwrap()],
        ..Default::default()
    };
    for (mode, mark, site) in [
        (AppMode::Direct, DIRECT_MARK, true),
        (AppMode::TunnelOnly, TUNNEL_ONLY_MARK, false),
    ] {
        let policy = set_apart(mode, &[], &["0.0.0.0/0", "::/0"]);
        let window = policy.signing_in(window_resolver());
        let passes = |packet| allowed_with(&window, id, None, packet, &sets);
        let app = |destination, tcp_port, udp_port| Packet {
            tcp_port,
            udp_port,
            ..from_app(destination, 2, mark, flow)
        };
        // A direct app gets the listed sites, as every program does; one
        // bound to the tunnel does not get even those.
        assert_eq!(passes(app("203.0.113.9", 443, 0)), site);
        assert!(!passes(app("203.0.113.9", 80, 0)));
        assert!(!passes(app("203.0.113.9", 0, 443)));
        assert!(!passes(app("203.0.113.10", 443, 0)));
        assert!(!passes(app("2001:db8::10", 443, 0)));
        assert!(!passes(app("192.0.2.53", 0, 53)));

        // Every state of the guard is the one its check and the journal know.
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        let journaled: GuardPolicy =
            serde_json::from_value(serde_json::to_value(&window).unwrap()).unwrap();
        assert_eq!(journaled, policy);
        let lookups = sign_in::Passes::new(window_resolver(), vec!["192.0.2.53".parse().unwrap()]);
        firewall.arm(id, &policy).await.unwrap();
        firewall
            .open_sign_in(id, &policy, &lookups, Duration::from_secs(90))
            .await
            .unwrap();
        firewall
            .verify_sign_in(id, &policy, &lookups)
            .await
            .unwrap();
        assert!(
            firewall
                .verify_sign_in(id, &policy.clone().with_app_rules(None).unwrap(), &lookups)
                .await
                .is_err()
        );
        firewall.end_left_sign_in(id, &journaled).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        firewall.permit(id, &policy, 42).await.unwrap();
        firewall.verify(id, &journaled, Some(42)).await.unwrap();
        assert_eq!(
            allowed_with(&policy, id, Some(42), app("203.0.113.10", 443, 0), &sets),
            mode == AppMode::Direct
        );
    }
}

/// Whether a packet to `destination` gets past the tunnel's address chain
/// when it arrives on `interface`; 1 is loopback.
fn delivered(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    destination: &str,
    interface: u32,
) -> bool {
    let ipv4 = destination.parse::<IpAddr>().unwrap().is_ipv4();
    let field = payload(if ipv4 { "ip" } else { "ip6" }, "daddr");
    arrives(
        policy,
        id,
        index,
        (ADDRESS_CHAIN, field),
        destination,
        interface,
    )
}

/// The same for an ARP packet that asks for `target`.
fn asked(policy: &GuardPolicy, id: Uuid, index: Option<u32>, target: &str, interface: u32) -> bool {
    let field = payload("arp", "daddr ip");
    arrives(policy, id, index, (ARP_CHAIN, field), target, interface)
}

fn arrives(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    (chain, field): (&str, Value),
    destination: &str,
    interface: u32,
) -> bool {
    !policy.objects(id, index).iter().any(|object| {
        let rule = &object["rule"];
        rule["chain"] == chain
            && rule["expr"].as_array().unwrap().iter().all(|statement| {
                let Some(condition) = statement.get("match") else {
                    return statement.get("drop").is_some() || statement.get("counter").is_some();
                };
                let (left, right) = (&condition["left"], &condition["right"]);
                let equal = if *left == meta("iifname") {
                    assert_eq!(right, "lo");
                    interface == 1
                } else if *left == meta("iif") {
                    right == interface
                } else {
                    *left == field && right == destination
                };
                equal == (condition["op"] == "==")
            })
    })
}

fn addressed(policy: GuardPolicy, addresses: &[&str]) -> GuardPolicy {
    let addresses: Vec<IpNet> = addresses.iter().map(|net| net.parse().unwrap()).collect();
    policy.with_tunnel_addresses(&addresses).unwrap()
}

fn has_address_chain(objects: &[Value]) -> bool {
    objects.iter().any(|object| {
        [ADDRESS_CHAIN, ARP_CHAIN, SOURCE_CHAIN, LEAVING_CHAIN]
            .iter()
            .any(|name| object["chain"]["name"] == *name)
    })
}

#[test]
fn only_the_tunnel_and_this_computer_reach_the_tunnels_address() {
    use mastervpn_core::openvpn::profile::OpenVpnProfile;
    let id = Uuid::new_v4();
    let routes = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
    let profile = OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .to_owned()
            .into(),
    )
    .unwrap();
    let target = profile.remotes()[0].numeric_target().unwrap();
    let remote = |link: &str, reqid, helper| {
        let ike = ["192.0.2.2:500".parse().unwrap()];
        let endpoints = if reqid { &ike[..] } else { &[] };
        let link = GuardRemote {
            link: link.into(),
            reqid: reqid.then_some(7),
            helpers: Vec::from_iter(helper),
        };
        GuardPolicy::remote_access(&routes, endpoints, link).unwrap()
    };
    let server = SocketAddrV4::new("192.0.2.2".parse().unwrap(), 1723);
    let engines = [
        ("WireGuard", policy()),
        ("OpenVPN", GuardPolicy::openvpn(&routes, &target).unwrap()),
        ("IKEv2", remote("mvpi0123456789a", true, None)),
        (
            "PPP",
            remote(
                "mvpp0123456789a",
                false,
                Some(HelperTransport::PptpControl(server)),
            ),
        ),
        (
            "OpenConnect",
            remote(
                "mvpp0123456789a",
                false,
                Some(HelperTransport::OpenConnectTls(UserAddress {
                    uid: 990,
                    address: SocketAddrV4::new("192.0.2.2".parse().unwrap(), 443),
                })),
            ),
        ),
    ];
    for (engine, policy) in engines {
        for addresses in [
            &["10.8.0.2/24"][..],
            &["10.8.0.2/24", "2001:db8:8::2/64"],
            &[
                "10.8.0.2/32",
                "10.9.0.2/32",
                "2001:db8:8::2/128",
                "2001:db8:9::2/128",
            ],
        ] {
            let policy = addressed(policy.clone(), addresses);
            for address in addresses {
                let address = address.split('/').next().unwrap();
                for (interface, reaches) in [(42, true), (1, true), (2, false), (7, false)] {
                    assert_eq!(
                        delivered(&policy, id, Some(42), address, interface),
                        reaches,
                        "{engine} {address} on {interface}"
                    );
                    if !address.contains(':') {
                        assert_eq!(
                            asked(&policy, id, Some(42), address, interface),
                            reaches,
                            "{engine} ARP for {address} on {interface}"
                        );
                    }
                }
            }
            // The uplink's own addresses, and so the encrypted packets, a
            // direct app's replies and another VPN's, are left alone.
            for other in ["192.0.2.10", "10.8.0.3", "2001:db8::10"] {
                assert!(delivered(&policy, id, Some(42), other, 2), "{engine}");
                assert!(asked(&policy, id, Some(42), other, 2), "{engine}");
            }
            // Ahead of connection tracking, which is at -200.
            let objects = policy.objects(id, Some(42));
            let chain = objects
                .iter()
                .find(|object| object["chain"]["name"] == ADDRESS_CHAIN)
                .unwrap();
            assert_eq!(chain["chain"]["hook"], "prerouting");
            assert_eq!(chain["chain"]["prio"], -300);
            // Before the tunnel is admitted and after, whatever its link is.
            for address in addresses {
                let address = address.split('/').next().unwrap();
                for (interface, reaches) in [(1, true), (42, false), (2, false)] {
                    assert_eq!(
                        delivered(&policy, id, None, address, interface),
                        reaches,
                        "{engine} {address} on {interface}"
                    );
                }
                assert!(!asked(&policy, id, None, address, 2) || address.contains(':'));
            }
            assert!(delivered(&policy, id, None, "192.0.2.10", 2), "{engine}");
            // ARP is a family of its own, whose table is there in every state.
            for index in [None, Some(42)] {
                let objects = policy.objects(id, index);
                let tables = objects.iter().filter_map(|object| object.get("table"));
                assert_eq!(
                    tables.map(|table| &table["family"]).collect::<Vec<_>>(),
                    FAMILIES
                );
            }
        }
    }
}

/// What arrives by the link named `arriving` or with the index 42: its place in
/// a tracked flow, and its ICMP type.
#[derive(Clone, Copy)]
struct Arriving<'a> {
    link: &'a str,
    direction: Option<u8>,
    icmp: Option<u8>,
}

/// Whether the chain for what comes out of the tunnel lets the packet on.
fn let_in(policy: &GuardPolicy, id: Uuid, index: Option<u32>, packet: Arriving) -> bool {
    for object in policy.objects(id, index) {
        let rule = &object["rule"];
        if rule["chain"] != ARRIVING_CHAIN {
            continue;
        }
        let statements = rule["expr"].as_array().unwrap();
        let matches = statements.iter().all(|statement| {
            let Some(condition) = statement.get("match") else {
                return true;
            };
            assert_eq!(condition["op"], "==");
            let (left, right) = (&condition["left"], &condition["right"]);
            if *left == meta("iifname") {
                right == packet.link
            } else if *left == meta("iif") {
                right == 42 && packet.link == "the tunnel"
            } else if *left == payload("icmp", "type") {
                packet.icmp.is_some_and(|kind| right == kind)
            } else {
                assert_eq!(condition, &answers()["match"]);
                packet.direction.is_some_and(|direction| right == direction)
            }
        });
        if matches {
            return statements.last().unwrap().get("accept").is_some();
        }
    }
    true
}

#[test]
fn incoming_connections_reach_only_this_computers_tunnel_addresses() {
    let id = Uuid::new_v4();
    let closed = addressed(policy(), &["10.8.0.2/24", "2001:db8:8::2/64"]);
    let open = GuardPolicy {
        incoming: true,
        ..closed.clone()
    };
    // A guard recorded before the option existed is one without it.
    let recorded = serde_json::to_value(&closed).unwrap();
    assert!(recorded.get("incoming").is_none());
    let read: GuardPolicy = serde_json::from_value(recorded).unwrap();
    assert_eq!(read, closed);
    let recorded = serde_json::to_value(&open).unwrap();
    assert_eq!(
        serde_json::from_value::<GuardPolicy>(recorded).unwrap(),
        open
    );
    // The link's name is not recorded.
    let [closed, open] = [closed, open].map(|policy| policy.on_wireguard_link("mvpn0123456789a"));
    // Nothing more comes in until the tunnel is admitted.
    assert_eq!(open.objects(id, None), closed.objects(id, None));

    let added: Vec<Value> = {
        let without = closed.objects(id, Some(42));
        let mut with = open.objects(id, Some(42));
        with.retain(|object| !without.contains(object));
        with
    };
    let from_tunnel = equal(meta("iifname"), json!("mvpn0123456789a"));
    let mut wanted = Vec::new();
    // A ping, and the errors about what this computer answers.
    for (family, address, icmp, types) in [
        ("ip", "10.8.0.2", "icmp", &[8, 3, 11, 12][..]),
        ("ip6", "2001:db8:8::2", "icmpv6", &[128, 1, 2, 3, 4]),
    ] {
        let transports = [6, 17].map(|protocol| equal(meta("l4proto"), json!(protocol)));
        let messages = types
            .iter()
            .map(|kind| equal(payload(icmp, "type"), json!(kind)));
        for kind in transports.into_iter().chain(messages) {
            wanted.push(json!([
                from_tunnel,
                equal(meta("iif"), json!(42)),
                equal(payload(family, "daddr"), json!(address)),
                equal(json!({"ct": {"key": "direction"}}), json!(0)),
                kind,
                {"accept": null},
            ]));
        }
    }
    let accepts: Vec<_> = added
        .iter()
        .filter(|object| object["rule"]["chain"] == ARRIVING_CHAIN)
        .map(|object| object["rule"]["expr"].clone())
        .collect();
    assert_eq!(accepts, wanted);
    // They come before the drop of everything else, and after a redirect's.
    let objects = open.objects(id, Some(42));
    let arriving: Vec<_> = objects
        .iter()
        .filter(|object| object["rule"]["chain"] == ARRIVING_CHAIN)
        .map(|object| object["rule"]["expr"].as_array().unwrap())
        .collect();
    assert!(arriving[0].contains(&equal(payload("icmp", "type"), json!(5))));
    assert_eq!(arriving.len(), wanted.len() + 3);
    assert_eq!(
        arriving.last().unwrap()[1..],
        [json!({"counter": UNASKED_DROPPED}), json!({"drop": null})]
    );
    // What a published port sends on to a container goes no further.
    let forwarded: Vec<_> = added
        .iter()
        .filter(|object| {
            object["chain"]["name"] == FORWARDED_CHAIN || object["rule"]["chain"] == FORWARDED_CHAIN
        })
        .collect();
    assert_eq!(forwarded.len(), 2);
    assert_eq!(forwarded[0]["chain"]["hook"], "forward");
    assert_eq!(
        forwarded[1]["rule"]["expr"],
        json!([
            equal(meta("iif"), json!(42)),
            begun_beyond(),
            {"counter": UNASKED_DROPPED},
            {"drop": null},
        ])
    );
    assert_eq!(added.len(), wanted.len() + forwarded.len());
}

#[test]
fn only_answers_come_out_of_the_tunnel() {
    const ORIGINAL: u8 = 0;
    const REPLY: u8 = 1;
    const UNREACHABLE: u8 = 3;
    const REDIRECT: u8 = 5;
    let id = Uuid::new_v4();
    let routes = RoutePlan::from_destinations(&["10.0.0.0/8".parse().unwrap()]).unwrap();
    let link = GuardRemote {
        link: "mvpp0123456789a".into(),
        reqid: Some(7),
        helpers: Vec::new(),
    };
    let server = ["192.0.2.2:500".parse().unwrap()];
    let remote = GuardPolicy::remote_access(&routes, &server, link).unwrap();
    for (policy, link) in [
        (
            policy().on_wireguard_link("mvpn0123456789a"),
            "mvpn0123456789a",
        ),
        (remote, "mvpp0123456789a"),
        // A guard journalled before WireGuard's link had its name in it.
        (policy(), "the tunnel"),
    ] {
        let packet = |direction, icmp| Arriving {
            link,
            direction,
            icmp,
        };
        let admitted = |packet| let_in(&policy, id, Some(42), packet);
        assert!(admitted(packet(Some(REPLY), None)));
        // An error about what was sent, which path MTU discovery needs.
        assert!(admitted(packet(Some(REPLY), Some(UNREACHABLE))));
        assert!(!admitted(packet(Some(REPLY), Some(REDIRECT))));
        // A new connection, or one of the server's from before the tunnel.
        assert!(!admitted(packet(Some(ORIGINAL), None)));
        // Router advertisements, IPv6 redirects and neighbour discovery.
        assert!(!admitted(packet(None, None)));
        // On the uplink nothing changes.
        for direction in [None, Some(ORIGINAL), Some(REPLY)] {
            let elsewhere = Arriving {
                link: "eth0",
                ..packet(direction, Some(REDIRECT))
            };
            assert!(admitted(elsewhere));
            assert!(let_in(&policy, id, None, elsewhere));
        }
        // Up but not admitted, a named link brings nothing at all.
        if link != "the tunnel" {
            for direction in [None, Some(ORIGINAL), Some(REPLY)] {
                assert!(!let_in(&policy, id, None, packet(direction, None)));
            }
        }
        let objects = policy.objects(id, Some(42));
        let chain = objects
            .iter()
            .find(|object| object["chain"]["name"] == ARRIVING_CHAIN)
            .unwrap();
        // Behind connection tracking and before the routes, so before anything
        // is forwarded.
        assert_eq!(chain["chain"]["hook"], "prerouting");
        assert_eq!(chain["chain"]["prio"], -150);
    }
}

/// How a packet this computer sends from `source` on `interface` is refused;
/// `None` when it passes.
fn refused(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    packet: (&str, u8),
    interface: u32,
) -> Option<Value> {
    refused_to(policy, id, index, packet, interface, None)
}

/// [`refused`], for a packet to `destination`.
fn refused_to(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    (source, protocol): (&str, u8),
    interface: u32,
    destination: Option<&str>,
) -> Option<Value> {
    let packet = Sent {
        source: source.parse().unwrap(),
        destination: destination.map(|address| address.parse().unwrap()),
        protocol,
        port: 0,
        mark: 0,
        uid: Some(1000),
        reqid: None,
        forwarded: false,
        published: false,
        from: SENDS_FROM,
    };
    verdict(policy, id, index, SOURCE_CHAIN, &packet, interface)?
        .get("reject")
        .cloned()
}

/// This computer's addresses in these tests, beside the tunnel's.
const OWN_ADDRESSES: [&str; 4] = [
    "192.0.2.10",
    "198.51.100.20",
    "2001:db8::10",
    "2001:db8::20",
];

/// The port a program's sockets send from.
const SENDS_FROM: u16 = 40000;

/// A packet this computer sends or forwards.
#[derive(Clone, Debug)]
struct Sent {
    source: IpAddr,
    destination: Option<IpAddr>,
    protocol: u8,
    port: u16,
    mark: u32,
    /// `None`: the kernel's own, from no user's socket.
    uid: Option<u32>,
    /// The security association that will encrypt it.
    reqid: Option<u32>,
    forwarded: bool,
    /// An answer whose source NAT has restored.
    published: bool,
    /// Its source port, where it has ports.
    from: u16,
}

/// The statement that ends `chain` for the packet, which the hook sees on
/// `interface`; `None` when no rule does.
fn verdict(
    policy: &GuardPolicy,
    id: Uuid,
    index: Option<u32>,
    chain: &str,
    packet: &Sent,
    interface: u32,
) -> Option<Value> {
    const UDP: u8 = 17;
    let version = |address: IpAddr| if address.is_ipv4() { "ip" } else { "ip6" };
    let destination = |right: &Value, field: &str| {
        packet.destination.is_some_and(|address| {
            let within = |prefixes: &[IpNet]| prefixes.iter().any(|net| net.contains(&address));
            field == version(address)
                && match right.as_str().unwrap().strip_prefix('@') {
                    Some(UNCARRIED_SET) => within(&policy.uncarried),
                    Some(name) => policy
                        .prefix_sets()
                        .iter()
                        .any(|(set, _, prefixes)| *set == name && within(prefixes)),
                    None => right == &json!(address.to_string()),
                }
        })
    };
    let matches = |condition: &Value| {
        let (left, right) = (&condition["left"], &condition["right"]);
        let field = || {
            let payload = &left["payload"];
            (
                payload["protocol"].as_str().unwrap(),
                payload["field"].as_str().unwrap(),
            )
        };
        let found = if let Some(key) = left["meta"]["key"].as_str() {
            match key {
                "oif" => right == interface,
                "iif" => right == u32::from(packet.forwarded) * 9,
                "oifname" => match interface {
                    1 => right == "lo",
                    42 => policy.link_name(id).is_some_and(|name| right == &name),
                    _ => false,
                },
                "mark" => right == packet.mark,
                "skuid" => packet.uid.is_some_and(|uid| right == uid),
                "l4proto" => right == packet.protocol,
                "nfproto" => right == if packet.source.is_ipv4() { 2 } else { 10 },
                _ => panic!("Unexpected meta match {key}"),
            }
        } else if let Some(key) = left["ct"]["key"].as_str() {
            // Every other packet here begins its connection.
            match key {
                "direction" => right == u8::from(packet.published),
                "status" => {
                    assert_eq!((&condition["op"], right), (&json!("in"), &json!(32)));
                    return packet.published;
                }
                _ => panic!("Unexpected ct match {key}"),
            }
        } else if left.get("ipsec").is_some() {
            packet.reqid.is_some_and(|reqid| right == reqid)
        } else if let Some(lookup) = left.get("fib") {
            assert_eq!(*lookup, json!({"result": "type", "flags": ["saddr"]}));
            assert_eq!(*right, 2);
            OWN_ADDRESSES.contains(&packet.source.to_string().as_str())
                || policy.tunnel_addresses.contains(&packet.source)
                || packet.source.is_loopback()
        } else {
            match field() {
                (family, "saddr") => {
                    family == version(packet.source) && right == &packet.source.to_string()
                }
                (family, "daddr") => destination(right, family),
                ("udp", "dport") => packet.protocol == UDP && right == packet.port,
                ("tcp", "dport") => packet.protocol == TCP && right == packet.port,
                // Naming a protocol's field also matches the protocol.
                (protocol @ ("udp" | "tcp"), "sport") => {
                    if packet.protocol != if protocol == "udp" { UDP } else { TCP } {
                        return false;
                    }
                    right == packet.from
                }
                ("ip6", "hoplimit") | ("icmpv6", "type") => false,
                other => panic!("Unexpected payload match {other:?}"),
            }
        };
        found == (condition["op"] == "==")
    };
    policy.objects(id, index).iter().find_map(|object| {
        let rule = object.get("rule").filter(|rule| rule["chain"] == chain)?;
        let (end, rest) = rule["expr"].as_array().unwrap().split_last().unwrap();
        rest.iter()
            .filter_map(|part| part.get("match"))
            .all(matches)
            .then(|| end.clone())
    })
}

/// A refusal is a packet to the refused one's source: only this computer's own
/// address may get one, from any chain and in any state.
#[test]
fn nothing_is_refused_to_an_address_that_is_not_this_computers() {
    let id = Uuid::new_v4();
    let selected = RoutePlan::from_destinations(&["2001:db8:5::/48".parse().unwrap()]).unwrap();
    for (engine, policy, _) in engines(id, &selected) {
        let dns = serde_json::from_value(json!({"servers": ["2001:db8:5::53"]})).unwrap();
        let policy = addressed(policy, &["10.8.0.2/32", "2001:db8:8::2/128"])
            .with_dns(dns)
            .unwrap();
        let policy = GuardPolicy {
            uncarried: vec!["0.0.0.0/0".parse().unwrap()],
            ..policy
        };
        for (source, to, own) in [
            ("2001:db8::20", "2001:db8:5::7", true),
            ("2001:db8:bad::1", "2001:db8:5::7", false),
            ("198.51.100.20", "203.0.113.7", true),
            ("203.0.113.99", "203.0.113.7", false),
        ] {
            for (protocol, port) in [(TCP, 53), (TCP, 853), (TCP, 443), (17, 53), (17, 443)] {
                let packet = Sent {
                    source: source.parse().unwrap(),
                    destination: Some(to.parse().unwrap()),
                    protocol,
                    port,
                    mark: 0,
                    uid: Some(1000),
                    reqid: None,
                    forwarded: false,
                    published: false,
                    from: SENDS_FROM,
                };
                let what = format!("{engine} {source} {protocol}/{port}");
                let ends = |index, chain, interface| {
                    verdict(&policy, id, index, chain, &packet, interface)
                };
                let refused =
                    |end: Option<Value>| end.is_some_and(|end| end.get("reject").is_some());
                // Into the tunnel.
                let end = ends(Some(42), SOURCE_CHAIN, 42);
                assert!(own || end.as_ref().unwrap().get("drop").is_some(), "{what}");
                assert_eq!(refused(end), own, "{what}");
                assert!(!leaves(&policy, id, &packet, 42, 42), "{what}");
                // Lookups to the uplink, with the tunnel and without.
                for index in [None, Some(42)] {
                    let lookup = port != 443;
                    assert_eq!(
                        refused(ends(index, LOCAL_CHAIN, 2)),
                        own && lookup,
                        "{what}"
                    );
                    if lookup {
                        let end = ends(index, CHAIN, 2).unwrap();
                        assert!(end.get("drop").is_some(), "{what}");
                    }
                }
            }
        }
    }
}

/// The user systemd-resolved has in these tests.
const RESOLVER: u32 = 989;

/// Each engine's guard with the VPN's resolvers and systemd-resolved's user.
fn with_resolver(id: Uuid, selected: &RoutePlan) -> Vec<(&'static str, GuardPolicy, Vec<Sent>)> {
    let dns = json!({"servers": ["10.8.0.53", "2001:db8:8::53"]});
    let mut engines = engines(id, selected);
    for (_, policy, _) in &mut engines {
        *policy = addressed(policy.clone(), &["10.8.0.2/32", "2001:db8:8::2/128"])
            .with_dns(serde_json::from_value(dns.clone()).unwrap())
            .unwrap()
            .with_resolver_user(Some(RESOLVER))
            .unwrap();
    }
    engines
}

fn asks(user: u32, server: &str, protocol: u8, port: u16, interface: u32) -> Sent {
    let source = match (server.contains(':'), interface) {
        (false, 42) => "10.8.0.2",
        (true, 42) => "2001:db8:8::2",
        (false, _) => "198.51.100.20",
        (true, _) => "2001:db8::20",
    };
    Sent {
        source: source.parse().unwrap(),
        destination: Some(server.parse().unwrap()),
        protocol,
        port,
        mark: 0,
        uid: Some(user),
        reqid: None,
        forwarded: false,
        published: false,
        from: SENDS_FROM,
    }
}

/// A resolver that a local network names is refused to systemd-resolved at
/// once wherever the routes lead, and dropped behind that.
#[test]
fn systemd_resolved_asks_only_the_tunnels_resolvers() {
    const UDP: u8 = 17;
    let id = Uuid::new_v4();
    let reset = Some(json!({"reject": {"type": "tcp reset"}}));
    let error = Some(json!({"reject": {"type": "icmpx", "expr": PORT_UNREACHABLE}}));
    for selected in [
        &["0.0.0.0/0", "::/0"][..],
        &["10.8.0.0/16", "2001:db8:8::/48"],
    ] {
        let selected: Vec<IpNet> = selected.iter().map(|net| net.parse().unwrap()).collect();
        let selected = RoutePlan::from_destinations(&selected).unwrap();
        for (engine, policy, _) in with_resolver(id, &selected) {
            // On the network, on the Internet, and link-local.
            for server in ["198.51.100.1", "203.0.113.53", "2001:db8:9::53", "fe80::1"] {
                // 443: a network can announce a resolver's port as well.
                for (protocol, port) in [(UDP, 53), (UDP, 853), (TCP, 53), (TCP, 853), (TCP, 443)] {
                    for (index, interface) in [(Some(42), 42), (Some(42), 2), (None, 2)] {
                        let what = format!("{engine} {server} {protocol}/{port} {interface}");
                        let query = asks(RESOLVER, server, protocol, port, interface);
                        let end = |chain| verdict(&policy, id, index, chain, &query, interface);
                        let refusal = if protocol == TCP { &reset } else { &error };
                        assert_eq!(end(LOCAL_CHAIN), *refusal, "{what}");
                        assert_eq!(end(CHAIN), Some(json!({"drop": null})), "{what}");
                    }
                }
                // Any other program's own query goes where the routes lead.
                let query = asks(1000, server, TCP, 53, 42);
                assert!(leaves(&policy, id, &query, 42, 42), "{engine} {server}");
                assert!(!leaves(&policy, id, &asks(1000, server, TCP, 53, 2), 2, 2));
            }
            // Also when the network names the same address.
            for server in ["10.8.0.53", "2001:db8:8::53"] {
                for protocol in [UDP, TCP] {
                    let query = asks(RESOLVER, server, protocol, 53, 42);
                    assert!(leaves(&policy, id, &query, 42, 42), "{engine} {server}");
                    let query = asks(RESOLVER, server, protocol, 53, 2);
                    assert!(!leaves(&policy, id, &query, 2, 2), "{engine} {server}");
                }
            }
        }
    }
}

/// A network can name an address of this computer as its resolver: on loopback
/// systemd-resolved asks the forwarder, or a sign-in window's resolver, alone.
#[test]
fn systemd_resolved_asks_no_other_resolver_of_this_computer() {
    const UDP: u8 = 17;
    let id = Uuid::new_v4();
    let selected =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let rules = DomainRules::compile(&["corp.example".into()], &[], &[]).unwrap();
    let forwarder: IpAddr = "127.77.1.2".parse().unwrap();
    for (engine, policy, _) in with_resolver(id, &selected) {
        let forwarding = policy
            .clone()
            .with_domains(rules.clone(), forwarder)
            .unwrap();
        let window = policy.signing_in(window_resolver());
        for (policy, index, asked) in [
            (&policy, Some(42), None),
            (&policy, None, None),
            (&forwarding, Some(42), Some(forwarder)),
            // resolved is pointed at the forwarder before the tunnel is let through.
            (&forwarding, None, Some(forwarder)),
            (&window, None, Some(window_resolver())),
        ] {
            for server in [
                "127.0.0.1",
                "127.77.1.2",
                "127.77.3.4",
                "198.51.100.20",
                "10.8.0.2",
                "::1",
                "2001:db8::20",
            ] {
                for (protocol, port) in [(UDP, 53), (TCP, 53), (UDP, 853), (TCP, 443)] {
                    let ends = |uid, from| {
                        let packet = Sent {
                            source: server.parse().unwrap(),
                            from,
                            ..asks(uid, server, protocol, port, 1)
                        };
                        [LOCAL_CHAIN, CHAIN]
                            .map(|chain| verdict(policy, id, index, chain, &packet, 1).unwrap())
                    };
                    let what = format!("{engine} {index:?} {server} {protocol}/{port}");
                    let [refused, dropped] = ends(RESOLVER, SENDS_FROM);
                    if port == 53 && asked == Some(server.parse().unwrap()) {
                        assert!(refused.get("accept").is_some(), "{what}");
                        assert!(dropped.get("accept").is_some(), "{what}");
                    } else {
                        assert_eq!(
                            refused,
                            refusal(if protocol == TCP { "tcp" } else { "udp" }, 53),
                            "{what}"
                        );
                        assert!(dropped.get("drop").is_some(), "{what}");
                    }
                    // Its stub answers, and every other program has loopback.
                    for ends in [
                        ends(RESOLVER, 53),
                        ends(1000, SENDS_FROM),
                        ends(0, SENDS_FROM),
                    ] {
                        for end in ends {
                            assert!(end.get("accept").is_some(), "{what}");
                        }
                    }
                }
            }
        }
    }
}

/// A packet that encrypts one of systemd-resolved's can still name its socket.
#[test]
fn what_carries_a_lookup_is_no_lookup() {
    let id = Uuid::new_v4();
    let everything =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    for (engine, policy, packets) in with_resolver(id, &everything) {
        for mut packet in packets.into_iter() {
            assert!(leaves(&policy, id, &packet, 42, 2), "{engine} {packet:?}");
            if packet.uid.is_none() {
                packet.uid = Some(RESOLVER);
                assert!(leaves(&policy, id, &packet, 42, 2), "{engine} {packet:?}");
            }
        }
    }
}

#[test]
fn systemd_resolveds_answers_leave_and_it_asks_the_forwarder_alone() {
    const UDP: u8 = 17;
    let id = Uuid::new_v4();
    let policy = domain_policy(&["10.8.0.0/16"])
        .with_resolver_user(Some(RESOLVER))
        .unwrap();
    let policy = addressed(policy, &["10.8.0.2/32"]);
    let resolvers = policy.dns().unwrap().servers().to_vec();
    for server in resolvers {
        let query = asks(RESOLVER, &server.to_string(), UDP, 53, 42);
        assert!(!leaves(&policy, id, &query, 42, 42));
        // The forwarder's own sockets are root's.
        let query = asks(0, &server.to_string(), UDP, 53, 42);
        assert!(leaves(&policy, id, &query, 42, 42));
    }
    let listen = policy.domains().unwrap().listen().to_string();
    assert!(leaves(
        &policy,
        id,
        &asks(RESOLVER, &listen, UDP, 53, 1),
        1,
        1
    ));
    // `DNSStubListenerExtra=` serves containers.
    let answer = Sent {
        from: 53,
        ..asks(RESOLVER, "198.51.100.7", UDP, 41000, 2)
    };
    assert!(leaves(&policy, id, &answer, 2, 2));
}

#[tokio::test]
async fn the_resolvers_rules_verify_and_older_journals_keep_their_guard() {
    let dns: DnsPlan = serde_json::from_value(json!({"servers": ["10.8.0.1"]})).unwrap();
    let old = policy().with_dns(dns).unwrap();
    assert!(old.clone().with_resolver_user(Some(0)).is_err());
    assert!(
        !serde_json::to_string(&old)
            .unwrap()
            .contains("resolverUser")
    );
    let policy = old.clone().with_resolver_user(Some(RESOLVER)).unwrap();
    let journal = serde_json::to_value(&policy).unwrap();
    assert_eq!(
        serde_json::from_value::<GuardPolicy>(journal).unwrap(),
        policy
    );
    let id = Uuid::new_v4();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    assert!(firewall.verify(id, &old, Some(42)).await.is_err());
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
}

/// Whether the packet leaves by `leaves`, past the chains of both hooks. The
/// output hook goes on naming `chosen`, the interface of the first routing
/// decision, after a mark set there has changed the route.
fn leaves(policy: &GuardPolicy, id: Uuid, packet: &Sent, chosen: u32, leaves: u32) -> bool {
    let index = Some(42);
    let mut packet = packet.clone();
    if verdict(policy, id, index, MARK_CHAIN, &packet, chosen).is_some() {
        packet.mark = routing::table_id(id).get();
    }
    [
        (SOURCE_CHAIN, chosen),
        (LOCAL_CHAIN, chosen),
        (CHAIN, leaves),
        (LEAVING_CHAIN, leaves),
    ]
    .into_iter()
    .all(|(chain, interface)| {
        verdict(policy, id, index, chain, &packet, interface)
            .is_none_or(|end| end.get("accept").is_some())
    })
}

/// The guard each engine really gets for `selected`, with the packets it sends
/// its server.
fn engines(id: Uuid, selected: &RoutePlan) -> Vec<(&'static str, GuardPolicy, Vec<Sent>)> {
    use crate::wireguard::remote::{TlsTransport, guard_policy};
    use mastervpn_core::{openvpn::profile::OpenVpnProfile, remote_access::RemoteProtocol};
    const UDP: u8 = 17;
    const HELPER: u32 = 990;
    let mark = routing::table_id(id).get();
    let sent = |protocol, port, mark, uid| Sent {
        source: "198.51.100.20".parse().unwrap(),
        destination: Some("192.0.2.2".parse().unwrap()),
        protocol,
        port,
        mark,
        uid,
        reqid: None,
        forwarded: false,
        published: false,
        from: SENDS_FROM,
    };
    let root = Some(0);
    let ike = [
        sent(UDP, 500, mark, root),
        sent(UDP, 4500, mark, root),
        // The encrypted packets, from the kernel.
        sent(UDP, 4500, mark, None),
    ];
    let mut engines = vec![(
        "WireGuard",
        GuardPolicy::compile(selected, &["192.0.2.2:51820".parse().unwrap()]).unwrap(),
        vec![sent(UDP, 51820, mark, None)],
    )];
    for (name, setting, protocol) in [
        ("OpenVPN over UDP", "udp", UDP),
        ("OpenVPN over TCP", "tcp-client", TCP),
    ] {
        let profile = OpenVpnProfile::parse(
            include_str!("../../../../../experiments/openvpn/fixture.ovpn")
                .replace("198.51.100.1", "192.0.2.2")
                .replace("proto udp", &format!("proto {setting}"))
                .into(),
        )
        .unwrap();
        let target = profile.remotes()[0].numeric_target().unwrap();
        let policy = GuardPolicy::openvpn(selected, &target).unwrap();
        let port = policy.endpoints[0].port();
        engines.push((name, policy, vec![sent(protocol, port, mark, root)]));
    }
    let l2tp = |uid| Sent {
        reqid: Some(mark),
        ..sent(UDP, 1701, 0, uid)
    };
    let mut l2tp_packets = ike.to_vec();
    // xl2tpd's control messages, and the data the kernel sends.
    l2tp_packets.extend([l2tp(root), l2tp(None)]);
    let tls = |user| {
        Some(TlsTransport {
            port: 443,
            dtls: user == Some(HELPER),
            user,
        })
    };
    for (name, protocol, tls, packets) in [
        ("IKEv2", RemoteProtocol::Ikev2, None, ike.to_vec()),
        ("L2TP", RemoteProtocol::L2tp, None, l2tp_packets),
        (
            "PPTP",
            RemoteProtocol::Pptp,
            None,
            vec![sent(TCP, 1723, 0, root), sent(GRE, 0, 0, root)],
        ),
        (
            "SSTP",
            RemoteProtocol::Sstp,
            tls(None),
            vec![sent(TCP, 443, mark, root)],
        ),
        (
            "AnyConnect",
            RemoteProtocol::AnyConnect,
            tls(Some(HELPER)),
            vec![
                sent(TCP, 443, 0, Some(HELPER)),
                sent(UDP, 443, 0, Some(HELPER)),
            ],
        ),
    ] {
        let server = "192.0.2.2".parse().unwrap();
        let policy = guard_policy(protocol, server, tls, selected, id, None).unwrap();
        engines.push((name, policy, packets));
    }
    engines
}

#[test]
fn every_engines_own_packets_reach_the_server_whichever_interface_was_chosen_first() {
    const UDP: u8 = 17;
    let id = Uuid::new_v4();
    let all = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    let selected = RoutePlan::from_destinations(&all).unwrap();
    for (engine, policy, packets) in engines(id, &selected) {
        let both = addressed(policy, &["10.8.0.2/32", "2001:db8:8::2/128"]);
        let mut ipv6 = both.clone();
        ipv6.uncarried = routing::uncarried_ipv4(&ipv6_only());
        for (carries, policy) in [("both", both), ("IPv6", ipv6)] {
            for packet in &packets {
                let what = format!("{engine}, tunnel for {carries}: {packet:?}");
                for chosen in [2, 42] {
                    assert!(
                        leaves(&policy, id, packet, chosen, 2),
                        "{what} via {chosen}"
                    );
                }
                // Into its own tunnel it never goes, nor out with its address.
                assert!(!leaves(&policy, id, packet, 42, 42), "{what}");
                let inside = Sent {
                    source: "10.8.0.2".parse().unwrap(),
                    ..packet.clone()
                };
                for chosen in [2, 42] {
                    assert!(!leaves(&policy, id, &inside, chosen, 2), "{what}");
                }
                // The pass is the server's, on the port and protocol used.
                let elsewhere = Sent {
                    destination: Some("192.0.2.3".parse().unwrap()),
                    ..packet.clone()
                };
                let other = Sent {
                    protocol: if packet.protocol == TCP { UDP } else { TCP },
                    port: 9,
                    ..packet.clone()
                };
                for refused in [elsewhere, other] {
                    let end = verdict(&policy, id, Some(42), SOURCE_CHAIN, &refused, 42);
                    assert!(end.unwrap().get("reject").is_some(), "{what}");
                }
            }
        }
    }
}

#[test]
fn l2tp_in_the_clear_and_other_users_pptp_get_no_further_than_before() {
    let id = Uuid::new_v4();
    let selected = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    for (engine, policy, packets) in engines(id, &selected) {
        let policy = addressed(policy, &["10.8.0.2/32"]);
        for mut packet in packets {
            match engine {
                "L2TP" if packet.port == 1701 => packet.reqid = None,
                "PPTP" | "SSTP" | "AnyConnect" => packet.uid = Some(1000),
                _ => continue,
            }
            assert!(!leaves(&policy, id, &packet, 42, 2), "{engine} {packet:?}");
            assert!(!leaves(&policy, id, &packet, 2, 2), "{engine} {packet:?}");
        }
    }
}

/// The output hook misses a packet that a mark sends into the tunnel later.
#[test]
fn the_tunnels_addresses_and_its_link_keep_to_each_other() {
    let id = Uuid::new_v4();
    let selected =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    for (engine, policy, _) in engines(id, &selected) {
        let policy = addressed(policy, &["10.8.0.2/32", "2001:db8:8::2/128"]);
        for (source, forwarded, passes, elsewhere) in [
            ("10.8.0.2", false, true, false),
            ("2001:db8:8::2", false, true, false),
            ("198.51.100.20", false, false, true),
            ("2001:db8::20", false, false, true),
            ("172.16.0.9", true, true, true),
            ("2001:db8:9::9", true, true, true),
            // Given the tunnel's address before this hook.
            ("10.8.0.2", true, true, false),
            // A published container's answer, given the uplink's again.
            ("198.51.100.20", true, false, true),
            ("2001:db8::20", true, false, true),
        ] {
            let source: IpAddr = source.parse().unwrap();
            let to = if source.is_ipv4() {
                "203.0.113.7"
            } else {
                "2001:db8::7"
            };
            let packet = Sent {
                source,
                destination: Some(to.parse().unwrap()),
                protocol: TCP,
                port: 443,
                mark: 0,
                uid: (!forwarded).then_some(1000),
                from: SENDS_FROM,
                reqid: None,
                forwarded,
                published: false,
            };
            let end = |interface| verdict(&policy, id, Some(42), LEAVING_CHAIN, &packet, interface);
            let expected = if passes { "accept" } else { "drop" };
            assert!(
                end(42).unwrap().get(expected).is_some(),
                "{engine} {source}"
            );
            // The uplink, and another VPN's link.
            for interface in [2, 7] {
                let dropped = end(interface).is_some_and(|end| end.get("drop").is_some());
                assert_eq!(dropped, !elsewhere, "{engine} {source} on {interface}");
            }
            assert!(end(1).unwrap().get("accept").is_some(), "{engine} {source}");
            assert!(leaves(&policy, id, &packet, 1, 1), "{engine} {source}");
            if !forwarded {
                assert_eq!(
                    leaves(&policy, id, &packet, 2, 42),
                    passes,
                    "{engine} {source}"
                );
            }
        }
        // What IKEv2 encrypts passes here once more, on the uplink and still
        // with the tunnel's address, before its SA takes it.
        let encrypted = Sent {
            source: "2001:db8:8::2".parse().unwrap(),
            destination: Some("2001:db8::7".parse().unwrap()),
            protocol: TCP,
            port: 443,
            mark: 0,
            uid: Some(1000),
            reqid: Some(routing::table_id(id).get()),
            forwarded: true,
            published: false,
            from: SENDS_FROM,
        };
        assert_eq!(
            leaves(&policy, id, &encrypted, 42, 2),
            engine == "IKEv2",
            "{engine}"
        );
        let objects = policy.objects(id, Some(42));
        let chain = objects
            .iter()
            .find(|object| object["chain"]["name"] == LEAVING_CHAIN)
            .unwrap();
        // After source NAT (100).
        assert_eq!(chain["chain"]["hook"], "postrouting");
        assert_eq!(chain["chain"]["prio"], 300);
    }
}

/// NAT gives a published container's answer the address it was asked at, also
/// one that this computer has lost since.
#[test]
fn a_published_containers_answer_enters_the_tunnel_only_from_its_address() {
    let id = Uuid::new_v4();
    let selected =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    for (engine, policy, _) in engines(id, &selected) {
        let policy = addressed(policy, &["10.8.0.2/32", "2001:db8:8::2/128"]);
        for (source, published, passes) in [
            // Asked through the tunnel.
            ("10.8.0.2", true, true),
            ("2001:db8:8::2", true, true),
            // At the uplink's address, and at one it had.
            ("198.51.100.20", true, false),
            ("2001:db8::20", true, false),
            ("198.51.100.99", true, false),
            ("2001:db8::99", true, false),
            // What containers and routed networks begin themselves.
            ("172.16.0.9", false, true),
            ("2001:db8:9::9", false, true),
        ] {
            let source: IpAddr = source.parse().unwrap();
            let peer = if source.is_ipv4() {
                "203.0.113.7"
            } else {
                "2001:db8:7::7"
            };
            let packet = Sent {
                source,
                destination: Some(peer.parse().unwrap()),
                protocol: TCP,
                port: 41000,
                mark: 0,
                uid: None,
                reqid: None,
                forwarded: true,
                published,
                from: 443,
            };
            let end = verdict(&policy, id, Some(42), LEAVING_CHAIN, &packet, 42).unwrap();
            let expected = if passes { "accept" } else { "drop" };
            assert!(end.get(expected).is_some(), "{engine} {source}");
            // Around the tunnel it answers as before.
            if !policy.tunnel_addresses.contains(&source) {
                assert_eq!(
                    verdict(&policy, id, Some(42), LEAVING_CHAIN, &packet, 2),
                    None,
                    "{engine} {source}"
                );
            }
        }
    }
}

#[test]
fn only_the_tunnels_addresses_send_into_the_tunnel() {
    const UDP: u8 = 17;
    const ICMPV6: u8 = 58;
    let id = Uuid::new_v4();
    let both = addressed(policy(), &["10.8.0.2/32", "2001:db8:8::2/128"]);
    for (source, protocol) in [("10.8.0.2", TCP), ("2001:db8:8::2", UDP)] {
        assert_eq!(refused(&both, id, Some(42), (source, protocol), 42), None);
    }
    for source in ["192.0.2.10", "2001:db8::10"] {
        let tried =
            |index, protocol, interface| refused(&both, id, index, (source, protocol), interface);
        // A connected TCP socket ends with a reset, any other with an error.
        assert_eq!(tried(Some(42), TCP, 42), Some(json!({"type": "tcp reset"})));
        for protocol in [UDP, ICMPV6] {
            assert_eq!(
                tried(Some(42), protocol, 42),
                Some(json!({"type": "icmpx", "expr": PORT_UNREACHABLE}))
            );
        }
        // Direct traffic and the encrypted packets keep their address.
        assert_eq!(tried(Some(42), TCP, 2), None);
        assert_eq!(tried(None, TCP, 42), None);
    }
    // A family the tunnel has no address for sends nothing into it.
    let ipv4 = addressed(policy(), &["10.8.0.2/32"]);
    assert!(refused(&ipv4, id, Some(42), ("2001:db8::10", UDP), 42).is_some());
    // Forwarded packets never pass this hook.
    let objects = both.objects(id, Some(42));
    let chain = objects
        .iter()
        .find(|object| object["chain"]["name"] == SOURCE_CHAIN)
        .unwrap();
    assert_eq!(chain["chain"]["hook"], "output");
}

/// A selection of both families whole, through a tunnel that carries only IPv6.
fn ipv6_only() -> RoutePlan {
    RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
        .unwrap()
        .carried_by(false, true)
        .unwrap()
}

/// The guards of a tunnel that carries only IPv6: WireGuard's knows that from
/// the profile, the others' learn it from the server.
fn uncarrying() -> [(&'static str, GuardPolicy); 3] {
    use mastervpn_core::openvpn::profile::OpenVpnProfile;
    let selected =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let plan = ipv6_only();
    let profile = OpenVpnProfile::parse(
        include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .to_owned()
            .into(),
    )
    .unwrap();
    let target = profile.remotes()[0].numeric_target().unwrap();
    let link = GuardRemote {
        link: "mvpi0123456789a".into(),
        reqid: Some(7),
        helpers: Vec::new(),
    };
    let server = ["192.0.2.2:500".parse().unwrap()];
    [
        (
            "WireGuard",
            GuardPolicy::compile(&plan, &["192.0.2.2:51820".parse().unwrap()]).unwrap(),
        ),
        (
            "OpenVPN",
            GuardPolicy::openvpn(&selected, &target)
                .unwrap()
                .with_uncarried(&plan)
                .unwrap(),
        ),
        (
            "IKEv2",
            GuardPolicy::remote_access(&selected, &server, link)
                .unwrap()
                .with_uncarried(&plan)
                .unwrap(),
        ),
    ]
    // With an IPv4 address of its own, which alone would let IPv4 in.
    .map(|(engine, policy)| {
        let policy = addressed(policy, &["10.8.0.2/32", "2001:db8:8::2/128"]);
        (engine, policy)
    })
}

#[test]
fn ipv4_the_tunnel_does_not_carry_is_refused_on_it_and_never_forwarded_into_it() {
    const UDP: u8 = 17;
    let id = Uuid::new_v4();
    let reset = Some(json!({"type": "tcp reset"}));
    let unreachable = Some(json!({"type": "icmpx", "expr": PORT_UNREACHABLE}));
    for (engine, policy) in uncarrying() {
        // The guard refuses exactly what routing sends to the tunnel.
        assert_eq!(policy.uncarried, routing::uncarried_ipv4(&ipv6_only()));
        for source in ["10.8.0.2", "192.0.2.10"] {
            let to = |protocol, interface, destination| {
                let packet = (source, protocol);
                refused_to(&policy, id, Some(42), packet, interface, Some(destination))
            };
            assert_eq!(to(TCP, 42, "203.0.113.7"), reset, "{engine}");
            assert_eq!(to(UDP, 42, "203.0.113.7"), unreachable, "{engine}");
            assert_eq!(to(TCP, 2, "203.0.113.7"), None, "{engine}");
        }
        let own = ("2001:db8:8::2", TCP);
        assert_eq!(refused(&policy, id, Some(42), own, 42), None, "{engine}");
        // Forwarded packets skip the output hook, and end at the last one.
        for port in [0, 53, 443] {
            for (destination, interface, leaves) in [
                ("203.0.113.7", 42, false),
                ("203.0.113.7", 2, false),
                ("2001:db8::7", 42, true),
                ("2001:db8::7", 2, false),
            ] {
                let packet = Packet {
                    destination: destination.parse().unwrap(),
                    interface,
                    mark: 0,
                    udp_port: port,
                    tcp_port: 0,
                    uid: 1000,
                    flow: 0,
                };
                let mut named = policy.clone();
                // Matched by its index alone, as the test's links have no names.
                named.transport = None;
                named.remote = None;
                assert_eq!(
                    allowed(&named, id, Some(42), packet),
                    leaves,
                    "{engine}: {destination} port {port} via {interface}"
                );
            }
        }
        // Ahead of every rule that lets packets into the tunnel.
        let objects = policy.objects(id, Some(42));
        let tags = |chain: &str| -> Vec<String> {
            objects
                .iter()
                .filter(|object| object["rule"]["chain"] == chain)
                .map(|object| {
                    let comment = object["rule"]["comment"].as_str().unwrap();
                    comment.rsplit(':').next().unwrap().to_owned()
                })
                .collect()
        };
        assert_eq!(
            tags(SOURCE_CHAIN)[..3],
            ["transport", "uncarried", "uncarried"]
        );
        let egress = tags(CHAIN);
        let at = |tag: &str| egress.iter().position(|found| found == tag).unwrap();
        assert!(at("uncarried") < at("tunnel"), "{engine}");
        // Without the tunnel the guard is the one armed before the server
        // said what it carries, so a retry finds it unchanged.
        let mut before = policy.clone();
        before.uncarried.clear();
        assert_eq!(policy.objects(id, None), before.objects(id, None));
        before.tunnel_addresses.clear();
        if engine != "WireGuard" {
            let retried = policy.clone().transport_only().unwrap();
            assert!(retried.uncarried.is_empty());
            assert_eq!(before.objects(id, None), retried.objects(id, None));
        }
    }
    // A tunnel that carries IPv4 has none of it.
    let ipv4 = policy().objects(id, Some(42));
    assert!(!json!(ipv4).to_string().contains("uncarried"));
    for invalid in ["0.0.0.0/0", "2001:db8::/32"] {
        let mut policy = policy();
        policy.uncarried = vec![invalid.parse().unwrap()];
        assert_eq!(policy.validate(), Err(EngineError::InvalidConfiguration));
    }
}

#[tokio::test]
async fn refusals_of_uncarried_ipv4_are_verified_and_older_guards_are_still_replaced() {
    let id = Uuid::new_v4();
    let [(_, policy), ..] = uncarrying();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    let clean = firewall.nft.objects.borrow().clone();
    let of_uncarried = |object: &Value| {
        let rule = object["rule"]["comment"]
            .as_str()
            .is_some_and(|comment| comment.ends_with(":uncarried"));
        rule || object["set"]["name"] == UNCARRIED_SET
            || [UNCARRIED_REFUSED, UNCARRIED_DROPPED]
                .iter()
                .any(|name| object["counter"]["name"] == *name)
    };
    let places: Vec<usize> = (0..clean.len())
        .filter(|at| of_uncarried(&clean[*at]))
        .collect();
    // A set, two counters, two refusals and a drop.
    assert_eq!(places.len(), 6);
    for at in places {
        let mut changed = clean.clone();
        changed.remove(at);
        *firewall.nft.objects.borrow_mut() = changed;
        assert_eq!(
            firewall.verify(id, &policy, Some(42)).await,
            Err(EngineError::FirewallVerification)
        );
    }
    let mut narrowed = clean.clone();
    for object in &mut narrowed {
        if let Some(set) = object
            .get_mut("set")
            .filter(|set| set["name"] == UNCARRIED_SET)
        {
            set["elem"].as_array_mut().unwrap().pop();
        }
    }
    *firewall.nft.objects.borrow_mut() = narrowed;
    assert_eq!(
        firewall.verify(id, &policy, Some(42)).await,
        Err(EngineError::FirewallVerification)
    );
    // A journal written before the field: its guard is known as it was, and
    // cleanup blocks and releases it.
    let mut older = serde_json::to_value(&policy).unwrap();
    assert!(older.as_object_mut().unwrap().remove("uncarried").is_some());
    let older: GuardPolicy = serde_json::from_value(older).unwrap();
    *firewall.nft.objects.borrow_mut() = clean
        .iter()
        .filter(|object| !of_uncarried(object))
        .cloned()
        .collect();
    firewall.verify(id, &older, Some(42)).await.unwrap();
    firewall.block(id, &older, Some(42)).await.unwrap();
    firewall.verify(id, &older, None).await.unwrap();
    firewall.release(id).await.unwrap();
}

#[tokio::test]
async fn a_link_that_goes_during_a_check_is_no_change_to_the_guard() {
    let id = Uuid::new_v4();
    let policy = policy();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.nft.link_going.set(Some(42));
    firewall.verify(id, &policy, Some(42)).await.unwrap();
    assert_eq!(firewall.nft.link_going.get(), None);

    // A rule for another interface stays a change, whatever its link does.
    for right in [json!(GONE), json!(43)] {
        let clean = firewall.nft.objects.borrow().clone();
        for object in firewall.nft.objects.borrow_mut().iter_mut() {
            if object["rule"]["chain"] == SOURCE_CHAIN {
                object["rule"]["expr"][0]["match"]["right"] = right.clone();
            }
        }
        firewall.nft.link_going.set(Some(43));
        assert_eq!(
            firewall.verify(id, &policy, Some(42)).await,
            Err(EngineError::FirewallVerification)
        );
        firewall.nft.link_going.set(None);
        *firewall.nft.objects.borrow_mut() = clean;
    }
    // Nor does a link that goes hide another change.
    let first_drop = |object: &Value| {
        object["rule"]["comment"]
            .as_str()
            .is_some_and(|comment| comment.ends_with(":protected"))
    };
    let clean = firewall.nft.objects.borrow().clone();
    let at = clean.iter().position(first_drop).unwrap();
    firewall.nft.objects.borrow_mut().remove(at);
    firewall.nft.link_going.set(Some(42));
    assert_eq!(
        firewall.verify(id, &policy, Some(42)).await,
        Err(EngineError::FirewallVerification)
    );
    *firewall.nft.objects.borrow_mut() = clean;
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
}

/// Loopback stands in for a link that took the tunnel's index: 1 resolves to
/// it in any namespace.
#[tokio::test]
async fn the_tunnels_index_on_another_link_is_a_change() {
    let id = Uuid::new_v4();
    for (link, accepted) in [("lo", true), ("mvpn0123456789a", false)] {
        let policy = policy().on_wireguard_link(link);
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.permit(id, &policy, 1).await.unwrap();
        let listed = named(firewall.nft.objects.borrow().clone(), 1, "lo");
        *firewall.nft.objects.borrow_mut() = listed;
        assert_eq!(
            firewall.verify(id, &policy, Some(1)).await.is_ok(),
            accepted
        );
        // The accept itself names the link, for the time between two checks.
        let accepts = policy.objects(id, Some(1)).into_iter().filter(|object| {
            let comment = object["rule"]["comment"].as_str().unwrap_or_default();
            object["rule"]["chain"] == CHAIN && comment.ends_with(":tunnel")
        });
        for accept in accepts {
            assert_eq!(
                accept["rule"]["expr"][1],
                equal(meta("oifname"), json!(link))
            );
        }
    }
}

#[test]
fn a_sign_in_window_protects_its_own_links_address_too() {
    let id = Uuid::new_v4();
    let window = policy().signing_in(window_resolver());
    assert!(delivered(&window, id, None, "192.0.0.8", 1));
    assert!(!delivered(&window, id, None, "192.0.0.8", 2));
    assert!(delivered(&window, id, None, "10.8.0.3", 2));
    assert!(!asked(&window, id, None, "192.0.0.8", 2));
    assert!(asked(&window, id, None, "10.8.0.3", 2));
    // Beside an address the tunnel already has.
    assert!(!delivered(&window, id, None, "10.8.0.2", 2));
}

#[test]
fn a_tunnel_without_ipv4_has_no_arp_to_drop() {
    let id = Uuid::new_v4();
    let policy = addressed(policy(), &["2001:db8:8::2/64"]);
    let objects = policy.objects(id, Some(42));
    assert!(
        objects
            .iter()
            .any(|object| object["chain"]["name"] == ADDRESS_CHAIN)
    );
    assert!(
        !objects
            .iter()
            .any(|object| object["chain"]["name"] == ARP_CHAIN)
    );
}

#[test]
fn tunnel_addresses_are_bounded_and_optional_in_the_journal() {
    let policy = policy();
    let mut value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["tunnelAddresses"], json!(["10.8.0.2"]));
    let restored: GuardPolicy = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(restored, policy);
    value.as_object_mut().unwrap().remove("tunnelAddresses");
    let older: GuardPolicy = serde_json::from_value(value).unwrap();
    older.validate().unwrap();
    assert!(older.tunnel_addresses.is_empty());

    let many = |count: usize| -> Vec<IpNet> {
        (0..count)
            .map(|n| format!("10.8.0.{n}/32").parse().unwrap())
            .collect()
    };
    assert!(
        policy
            .clone()
            .with_tunnel_addresses(&many(MAX_TUNNEL_ADDRESSES))
            .is_ok()
    );
    assert!(
        policy
            .with_tunnel_addresses(&many(MAX_TUNNEL_ADDRESSES + 1))
            .is_err()
    );
}

#[tokio::test]
async fn a_missing_or_changed_address_chain_is_found_and_stands_until_the_release() {
    let id = Uuid::new_v4();
    let policy = addressed(policy(), &["10.8.0.2/32", "2001:db8:8::2/128"]);
    for (chain, change) in [ADDRESS_CHAIN, ARP_CHAIN, SOURCE_CHAIN, LEAVING_CHAIN]
        .into_iter()
        .flat_map(|chain| (0..4).map(move |change| (chain, change)))
    {
        let owned =
            |object: &Value| object["chain"]["name"] == chain || object["rule"]["chain"] == chain;
        let firewall = Firewall {
            nft: FakeNft::default(),
            elements: None,
        };
        firewall.arm(id, &policy).await.unwrap();
        firewall.permit(id, &policy, 42).await.unwrap();
        firewall.verify(id, &policy, Some(42)).await.unwrap();
        {
            let mut objects = firewall.nft.objects.borrow_mut();
            match change {
                0 => objects.retain(|object| !owned(object)),
                1 => {
                    let last = objects.iter().rposition(owned).unwrap();
                    objects.remove(last);
                }
                2 => {
                    let last = objects.iter().rposition(owned).unwrap();
                    objects[last]["rule"]["expr"].as_array_mut().unwrap().pop();
                }
                _ => {
                    let chain = objects.iter().position(owned).unwrap();
                    objects[chain]["chain"]["prio"] = json!(-1);
                }
            }
        }
        assert!(
            firewall.verify(id, &policy, Some(42)).await.is_err(),
            "{chain} change {change}"
        );
        firewall.block(id, &policy, Some(42)).await.unwrap();
        firewall.verify(id, &policy, None).await.unwrap();
        // The link still has its addresses while it is taken down.
        for chain in [ADDRESS_CHAIN, ARP_CHAIN, LEAVING_CHAIN] {
            let objects = firewall.nft.objects.borrow();
            assert!(objects.iter().any(|o| o["chain"]["name"] == chain));
        }

        // A reconnect that is given another address guards that one first.
        let moved = addressed(policy.clone(), &["10.8.0.77/32"]);
        firewall.block(id, &moved, None).await.unwrap();
        firewall.verify(id, &moved, None).await.unwrap();
        assert!(!delivered(&moved, id, None, "10.8.0.77", 2));
        firewall.permit(id, &moved, 43).await.unwrap();
        firewall.verify(id, &moved, Some(43)).await.unwrap();
        assert!(firewall.verify(id, &policy, Some(43)).await.is_err());
        firewall.release(id).await.unwrap();
        assert!(firewall.nft.objects.borrow().is_empty());
    }
}

/// As a service of before that rule left it.
#[tokio::test]
async fn a_guard_that_lets_the_tunnels_address_out_elsewhere_is_replaced() {
    let id = Uuid::new_v4();
    let policy = policy();
    let firewall = Firewall {
        nft: FakeNft::default(),
        elements: None,
    };
    firewall.arm(id, &policy).await.unwrap();
    firewall.permit(id, &policy, 42).await.unwrap();
    firewall.nft.objects.borrow_mut().retain(|object| {
        let comment = object["rule"]["comment"].as_str().unwrap_or_default();
        let added = object["rule"]["chain"] == LEAVING_CHAIN && !comment.ends_with(":tunnel-sent");
        !added && object["counter"]["name"] != ADDRESSES_DROPPED
    });
    assert_eq!(
        firewall.verify(id, &policy, Some(42)).await,
        Err(EngineError::FirewallVerification)
    );
    firewall.block(id, &policy, Some(42)).await.unwrap();
    firewall.verify(id, &policy, None).await.unwrap();
    firewall.release(id).await.unwrap();
    assert!(firewall.nft.objects.borrow().is_empty());
}

#[tokio::test]
async fn a_guard_that_lost_one_of_its_tables_is_replaced_and_released_whole() {
    let id = Uuid::new_v4();
    let policy = policy();
    // Another program's table of the same family stays.
    let foreign = json!({"table": {"family": ARP, "name": "unrelated", "handle": 1234}});
    for lost in FAMILIES {
        for index in [None, Some(42)] {
            let firewall = Firewall {
                nft: FakeNft::default(),
                elements: None,
            };
            firewall.nft.objects.borrow_mut().push(foreign.clone());
            let lose = || {
                firewall.nft.objects.borrow_mut().retain(|object| {
                    let value = object.as_object().unwrap().values().next().unwrap();
                    object == &foreign || value["family"] != lost
                });
            };
            firewall.arm(id, &policy).await.unwrap();
            if let Some(index) = index {
                firewall.permit(id, &policy, index).await.unwrap();
            }
            lose();
            assert!(firewall.verify(id, &policy, index).await.is_err(), "{lost}");
            // What is left is still this session's: nobody else may take it.
            assert_eq!(
                firewall.available(id).await,
                Err(EngineError::FirewallConflict)
            );
            firewall.block(id, &policy, index).await.unwrap();
            firewall.verify(id, &policy, None).await.unwrap();
            lose();
            firewall.release(id).await.unwrap();
            assert_eq!(
                *firewall.nft.objects.borrow(),
                std::slice::from_ref(&foreign)
            );
        }
    }
}
