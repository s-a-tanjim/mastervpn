use super::*;

/// What the forwarder adds to the link: `names`, those of `completing` as
/// search domains where the local network has them so.
fn extra(names: &[&str], completing: &[&str]) -> LinkDomains {
    let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    LinkDomains {
        names: owned(names),
        completing: owned(completing),
    }
}

#[test]
fn hostname_answers_require_bounded_dns_results_and_well_formed_addresses() {
    let answer = (2, libc::AF_INET, vec![192, 0, 2, 42]);
    let v6: std::net::Ipv6Addr = "2001:db8::42".parse().unwrap();
    assert_eq!(
        decode_lookup(
            vec![answer.clone(), (2, libc::AF_INET6, v6.octets().to_vec())],
            "vpn.example.test",
            1 | (1 << 9)
        )
        .unwrap(),
        ["192.0.2.42".parse::<IpAddr>().unwrap(), v6.into()]
    );
    for (answers, canonical, flags) in [
        (vec![], "vpn.example.test".to_owned(), 1),
        (vec![answer.clone(); 65], "vpn.example.test".into(), 1),
        (vec![answer.clone()], "x".repeat(255), 1),
        (vec![answer.clone()], "vpn.example.test".into(), 0),
        (vec![answer.clone()], "vpn.example.test".into(), 3),
        (
            vec![(-1, libc::AF_INET, vec![192, 0, 2, 42])],
            "vpn.example.test".into(),
            1,
        ),
        (
            vec![(2, libc::AF_INET, vec![192, 0, 2])],
            "vpn.example.test".into(),
            1,
        ),
        (
            vec![(2, libc::AF_UNSPEC, vec![192, 0, 2, 42])],
            "vpn.example.test".into(),
            1,
        ),
    ] {
        assert!(decode_lookup(answers, &canonical, flags).is_err());
    }
}
use mastervpn_core::{
    config::parse_profile,
    policy::{RoutePlan, RouteSelection},
};
use std::cell::{Cell, RefCell};

#[test]
fn namespace_checks_require_a_live_visible_process() {
    same_namespace(std::process::id(), "net").unwrap();
    same_namespace(std::process::id(), "pid").unwrap();
    assert_eq!(
        same_namespace(u32::MAX, "net"),
        Err(EngineError::DnsUnavailable)
    );
    assert_ne!(
        namespace_identity(&fs::metadata("/proc/self/ns/net").unwrap()),
        namespace_identity(&fs::metadata("/proc/self/ns/pid").unwrap())
    );
}

pub(super) fn plan() -> DnsPlan {
    let profile = parse_profile(zeroize::Zeroizing::new(
        include_str!("../../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap();
    let routes = RoutePlan::compile(&profile.wireguard, RouteSelection::Full).unwrap();
    DnsPlan::compile(&profile.wireguard, &routes).unwrap()
}

pub(super) fn empty() -> LinkDns {
    LinkDns {
        servers: vec![],
        domains: vec![],
        default_route: false,
        llmnr: "yes".into(),
        mdns: "no".into(),
        tls: "no".into(),
    }
}

/// What resolved does with a link's settings.
pub(super) fn set(state: &mut LinkDns, change: Change) {
    match change {
        Change::Servers(servers) => state.servers = servers,
        // resolved lists them in an order of its own.
        Change::Domains(domains) => state.domains = domains.into_iter().rev().collect(),
        Change::DefaultRoute(on) => state.default_route = on,
        Change::Llmnr => state.llmnr = "no".into(),
        Change::Mdns => state.mdns = "no".into(),
        Change::Revert => *state = empty(),
    }
}

#[tokio::test]
async fn a_missing_bus_is_told_from_one_that_cannot_be_trusted() {
    let directory = std::env::temp_dir().join(format!("mvpn-bus-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory).unwrap();
    let socket = directory.join("bus");
    assert!(matches!(open_bus(&socket).await, Ok(None)));
    // Below a directory that others may write to.
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(
        open_bus(&socket).await.err(),
        Some(EngineError::DnsUnavailable)
    );
    drop(listener);
    fs::remove_dir_all(&directory).unwrap();
}

struct FakeResolver {
    state: RefCell<Option<LinkDns>>,
    changes: RefCell<Vec<Change>>,
    lan: RefCell<Vec<(String, bool)>>,
    fail_after: Cell<Option<usize>>,
    cancel_after: Option<watch::Sender<bool>>,
}

impl Default for FakeResolver {
    fn default() -> Self {
        Self {
            state: RefCell::new(Some(empty())),
            changes: RefCell::new(vec![]),
            lan: RefCell::default(),
            fail_after: Cell::new(None),
            cancel_after: None,
        }
    }
}

impl Resolver for FakeResolver {
    async fn context(&self, index: u32, lan: &[u32]) -> Result<Vec<(String, bool)>, EngineError> {
        assert_eq!((index, lan), (42, &[2][..]));
        Ok(self.lan.borrow().clone())
    }
    async fn read(&self, index: u32) -> Result<Option<LinkDns>, EngineError> {
        assert_eq!(index, 42);
        Ok(self.state.borrow().clone())
    }
    async fn change(&self, index: u32, change: Change) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        if self.fail_after.get() == Some(self.changes.borrow().len()) {
            return Err(EngineError::DnsConflict);
        }
        self.changes.borrow_mut().push(change.clone());
        let mut guard = self.state.borrow_mut();
        let state = guard.as_mut().ok_or(EngineError::DnsUnavailable)?;
        set(state, change);
        if let Some(cancel) = &self.cancel_after {
            let _ = cancel.send(true);
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_sign_in_link_takes_its_names_and_nothing_else() {
    let resolver = FakeResolver::default();
    let (_sender, cancellation) = watch::channel(false);
    let server: IpAddr = "127.77.1.2".parse().unwrap();
    let names = vec!["login.example.com".to_owned()];
    apply_names(&resolver, 42, server, names.clone(), &cancellation)
        .await
        .unwrap();
    let state = resolver.state.borrow().clone().unwrap();
    assert_eq!(state.servers, [server]);
    assert_eq!(state.domains, [("login.example.com".to_owned(), true)]);
    assert!(!state.default_route);
    // The server comes last: it is never asked for anything else.
    assert!(matches!(
        resolver.changes.borrow().last(),
        Some(Change::Servers(_))
    ));
    // A link someone else configured is left alone.
    assert_eq!(
        apply_names(&resolver, 42, server, names, &cancellation).await,
        Err(EngineError::DnsConflict)
    );
}

#[tokio::test]
async fn configures_verified_global_tunnel_dns_and_reverts_only_the_owned_link() {
    let resolver = FakeResolver::default();
    let (_sender, cancellation) = watch::channel(false);
    apply(
        &resolver,
        42,
        &[2],
        &plan(),
        &LinkDomains::default(),
        &cancellation,
    )
    .await
    .unwrap();
    assert_eq!(resolver.changes.borrow().len(), 5);
    verify(&resolver, 42, &[2], &plan(), &LinkDomains::default())
        .await
        .unwrap();
    clear(&resolver, 42, &plan()).await.unwrap();
    assert!(resolver.state.borrow().as_ref().unwrap().pristine());
    *resolver.state.borrow_mut() = None;
    removed(&resolver, 42).await.unwrap();
    clear(&resolver, 42, &plan()).await.unwrap();
}

#[tokio::test]
async fn partial_dns_setup_can_be_reconciled_without_silencing_failures() {
    for count in 0..5 {
        let resolver = FakeResolver::default();
        resolver.fail_after.set(Some(count));
        let (_sender, cancellation) = watch::channel(false);
        assert_eq!(
            apply(
                &resolver,
                42,
                &[2],
                &plan(),
                &LinkDomains::default(),
                &cancellation
            )
            .await,
            Err(EngineError::DnsConflict)
        );
        resolver.fail_after.set(None);
        clear(&resolver, 42, &plan()).await.unwrap();
        assert!(resolver.state.borrow().as_ref().unwrap().pristine());
    }
}

#[tokio::test]
async fn refuses_foreign_dns_and_preserves_changes_during_cleanup() {
    let resolver = FakeResolver::default();
    resolver.state.borrow_mut().as_mut().unwrap().servers = vec!["192.0.2.53".parse().unwrap()];
    let (_sender, cancellation) = watch::channel(false);
    assert_eq!(
        apply(
            &resolver,
            42,
            &[2],
            &plan(),
            &LinkDomains::default(),
            &cancellation
        )
        .await,
        Err(EngineError::DnsConflict)
    );
    assert_eq!(
        clear(&resolver, 42, &plan()).await,
        Err(EngineError::DnsConflict)
    );
    assert!(resolver.changes.borrow().is_empty());
    *resolver.state.borrow_mut() = Some(empty());
    apply(
        &resolver,
        42,
        &[2],
        &plan(),
        &LinkDomains::default(),
        &cancellation,
    )
    .await
    .unwrap();
    resolver.state.borrow_mut().as_mut().unwrap().domains = vec![("corp.example".into(), true)];
    assert_eq!(
        verify(&resolver, 42, &[2], &plan(), &LinkDomains::default()).await,
        Err(EngineError::DnsVerification)
    );
    assert_eq!(
        clear(&resolver, 42, &plan()).await,
        Err(EngineError::DnsConflict)
    );
}

#[tokio::test]
async fn cancellation_stops_between_acknowledged_mutations() {
    let (sender, cancellation) = watch::channel(false);
    let resolver = FakeResolver {
        cancel_after: Some(sender),
        ..Default::default()
    };
    assert_eq!(
        apply(
            &resolver,
            42,
            &[2],
            &plan(),
            &LinkDomains::default(),
            &cancellation
        )
        .await,
        Err(EngineError::Cancelled)
    );
    assert_eq!(resolver.changes.borrow().len(), 1);
    clear(&resolver, 42, &plan()).await.unwrap();
}

#[test]
fn rejects_malformed_dbus_dns_records_and_nonstandard_transports() {
    assert_eq!(
        decode_servers(vec![(libc::AF_INET, vec![10, 8, 0, 1], 0, String::new())]).unwrap(),
        plan().servers()
    );
    for record in [
        (libc::AF_INET, vec![10, 0, 1], 53, String::new()),
        (libc::AF_INET6, vec![0; 4], 53, String::new()),
        (libc::AF_UNSPEC, vec![0; 4], 53, String::new()),
        (libc::AF_INET, vec![10, 8, 0, 1], 853, String::new()),
        (libc::AF_INET, vec![10, 8, 0, 1], 53, "dns.example".into()),
    ] {
        assert!(decode_servers(vec![record]).is_err());
    }
    assert!(checked_index(0).is_err());
    assert!(checked_index(u32::MAX).is_err());
}

#[test]
fn rejects_resolver_bypass_modes_tls_downgrades_and_competing_catch_all_domains() {
    for mode in ["stub", "static"] {
        check_context(mode, "yes", "no", &[], 0, &[], |_| None).unwrap();
    }
    assert!(check_context("foreign", "yes", "no", &[], 0, &[], |_| None).is_err());
    assert!(check_context("uplink", "yes", "no", &[], 0, &[], |_| None).is_err());
    assert!(check_context("stub", "no", "no", &[], 0, &[], |_| None).is_err());
    assert!(check_context("stub", "yes", "yes", &[], 0, &[], |_| None).is_err());
    assert!(check_context("stub", "yes", "opportunistic", &[], 0, &[], |_| None).is_err());
    for domains in [
        vec![(7, ".".into(), true)],
        vec![(7, ".".into(), false)],
        vec![(0, ".".into(), true)],
        vec![(42, ".".into(), false)],
        vec![(-1, "corp.example".into(), false)],
    ] {
        let interface = |_| Some("wg0".to_owned());
        assert!(check_context("stub", "yes", "no", &domains, 42, &[], interface).is_err());
    }
    check_context(
        "stub",
        "yes",
        "no",
        &[(42, ".".into(), true)],
        42,
        &[],
        |_| None,
    )
    .unwrap();
    // Ordinary DHCP search and split-DNS routing domains on other links, or
    // global ones, remain: the guard blocks their off-tunnel queries.
    check_context(
        "stub",
        "yes",
        "no",
        &[
            (7, "lan".into(), false),
            (7, "corp.example".into(), true),
            (0, "home.arpa".into(), false),
            (42, ".".into(), true),
        ],
        42,
        &[],
        |_| None,
    )
    .unwrap();
}

#[test]
fn a_catch_all_of_other_software_is_named_and_its_own_domains_are_not_a_conflict() {
    let interface = |index| Some(if index == 7 { "tailscale0" } else { "wg0" }.to_owned());
    // MagicDNS alone: route-only domains, no root.
    let magic = vec![
        (7, "example-tailnet.ts.net".into(), false),
        (7, "ts.net".into(), true),
        (7, "64.100.in-addr.arpa".into(), true),
    ];
    check_context("stub", "yes", "no", &magic, 0, &[], interface).unwrap();
    // "Override local DNS" adds the root.
    let mut overriding = magic;
    overriding.push((7, ".".into(), true));
    assert_eq!(
        check_context("stub", "yes", "no", &overriding, 0, &[], interface),
        Err(EngineError::TailscaleDns)
    );
    assert_eq!(
        check_context(
            "stub",
            "yes",
            "no",
            &[(8, ".".into(), true)],
            0,
            &[],
            interface
        ),
        Err(EngineError::OtherDns)
    );
    assert_eq!(
        check_context(
            "stub",
            "yes",
            "no",
            &[(0, ".".into(), true)],
            0,
            &[],
            interface
        ),
        Err(EngineError::DnsConflict)
    );
}

#[test]
fn a_catch_all_the_local_network_advertised_is_no_conflict() {
    let interface = |index| (index != 9).then(|| "tailscale0".to_owned());
    let check = |domains: &[(i32, String, bool)]| {
        check_context("stub", "yes", "no", domains, 42, &[2], interface)
    };
    // At Connect, during a session, and whatever the link is called.
    check(&[(2, ".".into(), true)]).unwrap();
    check(&[(2, ".".into(), false), (42, ".".into(), true)]).unwrap();
    // It hides nobody else's.
    assert_eq!(
        check(&[(2, ".".into(), true), (7, ".".into(), true)]),
        Err(EngineError::TailscaleDns)
    );
    // Link 9 went away after resolved listed it.
    check(&[(9, ".".into(), true)]).unwrap();
}

#[tokio::test]
async fn the_tunnels_link_takes_the_domains_the_local_network_claims() {
    let domains = [
        (2, ".".into(), true),
        (2, "Example.COM".into(), false),
        (2, "od\\032d.test".into(), false),
        (2, "example.org".into(), true),
        (7, "corp.example".into(), true),
        (42, "example.net".into(), true),
    ];
    assert_eq!(
        lan_domains(&domains, 42, &[2, 42]),
        [("example.com".into(), false), ("example.org".into(), true)]
    );

    let resolver = FakeResolver::default();
    let (_sender, cancellation) = watch::channel(false);
    apply(
        &resolver,
        42,
        &[2],
        &plan(),
        &LinkDomains::default(),
        &cancellation,
    )
    .await
    .unwrap();
    // One that arrives during a session is added, however many there are.
    let many = (0..300).map(|n| (format!("n{n}.example"), false)).collect();
    resolver.lan.replace(many);
    let own = extra(&["corp.example"], &[]);
    verify(&resolver, 42, &[2], &plan(), &own).await.unwrap();
    let names = |resolver: &FakeResolver| -> Vec<String> {
        let state = resolver.state.borrow();
        let domains = &state.as_ref().unwrap().domains;
        domains.iter().rev().map(|(name, _)| name.clone()).collect()
    };
    assert_eq!(names(&resolver).len(), MAX_LINK_DOMAINS);
    assert_eq!(names(&resolver)[..3], [".", "corp.example", "n0.example"]);
    // The old list is gone before a new one of the same length is set.
    resolver.lan.replace(vec![
        ("Example.com".into(), true),
        ("example.COM".into(), false),
    ]);
    let before = resolver.changes.borrow().len();
    verify(&resolver, 42, &[2], &plan(), &LinkDomains::default())
        .await
        .unwrap();
    assert!(matches!(
        &resolver.changes.borrow()[before],
        Change::Domains(root) if *root == [(".".to_owned(), true)]
    ));
    assert_eq!(names(&resolver), [".", "Example.com"]);
    clear(&resolver, 42, &plan()).await.unwrap();
}

/// resolved completes a single word with search domains only.
#[test]
fn a_search_domain_stays_one_on_the_tunnels_link_only_when_its_network_answers() {
    let lan = [
        ("example.com".to_owned(), false),
        ("example.net".to_owned(), false),
        ("example.org".to_owned(), true),
        (".".to_owned(), false),
    ];
    let on_link = |extra: &LinkDomains| link_domains(extra, &lan);
    assert_eq!(
        on_link(&extra(
            &["corp.example", "example.com", "example.org"],
            &["corp.example", "example.com", "example.org"]
        )),
        [
            (".".to_owned(), true),
            // No link to a local network claims it any more.
            ("corp.example".to_owned(), true),
            ("example.com".to_owned(), false),
            // The network's own choice.
            ("example.org".to_owned(), true),
            ("example.net".to_owned(), true),
        ]
    );
    // Without split DNS none is one.
    assert!(
        on_link(&LinkDomains::default())
            .iter()
            .all(|(_, route_only)| *route_only)
    );
}

#[tokio::test]
async fn a_search_domain_that_became_route_only_is_set_again() {
    let resolver = FakeResolver::default();
    resolver.lan.replace(vec![("example.com".into(), false)]);
    let (_sender, cancellation) = watch::channel(false);
    let home = extra(&["example.com"], &["example.com"]);
    apply(&resolver, 42, &[2], &plan(), &home, &cancellation)
        .await
        .unwrap();
    let domains =
        |resolver: &FakeResolver| resolver.state.borrow().as_ref().unwrap().domains.clone();
    assert!(domains(&resolver).contains(&("example.com".into(), false)));
    // A rule or a VPN took a name in it, for one.
    let taken = extra(&["example.com"], &[]);
    verify(&resolver, 42, &[2], &plan(), &taken).await.unwrap();
    assert!(domains(&resolver).contains(&("example.com".into(), true)));
    // The root as a search domain is nothing this link was given.
    resolver.state.borrow_mut().as_mut().unwrap().domains = vec![(".".into(), false)];
    assert_eq!(
        clear(&resolver, 42, &plan()).await,
        Err(EngineError::DnsConflict)
    );
}

#[test]
fn another_vpns_servers_are_its_own_and_never_this_computers() {
    let servers = vec![
        (2, libc::AF_INET, vec![192, 0, 2, 53], 53, String::new()),
        (7, libc::AF_INET, vec![198, 51, 100, 53], 53, String::new()),
    ];
    let domains = vec![
        (2, "lan".into(), false),
        (7, "corp.example.com".into(), true),
        (7, ".".into(), true),
    ];
    let links = links_from(servers.clone(), domains.clone());
    assert_eq!(links[1].index, 7);
    assert_eq!(
        links[1].servers,
        ["198.51.100.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(links[1].domains, ["corp.example.com"]);
    let by_index = ordinary_from(servers.clone(), domains.clone(), &[9, 7], |_| {
        Some("eth0".into())
    });
    // Or by its name, when it was not there at Connect.
    let by_name = ordinary_from(servers, domains, &[9], |link| {
        Some(if link == 7 { "tailscale0" } else { "eth0" }.into())
    });
    for (servers, names) in [by_index, by_name] {
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].index, 2);
        assert_eq!(names, ["lan"]);
    }
}

#[test]
fn broker_errors_cannot_be_mistaken_for_a_rejected_mutation() {
    for name in [
        "org.freedesktop.DBus.Error.NoReply",
        "org.freedesktop.DBus.Error.Timeout",
        "org.freedesktop.DBus.Error.Disconnected",
        "org.freedesktop.DBus.Error.Failed",
        "org.freedesktop.DBus.Error.NoMemory",
    ] {
        assert_eq!(mutation_error(name), EngineError::DnsUncertain);
    }
    for name in [
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.InvalidArgs",
        "org.freedesktop.resolve1.LinkBusy",
    ] {
        assert_eq!(mutation_error(name), EngineError::DnsConflict);
    }
}

/// zbus sorts error replies into two kinds by who defined the name.
#[test]
fn every_error_reply_is_known_by_its_name() {
    use zbus::message::Message;
    let call = Message::method_call(PATH, "GetLink").build(&()).unwrap();
    for name in [
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.UnknownObject",
        "org.freedesktop.DBus.Error.NoReply",
        "org.freedesktop.resolve1.NoSuchLink",
        "org.freedesktop.NetworkManager.Device.VersionIdMismatch",
    ] {
        let reply = Message::error(&call.header(), name)
            .build(&("synthetic",))
            .unwrap();
        assert_eq!(error_reply(&reply.into()).unwrap(), name);
    }
    // No answer, so nothing is known of what the service did.
    assert!(error_reply(&zbus::Error::InvalidReply).is_none());
    assert!(error_reply(&std::io::Error::from(ErrorKind::BrokenPipe).into()).is_none());
}

#[test]
fn one_get_all_reply_decodes_every_property_a_check_needs() {
    use std::collections::HashMap;
    use zbus::{
        Variant,
        wire::{LE, serialized::Context, to_bytes},
    };
    let context = Context::new(LE, 0);
    let mut link: HashMap<&str, Variant> = HashMap::new();
    link.insert(
        "DNSEx",
        Variant::from(vec![(
            libc::AF_INET,
            vec![10u8, 8, 0, 1],
            0u16,
            String::new(),
        )]),
    );
    link.insert("Domains", Variant::from(vec![(".".to_owned(), true)]));
    link.insert("DefaultRoute", Variant::from(true));
    link.insert("LLMNR", Variant::from("no"));
    link.insert("MulticastDNS", Variant::from("no"));
    link.insert("DNSOverTLS", Variant::from("no"));
    link.insert("ScopesMask", Variant::from(1u64));
    let (decoded, _): (LinkProperties, _) =
        to_bytes(context, &link).unwrap().deserialize().unwrap();
    assert_eq!(
        decode_servers(decoded.servers).unwrap(),
        ["10.8.0.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(decoded.domains, [(".".to_owned(), true)]);
    assert!(decoded.default_route);
    assert_eq!(
        (
            decoded.llmnr.as_str(),
            decoded.mdns.as_str(),
            decoded.tls.as_str()
        ),
        ("no", "no", "no")
    );
    let mut manager: HashMap<&str, Variant> = HashMap::new();
    manager.insert("ResolvConfMode", Variant::from("stub"));
    manager.insert("DNSStubListener", Variant::from("yes"));
    manager.insert("DNSOverTLS", Variant::from("no"));
    manager.insert("Domains", Variant::from(Vec::<(i32, String, bool)>::new()));
    let (decoded, _): (ManagerProperties, _) =
        to_bytes(context, &manager).unwrap().deserialize().unwrap();
    assert_eq!(decoded.mode, "stub");
    // A resolver missing a property fails the check rather than passing it.
    link.remove("DNSEx");
    assert!(
        to_bytes(context, &link)
            .unwrap()
            .deserialize::<LinkProperties>()
            .is_err()
    );
}

#[test]
fn ordinary_servers_come_from_every_link_but_the_tunnel() {
    let v4 = |text: &str| {
        text.parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets()
            .to_vec()
    };
    let v6 = |text: &str| {
        text.parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec()
    };
    let (servers, domains) = ordinary_from(
        vec![
            (2, libc::AF_INET, v4("10.0.2.3"), 53, String::new()),
            (2, libc::AF_INET6, v6("fe80::1"), 0, String::new()),
            // The tunnel's own link, a global server and resolved's stub are left out.
            (9, libc::AF_INET, v4("10.8.0.1"), 53, String::new()),
            (0, libc::AF_INET, v4("1.1.1.1"), 53, String::new()),
            (3, libc::AF_INET, v4("127.0.0.53"), 53, String::new()),
            // DNS over TLS names and other ports cannot be relayed as plain DNS.
            (3, libc::AF_INET, v4("9.9.9.9"), 853, String::new()),
            (3, libc::AF_INET, v4("9.9.9.9"), 53, "dns.quad9.net".into()),
            // A link that vanished has no name to bind to.
            (7, libc::AF_INET, v4("192.168.1.1"), 53, String::new()),
            (2, libc::AF_INET, v4("10.0.2.3"), 53, String::new()),
        ],
        vec![
            (2, "lan".into(), false),
            (2, "corp.example".into(), true),
            (9, "vpn.example".into(), false),
            (0, "global.example".into(), false),
            (2, ".".into(), true),
        ],
        &[9],
        |index| (index != 7).then(|| format!("eth{index}")),
    );
    assert_eq!(
        servers
            .iter()
            .map(|server| (
                server.address.to_string(),
                server.index,
                server.interface.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            ("10.0.2.3".to_string(), 2, "eth2"),
            ("fe80::1".to_string(), 2, "eth2"),
        ]
    );
    assert_eq!(domains, ["corp.example", "lan"]);
}

#[tokio::test]
async fn this_computers_search_domains_follow_the_link_without_reapplying() {
    let resolver = FakeResolver::default();
    let (_sender, cancellation) = watch::channel(false);
    let lan = extra(&["lan", "corp.example"], &[]);
    apply(&resolver, 42, &[2], &plan(), &lan, &cancellation)
        .await
        .unwrap();
    verify(&resolver, 42, &[2], &plan(), &lan).await.unwrap();
    assert_eq!(resolver.changes.borrow().len(), 5);
    // The network's names changed: only the domains are set again.
    let moved = extra(&["home.arpa"], &[]);
    verify(&resolver, 42, &[2], &plan(), &moved).await.unwrap();
    assert!(matches!(
        resolver.changes.borrow().last(),
        Some(Change::Domains(domains)) if *domains == link_domains(&moved, &[])
    ));
    verify(&resolver, 42, &[2], &plan(), &LinkDomains::default())
        .await
        .unwrap();
    assert_eq!(resolver.changes.borrow().len(), 9);
    // Any other difference is not repaired.
    resolver.state.borrow_mut().as_mut().unwrap().servers = vec!["192.0.2.53".parse().unwrap()];
    assert_eq!(
        verify(&resolver, 42, &[2], &plan(), &LinkDomains::default()).await,
        Err(EngineError::DnsVerification)
    );
    resolver.state.borrow_mut().as_mut().unwrap().servers = plan().servers().to_vec();
    resolver.state.borrow_mut().as_mut().unwrap().domains =
        vec![("lan".into(), false), (".".into(), false)];
    assert_eq!(
        verify(&resolver, 42, &[2], &plan(), &LinkDomains::default()).await,
        Err(EngineError::DnsVerification)
    );
    assert_eq!(resolver.changes.borrow().len(), 9);
    // Domains beside the route-only root are still this session's to revert.
    resolver.state.borrow_mut().as_mut().unwrap().domains =
        vec![("lan".into(), true), (".".into(), true)];
    clear(&resolver, 42, &plan()).await.unwrap();
}
