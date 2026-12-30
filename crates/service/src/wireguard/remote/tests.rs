use super::*;
use crate::wireguard::{journal::tests::Directory, tests::FakeBackend};
use std::{cell::Cell, collections::VecDeque, fs, os::unix::fs::MetadataExt, rc::Rc};

const SERVER: &str = "203.0.113.10";

/// Replays scripted polls; the last one repeats.
struct FakeEngine {
    polls: VecDeque<Result<Option<Report>, EngineError>>,
    stopped: Rc<Cell<bool>>,
    moves_packets: bool,
}

impl Engine for FakeEngine {
    async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        assert!(session.dir.is_dir());
        // Only an engine that moves the packets itself is given a device.
        assert_eq!(session.device.is_some(), self.moves_packets);
        // A PID that no process has: recovery must leave it alone.
        Ok(vec![ChildRecord {
            pid: 4_194_301,
            start_time: 1,
            program_device: 1,
            program_inode: 1,
        }])
    }
    async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        if self.polls.len() > 1 {
            self.polls.pop_front().unwrap()
        } else {
            self.polls.front().cloned().unwrap_or(Ok(None))
        }
    }
    async fn stop(&mut self) {
        self.stopped.set(true);
    }
}

fn report(link: Option<&str>, addresses: &[&str], dns: &[&str]) -> Report {
    Report {
        link: link.map(str::to_owned),
        addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        dns: dns.iter().map(|a| a.parse().unwrap()).collect(),
        mtu: None,
        domains: Vec::new(),
    }
}

/// The user openconnect has in these tests.
const USER: u32 = 990;

fn tls(port: u16) -> TlsTransport {
    TlsTransport {
        port,
        dtls: true,
        user: Some(USER),
    }
}

fn host(protocol: RemoteProtocol, directory: &Directory) -> Host<FakeEngine, FakeBackend> {
    let id = Uuid::new_v4();
    let routes =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let server: IpAddr = SERVER.parse().unwrap();
    let (_cancel, cancellation) = watch::channel(false);
    Host {
        engine: None,
        backend: FakeBackend::default(),
        journal: Journal::open_remote(&directory.path).unwrap(),
        root: directory.path.clone(),
        id,
        protocol,
        server,
        policy: guard_policy(protocol, server, Some(tls(443)), &routes, id, None).unwrap(),
        routes,
        dns_servers: Vec::new(),
        cancellation,
        link: None,
        retry_ready: false,
        dns_uncertain: false,
        guard_armed: false,
        sign_in: None,
        signing_in: false,
        routes_checked: None,
    }
}

fn profile() -> ProfileRef {
    ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap()
}

fn engine(polls: Vec<Result<Option<Report>, EngineError>>) -> (FakeEngine, Rc<Cell<bool>>) {
    let stopped = Rc::new(Cell::new(false));
    (
        FakeEngine {
            polls: polls.into(),
            stopped: stopped.clone(),
            moves_packets: false,
        },
        stopped,
    )
}

#[tokio::test]
async fn l2tp_permits_the_ppp_link_only_after_its_dns_and_routes_and_removes_all_of_it() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::L2tp, &directory);
    let link = host.link_name();
    assert!(link.starts_with("mvpp"));
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let up = report(Some(&link), &["10.77.0.2"], &["198.51.100.53"]);
    let (engine, stopped) = engine(vec![Ok(None), Ok(Some(up))]);
    host.start(engine).await.unwrap();
    // PPP links are pppd's: none is created for it.
    assert!(!host.backend.has_link());
    let record = host.journal.record().unwrap();
    assert_eq!(record.remote.as_ref().unwrap().children.len(), 1);
    assert!(!host.negotiate().await.unwrap());
    host.backend.add_link(&link);
    assert!(host.negotiate().await.unwrap());
    assert_eq!(host.backend.guard_state, Some(Some(42)));
    assert_eq!(
        host.backend.dns(),
        Some(&DnsPlan::assigned(&["198.51.100.53".parse().unwrap()]).unwrap())
    );
    // An IPv4-only link blocks the IPv6 selection instead of leaking it.
    let (_, blocked) = host.backend.applied_routes.clone().unwrap();
    assert!(blocked.iter().any(|prefix| prefix.addr().is_ipv6()));
    let order: Vec<_> = host
        .backend
        .history
        .iter()
        .copied()
        .filter(|step| ["block_guard", "apply_dns", "apply_routes", "permit_guard"].contains(step))
        .collect();
    assert_eq!(
        order,
        ["block_guard", "apply_dns", "apply_routes", "permit_guard"]
    );
    assert_eq!(host.journal.record().unwrap().routing, Some(true));
    assert!(host.sample().await.unwrap().received_bytes == 7);
    host.reconcile(true).await.unwrap();
    assert!(stopped.get());
    assert!(!host.backend.has_link());
    assert_eq!(host.backend.flushed, Some(host.mark()));
    assert_eq!(host.backend.guard_state, None);
    assert!(host.journal.record().is_none());
    assert!(!host.dir().exists());
}

#[tokio::test]
async fn a_disconnect_does_not_wait_for_room_to_write_its_journal() {
    let directory = Directory::new();
    let mut host = with_link(&directory).await;
    assert!(host.negotiate().await.unwrap());
    assert_eq!(host.backend.guard_state, Some(Some(42)));
    // As a full /run refuses it: no new record can be written.
    let pending = directory.path.join("device.pending");
    fs::create_dir(&pending).unwrap();
    assert_eq!(host.journal.record_index(42), Err(EngineError::JournalIo));
    // Only the removal of the record itself trips over the directory, which a
    // full disk does not have.
    assert!(host.reconcile(true).await.is_err());
    assert!(!host.backend.has_link());
    assert_eq!(host.backend.guard_state, None);
    fs::remove_dir(&pending).unwrap();
    host.reconcile(true).await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn ikev2_creates_its_xfrm_link_first_and_assigns_the_virtual_addresses() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::Ikev2, &directory);
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let up = report(None, &["10.77.0.2", "fd77::2"], &["198.51.100.53"]);
    let (engine, _) = engine(vec![Ok(Some(up))]);
    host.start(engine).await.unwrap();
    assert!(host.backend.has_link());
    assert_eq!(
        host.journal
            .record()
            .unwrap()
            .remote
            .as_ref()
            .unwrap()
            .if_id,
        Some(host.mark())
    );
    assert!(host.negotiate().await.unwrap());
    let steps = &host.backend.history;
    let created = steps.iter().position(|s| *s == "create_xfrm").unwrap();
    let addressed: Vec<_> = steps.iter().filter(|s| **s == "address").collect();
    assert_eq!(addressed.len(), 2);
    assert!(created < steps.iter().position(|s| *s == "activate").unwrap());
    // Both families are carried: nothing is blocked.
    let (_, blocked) = host.backend.applied_routes.clone().unwrap();
    assert!(blocked.is_empty());
    host.reconcile(true).await.unwrap();
    assert_eq!(host.backend.flushed, Some(host.mark()));
}

#[tokio::test]
async fn an_ipv6_only_link_has_the_selected_ipv4_refused_on_it_until_a_retry() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::Ikev2, &directory);
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let up = report(None, &["fd77::2"], &["2001:db8::53"]);
    let (engine, _) = engine(vec![Ok(Some(up))]);
    host.start(engine).await.unwrap();
    assert!(host.negotiate().await.unwrap());
    let (_, blocked) = host.backend.applied_routes.clone().unwrap();
    assert!(!blocked.is_empty() && blocked.iter().all(|route| route.addr().is_ipv4()));
    let recorded = host.journal.record().unwrap().guard.clone();
    let guard = serde_json::to_value(&recorded).unwrap();
    assert_eq!(guard["resolverUser"], 989);
    let recorded = serde_json::to_value(recorded).unwrap();
    assert_eq!(recorded["uncarried"], serde_json::json!(blocked));
    // The next server may carry IPv4.
    host.reconcile(false).await.unwrap();
    let kept = host.journal.prepare_remote_retry().unwrap();
    let kept = serde_json::to_value(kept).unwrap();
    assert!(kept.get("uncarried").is_none());
    host.reconcile(true).await.unwrap();
}

#[tokio::test]
async fn sstp_moves_packets_on_its_own_tun_which_gets_the_agreed_address_and_mtu() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::Sstp, &directory);
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let up = Report {
        mtu: Some(1300),
        ..report(None, &["10.77.0.2"], &["198.51.100.53"])
    };
    let (mut engine, stopped) = engine(vec![Ok(Some(up))]);
    engine.moves_packets = true;
    host.start(engine).await.unwrap();
    assert!(host.negotiate().await.unwrap());
    assert_eq!(host.backend.mtu, Some(1300));
    let steps: Vec<_> = host
        .backend
        .history
        .iter()
        .copied()
        .filter(|step| {
            [
                "arm_guard",
                "create_device",
                "block_guard",
                "limit_mtu",
                "address",
                "activate",
                "permit_guard",
            ]
            .contains(step)
        })
        .collect();
    assert_eq!(
        steps[steps
            .iter()
            .position(|step| *step == "create_device")
            .unwrap()..],
        [
            "create_device",
            "block_guard",
            "limit_mtu",
            "address",
            "activate",
            "permit_guard"
        ]
    );
    host.reconcile(true).await.unwrap();
    assert!(stopped.get());
    assert!(!host.backend.has_link());
    assert_eq!(host.backend.flushed, None);
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_link_without_reachable_dns_fails_blocked_and_keeps_the_guard_for_a_retry() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::Pptp, &directory);
    let link = host.link_name();
    // Retries keep the connection's session and profile.
    let (session, profile) = (Uuid::new_v4(), profile());
    host.prepare(1000, session, &profile).await.unwrap();
    host.arm().await.unwrap();
    // An IPv6 resolver on an IPv4-only link cannot be reached.
    let up = report(Some(&link), &["10.77.0.2"], &["2001:db8::53"]);
    let (engine, stopped) = engine(vec![Ok(Some(up))]);
    host.start(engine).await.unwrap();
    host.backend.add_link(&link);
    assert_eq!(
        host.negotiate().await,
        Err(EngineError::RemoteFailure(FailureCode::DnsMissing))
    );
    assert!(stopped.get());
    assert_eq!(host.backend.guard_state, Some(None));
    assert!(!host.backend.history.contains(&"permit_guard"));
    // PPTP has no IPsec state to flush.
    host.reconcile(false).await.unwrap();
    assert_eq!(host.backend.flushed, None);
    assert!(host.retry_ready);
    assert_eq!(host.backend.guard_state, Some(None));
    host.prepare(1000, session, &profile).await.unwrap();
    assert_eq!(host.journal.record().unwrap().routing, Some(false));
    host.reconcile(true).await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_report_for_another_link_or_a_helper_failure_never_permits_anything() {
    for polls in [
        vec![Ok(Some(report(
            Some("mvpp00000000000"),
            &["10.77.0.2"],
            &["198.51.100.53"],
        )))],
        vec![Err(EngineError::RemoteFailure(
            FailureCode::AuthenticationRejected,
        ))],
    ] {
        let directory = Directory::new();
        let mut host = host(RemoteProtocol::L2tp, &directory);
        host.prepare(1000, Uuid::new_v4(), &profile())
            .await
            .unwrap();
        host.arm().await.unwrap();
        let (engine, _) = engine(polls);
        host.start(engine).await.unwrap();
        let error = host.negotiate().await.unwrap_err();
        assert!(matches!(
            error,
            EngineError::OwnershipChanged
                | EngineError::RemoteFailure(FailureCode::AuthenticationRejected)
        ));
        assert!(!host.backend.history.contains(&"permit_guard"));
        assert_eq!(host.backend.guard_state, Some(None));
        host.reconcile(true).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_check_waits_for_the_helpers_own_failure_but_never_for_a_failed_guard() {
    let transport = || EngineError::RemoteFailure(FailureCode::Transport);
    // The helper reports its exit after the link is up, or stays quiet.
    for helper_exits in [true, false] {
        let directory = Directory::new();
        let mut host = host(RemoteProtocol::L2tp, &directory);
        let link = host.link_name();
        host.prepare(1000, Uuid::new_v4(), &profile())
            .await
            .unwrap();
        host.arm().await.unwrap();
        let up = report(Some(&link), &["10.77.0.2"], &["198.51.100.53"]);
        let mut polls = vec![Ok(Some(up.clone())), Ok(Some(up))];
        if helper_exits {
            polls[1] = Err(transport());
        }
        let (engine, _) = engine(polls);
        host.start(engine).await.unwrap();
        host.backend.add_link(&link);
        assert!(host.negotiate().await.unwrap());

        // A guard that fails its check is reported at once, whatever the helper says.
        let permitted = host.backend.guard_state;
        host.backend.guard_state = Some(None);
        let started = tokio::time::Instant::now();
        let error = host.verify().await.unwrap_err();
        assert!(matches!(error, EngineError::FirewallVerification));
        let error = host.cause(error).await;
        assert!(matches!(error, EngineError::FirewallVerification));
        assert_eq!(tokio::time::Instant::now(), started);
        host.backend.guard_state = permitted;

        // A link check that fails as the helper takes the link down ends as
        // the helper's own failure; with a quiet helper the check's error stands.
        host.backend.fail_at = Some("verify_routes");
        let error = host.verify().await.unwrap_err();
        assert!(matches!(error, EngineError::Netlink));
        let error = host.cause(error).await;
        if helper_exits {
            assert!(matches!(
                error,
                EngineError::RemoteFailure(FailureCode::Transport)
            ));
        } else {
            assert!(matches!(error, EngineError::Netlink));
            assert!(started.elapsed() >= Duration::from_secs(6));
        }
        host.backend.fail_at = None;

        // So does a link that goes while the guard is checked and found intact.
        host.backend.link_going = true;
        let error = host.verify().await.unwrap_err();
        assert!(matches!(error, EngineError::NotRunning));
        assert!(matches!(failure(error), FailureCode::Transport));
        // Gone or not, a changed guard is a failed guard.
        host.backend.add_link(&link);
        host.backend.link_going = true;
        host.backend.guard_state = Some(None);
        let error = host.verify().await.unwrap_err();
        assert!(matches!(failure(error), FailureCode::ProtectionLost));
        host.backend.add_link(&link);
        host.reconcile(true).await.unwrap();
    }
}

/// A PPTP session with its link up and a helper that stays quiet.
async fn with_link(directory: &Directory) -> Host<FakeEngine, FakeBackend> {
    let mut host = host(RemoteProtocol::Pptp, directory);
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let link = host.link_name();
    let up = report(Some(&link), &["10.77.0.2"], &["198.51.100.53"]);
    let (engine, _) = engine(vec![Ok(Some(up))]);
    host.start(engine).await.unwrap();
    host.backend.add_link(&link);
    host
}

#[tokio::test(start_paused = true)]
async fn a_link_that_goes_at_any_step_is_a_lost_connection_and_is_retried() {
    let steps = [
        "verify_addresses",
        "apply_dns",
        "apply_routes",
        "verify_routes",
        "verify_dns",
    ];
    for step in steps {
        // While it negotiates.
        let directory = Directory::new();
        let mut host = with_link(&directory).await;
        host.backend.lose_link_at = Some(step);
        let error = host.negotiate().await.unwrap_err();
        assert_eq!(failure(error), FailureCode::Transport, "{step}");
        assert_eq!(host.backend.guard_state, Some(None), "{step}");
        host.reconcile(false).await.unwrap();
        assert!(host.retry_ready, "{step}");
        host.reconcile(true).await.unwrap();
        // And in a check of the session.
        if step.starts_with("verify") {
            let directory = Directory::new();
            let mut host = with_link(&directory).await;
            assert!(host.negotiate().await.unwrap());
            host.backend.lose_link_at = Some(step);
            let error = host.verify().await.unwrap_err();
            let error = host.cause(error).await;
            assert_eq!(failure(error), FailureCode::Transport, "{step}");
            host.failed().await.unwrap();
            host.reconcile(true).await.unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_is_no_lost_link_while_the_link_stays_or_something_else_changed_too() {
    type Change = fn(&mut FakeBackend);
    let link_goes: Change = |backend| backend.lose_link_at = Some("verify_dns");
    let rules_change: Change = |backend| backend.owned_rules = false;
    let dns_changes: Change = |backend| backend.dns = None;
    let guard_changes: Change = |backend| backend.guard_state = Some(None);
    for (changes, expected) in [
        (vec![link_goes], FailureCode::Transport),
        (vec![dns_changes], FailureCode::PolicyVerificationFailed),
        (vec![rules_change], FailureCode::PolicyVerificationFailed),
        (vec![link_goes, guard_changes], FailureCode::ProtectionLost),
        // Whichever check fails first, the guard's failure is reported.
        (
            vec![rules_change, guard_changes],
            FailureCode::ProtectionLost,
        ),
    ] {
        let directory = Directory::new();
        let mut host = with_link(&directory).await;
        assert!(host.negotiate().await.unwrap());
        for change in changes {
            change(&mut host.backend);
        }
        let error = host.negotiate().await.unwrap_err();
        assert_eq!(failure(error), expected);
        host.reconcile(true).await.unwrap();
    }
    // The link goes, and the policy rules are not as they were set.
    let directory = Directory::new();
    let mut host = with_link(&directory).await;
    assert!(host.negotiate().await.unwrap());
    host.backend.lose_link_at = Some("verify_addresses");
    host.backend.owned_rules = false;
    let error = host.negotiate().await.unwrap_err();
    assert_eq!(failure(error), FailureCode::PolicyVerificationFailed);
    host.reconcile(true).await.unwrap();
}

#[tokio::test]
async fn a_saved_session_is_recovered_by_a_new_service_run() {
    let directory = Directory::new();
    let mut first = host(RemoteProtocol::Ikev2, &directory);
    first
        .prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    first.arm().await.unwrap();
    let (engine, _) = engine(vec![Ok(None)]);
    first.start(engine).await.unwrap();
    let Host {
        backend, journal, ..
    } = first;
    // The service restarts: only the journal and the kernel's objects remain.
    drop(journal);
    let mut journal = Journal::open_remote(&directory.path).unwrap();
    let mut backend = backend;
    cleanup(&mut backend, &mut journal, &directory.path, true)
        .await
        .unwrap();
    assert!(!backend.has_link());
    assert!(backend.flushed.is_some());
    assert_eq!(backend.guard_state, None);
    assert!(journal.record().is_none());
}

#[test]
fn guards_name_each_protocols_transports() {
    let routes = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    let id = Uuid::new_v4();
    let v6: IpAddr = "2001:db8::10".parse().unwrap();
    assert!(guard_policy(RemoteProtocol::Ikev2, v6, None, &routes, id, None).is_ok());
    // L2TP and PPTP run over IPv4 only.
    assert!(guard_policy(RemoteProtocol::L2tp, v6, None, &routes, id, None).is_err());
    assert!(guard_policy(RemoteProtocol::Pptp, v6, None, &routes, id, None).is_err());
    let pptp = guard_policy(
        RemoteProtocol::Pptp,
        SERVER.parse().unwrap(),
        None,
        &routes,
        id,
        None,
    )
    .unwrap();
    let remote = pptp.remote().unwrap();
    assert_eq!(remote.reqid, None);
    assert_eq!(remote.helpers.len(), 2);
    // SSTP too, on the profile's port only.
    let sstp = |server, port| guard_policy(RemoteProtocol::Sstp, server, port, &routes, id, None);
    assert!(sstp(v6, Some(tls(443))).is_err());
    assert!(sstp(SERVER.parse().unwrap(), None).is_err());
    let sstp = sstp(SERVER.parse().unwrap(), Some(tls(8443))).unwrap();
    assert_eq!(
        sstp.remote().unwrap().helpers,
        [HelperTransport::Sstp(
            format!("{SERVER}:8443").parse().unwrap()
        )]
    );
    assert_eq!(link_name(RemoteProtocol::Ikev2, id).len(), 15);
}

#[test]
fn reports_are_strict() {
    let up = helpers::Report::parse(
        "verb=up\nlink=mvpp0123456789a\naddress=10.77.0.2\ndns=198.51.100.53\ndns=\n",
        "up",
    )
    .unwrap();
    assert_eq!(up.link.as_deref(), Some("mvpp0123456789a"));
    assert_eq!(
        up.addresses().unwrap(),
        vec!["10.77.0.2/32".parse().unwrap()]
    );
    for text in [
        "verb=down\naddress=10.77.0.2\n",
        "verb=up\nroute=0.0.0.0/0\n",
        "verb=up\naddress=127.0.0.1\n",
        "verb=up\nverb=up\n",
        "address=10.77.0.2\n",
    ] {
        assert!(helpers::Report::parse(text, "up").is_err(), "{text}");
    }
    let empty = helpers::Report::parse("verb=up\n", "up").unwrap();
    assert!(empty.addresses().is_err());
}

#[test]
fn start_times_are_read_after_the_command_name() {
    let own = std::process::id();
    assert!(helpers::start_time(own).is_some_and(|ticks| ticks > 0));
    assert_eq!(helpers::start_time(4_194_301), None);
}

#[test]
fn charon_gets_a_private_socket_marked_sockets_and_no_resolver_plugin() {
    let dir = Path::new("/run/mastervpn/remote-access/s1");
    let conf = strongswan::configuration(dir, 0x1234);
    assert!(conf.contains("socket = unix:///run/mastervpn/remote-access/s1/charon.vici"));
    assert!(conf.contains("fwmark = 4660\n"));
    // Its own reaction to network events would pick the tunnel's address as
    // the source of its packets to the server.
    assert!(conf.contains("kernel-netlink {\n      roam_events = no\n    }"));
    // The hook reads the server's DNS attributes from PLUTO_DNS4_n, which the
    // updown plugin exports only with its DNS handler (there is no resolve plugin).
    assert!(conf.contains("updown {\n      dns_handler = yes\n    }"));
    assert!(conf.contains("install_virtual_ip = no"));
    // charon's messages quote the server: none goes to the system journal.
    assert!(conf.contains("journal {\n    default = -1\n  }"));
    assert!(conf.contains("port = 0"));
    assert!(!conf.contains("resolve"));
}

fn request(document: serde_json::Value) -> Configuration {
    Configuration::parse(
        mastervpn_ipc::RemoteAccessInput {
            source: zeroize::Zeroizing::new(document.to_string()),
            allow_bootstrap_dns: true,
            allow_legacy_crypto: false,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: vec!["0.0.0.0/0".into()],
            domains: None,
            dns: None,
            username: zeroize::Zeroizing::new("alice".into()),
            password: zeroize::Zeroizing::new("secret".into()),
            code: Default::default(),
        },
        &[],
        mastervpn_core::remote_access::Platform::Linux,
    )
    .unwrap()
}

#[tokio::test]
async fn an_exit_node_refuses_before_the_servers_name_is_looked_up() {
    struct Never;
    impl Factory for Never {
        type Engine = FakeEngine;
        fn create(&mut self, _: &Configuration) -> Result<FakeEngine, EngineError> {
            panic!("a refused connection starts nothing")
        }
    }
    let directory = Directory::new();
    let mut backend = FakeBackend::default();
    backend.fail_at = Some("pin_other_vpns");
    let journal = Journal::open_remote(&directory.path).unwrap();
    use mastervpn_core::connection::model::ProtectionMode;
    let (mut platform, mut manager) =
        RemotePlatform::new(1000, backend, journal, directory.path.clone(), Never)
            .await
            .unwrap();
    // A lookup would fail with another code.
    platform.resolve = false;
    let config = request(serde_json::json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
        "server": "vpn.example.com",
        "ikev2": {"auth": "eapMschapv2"},
    }));
    let effect = manager
        .connect(1000, profile(), ProtectionMode::WhileActive)
        .unwrap()
        .unwrap();
    let (_cancel, cancelled) = watch::channel(false);
    assert!(matches!(
        platform.execute(&effect, Some(&config), cancelled).await,
        Event::Failed(FailureCode::TailscaleExitNode)
    ));
}

#[test]
fn ikev2_connections_bind_their_sa_to_the_link_and_trust_only_the_profiles_authority() {
    let config = request(serde_json::json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
        "server": "vpn.example.com",
        "ikev2": {"auth": "eapMschapv2"},
    }));
    let dir = Path::new("/run/mastervpn/remote-access/s1");
    let session = Session {
        dir,
        link: "mvpi0123456789a",
        server: SERVER.parse().unwrap(),
        mark: 77,
        device: None,
    };
    let message = strongswan::connection(&config.profile, session.server, &session, "alice");
    let conn = message.section_of("mvpn").unwrap();
    assert_eq!(conn.str("version"), Some("2"));
    assert_eq!(conn.list_of("remote_addrs"), [SERVER]);
    assert_eq!(conn.str("mobike"), Some("no"));
    let local = conn.section_of("local-1").unwrap();
    assert_eq!(local.str("auth"), Some("eap-mschapv2"));
    assert_eq!(local.str("eap_id"), Some("alice"));
    let remote = conn.section_of("remote-1").unwrap();
    assert_eq!(remote.str("id"), Some("vpn.example.com"));
    let child = conn
        .section_of("children")
        .unwrap()
        .section_of("mvpn")
        .unwrap();
    for key in ["if_id_in", "if_id_out", "reqid", "set_mark_out"] {
        assert_eq!(child.str(key), Some("77"), "{key}");
    }
    assert_eq!(
        child.str("updown"),
        Some("/usr/lib/mastervpn/remote-hook /run/mastervpn/remote-access/s1")
    );
}

#[test]
fn l2tp_protects_only_its_own_udp_1701_in_transport_mode() {
    let config = request(serde_json::json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "L2TP",
        "server": SERVER, "l2tp": {"psk": "shared"},
    }));
    let session = Session {
        dir: Path::new("/tmp/x"),
        link: "mvpp0123456789a",
        server: SERVER.parse().unwrap(),
        mark: 77,
        device: None,
    };
    let message = strongswan::connection(&config.profile, session.server, &session, "alice");
    let conn = message.section_of("mvpn").unwrap();
    assert_eq!(conn.str("version"), Some("1"));
    let child = conn
        .section_of("children")
        .unwrap()
        .section_of("mvpn")
        .unwrap();
    assert_eq!(child.str("mode"), Some("transport"));
    assert_eq!(child.list_of("local_ts"), ["dynamic[udp/1701]"]);
    assert_eq!(child.str("if_id_in"), None);
}

#[test]
fn pppd_options_hold_only_mschapv2_and_keep_routes_and_dns_to_the_service() {
    let options = ppp::options(
        Path::new("/run/mastervpn/remote-access/s1"),
        "mvpp0123456789a",
        "alice",
        "secret",
        1400,
        Some("/usr/sbin/pptp 203.0.113.10 --nolaunchpppd"),
    );
    for line in [
        "ifname mvpp0123456789a",
        "ipparam /run/mastervpn/remote-access/s1",
        "nodefaultroute",
        "refuse-pap",
        "refuse-chap",
        "refuse-mschap",
        "require-mppe-128",
        "pty \"/usr/sbin/pptp 203.0.113.10 --nolaunchpppd\"",
        "name \"alice\"",
        "password \"secret\"",
    ] {
        assert!(options.lines().any(|l| l == line), "{line}");
    }
    assert!(!options.contains("defaultroute\n") || options.contains("nodefaultroute"));
    let l2tp = ppp::options(Path::new("/x"), "mvpp0123456789a", "a", "b", 1400, None);
    assert!(l2tp.contains("noccp") && !l2tp.contains("mppe") && !l2tp.contains("pty"));
    let conf = ppp::xl2tpd_configuration(
        SERVER.parse().unwrap(),
        "192.0.2.10".parse().unwrap(),
        Path::new("/x/ppp-options"),
    );
    // Pinned to the physical address, so every packet matches the IPsec policy.
    assert!(conf.lines().any(|l| l == "listen-addr = 192.0.2.10"));
    assert!(conf.contains("lns = 203.0.113.10") && conf.contains("force userspace = yes"));
    assert!(conf.lines().any(|l| l == "access control = yes"));
    assert!(!conf.contains("[lns"));
    // Otherwise xl2tpd tells the server this computer's name.
    let (_, lac) = conf.split_once("[lac mastervpn]\n").unwrap();
    assert!(lac.lines().any(|l| l == "hostname = localhost"));
}

#[test]
fn ppp_failures_are_classified_from_the_log_and_exit_codes() {
    assert_eq!(
        ppp::classify_exit(Some(19)),
        FailureCode::AuthenticationRejected
    );
    assert_eq!(ppp::classify_exit(Some(16)), FailureCode::PeerUnreachable);
    // L2TP reads a refused login from pppd's log while the link is not up:
    // pppd runs no hook for it. No log, or a successful login, is no refusal.
    let directory = Directory::new();
    assert!(!ppp::login_rejected(&directory.path));
    let log = directory.path.join("ppp.log");
    std::fs::write(&log, "MS-CHAP authentication succeeded: Access granted\n").unwrap();
    assert!(!ppp::login_rejected(&directory.path));
    std::fs::write(&log, "MS-CHAP authentication failed: Access denied\n").unwrap();
    assert!(ppp::login_rejected(&directory.path));
    // The log quotes the server: any bytes, any length.
    let mut hostile = b"MS-CHAP authentication failed: \xff\xfe".to_vec();
    hostile.resize(64 * 1024 - 1, b'x');
    hostile.extend_from_slice("\u{e9}".repeat(1024).as_bytes());
    std::fs::write(&log, hostile).unwrap();
    assert!(ppp::login_rejected(&directory.path));
    // A successful login is not a rejection.
    assert_eq!(
        ppp::classify_log("MS-CHAP authentication succeeded: Access granted"),
        None
    );
    assert_eq!(
        ppp::classify_log("CHAP authentication failed"),
        Some(FailureCode::AuthenticationRejected)
    );
    assert_eq!(
        ppp::classify_log("MS-CHAP authentication failed: E=691"),
        Some(FailureCode::AuthenticationRejected)
    );
    // The server's text, later in a line, names no cause.
    for text in [
        "Connection terminated.",
        "CHAP authentication failed",
        "^JModem hangup",
        "MPPE required",
    ] {
        for line in [
            format!("CHAP authentication succeeded: {text}"),
            format!("LCP terminated by peer ({text})"),
        ] {
            assert_eq!(ppp::classify_log(&line), None, "{line}");
        }
        let refused = format!("Connection terminated.\nMS-CHAP authentication failed: {text}\n");
        assert_eq!(
            ppp::classify_log(&refused),
            Some(FailureCode::AuthenticationRejected)
        );
    }
    assert_eq!(
        ppp::classify_log("Modem hangup\nConnection terminated.\n"),
        Some(FailureCode::PeerUnreachable)
    );
}

mod availability {
    use super::super::{Installed, NEEDS, Need, assess};
    use mastervpn_core::model::{Protocol, UnavailableProtocol, UnavailableReason};

    fn missing(protocol: Protocol, packages: &[&str]) -> UnavailableProtocol {
        UnavailableProtocol {
            protocol,
            reason: UnavailableReason::MissingPackages {
                packages: packages.iter().map(|package| package.to_string()).collect(),
            },
        }
    }

    fn without_openconnect() -> [UnavailableProtocol; 3] {
        [
            Protocol::AnyConnect,
            Protocol::GlobalProtect,
            Protocol::Fortinet,
        ]
        .map(|protocol| missing(protocol, &["openconnect"]))
    }

    /// Finds the needs whose first package is in `installed`; `present`
    /// paths exist on disk but were refused.
    fn run(installed: &[&str], present: &[&str]) -> crate::Availability {
        assess(
            &NEEDS,
            u64::MAX,
            |need: &Need| {
                if installed.contains(&need.packages[0]) {
                    Installed::Yes
                } else {
                    Installed::No
                }
            },
            |path| present.contains(&path),
        )
    }

    #[test]
    fn a_desktop_with_only_ppp_and_pptp_names_the_strongswan_and_xl2tpd_packages() {
        let result = run(&["ppp", "pptp-linux"], &[]);
        assert_eq!(result.available, [Protocol::PPTP, Protocol::SSTP]);
        let charon = [
            "charon-systemd",
            "libstrongswan-standard-plugins",
            "libstrongswan-extra-plugins",
        ];
        assert_eq!(
            result.unavailable,
            [
                missing(
                    Protocol::IKEv2,
                    &[
                        &charon[..],
                        &["libcharon-extauth-plugins", "libcharon-extra-plugins"]
                    ]
                    .concat()
                ),
                missing(Protocol::L2TP, &[&charon[..], &["xl2tpd"]].concat()),
            ]
            .into_iter()
            .chain(without_openconnect())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_helper_installed_offers_every_protocol_in_order() {
        let all = [
            "charon-systemd",
            "libcharon-extauth-plugins",
            "libcharon-extra-plugins",
            "ppp",
            "xl2tpd",
            "pptp-linux",
            "openconnect",
        ];
        let result = run(&all, &[]);
        assert_eq!(
            result.available,
            [
                Protocol::IKEv2,
                Protocol::L2TP,
                Protocol::PPTP,
                Protocol::SSTP,
                Protocol::AnyConnect,
                Protocol::GlobalProtect,
                Protocol::Fortinet,
            ]
        );
        assert!(result.unavailable.is_empty());
    }

    #[test]
    fn sstp_needs_nothing_installed() {
        assert_eq!(run(&[], &[]).available, [Protocol::SSTP]);
    }

    #[test]
    fn charon_without_the_eap_plugins_still_runs_l2tp() {
        let result = run(&["charon-systemd", "ppp", "xl2tpd"], &[]);
        assert_eq!(result.available, [Protocol::L2TP, Protocol::SSTP]);
        assert_eq!(
            result.unavailable,
            [
                missing(
                    Protocol::IKEv2,
                    &["libcharon-extauth-plugins", "libcharon-extra-plugins"]
                ),
                missing(Protocol::PPTP, &["pptp-linux"]),
            ]
            .into_iter()
            .chain(without_openconnect())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_refused_helper_is_named_by_path_instead_of_a_package() {
        let result = run(
            &["charon-systemd", "ppp", "pptp-linux"],
            &["/usr/sbin/xl2tpd"],
        );
        assert_eq!(
            result
                .unavailable
                .iter()
                .find(|item| item.protocol == Protocol::L2TP),
            Some(&UnavailableProtocol {
                protocol: Protocol::L2TP,
                reason: UnavailableReason::UntrustedHelper {
                    path: "/usr/sbin/xl2tpd".into()
                },
            })
        );
    }

    #[test]
    fn a_service_that_cannot_change_user_says_so_and_starts_no_openconnect() {
        // What systemd 255 leaves a unit with User=root.
        let held = 0x80_0008_3560;
        let result = assess(
            &NEEDS,
            held,
            |need: &Need| {
                assert_ne!(need.packages[0], "openconnect");
                Installed::Yes
            },
            |_| true,
        );
        assert_eq!(
            result.available,
            [
                Protocol::IKEv2,
                Protocol::L2TP,
                Protocol::PPTP,
                Protocol::SSTP
            ]
        );
        assert_eq!(result.unavailable.len(), 3);
        assert!(result.unavailable.iter().all(|item| {
            item.reason
                == UnavailableReason::MissingCapabilities {
                    capabilities: vec!["CAP_SETUID".into()],
                }
        }));
    }

    #[test]
    fn an_openconnect_that_does_not_suit_is_named_by_path_with_its_own_reason() {
        let result = assess(
            &NEEDS,
            u64::MAX,
            |need: &Need| {
                if need.packages[0] == "openconnect" {
                    Installed::Unsuitable
                } else {
                    Installed::Yes
                }
            },
            |path| path == "/usr/sbin/openconnect",
        );
        assert_eq!(result.unavailable.len(), 3);
        assert!(result.unavailable.iter().all(|item| {
            item.reason
                == UnavailableReason::UnsuitableHelper {
                    path: "/usr/sbin/openconnect".into(),
                }
        }));
    }
}

fn anyconnect_report() -> Report {
    Report {
        mtu: Some(1300),
        domains: vec!["corp.example".into()],
        ..report(None, &["10.77.0.2"], &["198.51.100.53"])
    }
}

#[tokio::test]
async fn openconnects_user_reaches_its_server_around_the_tunnel_until_cleanup() {
    let directory = Directory::new();
    let mut host = host(RemoteProtocol::AnyConnect, &directory);
    let server = SERVER.parse().unwrap();
    let to = UserAddress {
        uid: USER,
        address: SocketAddrV4::new(server, 443),
    };
    assert_eq!(
        host.policy.remote().unwrap().helpers,
        [
            HelperTransport::OpenConnectTls(to),
            HelperTransport::OpenConnectDtls(to)
        ]
    );
    host.prepare(1000, Uuid::new_v4(), &profile())
        .await
        .unwrap();
    host.arm().await.unwrap();
    let (mut engine, _) = engine(vec![Ok(Some(anyconnect_report()))]);
    engine.moves_packets = true;
    host.start(engine).await.unwrap();
    let route = HelperRoute { uid: USER, server };
    assert_eq!(host.backend.helper_route, Some(route));
    assert!(host.negotiate().await.unwrap());
    // Another program's change to the rule ends the connection.
    host.backend.helper_route = None;
    assert!(host.verify().await.is_err());
    host.backend.helper_route = Some(route);
    host.reconcile(true).await.unwrap();
    assert_eq!(host.backend.helper_route, None);
    assert!(host.journal.record().is_none());
}

#[test]
fn the_family_needs_its_user_and_an_ipv4_server_and_dtls_only_when_asked() {
    let routes = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    let policy = |server: &str, tls| {
        guard_policy(
            RemoteProtocol::Fortinet,
            server.parse().unwrap(),
            tls,
            &routes,
            Uuid::new_v4(),
            None,
        )
    };
    let transport = TlsTransport {
        dtls: false,
        ..tls(8443)
    };
    let helpers = policy(SERVER, Some(transport)).unwrap();
    assert_eq!(helpers.remote().unwrap().helpers.len(), 1);
    assert!(policy("2001:db8::1", Some(transport)).is_err());
    for user in [None, Some(0)] {
        assert!(policy(SERVER, Some(TlsTransport { user, ..transport })).is_err());
    }
}

#[tokio::test]
async fn a_recorded_helper_is_ended_only_while_it_runs_its_program() {
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let file = std::fs::metadata("/usr/bin/sleep").unwrap();
    let record = ChildRecord {
        pid: child.id(),
        start_time: helpers::start_time(child.id()).unwrap(),
        program_device: file.dev(),
        program_inode: file.ino(),
    };
    for other in [
        ChildRecord {
            program_inode: record.program_inode + 1,
            ..record
        },
        ChildRecord {
            start_time: record.start_time + 1,
            ..record
        },
    ] {
        helpers::terminate(other).await.unwrap();
        assert!(child.try_wait().unwrap().is_none());
    }
    // Nobody has reaped it when this returns.
    helpers::terminate(record).await.unwrap();
    assert!(!child.wait().unwrap().success());
}

mod sign_in {
    use super::*;
    use crate::wireguard::{
        dns::current::{CurrentResolver, tests::Machine},
        tests::no_window_outlives_its_attempt,
    };
    use mastervpn_core::connection::model::{ConnectionPhase, ProtectionMode};
    use std::sync::Arc;

    /// A server that waits at a page, then lets the tunnel up when told.
    struct Waiting {
        page: Result<SignInPage, PageRefusal>,
        up: Rc<Cell<bool>>,
        /// The computer sleeps past this sign-in's end during a poll, which
        /// then finds that the server refused.
        sleeps_through: Option<Arc<SignIn>>,
        refuses: Rc<Cell<bool>>,
    }

    impl Engine for Waiting {
        async fn start(&mut self, _: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
            Ok(Vec::new())
        }
        async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
            if let Some(sign_in) = &self.sleeps_through {
                sign_in.sleep(Duration::from_secs(301));
                return Err(EngineError::RemoteFailure(
                    FailureCode::AuthenticationRejected,
                ));
            }
            if self.refuses.get() {
                return Err(EngineError::RemoteFailure(
                    FailureCode::AuthenticationRejected,
                ));
            }
            Ok(self.up.get().then(anyconnect_report))
        }
        async fn stop(&mut self) {}
        fn page(&mut self) -> Option<Result<SignInPage, PageRefusal>> {
            Some(self.page.clone())
        }
    }

    async fn waiting(
        directory: &Directory,
        page: Result<SignInPage, PageRefusal>,
        sign_in: Option<Arc<SignIn>>,
    ) -> (Host<Waiting, FakeBackend>, Rc<Cell<bool>>) {
        let Host {
            backend,
            journal,
            root,
            id,
            protocol,
            server,
            routes,
            dns_servers,
            policy,
            cancellation,
            ..
        } = host(RemoteProtocol::AnyConnect, directory);
        let mut host = Host {
            engine: None,
            backend,
            journal,
            root,
            id,
            protocol,
            server,
            routes,
            dns_servers,
            policy,
            cancellation,
            link: None,
            retry_ready: false,
            dns_uncertain: false,
            guard_armed: false,
            sign_in,
            signing_in: false,
            routes_checked: None,
        };
        host.prepare(1000, Uuid::new_v4(), &profile())
            .await
            .unwrap();
        host.arm().await.unwrap();
        let up = Rc::new(Cell::new(false));
        let engine = Waiting {
            page,
            up: up.clone(),
            sleeps_through: None,
            refuses: Rc::default(),
        };
        host.start(engine).await.unwrap();
        (host, up)
    }

    fn page() -> SignInPage {
        SignInPage::from_url("https://login.example.com/start").unwrap()
    }

    fn sites() -> Arc<SignIn> {
        let sites = ["login.example.com".into()];
        let sign_in = SignIn::new(&sites, Duration::from_secs(300), None).unwrap();
        sign_in.started_by(1000);
        Arc::new(sign_in)
    }

    #[tokio::test]
    async fn the_window_opens_when_asked_and_ends_before_the_link_is_configured() {
        let directory = Directory::new();
        let sign_in = sites();
        let (mut host, up) = waiting(&directory, Ok(page()), Some(sign_in.clone())).await;
        assert!(!host.negotiate().await.unwrap());
        assert!(host.waits_for_sign_in());
        assert!(!host.backend.history.contains(&"open_sign_in"));
        let (reply, answer) = tokio::sync::oneshot::channel();
        sign_in.ask(1000, "login.example.com", false, reply);
        assert!(!host.negotiate().await.unwrap());
        assert_eq!(answer.await.unwrap().unwrap().url(), page().url());
        assert!(host.backend.sign_in.lock().unwrap().is_some());
        up.set(true);
        assert!(host.negotiate().await.unwrap());
        let at = |step| {
            host.backend
                .history
                .iter()
                .position(|s| *s == step)
                .unwrap()
        };
        assert!(at("close_sign_in") < at("address"));
        assert!(!sign_in.waiting());
        host.reconcile(true).await.unwrap();
    }

    #[tokio::test]
    async fn a_page_nobody_can_open_ends_the_attempt_blocked() {
        for (page, sign_in, expected) in [
            (Ok(page()), None, FailureCode::SignInUnsupported),
            (
                SignInPage::from_url("http://login.example.com/"),
                Some(sites()),
                FailureCode::SignInPageRefused,
            ),
        ] {
            let directory = Directory::new();
            let (mut host, _) = waiting(&directory, page, sign_in).await;
            assert_eq!(
                host.negotiate().await,
                Err(EngineError::RemoteFailure(expected))
            );
            assert_eq!(host.backend.guard_state, Some(None));
            host.reconcile(true).await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_vpn_that_takes_the_internet_meanwhile_ends_the_sign_in_within_a_second() {
        let directory = Directory::new();
        let sign_in = sites();
        let (mut host, _) = waiting(&directory, Ok(page()), Some(sign_in.clone())).await;
        let checks = |host: &Host<_, FakeBackend>| {
            let history = &host.backend.history;
            history.iter().filter(|s| **s == "routes_available").count()
        };
        assert!(!host.negotiate().await.unwrap());
        let before = checks(&host);
        // Looks between two checks read nothing.
        tokio::time::advance(Duration::from_millis(900)).await;
        assert!(!host.negotiate().await.unwrap());
        assert_eq!(checks(&host), before);
        host.backend.fail_at = Some("routes_available");
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(host.negotiate().await.is_err());
        assert!(!sign_in.waiting());
        assert_eq!(host.backend.guard_state, Some(None));
        host.backend.fail_at = None;
        host.reconcile(true).await.unwrap();
    }

    #[tokio::test]
    async fn an_expired_sign_in_ends_the_attempt_whatever_the_server_said() {
        enum Found {
            Nothing,
            Accepted,
            RefusedMeanwhile,
            GuardBroken,
        }
        for (found, expected) in [
            (Found::Nothing, FailureCode::SignInTimedOut),
            (Found::Accepted, FailureCode::SignInTimedOut),
            (Found::RefusedMeanwhile, FailureCode::SignInTimedOut),
            (Found::GuardBroken, FailureCode::ProtectionLost),
        ] {
            let directory = Directory::new();
            let sign_in = sites();
            let (mut host, up) = waiting(&directory, Ok(page()), Some(sign_in.clone())).await;
            assert!(!host.negotiate().await.unwrap());
            if !matches!(found, Found::RefusedMeanwhile) {
                sign_in.sleep(Duration::from_secs(301));
            }
            match found {
                Found::Nothing => {}
                Found::Accepted => up.set(true),
                Found::RefusedMeanwhile => {
                    host.engine.as_mut().unwrap().sleeps_through = Some(sign_in.clone());
                }
                Found::GuardBroken => host.backend.fail_at = Some("block_guard"),
            }
            assert_eq!(
                host.negotiate().await.map_err(super::super::failure),
                Err(expected)
            );
            assert!(!sign_in.waiting());
            host.backend.fail_at = None;
            host.reconcile(true).await.unwrap();
        }
    }

    struct Server {
        up: Rc<Cell<bool>>,
        refuses: Rc<Cell<bool>>,
    }

    impl Factory for Server {
        type Engine = Waiting;
        fn create(&mut self, _: &Configuration) -> Result<Waiting, EngineError> {
            Ok(Waiting {
                page: Ok(page()),
                up: self.up.clone(),
                sleeps_through: None,
                refuses: self.refuses.clone(),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_attempt_is_over_in_status_while_its_window_is_open() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum End {
            Accepted,
            Refused,
            TimedOut,
            Disconnected,
            Stopped,
        }
        for end in [
            End::Accepted,
            End::Refused,
            End::TimedOut,
            End::Disconnected,
            End::Stopped,
        ] {
            let directory = Directory::new();
            let mut config = request(serde_json::json!({
                "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
                "server": SERVER, "ikev2": {"auth": "eapMschapv2"},
            }));
            let sign_in = sites();
            config.sign_in = Some(sign_in.clone());
            let machine = Machine::new();
            let mut backend = FakeBackend::default();
            backend.resolver = Some(CurrentResolver::new(machine.clone()));
            let window = backend.sign_in.clone();
            let (up, refuses) = <(Rc<Cell<bool>>, Rc<Cell<bool>>)>::default();
            let (platform, manager) = RemotePlatform::new(
                1000,
                backend,
                Journal::open_remote(&directory.path).unwrap(),
                directory.path.clone(),
                Server {
                    up: up.clone(),
                    refuses: refuses.clone(),
                },
            )
            .await
            .unwrap();
            let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
            let watched = no_window_outlives_its_attempt(handle.snapshots.clone(), window.clone());
            let controls = async {
                let mut snapshots = handle.snapshots.clone();
                handle
                    .connect(1000, profile(), ProtectionMode::WhileActive, config)
                    .await
                    .unwrap();
                let session = snapshots
                    .wait_for(|snapshot| snapshot.web_sign_in.is_some())
                    .await
                    .unwrap()
                    .session
                    .clone()
                    .unwrap()
                    .id;
                handle
                    .open_sign_in(1000, 1000, session.clone(), page().host().into(), false)
                    .await
                    .unwrap();
                assert!(window.lock().unwrap().is_some());
                let phase = match end {
                    End::Accepted => {
                        up.set(true);
                        ConnectionPhase::Connected
                    }
                    End::Refused => {
                        refuses.set(true);
                        ConnectionPhase::Failed
                    }
                    End::TimedOut => {
                        sign_in.sleep(Duration::from_secs(301));
                        ConnectionPhase::Failed
                    }
                    End::Disconnected => {
                        handle.disconnect(1000, session).await.unwrap();
                        ConnectionPhase::Disconnected
                    }
                    End::Stopped => return drop(handle),
                };
                snapshots
                    .wait_for(|snapshot| snapshot.phase == phase)
                    .await
                    .unwrap();
                if phase == ConnectionPhase::Connected {
                    // Connected, it waits for a resolver that does not answer.
                    machine.hang();
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    assert_eq!(snapshots.borrow().phase, phase);
                }
                drop(handle);
            };
            tokio::time::timeout(Duration::from_secs(60), async {
                tokio::join!(controls, executor.run(), watched)
            })
            .await
            .unwrap_or_else(|_| panic!("{end:?}"));
            assert_eq!(*window.lock().unwrap(), None);
        }
    }

    #[tokio::test]
    async fn a_window_left_by_a_crash_is_closed_before_the_saved_session_is_shown() {
        let directory = Directory::new();
        let (mut host, _) = waiting(&directory, Ok(page()), Some(sites())).await;
        let backend = std::mem::take(&mut host.backend);
        drop(host);
        let window = backend.sign_in.clone();
        *window.lock().unwrap() = Some(vec![page().host().into()]);
        let (platform, manager) = RemotePlatform::new(
            1000,
            backend,
            Journal::open_remote(&directory.path).unwrap(),
            directory.path.clone(),
            Helpers,
        )
        .await
        .unwrap();
        let (handle, _executor) = Executor::with_manager(1000, platform, manager).unwrap();
        assert_eq!(
            handle.snapshots.borrow().phase,
            ConnectionPhase::Failed,
            "the executor has not run"
        );
        assert_eq!(*window.lock().unwrap(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_survives_a_resolver_restart_and_cleans_up_without_one() {
    use crate::wireguard::dns::current::{CurrentResolver, RESTART_GRACE, tests::Machine};
    let directory = Directory::new();
    let machine = Machine::new();
    let mut host = with_link(&directory).await;
    host.backend.resolver = Some(CurrentResolver::new(machine.clone()));
    assert!(host.negotiate().await.unwrap());
    let servers = machine.servers();
    assert!(!servers.is_empty());
    host.backend.dns_settled();
    machine.restart();
    host.verify().await.unwrap();
    assert_eq!(machine.servers(), servers);
    machine.stop();
    host.verify().await.unwrap();
    assert_eq!(host.backend.guard_state, Some(Some(42)));
    tokio::time::advance(RESTART_GRACE).await;
    assert_eq!(host.verify().await, Err(EngineError::DnsUnavailable));
    host.failed().await.unwrap();
    host.reconcile(false).await.unwrap();
    assert_eq!(host.backend.guard_state, Some(None));
    host.reconcile(true).await.unwrap();
    assert!(!host.backend.has_link());
    assert_eq!(host.backend.guard_state, None);
    assert!(host.journal.record().is_none());
}

#[tokio::test(start_paused = true)]
async fn cleanup_does_not_depend_on_what_the_resolver_says() {
    use crate::wireguard::dns::current::{CurrentResolver, tests::Machine};
    for obstruct in [Machine::hang, Machine::take_over] {
        let directory = Directory::new();
        let machine = Machine::new();
        let mut host = with_link(&directory).await;
        host.backend.resolver = Some(CurrentResolver::new(machine.clone()));
        assert!(host.negotiate().await.unwrap());
        obstruct(&machine);
        assert!(host.verify().await.is_err());
        host.reconcile(true).await.unwrap();
        assert!(!host.backend.has_link());
        assert_eq!(host.backend.guard_state, None);
        assert!(host.journal.record().is_none());
    }
}
