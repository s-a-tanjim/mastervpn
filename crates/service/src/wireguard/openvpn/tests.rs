use super::super::{journal::tests::Directory, tests::FakeBackend};
use super::*;
use mastervpn_core::{logs::LogRecord, openvpn::profile::OpenVpnProfile};
use std::{cell::RefCell, path::PathBuf, rc::Rc};

mod authentication;
mod authentication_ipc;
mod controller;
mod failures;
mod session;
mod web_sign_in;

#[derive(Default)]
struct Observed {
    starts: usize,
    joins: usize,
    approvals: Vec<(u64, u32)>,
    offer: TransportOffer,
    refuse: bool,
    tun_offer: TunOffer,
    tun_approvals: Vec<u64>,
    refuse_tun: bool,
    borrowed_fd: Option<std::os::fd::RawFd>,
    snapshot: Snapshot,
    connect_on_tun: bool,
    auth_state: u32,
    sign_in: SignInOffer,
    /// The computer sleeps past this sign-in's end while its page is read, and
    /// the server has withdrawn the page by then.
    sleeps_through: Option<std::sync::Arc<crate::sign_in::SignIn>>,
    fail_on_offer_read: bool,
    fail_on_tun_read: bool,
    auth_joins: usize,
    auth_join_failure: Option<EngineError>,
    answers: usize,
    continuation: Option<Rc<RefCell<Observed>>>,
    predecessor: Option<std::rc::Weak<RefCell<Observed>>>,
    challenge_on_offer: bool,
    challenge_on_tun: bool,
    challenge_on_approval: bool,
    challenge_on_tun_approval: bool,
}
struct Engine {
    observed: Rc<RefCell<Observed>>,
    journal: PathBuf,
}
impl TransportEngine for Engine {
    fn start(&mut self) -> Result<(), EngineError> {
        if let Some(old) = self
            .observed
            .borrow()
            .predecessor
            .as_ref()
            .and_then(|p| p.upgrade())
        {
            assert_eq!(
                old.borrow().joins,
                1,
                "destroy the joined owner before starting its continuation"
            );
        }
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.journal.join("device.json")).unwrap())
                .unwrap();
        assert_eq!(value["version"], 7);
        assert_eq!(value["routing"], false);
        assert!(value["interfaceIndex"].is_null());
        self.observed.borrow_mut().starts += 1;
        self.observed.borrow_mut().snapshot.phase = 1;
        Ok(())
    }
    fn auth_offer(&mut self) -> Result<AuthOffer, EngineError> {
        let mut offer = AuthOffer {
            generation: 1,
            state: self.observed.borrow().auth_state,
            ..Default::default()
        };
        if offer.state == 2 {
            let prompt = "Private server code".as_bytes();
            offer.prompt[..prompt.len()].copy_from_slice(prompt);
            offer.prompt_length = prompt.len() as u32;
            offer.response_required = 1;
        }
        Ok(offer)
    }
    fn sign_in_offer(&mut self) -> Result<SignInOffer, EngineError> {
        let mut state = self.observed.borrow_mut();
        if let Some(sign_in) = state.sleeps_through.take() {
            sign_in.sleep(std::time::Duration::from_secs(3600));
            state.sign_in = SignInOffer::default();
        }
        Ok(state.sign_in.clone())
    }
    fn transport_offer(&mut self) -> Result<TransportOffer, EngineError> {
        if self.observed.borrow().challenge_on_offer {
            authentication::challenge(&self.observed, true);
        }
        if self.observed.borrow().fail_on_offer_read {
            let mut observed = self.observed.borrow_mut();
            observed.snapshot.phase = 4;
            observed.snapshot.failure = 3;
            observed.offer.state = 8;
        }
        Ok(self.observed.borrow().offer)
    }
    fn failure(
        &mut self,
    ) -> Result<Option<mastervpn_core::connection::model::FailureCode>, EngineError> {
        EngineObservation::compile(&self.observed.borrow().snapshot)
            .map(|value| value.failure())
            .map_err(|_| EngineError::OpenVpn)
    }
    fn approve_transport(&mut self, generation: u64, mark: u32) -> Result<(), EngineError> {
        if self.observed.borrow().challenge_on_approval {
            authentication::challenge(&self.observed, true);
            return Err(EngineError::OpenVpn);
        }
        let mut state = self.observed.borrow_mut();
        if state.refuse {
            return Err(EngineError::OpenVpn);
        }
        state.approvals.push((generation, mark));
        state.offer.state = 3;
        Ok(())
    }
    fn stop_join(&mut self) {
        let mut state = self.observed.borrow_mut();
        if let Some(fd) = state.borrowed_fd {
            // SAFETY: F_GETFD inspects the descriptor without dereferencing memory.
            assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        }
        state.joins += 1;
        state.snapshot.phase = 3;
        state.snapshot.connected = 0;
    }
}
impl ObservedEngine for Engine {
    fn snapshot(&mut self) -> Result<Snapshot, EngineError> {
        Ok(self.observed.borrow().snapshot)
    }

    fn join_authentication(&mut self, generation: u64) -> Result<(), EngineError> {
        let mut state = self.observed.borrow_mut();
        assert_eq!(generation, 1);
        assert_eq!(state.auth_state, 2);
        assert!(matches!(state.snapshot.phase, 2 | 4));
        if let Some(error) = state.auth_join_failure {
            return Err(error);
        }
        if let Some(fd) = state.borrowed_fd.take() {
            // SAFETY: only reads the flags of a descriptor number.
            assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        }
        state.auth_joins += 1;
        Ok(())
    }

    fn continue_authentication(
        &mut self,
        _: &Configuration,
        generation: u64,
        response: &str,
    ) -> Result<Self, EngineError> {
        let mut state = self.observed.borrow_mut();
        assert_eq!(generation, 1);
        assert_eq!(state.auth_state, 2);
        assert_eq!(state.auth_joins, 1);
        assert_eq!(response, "synthetic-answer");
        assert_eq!(state.joins, 0);
        let next = state
            .continuation
            .take()
            .ok_or(EngineError::OpenVpnFailure(
                mastervpn_core::connection::model::FailureCode::Transport,
            ))?;
        state.answers += 1;
        state.auth_state = 6;
        Ok(Self {
            observed: next,
            journal: self.journal.clone(),
        })
    }
}
fn fixture(
    directory: &Directory,
) -> (
    Protected<Engine, FakeBackend>,
    Rc<RefCell<Observed>>,
    watch::Sender<bool>,
) {
    let source = include_str!("../../../../../experiments/openvpn/fixture.ovpn")
        .replace("proto udp", "proto tcp-client");
    let profile = OpenVpnProfile::parse(source.into()).unwrap();
    let target = profile.remotes()[0].numeric_target().unwrap();
    let journal = Journal::open_transport(&directory.path).unwrap();
    let namespace = journal.namespace();
    let observed = Rc::new(RefCell::new(Observed {
        offer: TransportOffer {
            generation: 3,
            state: 1,
            target: target.to_abi(),
            socket_cookie: 5,
            namespace_device: namespace.device,
            namespace_inode: namespace.inode,
            ..Default::default()
        },
        ..Default::default()
    }));
    let routes =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let policy = GuardPolicy::openvpn(&routes, &target).unwrap();
    let (cancel, cancellation) = watch::channel(false);
    (
        Protected {
            engine: Some(Engine {
                observed: observed.clone(),
                journal: directory.path.clone(),
            }),
            backend: FakeBackend::default(),
            journal,
            id: Uuid::new_v4(),
            target,
            routes,
            dns_servers: Vec::new(),
            policy,
            cancellation,
            tunnel: None,
            retry_ready: false,
            dns_uncertain: false,
            guard_armed: false,
            freshness: Default::default(),
        },
        observed,
        cancel,
    )
}
fn profile_ref() -> ProfileRef {
    ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap()
}

fn configuration() -> Configuration {
    Configuration::parse(mastervpn_ipc::OpenVpnInput {
        dns: None,
        domains: None,
        source: include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp-client")
            .into(),
        remote: Some(0),
        allow_bootstrap_dns: false,
        allow_legacy_crypto: false,
        destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        username: "synthetic-user".to_owned().into(),
        password: "synthetic-password".to_owned().into(),
        response: Default::default(),
        allow_proxy_basic: false,
        web_sign_in: None,
        proxy_username: Default::default(),
        proxy_password: Default::default(),
    })
    .unwrap()
}

#[tokio::test]
async fn startup_stages_preserve_session_ownership_and_never_start_before_verified_guard() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    let session = Uuid::new_v4();
    host.prepare(1000, session, &profile_ref()).await.unwrap();
    assert_eq!(observed.borrow().starts, 0);
    assert_eq!(host.backend.guard_state, None);
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
            .unwrap();
    assert_eq!(record["session"]["sessionId"], session.to_string());
    assert_eq!(record["guard"]["resolverUser"], 989);
    assert_eq!(host.start().await, Err(EngineError::FirewallVerification));
    assert_eq!(observed.borrow().starts, 0);
    host.arm().await.unwrap();
    assert_eq!(observed.borrow().starts, 0);
    host.start().await.unwrap();
    assert_eq!(observed.borrow().starts, 1);
    host.finish().await.unwrap();
}

#[tokio::test]
async fn connection_observation_requires_handed_off_tun_and_current_host_policy() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(!host.observe().await.unwrap().connected());
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    assert!(!host.observe().await.unwrap().connected());
    observed.borrow_mut().snapshot = Snapshot {
        phase: 1,
        connected: 1,
        connection_generation: 1,
        stats_available: 1,
        tun_bytes_in: 71,
        tun_bytes_out: 19,
        ..Default::default()
    };
    let status = host.observe().await.unwrap();
    assert!(status.connected());
    assert_eq!(status.statistics().unwrap().received_bytes, 71);
    assert_eq!(status.statistics().unwrap().sent_bytes, 19);
    observed.borrow_mut().snapshot.stats_available = 0;
    let status = host.observe().await.unwrap();
    assert!(status.connected());
    assert_eq!(status.statistics(), None);
    host.finish().await.unwrap();
}

#[tokio::test]
async fn inconsistent_connection_generations_and_policy_loss_join_and_retain_protection() {
    for condition in [
        "no_tun",
        "pending",
        "generation",
        "internal_reconnect",
        "finished",
        "bad_flag",
        "verify_guard",
        "verify_routes",
        "verify_dns",
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().tun_offer = tun_offer(&host.target);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.approve().await.unwrap();
        if condition != "no_tun" {
            host.negotiate().await.unwrap();
        }
        observed.borrow_mut().snapshot = Snapshot {
            phase: 1,
            connected: 1,
            connection_generation: 1,
            ..Default::default()
        };
        match condition {
            "no_tun" => {}
            "pending" => observed.borrow_mut().tun_offer.state = 8,
            "generation" => observed.borrow_mut().tun_offer.generation += 1,
            "internal_reconnect" => observed.borrow_mut().snapshot.connection_generation = 2,
            "finished" => {
                observed.borrow_mut().snapshot.phase = 2;
                observed.borrow_mut().snapshot.connected = 0;
            }
            "bad_flag" => observed.borrow_mut().snapshot.connected = 2,
            _ => host.backend.fail_at = Some(condition),
        }
        assert!(host.observe().await.is_err(), "{condition}");
        assert_eq!(observed.borrow().joins, 1, "{condition}");
        assert_eq!(host.backend.guard_state, Some(None));
        assert!(host.journal.record().is_some());
        host.backend.fail_at = None;
        host.finish().await.unwrap();
    }
}

impl TunnelEngine for Engine {
    fn tun_offer(&mut self) -> Result<TunOffer, EngineError> {
        if self.observed.borrow().challenge_on_tun {
            authentication::challenge(&self.observed, true);
        }
        if self.observed.borrow().fail_on_tun_read {
            let mut observed = self.observed.borrow_mut();
            observed.snapshot.phase = 4;
            observed.snapshot.failure = 3;
            observed.tun_offer.state = 7;
        }
        Ok(self.observed.borrow().tun_offer)
    }
    fn approve_tun(&mut self, generation: u64, fd: BorrowedFd<'_>) -> Result<(), EngineError> {
        if self.observed.borrow().challenge_on_tun_approval {
            authentication::challenge(&self.observed, true);
            return Err(EngineError::OpenVpn);
        }
        use std::os::fd::AsRawFd;
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.journal.join("device.json")).unwrap())
                .unwrap();
        assert_eq!(record["version"], 8);
        assert_eq!(record["interfaceIndex"], 42);
        assert!(record["guard"]["dns"].is_object());
        assert!(fd.as_raw_fd() >= 0);
        let mut state = self.observed.borrow_mut();
        if state.refuse_tun {
            return Err(EngineError::OpenVpn);
        }
        state.tun_approvals.push(generation);
        state.borrowed_fd = Some(fd.as_raw_fd());
        state.tun_offer.state = 9;
        if state.connect_on_tun {
            state.snapshot.connected = 1;
            state.snapshot.connection_generation = 1;
            state.snapshot.stats_available = 1;
            state.snapshot.tun_bytes_in = 71;
            state.snapshot.tun_bytes_out = 19;
        }
        Ok(())
    }
}

fn tun_offer(target: &TransportTarget) -> TunOffer {
    use mastervpn_core::openvpn::abi::{Address, Dns, Ip};
    fn ip(value: &str) -> Ip {
        let address: std::net::IpAddr = value.parse().unwrap();
        let mut ip = Ip::default();
        match address {
            std::net::IpAddr::V4(v) => {
                ip.family = 4;
                ip.bytes[..4].copy_from_slice(&v.octets());
            }
            std::net::IpAddr::V6(v) => {
                ip.family = 6;
                ip.bytes = v.octets();
            }
        }
        ip
    }
    let mut offer = TunOffer {
        generation: 7,
        state: 2,
        mtu: 1400,
        route_metric: -1,
        allow_ipv4: 1,
        allow_ipv6: 1,
        redirect_ipv4: 1,
        redirect_ipv6: 1,
        redirect_flags: 1 | 2 | 16 | 256 | 512,
        remote: target.to_abi().remote,
        address_count: 2,
        dns_count: 1,
        ..Default::default()
    };
    offer.addresses[0] = Address {
        local: ip("10.8.0.2"),
        prefix: 24,
        ..Default::default()
    };
    offer.addresses[1] = Address {
        local: ip("fd00::2"),
        prefix: 64,
        ..Default::default()
    };
    offer.dns[0] = Dns {
        address: ip("10.8.0.1"),
        priority: 0,
    };
    TunPlan::compile(
        &offer,
        &["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        target.address().ip(),
    )
    .unwrap();
    offer
}

#[tokio::test]
async fn negotiated_policy_is_durable_and_verified_before_tun_handoff_and_cleanup() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    assert_eq!(observed.borrow().tun_approvals, [7]);
    assert_eq!(host.backend.guard_state, Some(Some(42)));
    assert!(!host.negotiate().await.unwrap());
    assert!(!host.approve().await.unwrap());
    let history = &host.backend.history;
    let at = |name| history.iter().position(|v| *v == name).unwrap();
    assert!(at("dns_available") < at("create_tun"));
    assert!(at("block_guard") < at("create_tun"));
    assert!(at("create_tun") < at("address"));
    assert!(at("apply_dns") < at("apply_routes"));
    assert!(at("apply_routes") < at("permit_guard"));
    assert!(at("permit_guard") < at("verify_dns"));
    host.finish().await.unwrap();
    assert_eq!(observed.borrow().joins, 1);
    assert!(host.tunnel.is_none());
    assert_eq!(host.backend.guard_state, None);
    assert!(host.journal.record().is_none());
    let history = &host.backend.history;
    let at = |name| history.iter().position(|v| *v == name).unwrap();
    let blocked = history.iter().rposition(|v| *v == "block_guard").unwrap();
    assert!(at("permit_guard") < blocked && blocked < at("clear_dns"));
    assert!(at("clear_dns") < at("remove_rules"));
    assert!(at("remove_rules") < at("close_tun"));
    assert!(at("close_tun") < at("dns_removed"));
    assert!(at("dns_removed") < at("release_guard"));
}

#[tokio::test]
async fn an_ipv4_only_server_tunnels_ipv4_and_blocks_the_selected_ipv6() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    // The selection is dual-stack; the server assigns and routes only IPv4.
    let mut offer = tun_offer(&host.target);
    offer.address_count = 1;
    offer.redirect_ipv6 = 0;
    offer.redirect_flags = 1 | 2 | 256;
    observed.borrow_mut().tun_offer = offer;
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    assert_eq!(observed.borrow().tun_approvals, [7]);
    let ipv4_only = RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap()]).unwrap();
    let (destinations, blocked) = host.backend.applied_routes.clone().unwrap();
    assert_eq!(destinations, ipv4_only.destinations());
    assert_eq!(blocked, ipv4_only.blocked());
    // Later checks verify the narrowed plan, and the pinned selection is kept
    // for a retry whose server might offer IPv6.
    host.verify().await.unwrap();
    assert_eq!(host.routes.destinations().len(), 2);
    host.finish().await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_server_that_routes_only_ipv6_has_the_selected_ipv4_refused_on_the_tunnel() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    // It assigns an IPv4 address all the same.
    let mut offer = tun_offer(&host.target);
    offer.redirect_ipv4 = 0;
    offer.redirect_ipv6 = 0;
    offer.redirect_flags = 0;
    offer.route_count = 1;
    offer.routes[0] = mastervpn_core::openvpn::abi::Route {
        network: mastervpn_core::openvpn::abi::Ip {
            family: 6,
            ..Default::default()
        },
        prefix: 0,
        metric: -1,
        exclude: 0,
    };
    observed.borrow_mut().tun_offer = offer;
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    host.dns_servers = vec!["2001:db8::53".parse().unwrap()];
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    let (destinations, blocked) = host.backend.applied_routes.clone().unwrap();
    assert!(destinations.iter().all(|route| route.addr().is_ipv6()));
    assert!(!blocked.is_empty() && blocked.iter().all(|route| route.addr().is_ipv4()));
    // The guard's list is the routes' own, and is durable before the tunnel.
    let guard = serde_json::to_value(&host.policy).unwrap();
    assert_eq!(guard["uncarried"], serde_json::json!(blocked));
    let recorded = host.journal.record().unwrap().guard.clone();
    assert_eq!(recorded.as_ref(), Some(&host.policy));
    host.verify().await.unwrap();
    host.finish().await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_selection_wider_than_the_servers_routes_is_routed_whole() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    // The map: everything but the local network. The server: one IPv4
    // address and a route to its own network, no redirect-gateway.
    let everything = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    host.routes = RoutePlan::from_destinations(&everything)
        .unwrap()
        .excluding(&["192.0.2.0/24".parse().unwrap()])
        .unwrap();
    host.policy = GuardPolicy::openvpn(&host.routes, &host.target).unwrap();
    let mut offer = tun_offer(&host.target);
    offer.address_count = 1;
    offer.redirect_ipv4 = 0;
    offer.redirect_ipv6 = 0;
    offer.redirect_flags = 0;
    offer.route_count = 1;
    offer.routes[0] = mastervpn_core::openvpn::abi::Route {
        network: offer.dns[0].address,
        prefix: 32,
        metric: -1,
        exclude: 0,
    };
    observed.borrow_mut().tun_offer = offer;
    let sequence = |record: &LogRecord| record.sequence.parse::<u64>().unwrap();
    let logged = crate::logging::everything().last().map_or(0, sequence);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    assert_eq!(observed.borrow().tun_approvals, [7]);
    // Every selected IPv4 network uses the tunnel; the IPv6 ones are blocked.
    let (destinations, blocked) = host.backend.applied_routes.clone().unwrap();
    let selected: Vec<_> = host
        .routes
        .destinations()
        .iter()
        .copied()
        .filter(|route| route.addr().is_ipv4())
        .collect();
    assert!(selected.len() > 1);
    assert_eq!(destinations, selected);
    assert!(!blocked.is_empty() && blocked.iter().all(|route| route.addr().is_ipv6()));
    assert!(crate::logging::everything().iter().any(|record| {
        sequence(record) > logged
            && record.source == "engine"
            && record.message.contains("offered no route")
            && record.message.contains("0 IPv6")
    }));
    host.verify().await.unwrap();
    host.finish().await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_resolver_outside_the_selection_is_routed_through_the_tunnel() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    // One selected address; the server's resolver 10.8.0.1 is not in it.
    host.routes = RoutePlan::from_destinations(&["192.0.2.7/32".parse().unwrap()]).unwrap();
    host.policy = GuardPolicy::openvpn(&host.routes, &host.target).unwrap();
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    let (destinations, blocked) = host.backend.applied_routes.clone().unwrap();
    assert_eq!(
        destinations,
        [
            "10.8.0.1/32".parse().unwrap(),
            "192.0.2.7/32".parse().unwrap()
        ]
    );
    assert!(blocked.is_empty());
    host.verify().await.unwrap();
    // The guard keeps protecting the selection only; its DNS drops cover the rest.
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
            .unwrap();
    assert_eq!(
        record["guard"]["destinations"],
        serde_json::json!(["192.0.2.7/32"])
    );
    assert_eq!(
        record["guard"]["dns"]["servers"],
        serde_json::json!(["10.8.0.1"])
    );
    host.finish().await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn a_names_only_selection_routes_just_the_assigned_resolvers() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    host.routes = RoutePlan::names_only();
    host.policy = GuardPolicy::openvpn(&host.routes, &host.target).unwrap();
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert!(host.approve().await.unwrap());
    assert!(host.negotiate().await.unwrap());
    let (destinations, blocked) = host.backend.applied_routes.clone().unwrap();
    assert_eq!(destinations, ["10.8.0.1/32".parse().unwrap()]);
    assert!(blocked.is_empty());
    host.verify().await.unwrap();
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
            .unwrap();
    assert_eq!(record["guard"]["destinations"], serde_json::json!([]));
    host.finish().await.unwrap();
    assert!(host.journal.record().is_none());
}

#[tokio::test]
async fn failed_negotiation_never_hands_off_and_retains_recoverable_guard() {
    for stage in [
        "policy",
        "dns_available",
        "create_tun",
        "inspect_tun",
        "address",
        "activate",
        "verify_addresses",
        "apply_dns",
        "apply_routes",
        "permit_guard",
        "verify_dns",
        "verify_routes",
        "native",
        "cancel",
    ] {
        let directory = Directory::new();
        let (host, observed, cancel) = fixture(&directory);
        observed.borrow_mut().tun_offer = tun_offer(&host.target);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.approve().await.unwrap();
        match stage {
            "policy" => observed.borrow_mut().tun_offer.redirect_ipv6 = 0,
            "native" => observed.borrow_mut().refuse_tun = true,
            "cancel" => cancel.send(true).unwrap(),
            _ => host.backend.fail_at = Some(stage),
        }
        assert!(host.negotiate().await.is_err(), "{stage}");
        assert!(observed.borrow().tun_approvals.is_empty(), "{stage}");
        assert_eq!(observed.borrow().joins, 1, "{stage}");
        assert_eq!(host.backend.guard_state, Some(None), "{stage}");
        assert!(host.journal.record().is_some());
        host.backend.fail_at = None;
        host.finish().await.unwrap();
        assert_eq!(observed.borrow().joins, 1);
        assert!(host.journal.record().is_none());
    }
}

#[tokio::test]
async fn active_tun_rejects_repeated_negotiation_and_retains_cleanup_failures() {
    for stage in [
        "renegotiate",
        "block_guard",
        "inspect_tun",
        "remove_rules",
        "verify_routes_removed",
        "release_guard",
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().tun_offer = tun_offer(&host.target);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.approve().await.unwrap();
        host.negotiate().await.unwrap();
        if stage == "renegotiate" {
            observed.borrow_mut().tun_offer.state = 2;
            observed.borrow_mut().tun_offer.generation += 1;
            assert_eq!(host.negotiate().await, Err(EngineError::OpenVpn));
            assert_eq!(observed.borrow().tun_approvals, [7]);
            assert_eq!(host.backend.guard_state, Some(None));
        } else {
            host.backend.fail_at = Some(stage);
            assert!(host.finish().await.is_err(), "{stage}");
        }
        assert_eq!(observed.borrow().joins, 1);
        assert!(host.journal.record().is_some());
        host.backend.fail_at = None;
        host.finish().await.unwrap();
        assert!(host.journal.record().is_none());
    }
}

#[tokio::test]
async fn recovery_refuses_a_live_tun_and_cleans_absent_devices_without_core() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    host.stop();
    assert_eq!(
        cleanup(&mut host.backend, &mut host.journal, &mut None, true).await,
        Err(EngineError::ProtectionRetained)
    );
    assert_eq!(host.backend.guard_state, Some(None));
    assert!(host.tunnel.is_some());
    // Closing all process descriptors removes the nonpersistent device/routes.
    // A reopened host must still clean rules and verify resolver disappearance.
    host.backend.clear_dns(42, host.policy.dns().unwrap()).await;
    let device = host.tunnel.take().unwrap().device;
    host.backend.close_tun(device);
    let mut backend = std::mem::take(&mut host.backend);
    drop(host);
    let mut journal = Journal::open_transport(&directory.path).unwrap();
    cleanup(&mut backend, &mut journal, &mut None, true)
        .await
        .unwrap();
    assert!(journal.record().is_none());
    assert_eq!(backend.guard_state, None);
    assert_eq!(observed.borrow().joins, 1);
}

#[tokio::test]
async fn failed_tun_intent_commit_prevents_creation_and_drop_joins_before_unlock() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    host.approve().await.unwrap();
    std::fs::create_dir(directory.path.join("device.pending")).unwrap();
    assert_eq!(host.negotiate().await, Err(EngineError::JournalIo));
    assert!(!host.backend.history.contains(&"create_tun"));
    assert!(observed.borrow().tun_approvals.is_empty());
    assert_eq!(observed.borrow().joins, 1);
    std::fs::remove_dir(directory.path.join("device.pending")).unwrap();
    host.finish().await.unwrap();
    drop(host);
    assert!(
        Journal::open_transport(&directory.path)
            .unwrap()
            .record()
            .is_none()
    );

    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    drop(host);
    assert_eq!(observed.borrow().joins, 1);
    assert!(
        Journal::open_transport(&directory.path)
            .unwrap()
            .record()
            .is_some()
    );
}

#[tokio::test]
async fn verifies_owned_guard_and_routes_before_approval_then_joins_before_release() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    assert_eq!(observed.borrow().starts, 1);
    assert_eq!(host.backend.guard_state, Some(None));
    assert_eq!(
        host.backend.history,
        [
            "routes_available",
            "guard_available",
            "arm_guard",
            "routes_available",
            "verify_guard"
        ]
    );
    assert!(host.approve().await.unwrap());
    assert_eq!(
        observed.borrow().approvals,
        [(3, routing::table_id(host.id).get())]
    );
    assert!(!host.approve().await.unwrap());
    assert!(host.journal.record().is_some());
    host.finish().await.unwrap();
    assert_eq!(observed.borrow().joins, 1);
    assert!(host.journal.record().is_none() && host.backend.guard_state.is_none());
    assert_eq!(
        &host.backend.history[host.backend.history.len() - 2..],
        ["verify_routes_removed", "release_guard"]
    );
    drop(host);
    assert_eq!(observed.borrow().joins, 1);
}

#[tokio::test]
async fn rejection_cancellation_and_policy_loss_never_release_the_socket_or_guard() {
    for failure in [
        "target",
        "namespace",
        "engine",
        "cancel",
        "routes_available",
        "verify_guard",
    ] {
        let directory = Directory::new();
        let (host, observed, cancel) = fixture(&directory);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        match failure {
            "target" => observed.borrow_mut().offer.target.port += 1,
            "namespace" => observed.borrow_mut().offer.namespace_inode += 1,
            "engine" => observed.borrow_mut().refuse = true,
            "cancel" => cancel.send(true).unwrap(),
            stage => host.backend.fail_at = Some(stage),
        }
        assert!(host.approve().await.is_err(), "{failure}");
        assert!(observed.borrow().approvals.is_empty());
        assert_eq!(observed.borrow().joins, 1);
        assert!(host.journal.record().is_some());
        assert_eq!(host.backend.guard_state, Some(None));
        assert!(!host.backend.history.contains(&"release_guard"));
        assert!(matches!(
            Journal::open_transport(&directory.path),
            Err(EngineError::JournalInUse)
        ));
        drop(host);
        assert!(
            Journal::open_transport(&directory.path)
                .unwrap()
                .record()
                .is_some()
        );
    }
}

#[tokio::test]
async fn failed_setup_and_cleanup_preserve_recovery_evidence() {
    for stage in [
        "routes_available",
        "guard_available",
        "arm_guard",
        "verify_guard",
    ] {
        let directory = Directory::new();
        let (mut host, observed, _cancel) = fixture(&directory);
        host.backend.fail_at = Some(stage);
        assert!(host.begin(1000, &profile_ref()).await.is_err());
        assert_eq!(observed.borrow().starts, 0);
        assert_eq!(observed.borrow().joins, 1);
        let committed = matches!(stage, "arm_guard" | "verify_guard");
        assert_eq!(
            Journal::open_transport(&directory.path)
                .unwrap()
                .record()
                .is_some(),
            committed
        );
    }
    for stage in ["verify_routes_removed", "release_guard"] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.backend.fail_at = Some(stage);
        assert!(host.finish().await.is_err());
        assert_eq!(observed.borrow().joins, 1);
        assert!(host.journal.record().is_some());
        assert_eq!(host.backend.guard_state, Some(None));
    }
}

#[test]
fn ipv4_only_openvpn_guards_carry_the_ipv6_block() {
    let source = include_str!("../../../../../experiments/openvpn/fixture.ovpn");
    let profile = OpenVpnProfile::parse(source.to_string().into()).unwrap();
    let target = profile.remotes()[0].numeric_target().unwrap();
    let all_but_lan = RoutePlan::from_destinations(&[
        "0.0.0.0/1".parse().unwrap(),
        "128.0.0.0/2".parse().unwrap(),
        "193.0.0.0/8".parse().unwrap(),
    ])
    .unwrap();
    assert_eq!(all_but_lan.blocked().len(), 9);
    let guarded =
        serde_json::to_value(GuardPolicy::openvpn(&all_but_lan, &target).unwrap()).unwrap();
    assert_eq!(guarded["blocked"].as_array().unwrap().len(), 9);
    let dual =
        RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
            .unwrap();
    let guarded = serde_json::to_value(GuardPolicy::openvpn(&dual, &target).unwrap()).unwrap();
    assert!(guarded.get("blocked").is_none());
}

#[test]
fn local_network_access_leaves_only_attached_private_networks_off_the_tunnel() {
    let input = |allow_lan| mastervpn_ipc::OpenVpnInput {
        dns: None,
        domains: None,
        source: include_str!("../../../../../experiments/openvpn/fixture.ovpn")
            .to_owned()
            .into(),
        remote: Some(0),
        allow_bootstrap_dns: false,
        allow_legacy_crypto: false,
        destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
        allow_lan,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        username: "synthetic-user".to_owned().into(),
        password: "synthetic-password".to_owned().into(),
        response: Default::default(),
        allow_proxy_basic: false,
        web_sign_in: None,
        proxy_username: Default::default(),
        proxy_password: Default::default(),
    };
    let lan: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
    let carried = |configuration: &Configuration, address: &str| {
        let address: std::net::IpAddr = address.parse().unwrap();
        configuration
            .routes
            .destinations()
            .iter()
            .any(|prefix| prefix.contains(&address))
    };
    let refused = Configuration::parse_excluding(input(false), &[lan]).unwrap();
    assert!(carried(&refused, "192.168.1.20"));
    let allowed = Configuration::parse_excluding(input(true), &[lan]).unwrap();
    assert!(!carried(&allowed, "192.168.1.20"));
    assert!(carried(&allowed, "192.168.2.20"));
    assert!(carried(&allowed, "8.8.8.8"));
    assert!(carried(&allowed, "2001:db8::1"));
}

#[tokio::test(start_paused = true)]
async fn a_session_survives_a_resolver_restart_and_cleans_up_without_one() {
    use crate::wireguard::dns::current::{CurrentResolver, RESTART_GRACE, tests::Machine};
    let directory = Directory::new();
    let machine = Machine::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    host.backend.resolver = Some(CurrentResolver::new(machine.clone()));
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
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
    host.finish().await.unwrap();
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
        let (mut host, observed, _cancel) = fixture(&directory);
        host.backend.resolver = Some(CurrentResolver::new(machine.clone()));
        observed.borrow_mut().tun_offer = tun_offer(&host.target);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.approve().await.unwrap();
        host.negotiate().await.unwrap();
        obstruct(&machine);
        assert!(host.verify().await.is_err());
        host.finish().await.unwrap();
        assert!(!host.backend.has_link());
        assert_eq!(host.backend.guard_state, None);
        assert!(host.journal.record().is_none());
    }
}
