use super::*;
use crate::executor::{Executor, Platform};
use mastervpn_core::connection::{
    Action, ConnectionManager, CounterSample, Effect, Event, ProfileRef, Verification,
    model::{ConnectionPhase, FailureCode, ProtectionState},
};
use tokio::sync::watch;

struct Fake<C = wireguard::Configuration>(std::marker::PhantomData<C>);
impl<C> Default for Fake<C> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}
impl<C> Platform for Fake<C> {
    type Configuration = C;
    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Self::Configuration>,
        _: watch::Receiver<bool>,
    ) -> Event {
        match effect.action {
            Action::Prepare { .. } => {
                assert!(config.is_some());
                Event::Prepared
            }
            Action::ArmProtection => Event::ProtectionArmed,
            Action::StartTunnel => Event::TunnelStarted,
            Action::VerifyPolicy => Event::Verified(Verification {
                tunnel_established: true,
                routes_verified: true,
                dns_verified: true,
                ipv6_verified: true,
                protection: ProtectionState::Enforcing,
                statistics: None,
                interface_luid: None,
            }),
            Action::CancelAndReconcile { release_protection } => Event::Reconciled {
                resources_removed: true,
                protection: if release_protection {
                    ProtectionState::Off
                } else {
                    ProtectionState::Blocking
                },
            },
            Action::WaitRetry { .. }
            | Action::WaitAuthentication { .. }
            | Action::AnswerAuthentication { .. } => unreachable!(),
        }
    }
    async fn inspect(
        &mut self,
        _: bool,
        _: crate::executor::Depth,
        _: Option<&Self::Configuration>,
        _: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        Ok(None)
    }
}

fn start(manager: ConnectionManager) -> (Controller, tokio::task::JoinHandle<ConnectionSnapshot>) {
    let (handle, executor) = Executor::with_manager(1000, Fake::default(), manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.wireguard = Some(handle);
    (controller, tokio::spawn(executor.run()))
}

fn request(command: Command) -> Request {
    Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: 19,
        command,
    }
}

fn connect() -> Request {
    request(Command::Connect {
        dns: None,
        domains: None,
        profile_id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17".into(),
        profile_revision: 1,
        allow_bootstrap_dns: false,
        destinations: None,
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        source: zeroize::Zeroizing::new(
            include_str!("../../../tests/fixtures/wireguard-test.conf")
                .replace("vpn.example.com", "192.0.2.2"),
        ),
    })
}

#[tokio::test]
async fn wireguard_destinations_are_validated_before_executor_session_creation() {
    for destinations in [
        vec![],
        vec!["bad-cidr".into()],
        vec!["10.9.0.0/24".into()],
        vec!["0.0.0.0/0".into()],
        vec!["10.8.0.0/24".into(); 257],
    ] {
        let (controller, worker) = start(ConnectionManager::default());
        let mut input = connect();
        if let Command::Connect {
            dns: None,
            source,
            destinations: selected,
            ..
        } = &mut input.command
        {
            **source = source.replace("0.0.0.0/0, ::/0", "10.8.0.0/24, fd00::/64");
            *selected = Some(destinations);
        }
        assert!(matches!(
            controller.handle(1000, input).await.result,
            Err(ErrorCode::InvalidProfile)
        ));
        let snapshot = controller
            .handle(1000, Request::status(1))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap()
            .connection;
        assert!(snapshot.session.is_none());
        assert!(snapshot.routing.is_none());
        drop(controller);
        assert!(worker.await.unwrap().session.is_none());
    }
}

#[tokio::test]
async fn authenticates_parses_and_limits_connect_without_throttling_disconnect() {
    let (controller, worker) = start(ConnectionManager::default());
    assert_eq!(
        controller.request_limit(),
        mastervpn_ipc::frame::MAX_MESSAGE_BYTES
    );
    for uid in [0, 1001] {
        assert!(matches!(
            controller.handle(uid, connect()).await.result,
            Err(ErrorCode::PermissionDenied)
        ));
    }
    assert!(controller.last_connect.lock().unwrap().is_none());
    for command in [
        Command::Authentication {
            session_id: "any".into(),
        },
        Command::AnswerAuthentication {
            session_id: "any".into(),
            challenge_id: "any".into(),
            response: "secret".to_owned().into(),
        },
    ] {
        assert!(matches!(
            controller.handle(1000, request(command)).await.result,
            Err(ErrorCode::NetworkingUnavailable)
        ));
    }
    let accepted = controller.handle(1000, connect()).await;
    assert_eq!(accepted.request_id, 19);
    let status = accepted.result.unwrap().into_status().unwrap();
    assert!(status.tunnel_available);
    let id = status.connection.session.unwrap().id;
    let snapshot = controller.handle(1000, Request::status(20)).await;
    let serialized = serde_json::to_string(&snapshot).unwrap();
    assert!(!serialized.contains("PrivateKey"));
    assert!(!serialized.contains("AQEBAQE"));
    let history = snapshot
        .result
        .unwrap()
        .into_status()
        .unwrap()
        .connection
        .history;
    assert!(!history.events.is_empty());
    assert_eq!(history.events[0].phase, ConnectionPhase::Preparing);
    let history_json = serde_json::to_string(&history).unwrap();
    assert!(!history_json.contains(&id));
    assert!(!history_json.contains("profileId"));
    assert!(matches!(
        controller.handle(1000, connect()).await.result,
        Err(ErrorCode::RateLimited)
    ));
    assert!(matches!(
        controller
            .handle(
                1000,
                request(Command::Disconnect {
                    session_id: uuid::Uuid::new_v4().to_string()
                })
            )
            .await
            .result,
        Err(ErrorCode::StaleSession)
    ));
    assert!(
        controller
            .handle(
                1000,
                request(Command::Disconnect {
                    session_id: id.clone()
                })
            )
            .await
            .result
            .is_ok()
    );
    assert!(
        controller
            .handle(1000, request(Command::Disconnect { session_id: id }))
            .await
            .result
            .is_ok()
    );
    drop(controller);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.phase, ConnectionPhase::Disconnected);
    assert_eq!(stopped.protection, ProtectionState::Off);
    assert_eq!(
        stopped.history.events.last().unwrap().phase,
        ConnectionPhase::Disconnected
    );
}

#[tokio::test]
async fn rejects_invalid_and_unsupported_profiles_before_creating_sessions() {
    for source in [
        "PrivateKey = secret".to_string(),
        include_str!("../../../tests/fixtures/wireguard-test.conf").into(),
        "x".repeat(mastervpn_core::config::MAX_PROFILE_BYTES + 1),
    ] {
        let (controller, worker) = start(ConnectionManager::default());
        let mut request = connect();
        if let Command::Connect {
            dns: None,
            source: original,
            ..
        } = &mut request.command
        {
            **original = source;
        }
        assert!(matches!(
            controller.handle(1000, request).await.result,
            Err(ErrorCode::InvalidProfile)
        ));
        assert!(
            controller
                .handle(1000, Request::status(1))
                .await
                .result
                .unwrap()
                .into_status()
                .unwrap()
                .connection
                .session
                .is_none()
        );
        drop(controller);
        assert!(worker.await.unwrap().session.is_none());
    }
}

#[tokio::test]
async fn authenticates_recovery_without_requiring_profile_resubmission() {
    let id = uuid::Uuid::new_v4();
    let profile = ProfileRef::new("c3222a71-d5b3-4bee-960e-3c4e2a1c6c17", 1).unwrap();
    let (controller, worker) = start(ConnectionManager::recover(1000, id, profile).unwrap());
    assert!(matches!(
        controller.handle(1000, connect()).await.result,
        Err(ErrorCode::RecoveryRequired)
    ));
    assert!(matches!(
        controller
            .handle(
                1001,
                request(Command::Disconnect {
                    session_id: id.to_string()
                })
            )
            .await
            .result,
        Err(ErrorCode::PermissionDenied)
    ));
    assert!(
        controller
            .handle(
                1000,
                request(Command::Disconnect {
                    session_id: id.to_string()
                })
            )
            .await
            .result
            .is_ok()
    );
    drop(controller);
    assert_eq!(worker.await.unwrap().phase, ConnectionPhase::Disconnected);
}

fn connect_openvpn() -> Request {
    request(Command::ConnectOpenVpn {
        profile_id: "5b0f3c1e-9a43-4f7e-8f5e-2d7f0c6a9e11".into(),
        profile_revision: 1,
        configuration: mastervpn_ipc::OpenVpnInput {
            dns: None,
            domains: None,
            source: include_str!("../../../experiments/openvpn/fixture.ovpn")
                .to_owned()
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
        },
    })
}

async fn status(controller: &Controller) -> mastervpn_ipc::ControllerStatus {
    controller
        .handle(1000, Request::status(1))
        .await
        .result
        .unwrap()
        .into_status()
        .unwrap()
}

async fn settled(controller: &Controller, phase: ConnectionPhase) -> ConnectionSnapshot {
    for _ in 0..200 {
        let snapshot = status(controller).await.connection;
        if snapshot.phase == phase {
            return snapshot;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("controller never reached {phase:?}");
}

async fn disconnect(controller: &Controller, session: String) {
    *controller.last_connect.lock().unwrap() = None;
    let request = request(Command::Disconnect {
        session_id: session,
    });
    assert!(controller.handle(1000, request).await.result.is_ok());
    settled(controller, ConnectionPhase::Disconnected).await;
}

#[tokio::test]
async fn packages_are_a_phones_and_refused_with_openvpn_and_remote_access() {
    let (remote, executor) = Executor::with_manager(
        1000,
        Fake::<remote_access::Request>::default(),
        ConnectionManager::default(),
    )
    .unwrap();
    let worker = tokio::spawn(executor.run());
    let (openvpn, openvpn_executor) = Executor::with_manager(
        1000,
        Fake::<openvpn::Configuration>::default(),
        ConnectionManager::default(),
    )
    .unwrap();
    let openvpn_worker = tokio::spawn(openvpn_executor.run());
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.remote = Some(remote);
    controller.networks.openvpn = Some(openvpn);
    let source = r#"{"format":"mastervpn-remote-access","version":1,"protocol":"SSTP","server":"192.0.2.10","sstp":{"port":443}}"#;
    let command = request(Command::ConnectRemoteAccess {
        profile_id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17".into(),
        profile_revision: 1,
        configuration: mastervpn_ipc::RemoteAccessInput {
            source: source.to_owned().into(),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: vec!["org.example.browser".into()],
            destinations: vec!["0.0.0.0/0".into()],
            domains: None,
            dns: None,
            username: "alice".to_owned().into(),
            password: "secret".to_owned().into(),
            code: Default::default(),
        },
    });
    let mut with_openvpn = connect_openvpn();
    if let Command::ConnectOpenVpn { configuration, .. } = &mut with_openvpn.command {
        configuration.apps = vec!["org.example.browser".into()];
    }
    for command in [command, with_openvpn] {
        *controller.last_connect.lock().unwrap() = None;
        assert!(matches!(
            controller.handle(1000, command).await.result,
            Err(ErrorCode::AppRulesUnavailable)
        ));
        assert!(status(&controller).await.connection.session.is_none());
    }
    drop(controller);
    worker.await.unwrap();
    openvpn_worker.await.unwrap();
}

#[tokio::test]
async fn one_controller_offers_both_protocols_but_only_one_owns_the_network() {
    use mastervpn_core::model::Protocol;
    let (wireguard, wireguard_executor) =
        Executor::with_manager(1000, Fake::default(), ConnectionManager::default()).unwrap();
    let (openvpn, openvpn_executor) = Executor::with_manager(
        1000,
        Fake::<openvpn::Configuration>::default(),
        ConnectionManager::default(),
    )
    .unwrap();
    let workers = (
        tokio::spawn(wireguard_executor.run()),
        tokio::spawn(openvpn_executor.run()),
    );
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.wireguard = Some(wireguard);
    controller.networks.openvpn = Some(openvpn);

    let idle = status(&controller).await;
    assert!(idle.tunnel_available);
    assert_eq!(
        idle.supported_protocols,
        [Protocol::WireGuard, Protocol::OpenVPN]
    );
    // Lockdown is enforced only by the system controller, never by a test,
    // and no test has the kernel take the program that marks apps' sockets.
    let connection: Vec<_> = mastervpn_ipc::ControllerFeature::CONNECTION
        .iter()
        .copied()
        .filter(|feature| *feature != mastervpn_ipc::ControllerFeature::AppRules)
        .collect();
    assert_eq!(idle.supported_features, connection);
    assert!(idle.lockdown.is_none());
    assert!(idle.app_rules.is_none());
    let mut apart = connect();
    if let Command::Connect { app_rules, .. } = &mut apart.command {
        *app_rules = Some(mastervpn_ipc::AppMode::Direct);
    }
    let mut named = connect();
    if let Command::Connect { apps, .. } = &mut named.command {
        apps.push("org.example.browser".into());
    }
    for request in [apart, named, request(Command::EnsureAppRules {})] {
        *controller.last_connect.lock().unwrap() = None;
        assert!(matches!(
            controller.handle(1000, request).await.result,
            Err(ErrorCode::AppRulesUnavailable)
        ));
    }
    *controller.last_connect.lock().unwrap() = None;
    for command in [
        Command::SetLockdown {
            enabled: true,
            allow_lan: false,
        },
        Command::PauseLockdown { seconds: 60 },
    ] {
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 5,
            command,
        };
        assert!(matches!(
            controller.handle(1000, request).await.result,
            Err(ErrorCode::NetworkingUnavailable)
        ));
    }

    assert!(controller.handle(1000, connect()).await.result.is_ok());
    let wireguard_session = settled(&controller, ConnectionPhase::Connected)
        .await
        .session
        .unwrap();
    *controller.last_connect.lock().unwrap() = None;
    assert!(matches!(
        controller.handle(1000, connect_openvpn()).await.result,
        Err(ErrorCode::Busy)
    ));
    // The refused attempt must not hide the active session.
    let shown = status(&controller).await.connection;
    assert_eq!(shown.session.unwrap().id, wireguard_session.id);
    disconnect(&controller, wireguard_session.id).await;

    *controller.last_connect.lock().unwrap() = None;
    assert!(
        controller
            .handle(1000, connect_openvpn())
            .await
            .result
            .is_ok()
    );
    let openvpn_session = settled(&controller, ConnectionPhase::Connected)
        .await
        .session
        .unwrap();
    assert_eq!(
        openvpn_session.profile_id,
        "5b0f3c1e-9a43-4f7e-8f5e-2d7f0c6a9e11"
    );
    *controller.last_connect.lock().unwrap() = None;
    assert!(matches!(
        controller.handle(1000, connect()).await.result,
        Err(ErrorCode::Busy)
    ));
    // Disconnect reaches the engine that owns the session.
    disconnect(&controller, openvpn_session.id).await;

    drop(controller);
    let (wireguard, openvpn) = (workers.0.await.unwrap(), workers.1.await.unwrap());
    for stopped in [wireguard, openvpn] {
        assert_eq!(stopped.phase, ConnectionPhase::Disconnected);
        assert_eq!(stopped.protection, ProtectionState::Off);
    }
}

/// Fake polkit: UID 1000 and 1001 are at the active session; 2000 is remote.
fn local_session(peer: Peer) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
    Box::pin(async move { peer.pid.is_some() && matches!(peer.uid, 0 | 1000 | 1001) })
}

#[tokio::test]
async fn shared_access_authorizes_each_change_and_lets_any_authorized_user_disconnect() {
    let mut controller = Controller::shared(local_session);
    assert_eq!(controller.executor_owner(), SHARED_OWNER);
    let (wireguard, executor) = Executor::with_manager(
        controller.executor_owner(),
        Fake::default(),
        ConnectionManager::default(),
    )
    .unwrap();
    let worker = tokio::spawn(executor.run());
    controller.networks.wireguard = Some(wireguard);
    let peer = |uid, pid| Peer { uid, pid };

    // Anyone local may read status, including users polkit would refuse.
    for uid in [2000, 1000] {
        assert!(controller.permits(uid));
        let reply = controller
            .handle_peer(peer(uid, None), Request::status(1))
            .await;
        assert!(
            reply
                .result
                .unwrap()
                .into_status()
                .unwrap()
                .tunnel_available
        );
    }
    // Changes need the authorizer's yes, and a process identity to ask about.
    for refused in [peer(2000, Some(7)), peer(1000, None)] {
        assert!(matches!(
            controller.handle_peer(refused, connect()).await.result,
            Err(ErrorCode::PermissionDenied)
        ));
        assert_eq!(status(&controller).await.connection.session, None);
    }
    assert!(
        controller
            .handle_peer(peer(1000, Some(7)), connect())
            .await
            .result
            .is_ok()
    );
    let session = settled(&controller, ConnectionPhase::Connected)
        .await
        .session
        .unwrap();

    // A refused user cannot disconnect it; another authorized user can.
    let disconnect = || {
        request(Command::Disconnect {
            session_id: session.id.clone(),
        })
    };
    assert!(matches!(
        controller
            .handle_peer(peer(2000, Some(8)), disconnect())
            .await
            .result,
        Err(ErrorCode::PermissionDenied)
    ));
    assert_eq!(
        settled(&controller, ConnectionPhase::Connected)
            .await
            .session
            .unwrap()
            .id,
        session.id
    );
    assert!(
        controller
            .handle_peer(peer(1001, Some(9)), disconnect())
            .await
            .result
            .is_ok()
    );
    settled(&controller, ConnectionPhase::Disconnected).await;

    drop(controller);
    worker.await.unwrap();
}

/// An engine whose server holds every connection for a web sign-in.
#[cfg(target_os = "linux")]
struct HeldForSignIn;
#[cfg(target_os = "linux")]
impl Platform for HeldForSignIn {
    type Configuration = openvpn::Configuration;
    fn sign_in(config: &Self::Configuration) -> Option<&crate::sign_in::SignIn> {
        config.sign_in().map(AsRef::as_ref)
    }
    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Self::Configuration>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        if effect.action != Action::StartTunnel {
            return Fake::default().execute(effect, config, cancel).await;
        }
        let sign_in = config.and_then(Self::sign_in).unwrap();
        let page = mastervpn_core::openvpn::web_sign_in::SignInPage::from_url(
            "https://login.example.com/start",
        );
        sign_in.begin(page.unwrap(), None).unwrap();
        let mut look = tokio::time::interval(std::time::Duration::from_millis(5));
        loop {
            tokio::select! {
                _ = cancel.changed() => {
                    sign_in.end();
                    return Event::Failed(FailureCode::SignInTimedOut);
                }
                _ = look.tick() => {
                    if let Some(request) = sign_in.requested() {
                        sign_in.opened(request.reply);
                    }
                }
            }
        }
    }
    async fn inspect(
        &mut self,
        _: bool,
        _: crate::executor::Depth,
        _: Option<&Self::Configuration>,
        _: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_sign_in_page_opens_for_who_started_the_session_in_both_kinds_of_access() {
    for shared in [false, true] {
        let mut controller = if shared {
            Controller::shared(local_session)
        } else {
            Controller::new(1000).unwrap()
        };
        let (handle, executor) = Executor::with_manager(
            controller.executor_owner(),
            HeldForSignIn,
            ConnectionManager::default(),
        )
        .unwrap();
        let worker = tokio::spawn(executor.run());
        controller.networks.openvpn = Some(handle);
        let peer = |uid| Peer { uid, pid: Some(7) };
        let connect = || {
            let mut request = connect_openvpn();
            let Command::ConnectOpenVpn { configuration, .. } = &mut request.command else {
                unreachable!()
            };
            configuration.web_sign_in =
                Some(mastervpn_core::model::OpenVpnWebSignIn { sites: Vec::new() });
            request
        };
        let started = controller.handle_peer(peer(1000), connect()).await;
        assert!(started.result.is_ok());
        let session = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let shown = status(&controller).await.connection;
                if shown.web_sign_in.is_some() {
                    break shown.session.unwrap().id;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let open = |approve| {
            request(Command::OpenSignIn {
                session_id: session.clone(),
                host: "login.example.com".into(),
                approve,
            })
        };
        // Connecting again keeps the session, and whose it is.
        *controller.last_connect.lock().unwrap() = None;
        let again = controller.handle_peer(peer(1001), connect()).await;
        assert_eq!(again.result.is_ok(), shared);
        for uid in [0, 1001, 2000] {
            assert!(matches!(
                controller.handle_peer(peer(uid), open(true)).await.result,
                Err(ErrorCode::PermissionDenied)
            ));
        }
        assert!(matches!(
            controller.handle_peer(peer(1000), open(false)).await.result,
            Err(ErrorCode::SignInNotApproved)
        ));
        let Ok(Reply::SignIn(page)) = controller.handle_peer(peer(1000), open(true)).await.result
        else {
            panic!("the page did not open");
        };
        assert_eq!(page.url.as_str(), "https://login.example.com/start");
        // Any authorized user may still end it.
        let ender = if shared { 1001 } else { 1000 };
        let end = request(Command::Disconnect {
            session_id: session,
        });
        assert!(
            controller
                .handle_peer(peer(ender), end)
                .await
                .result
                .is_ok()
        );
        settled(&controller, ConnectionPhase::Disconnected).await;
        drop(controller);
        worker.await.unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_openvpn_engine_of_another_abi_is_reported_and_never_started() {
    use mastervpn_core::{
        model::{Protocol, UnavailableProtocol, UnavailableReason},
        openvpn::abi::ABI_VERSION,
    };
    for (found, fits) in [
        (ABI_VERSION - 1, false),
        (ABI_VERSION, true),
        (ABI_VERSION + 1, false),
    ] {
        let (handle, executor) = Executor::with_manager(
            1000,
            Fake::<openvpn::Configuration>::default(),
            ConnectionManager::default(),
        )
        .unwrap();
        let worker = tokio::spawn(executor.run());
        let mut controller = Controller::new(1000).unwrap();
        controller.networks.openvpn = Some(handle);
        controller
            .networks
            .unavailable
            .extend(openvpn::unavailable(found));

        let idle = status(&controller).await;
        let connected = controller.handle(1000, connect_openvpn()).await.result;
        if fits {
            assert_eq!(idle.supported_protocols, [Protocol::OpenVPN]);
            assert!(idle.unavailable_protocols.is_empty());
            assert!(connected.is_ok());
            let session = settled(&controller, ConnectionPhase::Connected).await;
            disconnect(&controller, session.session.unwrap().id).await;
        } else {
            assert!(idle.supported_protocols.is_empty());
            assert_eq!(
                idle.unavailable_protocols,
                [UnavailableProtocol {
                    protocol: Protocol::OpenVPN,
                    reason: UnavailableReason::EngineNotLoaded,
                }]
            );
            assert!(matches!(connected, Err(ErrorCode::NetworkingUnavailable)));
            assert!(status(&controller).await.connection.session.is_none());
        }
        drop(controller);
        worker.await.unwrap();
    }
}

#[test]
fn a_single_user_controller_never_accepts_root_or_the_shared_principal() {
    for uid in [0, SHARED_OWNER, u32::MAX] {
        assert!(Controller::new(uid).is_err());
    }
    let controller = Controller::new(1000).unwrap();
    assert_eq!(controller.executor_owner(), 1000);
    assert!(controller.permits(1000) && !controller.permits(1001) && !controller.permits(0));
}

/// Every list at the limit its own validator sets, with the longest entries
/// any platform reports.
#[test]
fn the_largest_status_fits_the_clients_reply_limit() {
    use crate::{
        names::state::{DirectServer, DomainState, LookupPolicy},
        other_vpns::{MAX_DOMAINS, MAX_FOUND, OtherVpn, OtherVpns, Reachable},
    };
    use mastervpn_core::{
        connection::{MAX_TRANSITIONS, model::*},
        domain::{DomainExit, DomainRules, MAX_AUTOMATIC, lookup::MAX_RESOLVERS},
        model::{DnsChoice, DnsResolver, Protocol, UnavailableProtocol, UnavailableReason},
        other_vpn::{MAX_ALLOWED, MAX_INTERFACE, OtherVpnProgram},
        policy::RoutePlan,
    };
    let number = || u64::MAX.to_string();
    let long = "a".repeat(63);
    let names = |count: usize| -> Vec<String> {
        (0..count)
            .map(|n| format!("*.{n:063}.{long}.{long}.{}", &long[..61]))
            .collect()
    };
    let address = |n: usize| -> std::net::IpAddr {
        format!("2001:db8:ffff:ffff:ffff:ffff:ffff:{:x}", 0xff00 + n)
            .parse()
            .unwrap()
    };

    let choice = DnsChoice {
        split: true,
        resolvers: (0..MAX_RESOLVERS)
            .map(|n| DnsResolver {
                id: format!("{n:064}"),
                addresses: vec![address(n).to_string()],
                exit: DomainExit::Tunnel,
            })
            .collect(),
        ..Default::default()
    };
    let state = DomainState::with_lookup(
        DomainRules::none(&[]),
        RoutePlan::from_destinations(&["198.51.100.0/24".parse().unwrap()]).unwrap(),
        None,
        LookupPolicy::from_choice(&choice).unwrap(),
    );
    state.set_tunnel_servers(&(0..16).map(address).collect::<Vec<_>>());
    state.set_direct_servers(
        (0..16)
            .map(|n| DirectServer {
                address: address(n),
                index: 1,
                // Windows allows 256 characters; one JSON escapes is longest.
                interface: "\u{1}".repeat(256),
            })
            .collect(),
    );
    state.set_vpn_names(names(2 * MAX_AUTOMATIC));
    state.set_network_names(names(2 * MAX_AUTOMATIC));

    let interface = |n: usize| format!("a-long-name-{n:03}");
    let others = OtherVpns::new((0..MAX_ALLOWED).map(interface).collect()).unwrap();
    let found: Vec<OtherVpn> = (0..MAX_FOUND)
        .map(|n| OtherVpn {
            index: 7,
            luid: 0,
            guid: String::new(),
            untrusted: false,
            generation: None,
            interface: interface(n),
            program: OtherVpnProgram::Tailscale,
            reachable: (n < MAX_ALLOWED).then(|| Reachable {
                networks: vec!["198.51.100.0/24".parse().unwrap()],
                resolvers: Vec::new(),
            }),
            domains: names(MAX_DOMAINS),
        })
        .collect();
    assert!(found.iter().all(OtherVpn::valid));
    others.pin(found);

    let mut routing = DomainState::session_routing(state.routes(), Some(&state), &[]);
    routing.destination_count = u32::MAX;
    routing.domains = Some(DomainActivity {
        patterns: u32::MAX,
        tunnel_addresses: u32::MAX,
        direct_addresses: u32::MAX,
        withheld: u32::MAX,
    });
    routing.other_vpns = others.summary();
    for vpn in &mut routing.other_vpns {
        // Windows' connection names are the longest.
        vpn.interface = "é".repeat(MAX_INTERFACE / 2);
    }
    let dns = routing.dns.as_mut().unwrap();
    assert_eq!(dns.vpn_names.len(), MAX_AUTOMATIC);
    assert_eq!(dns.network_names.len(), MAX_AUTOMATIC);
    assert_eq!(dns.added.len(), MAX_RESOLVERS);
    dns.blocked = u32::MAX;
    for server in dns.tunnel.iter_mut().chain(&mut dns.direct) {
        (server.answered, server.failed) = (u32::MAX, u32::MAX);
    }
    for resolver in &mut dns.added {
        (resolver.answered, resolver.failed) = (u32::MAX, u32::MAX);
    }

    let event = ConnectionTransition {
        sequence: number(),
        elapsed_millis: number(),
        unix_millis: Some(number()),
        phase: ConnectionPhase::AwaitingAuthentication,
        protection: ProtectionState::Enforcing,
        cleanup_required: false,
        retry_count: u32::MAX,
        // The longest name.
        failure: Some(FailureCode::ProxyAuthenticationRejected),
    };
    let connection = ConnectionSnapshot {
        session: Some(SessionIdentity {
            id: uuid::Uuid::max().to_string(),
            profile_id: uuid::Uuid::max().to_string(),
            profile_revision: u32::MAX,
        }),
        phase: event.phase,
        protection: event.protection,
        sequence: number(),
        cleanup_required: false,
        retry_count: u32::MAX,
        failure: event.failure,
        statistics: Some(TrafficStatistics {
            sequence: number(),
            elapsed_millis: number(),
            connected_millis: number(),
            received_bytes: number(),
            sent_bytes: number(),
            download_bytes_per_second: Some(number()),
            upload_bytes_per_second: Some(number()),
            totals_complete: false,
            current: false,
            handshake: Some(HandshakeStatistics {
                handshaken_peers: u32::MAX,
                peer_count: u32::MAX,
                latest_unix_seconds: Some(number()),
            }),
            latency: Some(LatencyStatistics {
                round_trip_micros: Some(u32::MAX),
            }),
            direct: Some(DirectTrafficStatistics {
                received_bytes: number(),
                sent_bytes: number(),
                download_bytes_per_second: Some(number()),
                upload_bytes_per_second: Some(number()),
                totals_complete: false,
            }),
        }),
        history: ConnectionHistory {
            truncated: false,
            events: vec![event; MAX_TRANSITIONS],
        },
        routing: Some(routing),
        web_sign_in: Some(mastervpn_core::connection::model::WebSignInStatus {
            host: "a".repeat(253),
            remaining_seconds: u32::MAX,
            site_count: u32::MAX,
            needs_approval: false,
            open: false,
        }),
        interface_luid: Some(number()),
    };
    let all = [
        Protocol::WireGuard,
        Protocol::OpenVPN,
        Protocol::IKEv2,
        Protocol::L2TP,
        Protocol::PPTP,
        Protocol::SSTP,
        Protocol::AnyConnect,
        Protocol::GlobalProtect,
        Protocol::Fortinet,
    ];
    let protocols = Availability {
        available: all.to_vec(),
        unavailable: all
            .into_iter()
            .map(|protocol| UnavailableProtocol {
                protocol,
                reason: UnavailableReason::UntrustedHelper {
                    path: "/".repeat(256),
                },
            })
            .collect(),
    };
    let reply = Response {
        protocol_version: PROTOCOL_VERSION,
        request_id: u64::MAX,
        result: Ok(Reply::Status(Box::new(super::status(
            connection,
            protocols,
            u32::MAX,
            true,
        )))),
    };
    let size = mastervpn_ipc::frame::encode(&reply).unwrap().len();
    assert!(
        size <= mastervpn_ipc::frame::MAX_REPLY_BYTES * 3 / 4,
        "{size} bytes"
    );
}
