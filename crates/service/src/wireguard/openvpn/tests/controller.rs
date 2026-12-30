use super::super::controller::ControllerPlatform;
use super::*;
use crate::{
    Controller,
    executor::{Executor, Platform},
};
use mastervpn_core::connection::{
    Event,
    model::{ConnectionPhase, FailureCode, ProtectionMode, ProtectionState},
};
use mastervpn_ipc::{Command, ErrorCode, OpenVpnInput, PROTOCOL_VERSION, Request};

fn input(address: &str) -> OpenVpnInput {
    OpenVpnInput {
        dns: None,
        domains: None,
        source: include_str!("../../../../../../experiments/openvpn/fixture.ovpn")
            .replace("198.51.100.1", address)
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
    }
}
fn request(command: Command) -> Request {
    Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: 23,
        command,
    }
}
fn connect(profile: &ProfileRef, address: &str) -> Request {
    request(Command::ConnectOpenVpn {
        profile_id: profile.id(),
        profile_revision: profile.revision(),
        configuration: input(address),
    })
}
fn allow_next(controller: &Controller) {
    *controller.last_connect.lock().unwrap() = None;
}
async fn phase(controller: &Controller, desired: ConnectionPhase) {
    let Some(handle) = &controller.networks.openvpn else {
        panic!("wrong controller")
    };
    super::session::phase(handle, desired).await;
}

#[test]
fn service_input_validates_numeric_selection_credentials_and_challenge_support() {
    let valid = Configuration::parse(input("198.51.100.1")).unwrap();
    assert_eq!(
        valid.target().unwrap().address().to_string(),
        "198.51.100.1:1194"
    );
    assert!(valid.profile().requires_password());
    assert!(!valid.profile().has_static_challenge());
    assert_eq!(
        valid.retry_policy(),
        mastervpn_core::connection::RetryPolicy::Automatic
    );
    assert!(valid.take_response().unwrap().is_empty());
    assert!(valid.take_response().unwrap().is_empty());
    for stage in [
        "host",
        "remote",
        "empty_routes",
        "many_routes",
        "route",
        "user",
        "password",
        "nul",
        "oversize",
        "challenge",
        "unsolicited_response",
        "response_nul",
        "response_size",
        "script",
        "profile",
    ] {
        let mut value = input("198.51.100.1");
        match stage {
            "host" => {
                value.source = value
                    .source
                    .replace("198.51.100.1", "vpn.example.com")
                    .into()
            }
            "remote" => value.remote = Some(1),
            "empty_routes" => value.destinations.clear(),
            "many_routes" => value.destinations = vec!["10.0.0.0/8".into(); 257],
            "route" => value.destinations = vec!["not-a-network".into()],
            "user" => value.username.clear(),
            "password" => value.password.clear(),
            "nul" => value.username.push('\0'),
            "oversize" => value.password = "x".repeat(4097).into(),
            "challenge" => value.source.push_str("\nstatic-challenge 'Enter code' 0\n"),
            "unsolicited_response" => value.response = "synthetic-code".to_owned().into(),
            "response_nul" | "response_size" => {
                value.source.push_str("\nstatic-challenge 'Enter code' 0\n");
                value.response = if stage == "response_nul" {
                    "synthetic\0code".into()
                } else {
                    "x".repeat(4097)
                }
                .into();
            }
            "script" => value.source.push_str("\nup /tmp/untrusted\n"),
            "profile" => {
                value.source = "x"
                    .repeat(mastervpn_core::config::MAX_PROFILE_BYTES + 1)
                    .into()
            }
            _ => unreachable!(),
        }
        assert!(Configuration::parse(value).is_err(), "{stage}");
    }
}

#[test]
fn static_response_is_transferred_once_even_with_concurrent_factory_callers() {
    let mut value = input("198.51.100.1");
    value.source.push_str("\nstatic-challenge 'Enter code' 1\n");
    value.response = "synthetic-code".to_owned().into();
    let config = Configuration::parse(value).unwrap();
    assert_eq!(
        config.retry_policy(),
        mastervpn_core::connection::RetryPolicy::SingleAttempt
    );
    let prompt = config.profile().static_challenge().unwrap();
    assert_eq!(prompt.prompt(), "Enter code");
    assert!(prompt.echo());
    std::thread::scope(|scope| {
        let a = scope.spawn(|| config.take_response());
        let b = scope.spawn(|| config.take_response());
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .find_map(|r| r.as_ref().ok())
                .unwrap()
                .as_str(),
            "synthetic-code"
        );
    });
    assert!(config.take_response().is_err());
}

#[tokio::test]
async fn authenticated_controller_pins_input_and_can_start_a_different_session_after_disconnect() {
    let directory = Directory::new();
    let journal = Journal::open_transport(&directory.path).unwrap();
    let namespace = journal.namespace();
    let engines = Rc::new(RefCell::new(Vec::<Rc<RefCell<Observed>>>::new()));
    let log = engines.clone();
    let path = directory.path.clone();
    let factory = move |config: &Configuration| {
        let target = config.target()?;
        let observed = Rc::new(RefCell::new(Observed {
            offer: TransportOffer {
                state: 1,
                generation: 1,
                target: target.to_abi(),
                socket_cookie: 5,
                namespace_device: namespace.device,
                namespace_inode: namespace.inode,
                ..Default::default()
            },
            tun_offer: tun_offer(&target),
            connect_on_tun: true,
            ..Default::default()
        }));
        assert_eq!(config.username(), "synthetic-user");
        log.borrow_mut().push(observed.clone());
        Ok(Engine {
            observed,
            journal: path.clone(),
        })
    };
    let (platform, manager) =
        ControllerPlatform::new(1000, FakeBackend::default(), journal, factory)
            .await
            .unwrap();
    let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.openvpn = Some(handle);
    let controls = async {
        let profile = profile_ref();
        for uid in [0, 1001] {
            assert!(matches!(
                controller
                    .handle(uid, connect(&profile, "invalid"))
                    .await
                    .result,
                Err(ErrorCode::PermissionDenied)
            ));
        }
        assert!(controller.last_connect.lock().unwrap().is_none());
        assert!(engines.borrow().is_empty());
        let wrong = request(Command::Connect {
            dns: None,
            domains: None,
            profile_id: profile.id(),
            profile_revision: 1,
            source: "secret".to_owned().into(),
            allow_bootstrap_dns: false,
            destinations: None,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
        });
        assert!(matches!(
            controller.handle(1000, wrong).await.result,
            Err(ErrorCode::NetworkingUnavailable)
        ));
        assert!(matches!(
            controller
                .handle(1000, connect(&profile, "vpn.example.com"))
                .await
                .result,
            Err(ErrorCode::InvalidProfile)
        ));
        allow_next(&controller);
        let accepted = controller
            .handle(1000, connect(&profile, "198.51.100.1"))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        assert_eq!(
            accepted.supported_protocols,
            [mastervpn_core::model::Protocol::OpenVPN]
        );
        assert!(matches!(
            controller
                .handle(1000, connect(&profile, "198.51.100.1"))
                .await
                .result,
            Err(ErrorCode::RateLimited)
        ));
        phase(&controller, ConnectionPhase::Connected).await;
        // The desktop shows the session's protected routes from this summary.
        let Some(handle) = &controller.networks.openvpn else {
            unreachable!()
        };
        let routing = handle
            .snapshots
            .borrow()
            .routing
            .clone()
            .expect("session routing");
        assert_eq!(routing.destination_count, 2);
        let first: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
                .unwrap();
        let id = accepted.connection.session.unwrap().id;
        allow_next(&controller);
        // Idempotent Connect cannot substitute the active endpoint/credentials.
        controller
            .handle(1000, connect(&profile, "198.51.100.2"))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        assert_eq!(engines.borrow().len(), 1);
        assert_eq!(
            engines.borrow()[0].borrow().offer.target.remote.bytes[..4],
            [198, 51, 100, 1]
        );
        let response = controller.handle(1000, Request::status(3)).await;
        let encoded = serde_json::to_string(&response).unwrap();
        for secret in [
            "synthetic-user",
            "synthetic-password",
            "BEGIN CERTIFICATE",
            "198.51.100.1",
        ] {
            assert!(!encoded.contains(secret));
        }
        assert!(matches!(
            controller
                .handle(
                    1000,
                    request(Command::Disconnect {
                        session_id: Uuid::new_v4().to_string()
                    })
                )
                .await
                .result,
            Err(ErrorCode::StaleSession)
        ));
        controller
            .handle(1000, request(Command::Disconnect { session_id: id }))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        phase(&controller, ConnectionPhase::Disconnected).await;
        assert!(!directory.path.join("device.json").exists());
        allow_next(&controller);
        let second = controller
            .handle(1000, connect(&profile_ref(), "198.51.100.2"))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        phase(&controller, ConnectionPhase::Connected).await;
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
                .unwrap();
        assert_ne!(saved["deviceId"], first["deviceId"]);
        assert_eq!(
            saved["guard"]["endpoints"],
            serde_json::json!(["198.51.100.2:1194"])
        );
        controller
            .handle(
                1000,
                request(Command::Disconnect {
                    session_id: second.connection.session.unwrap().id,
                }),
            )
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        phase(&controller, ConnectionPhase::Disconnected).await;
        drop(controller);
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        tokio::join!(controls, executor.run())
    })
    .await
    .unwrap();
    assert_eq!(engines.borrow().len(), 2);
    for engine in engines.borrow().iter() {
        assert_eq!(engine.borrow().joins, 1);
    }
}

#[tokio::test]
async fn controller_recovers_saved_owner_without_profile_secrets_or_native_creation() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let profile = profile_ref();
    let mut host = host.begin(1000, &profile).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    host.reconcile(false).await.unwrap();
    let id = host.id.to_string();
    let backend = std::mem::take(&mut host.backend);
    drop(host);
    let factory = |_: &Configuration| -> Result<Engine, EngineError> {
        panic!("recovery must not require an engine or credentials")
    };
    let journal = Journal::open_transport(&directory.path).unwrap();
    assert!(matches!(
        ControllerPlatform::new(1001, FakeBackend::default(), journal, factory).await,
        Err(EngineError::SessionOwnership)
    ));
    let journal = Journal::open_transport(&directory.path).unwrap();
    let (platform, manager) = ControllerPlatform::new(1000, backend, journal, factory)
        .await
        .unwrap();
    let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.openvpn = Some(handle);
    let controls = async {
        let saved = controller
            .handle(1000, Request::status(1))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap()
            .connection;
        assert_eq!(saved.session.unwrap().id, id);
        assert_eq!(saved.phase, ConnectionPhase::Failed);
        assert_eq!(saved.protection, ProtectionState::Degraded);
        assert!(saved.cleanup_required);
        for command in [
            Command::Authentication {
                session_id: id.clone(),
            },
            Command::AnswerAuthentication {
                session_id: id.clone(),
                challenge_id: Uuid::new_v4().to_string(),
                response: "secret".to_owned().into(),
            },
        ] {
            assert!(matches!(
                controller.handle(1000, request(command)).await.result,
                Err(ErrorCode::StaleChallenge)
            ));
        }
        assert!(matches!(
            controller
                .handle(1000, connect(&profile, "198.51.100.1"))
                .await
                .result,
            Err(ErrorCode::RecoveryRequired)
        ));
        assert!(matches!(
            controller
                .handle(
                    1001,
                    request(Command::Disconnect {
                        session_id: id.clone()
                    })
                )
                .await
                .result,
            Err(ErrorCode::PermissionDenied)
        ));
        controller
            .handle(1000, request(Command::Disconnect { session_id: id }))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        phase(&controller, ConnectionPhase::Disconnected).await;
        drop(controller);
    };
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        tokio::join!(controls, executor.run())
    })
    .await
    .unwrap();
    assert!(!directory.path.join("device.json").exists());
    assert_eq!(observed.borrow().joins, 1);
}

#[tokio::test]
async fn native_factory_refusal_leaves_no_guard_or_recovery_record() {
    let directory = Directory::new();
    let journal = Journal::open_transport(&directory.path).unwrap();
    let (platform, manager) = ControllerPlatform::new(
        1000,
        FakeBackend::default(),
        journal,
        |_: &Configuration| -> Result<Engine, EngineError> { Err(EngineError::OpenVpn) },
    )
    .await
    .unwrap();
    let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.openvpn = Some(handle);
    let controls = async {
        controller
            .handle(1000, connect(&profile_ref(), "198.51.100.1"))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        phase(&controller, ConnectionPhase::Failed).await;
        let snapshot = controller
            .handle(1000, Request::status(1))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap()
            .connection;
        assert_eq!(snapshot.protection, ProtectionState::Off);
        assert!(!snapshot.cleanup_required);
        assert!(!directory.path.join("device.json").exists());
        drop(controller);
    };
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        tokio::join!(controls, executor.run())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_exit_node_refuses_before_any_name_is_looked_up() {
    // The server's name, one under a random label, a random one of two, and a proxy's.
    for (options, random) in [
        ("", false),
        ("remote-random-hostname\n", false),
        ("remote-random\nremote vpn2.example.com 1194\n", true),
        ("proto tcp\nhttp-proxy proxy.example.com 3128\n", false),
    ] {
        let directory = Directory::new();
        let mut backend = FakeBackend::default();
        backend.fail_at = Some("pin_other_vpns");
        let factory = |_: &Configuration| -> Result<Engine, EngineError> {
            panic!("a refused connection starts nothing")
        };
        let journal = Journal::open_transport(&directory.path).unwrap();
        let (mut platform, mut manager) = ControllerPlatform::new(1000, backend, journal, factory)
            .await
            .unwrap();
        let request = |approved| {
            let mut input = input("vpn.example.com");
            if options.starts_with("proto") {
                input.source = input.source.replace("proto udp\n", "").into();
            }
            input.source = format!("{options}{}", *input.source).into();
            input.remote = (!random).then_some(0);
            input.allow_bootstrap_dns = approved;
            Configuration::parse(input)
        };
        assert!(request(false).is_err(), "{options}");
        let config = request(true).unwrap();
        let effect = manager
            .connect(1000, profile_ref(), ProtectionMode::WhileActive)
            .unwrap()
            .unwrap();
        // Cancelled, so a lookup would end at once, with another result.
        let (_cancel, cancelled) = watch::channel(true);
        assert!(
            matches!(
                platform.execute(&effect, Some(&config), cancelled).await,
                Event::Failed(FailureCode::TailscaleExitNode)
            ),
            "{options}"
        );
    }
}
