use super::*;
use crate::executor::{Executor, Platform};
use mastervpn_core::connection::{
    Action, ConnectionManager, CounterSample, Effect, Event, ProfileRef, Verification,
    model::{ConnectionPhase, FailureCode, ProtectionState},
};
use tokio::sync::watch;

struct Fake;
impl Platform for Fake {
    type Configuration = wireguard::Configuration;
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
        _: Option<&Self::Configuration>,
        _: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        Ok(None)
    }
}

fn start(manager: ConnectionManager) -> (Controller, tokio::task::JoinHandle<ConnectionSnapshot>) {
    let (handle, executor) = Executor::with_manager(1000, Fake, manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.network = Some(Network::WireGuard(handle));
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
        profile_id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17".into(),
        profile_revision: 1,
        allow_bootstrap_dns: false,
        destinations: None,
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
            source: original, ..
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
