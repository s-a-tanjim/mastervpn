use super::*;
use crate::executor::{Executor, Handle};
use mastervpn_core::connection::model::{
    ConnectionPhase, FailureCode, ProtectionMode, ProtectionState,
};
use std::time::Duration;

pub(super) async fn phase(handle: &Handle<Configuration>, desired: ConnectionPhase) {
    let mut snapshots = handle.snapshots.clone();
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if snapshots.borrow_and_update().phase == desired {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {desired:?}, got {:?}",
            handle.snapshots.borrow().phase
        )
    });
}

#[tokio::test(start_paused = true)]
async fn a_connected_session_waits_for_its_resolver() {
    use crate::wireguard::dns::current::{CurrentResolver, tests::Machine};
    let directory = Directory::new();
    let machine = Machine::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    host.backend.resolver = Some(CurrentResolver::new(machine.clone()));
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    observed.borrow_mut().connect_on_tun = true;
    let platform = super::super::session::Session::new(host, 1000, |_: &Configuration| {
        panic!("the session must not need another engine")
    });
    let (handle, executor) = Executor::new(1000, platform).unwrap();
    let controls = async {
        handle
            .connect(
                1000,
                profile_ref(),
                ProtectionMode::WhileActive,
                configuration(),
            )
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::Connected).await;
        machine.hang();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(handle.snapshots.borrow().phase, ConnectionPhase::Connected);
        tokio::time::sleep(Duration::from_secs(20)).await;
        let ended = handle.snapshots.borrow().clone();
        assert_eq!(ended.phase, ConnectionPhase::Failed);
        assert_eq!(ended.protection, ProtectionState::Blocking);
        handle
            .disconnect(1000, ended.session.unwrap().id)
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        drop(handle);
    };
    tokio::join!(controls, executor.run());
}

#[tokio::test]
async fn shared_executor_reconnects_with_fresh_engine_under_retained_guard() {
    for reported_first in [true, false] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        let proposal = tun_offer(&host.target);
        observed.borrow_mut().tun_offer = proposal;
        observed.borrow_mut().connect_on_tun = true;
        let offer = observed.borrow().offer;
        let engines = Rc::new(RefCell::new(vec![observed.clone()]));
        let log = engines.clone();
        let journal = directory.path.clone();
        let platform = super::super::session::Session::new(host, 1000, move |_: &Configuration| {
            // The old native engine was joined before forgetting its TUN/DNS record.
            assert_eq!(log.borrow().last().unwrap().borrow().joins, 1);
            let record: serde_json::Value =
                serde_json::from_slice(&std::fs::read(journal.join("device.json")).unwrap())
                    .unwrap();
            assert_eq!(record["version"], 7);
            assert!(record["interfaceIndex"].is_null());
            assert!(record["guard"]["dns"].is_null());
            let observed = Rc::new(RefCell::new(Observed {
                offer,
                tun_offer: proposal,
                connect_on_tun: true,
                ..Default::default()
            }));
            log.borrow_mut().push(observed.clone());
            Ok(Engine {
                observed,
                journal: journal.clone(),
            })
        });
        let (handle, executor) = Executor::new(1000, platform).unwrap();
        let profile = profile_ref();
        let controls = async {
            handle
                .connect(
                    1000,
                    profile.clone(),
                    ProtectionMode::WhileActive,
                    configuration(),
                )
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Connected).await;
            let original = handle.snapshots.borrow().clone();
            let saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(directory.path.join("device.json")).unwrap())
                    .unwrap();
            assert_eq!(
                saved["session"]["sessionId"],
                original.session.as_ref().unwrap().id
            );
            // A native interruption must go through cleanup and a new handle.
            // Core may close its tunnel before it reports the connection ended,
            // as on a keepalive timeout; neither order is a policy violation.
            if reported_first {
                observed.borrow_mut().snapshot.connected = 0;
                observed.borrow_mut().snapshot.phase = 2;
                observed.borrow_mut().snapshot.event = 1;
            }
            observed.borrow_mut().tun_offer.state = 7;
            phase(&handle, ConnectionPhase::Reconnecting).await;
            phase(&handle, ConnectionPhase::Connected).await;
            let current = handle.snapshots.borrow().clone();
            assert_eq!(current.session, original.session);
            assert_eq!(current.retry_count, 1);
            assert_eq!(engines.borrow().len(), 2);
            assert!(current.statistics.is_some());
            assert_eq!(observed.borrow().joins, 1);
            handle
                .disconnect(1000, current.session.unwrap().id)
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        let (_, final_state) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(final_state.protection, ProtectionState::Off);
        assert!(!directory.path.join("device.json").exists());
        for engine in engines.borrow().iter() {
            let value = engine.borrow();
            assert_eq!(value.starts, 1);
            assert_eq!(value.joins, 1);
            assert_eq!(value.tun_approvals, [7]);
        }
    }
}

#[tokio::test]
async fn pending_session_cancellation_and_controller_loss_join_before_cleanup() {
    for disconnect in [true, false] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        let platform = super::super::session::Session::new(
            host,
            1000,
            |_: &Configuration| -> Result<Engine, EngineError> {
                panic!("cancellation must not create another engine")
            },
        );
        let (handle, executor) = Executor::new(1000, platform).unwrap();
        let controls = async {
            handle
                .connect(
                    1000,
                    profile_ref(),
                    ProtectionMode::WhileActive,
                    configuration(),
                )
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Authenticating).await;
            // Let the VerifyPolicy future start waiting on the native engine.
            tokio::time::sleep(Duration::from_millis(30)).await;
            if disconnect {
                let session = handle
                    .snapshots
                    .borrow()
                    .session
                    .as_ref()
                    .unwrap()
                    .id
                    .clone();
                handle.disconnect(1000, session).await.unwrap();
                phase(&handle, ConnectionPhase::Disconnected).await;
            }
            drop(handle);
        };
        let (_, final_state) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(observed.borrow().starts, 1);
        assert_eq!(observed.borrow().joins, 1);
        assert_eq!(directory.path.join("device.json").exists(), !disconnect);
        if disconnect {
            assert_eq!(final_state.protection, ProtectionState::Off);
        } else {
            assert_eq!(final_state.protection, ProtectionState::Blocking);
            assert_eq!(final_state.failure, Some(FailureCode::ControllerStopped));
            assert_eq!(final_state.phase, ConnectionPhase::Failed);
            // Owned tunnel resources are gone; the independently retained guard
            // and saved owner still require an explicit release after restart.
            let reopened = Journal::open_transport(&directory.path).unwrap();
            reopened
                .record()
                .unwrap()
                .session
                .as_ref()
                .unwrap()
                .manager()
                .unwrap();
        }
    }
}

#[tokio::test]
async fn static_challenge_transport_failure_never_restarts_or_reuses_pinned_credentials() {
    for connected in [false, true] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        if connected {
            observed.borrow_mut().tun_offer = tun_offer(&host.target);
            observed.borrow_mut().connect_on_tun = true;
        } else {
            observed.borrow_mut().snapshot.failure = 1;
        }
        let platform = super::super::session::Session::new(
            host,
            1000,
            |_: &Configuration| -> Result<Engine, EngineError> {
                panic!("one-time response must never construct a replacement engine")
            },
        );
        let (handle, executor) = Executor::new(1000, platform).unwrap();
        let profile = profile_ref();
        let config = Configuration::parse(mastervpn_ipc::OpenVpnInput {
            dns: None,
            domains: None,
            source: format!(
                "{}\nstatic-challenge 'Code' 0\n",
                configuration().profile().source().as_str()
            )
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
            response: "synthetic-code".to_owned().into(),
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: Default::default(),
            proxy_password: Default::default(),
        })
        .unwrap();
        let controls = async {
            handle
                .connect(1000, profile.clone(), ProtectionMode::WhileActive, config)
                .await
                .unwrap();
            if connected {
                phase(&handle, ConnectionPhase::Connected).await;
                observed.borrow_mut().snapshot.connected = 0;
                observed.borrow_mut().snapshot.failure = 1;
            }
            phase(&handle, ConnectionPhase::Failed).await;
            let snapshot = handle.snapshots.borrow().clone();
            assert_eq!(snapshot.retry_count, 0);
            assert_eq!(snapshot.failure, Some(FailureCode::Transport));
            assert_eq!(snapshot.protection, ProtectionState::Blocking);
            assert_eq!(observed.borrow().joins, 1);
            assert!(
                handle
                    .connect(1000, profile, ProtectionMode::WhileActive, configuration())
                    .await
                    .is_err()
            );
            let record = std::fs::read_to_string(directory.path.join("device.json")).unwrap();
            assert!(!record.contains("synthetic") && !record.contains("static-challenge"));
            handle
                .disconnect(1000, snapshot.session.unwrap().id)
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn authentication_events_never_retry_or_replay_credentials() {
    for (event, auth_state, failure) in [
        (2, 0, FailureCode::UnsupportedConfiguration),
        (3, 0, FailureCode::AuthenticationRejected),
        (1, 3, FailureCode::SignInDisabled),
        (1, 4, FailureCode::PolicyVerificationFailed),
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().snapshot.event = event;
        observed.borrow_mut().auth_state = auth_state;
        let platform = super::super::session::Session::new(
            host,
            1000,
            |_: &Configuration| -> Result<Engine, EngineError> {
                panic!("authentication must not retry")
            },
        );
        let (handle, executor) = Executor::new(1000, platform).unwrap();
        let controls = async {
            handle
                .connect(
                    1000,
                    profile_ref(),
                    ProtectionMode::WhileActive,
                    configuration(),
                )
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Failed).await;
            assert_eq!(handle.snapshots.borrow().failure, Some(failure));
            assert_eq!(handle.snapshots.borrow().retry_count, 0);
            let session = handle
                .snapshots
                .borrow()
                .session
                .as_ref()
                .unwrap()
                .id
                .clone();
            handle.disconnect(1000, session).await.unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(observed.borrow().joins, 1);
        assert!(observed.borrow().approvals.is_empty());
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn retained_cleanup_failure_cannot_authorize_retry_or_discard_recovery_metadata() {
    for stage in [
        "block_guard",
        "inspect_tun",
        "remove_rules",
        "verify_routes_removed",
        "verify_guard",
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().tun_offer = tun_offer(&host.target);
        let mut host = host.begin(1000, &profile_ref()).await.unwrap();
        host.approve().await.unwrap();
        host.negotiate().await.unwrap();
        let record = std::fs::read(directory.path.join("device.json")).unwrap();
        host.backend.fail_at = Some(stage);
        assert!(host.reconcile(false).await.is_err(), "{stage}");
        assert!(!host.retry_ready, "{stage}");
        assert_eq!(observed.borrow().joins, 1);
        assert_eq!(
            std::fs::read(directory.path.join("device.json")).unwrap(),
            record
        );
        assert!(!host.backend.history.contains(&"release_guard"));
        host.backend.fail_at = None;
        host.finish().await.unwrap();
        assert!(host.journal.record().is_none());
    }
}

#[tokio::test]
async fn retry_rechecks_guard_and_owner_before_resetting_tun_journal() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let profile = profile_ref();
    let mut host = host.begin(1000, &profile).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    host.reconcile(false).await.unwrap();
    assert!(host.retry_ready);
    assert!(host.engine.is_none() && host.tunnel.is_none());
    assert_eq!(host.backend.guard_state, Some(None));
    let record = std::fs::read(directory.path.join("device.json")).unwrap();
    assert_eq!(
        host.prepare(1001, host.id, &profile).await,
        Err(EngineError::SessionOwnership)
    );
    host.backend.guard_state = None;
    assert_eq!(
        host.prepare(1000, host.id, &profile).await,
        Err(EngineError::FirewallVerification)
    );
    assert_eq!(
        std::fs::read(directory.path.join("device.json")).unwrap(),
        record
    );
    host.backend.guard_state = Some(None);
    host.prepare(1000, host.id, &profile).await.unwrap();
    let restarted = host.journal.record().unwrap().clone();
    assert_eq!(restarted.interface_index, None);
    assert!(restarted.guard.as_ref().unwrap().dns().is_none());
    assert!(!host.backend.history.contains(&"release_guard"));
    let mut backend = std::mem::take(&mut host.backend);
    drop(host);
    let mut reopened = Journal::open_transport(&directory.path).unwrap();
    assert_eq!(reopened.record(), Some(&restarted));
    cleanup(&mut backend, &mut reopened, &mut None, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn failed_retry_journal_commit_does_not_start_a_replacement_engine() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    observed.borrow_mut().tun_offer = tun_offer(&host.target);
    let profile = profile_ref();
    let mut host = host.begin(1000, &profile).await.unwrap();
    host.approve().await.unwrap();
    host.negotiate().await.unwrap();
    host.reconcile(false).await.unwrap();
    let record = std::fs::read(directory.path.join("device.json")).unwrap();
    // The staged file cannot be opened; the prior durable schema 8 stays usable.
    std::fs::create_dir(directory.path.join("device.pending")).unwrap();
    assert!(host.prepare(1000, host.id, &profile).await.is_err());
    assert!(!host.retry_ready);
    assert!(host.engine.is_none());
    assert_eq!(observed.borrow().starts, 1);
    assert_eq!(observed.borrow().joins, 1);
    assert_eq!(host.backend.guard_state, Some(None));
    assert_eq!(
        std::fs::read(directory.path.join("device.json")).unwrap(),
        record
    );
    std::fs::remove_dir(directory.path.join("device.pending")).unwrap();
    host.finish().await.unwrap();
}

#[tokio::test]
async fn preflight_retry_wait_never_starts_core_or_installs_uncommitted_protection() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    host.backend.fail_at = Some("routes_available");
    let platform = super::super::session::Session::new(
        host,
        1000,
        |_: &Configuration| -> Result<Engine, EngineError> {
            panic!("cancelled preflight must not create another engine")
        },
    );
    let (handle, executor) = Executor::new(1000, platform).unwrap();
    let controls = async {
        handle
            .connect(
                1000,
                profile_ref(),
                ProtectionMode::WhileActive,
                configuration(),
            )
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::Reconnecting).await;
        assert_eq!(handle.snapshots.borrow().protection, ProtectionState::Off);
        assert!(!handle.snapshots.borrow().cleanup_required);
        assert_eq!(handle.snapshots.borrow().retry_count, 1);
        let session = handle
            .snapshots
            .borrow()
            .session
            .as_ref()
            .unwrap()
            .id
            .clone();
        handle.disconnect(1000, session).await.unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        drop(handle);
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(controls, executor.run())
    })
    .await
    .unwrap();
    assert_eq!(observed.borrow().starts, 0);
    assert_eq!(observed.borrow().joins, 1);
    assert!(!directory.path.join("device.json").exists());
}
