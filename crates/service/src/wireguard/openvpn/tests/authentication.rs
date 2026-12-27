use super::*;
use crate::executor::Executor;
use mastervpn_core::connection::model::{
    ConnectionPhase, FailureCode, ProtectionMode, ProtectionState,
};
use session::phase;
use std::{sync::Arc, time::Duration};

pub(super) fn challenge(observed: &Rc<RefCell<Observed>>, terminal: bool) {
    let mut value = observed.borrow_mut();
    value.auth_state = 2;
    value.snapshot.phase = if terminal { 4 } else { 1 };
    value.snapshot.connected = 0;
    value.snapshot.event = 2;
    value.offer.state = 8;
    value.tun_offer.state = 7;
}

fn no_replay(_: &Configuration) -> Result<Engine, EngineError> {
    panic!("a dynamic exchange must never replay initial credentials through the factory")
}

#[tokio::test]
async fn initial_and_connected_challenges_join_clean_resume_and_reverify() {
    for connected in [false, true] {
        let directory = Directory::new();
        let (mut host, observed, _cancel) = fixture(&directory);
        let next = Rc::new(RefCell::new(Observed {
            offer: observed.borrow().offer,
            tun_offer: tun_offer(&host.target),
            connect_on_tun: true,
            predecessor: Some(Rc::downgrade(&observed)),
            ..Default::default()
        }));
        observed.borrow_mut().continuation = Some(next.clone());
        if connected {
            observed.borrow_mut().tun_offer = tun_offer(&host.target);
            observed.borrow_mut().connect_on_tun = true;
        }
        let mut source = host.engine.take();
        drop(host);
        let (platform, manager) = super::super::controller::ControllerPlatform::new(
            1000,
            FakeBackend::default(),
            Journal::open_transport(&directory.path).unwrap(),
            move |_: &Configuration| {
                Ok(source
                    .take()
                    .expect("continuation must not call the initial factory again"))
            },
        )
        .await
        .unwrap();
        let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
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
            phase(
                &handle,
                if connected {
                    ConnectionPhase::Connected
                } else {
                    ConnectionPhase::Authenticating
                },
            )
            .await;
            challenge(&observed, false);
            // The worker is allowed a bounded, cancellable interval to finish.
            tokio::time::sleep(Duration::from_millis(40)).await;
            challenge(&observed, true);
            phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
            let snapshot = handle.snapshots.borrow().clone();
            let session = snapshot.session.unwrap().id;
            assert_eq!(snapshot.protection, ProtectionState::Blocking);
            assert!(!snapshot.cleanup_required);
            assert_eq!(observed.borrow().auth_joins, 1);
            assert_eq!(observed.borrow().joins, 0);
            assert_eq!(next.borrow().starts, 0);
            let offer = handle.authentication(1000, session.clone()).await.unwrap();
            assert_eq!(offer.challenge.prompt(), "Private server code");
            let saved = std::fs::read_to_string(directory.path.join("device.json")).unwrap();
            assert!(!saved.contains("Private server code") && !saved.contains("synthetic-answer"));
            let token = offer.id.to_string();
            handle
                .answer_authentication(
                    1000,
                    session.clone(),
                    token.clone(),
                    "synthetic-answer".to_owned().into(),
                )
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Connected).await;
            handle
                .answer_authentication(
                    1000,
                    session.clone(),
                    token,
                    "duplicate-must-not-transfer".to_owned().into(),
                )
                .await
                .unwrap();
            assert_eq!(observed.borrow().answers, 1);
            assert_eq!(observed.borrow().joins, 1);
            assert_eq!(next.borrow().starts, 1);
            assert_eq!(next.borrow().tun_approvals, [7]);
            let snapshot = handle.snapshots.borrow().clone();
            assert_eq!(snapshot.session.unwrap().id, session);
            assert_eq!(snapshot.protection, ProtectionState::Enforcing);
            assert_eq!(snapshot.retry_count, 0);
            handle.disconnect(1000, session).await.unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(next.borrow().joins, 1);
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn pending_cookie_is_discarded_on_cancel_controller_loss_and_answer_failure() {
    for outcome in ["cancel", "controller", "answer"] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        let platform = super::super::session::Session::new(host, 1000, no_replay);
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
            phase(&handle, ConnectionPhase::Authenticating).await;
            challenge(&observed, true);
            phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
            let session = handle
                .snapshots
                .borrow()
                .session
                .as_ref()
                .unwrap()
                .id
                .clone();
            if outcome == "answer" {
                let offer = handle.authentication(1000, session.clone()).await.unwrap();
                handle
                    .answer_authentication(
                        1000,
                        session.clone(),
                        offer.id.to_string(),
                        "synthetic-answer".to_owned().into(),
                    )
                    .await
                    .unwrap();
                phase(&handle, ConnectionPhase::Failed).await;
                assert_eq!(
                    handle.snapshots.borrow().failure,
                    Some(FailureCode::Transport)
                );
                assert_eq!(handle.snapshots.borrow().retry_count, 0);
                assert!(
                    handle
                        .connect(1000, profile, ProtectionMode::WhileActive, configuration())
                        .await
                        .is_err()
                );
            }
            if outcome != "controller" {
                handle.disconnect(1000, session).await.unwrap();
                phase(&handle, ConnectionPhase::Disconnected).await;
            }
            drop(handle);
        };
        let (_, final_state) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(observed.borrow().auth_joins, 1);
        assert_eq!(observed.borrow().joins, 1);
        assert_eq!(
            final_state.protection,
            if outcome == "controller" {
                ProtectionState::Blocking
            } else {
                ProtectionState::Off
            }
        );
    }
}

#[tokio::test]
async fn suspension_failure_keeps_cause_and_forbids_automatic_and_explicit_retry() {
    for stage in ["join", "running", "cleanup"] {
        let directory = Directory::new();
        let (mut host, observed, _cancel) = fixture(&directory);
        if stage == "join" {
            observed.borrow_mut().auth_join_failure = Some(EngineError::Timeout);
        }
        if stage == "cleanup" {
            host.backend.fail_at = Some("verify_routes_removed");
        }
        let platform = super::super::session::Session::new(host, 1000, no_replay);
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
            phase(&handle, ConnectionPhase::Authenticating).await;
            challenge(&observed, stage != "running");
            phase(&handle, ConnectionPhase::Failed).await;
            let snapshot = handle.snapshots.borrow().clone();
            assert_eq!(snapshot.retry_count, 0);
            assert_eq!(
                snapshot.failure,
                Some(match stage {
                    "join" => FailureCode::Transport,
                    "running" => FailureCode::PeerUnreachable,
                    _ => FailureCode::CleanupIncomplete,
                })
            );
            assert!(
                handle
                    .authentication(1000, snapshot.session.unwrap().id)
                    .await
                    .is_err()
            );
            assert!(
                handle
                    .connect(1000, profile, ProtectionMode::WhileActive, configuration())
                    .await
                    .is_err()
            );
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(observed.borrow().joins, 1);
        assert!(directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn challenge_during_offer_poll_or_approval_preserves_owner_until_lifecycle_join() {
    for stage in ["transport", "tun", "approval", "tun_approval"] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().challenge_on_offer = stage == "transport";
        observed.borrow_mut().challenge_on_tun = stage == "tun";
        observed.borrow_mut().challenge_on_approval = stage == "approval";
        if stage == "tun_approval" {
            observed.borrow_mut().tun_offer = tun_offer(&host.target);
            observed.borrow_mut().challenge_on_tun_approval = true;
        }
        let platform = super::super::session::Session::new(host, 1000, no_replay);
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
            phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
            assert_eq!(observed.borrow().auth_joins, 1);
            assert_eq!(observed.borrow().joins, 0);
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
        tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert_eq!(observed.borrow().joins, 1);
    }
}

#[tokio::test]
async fn challenge_during_awaited_policy_check_does_not_hide_guard_failure() {
    for lost_guard in [false, true] {
        let directory = Directory::new();
        let (mut host, observed, _cancel) = fixture(&directory);
        host.prepare(1000, Uuid::new_v4(), &profile_ref())
            .await
            .unwrap();
        host.arm().await.unwrap();
        host.start().await.unwrap();
        let gate = Arc::new(tokio::sync::Notify::new());
        host.backend.guard_gate = Some(gate.clone());
        if lost_guard {
            host.backend.guard_state = None;
        }
        let arrival = async {
            tokio::task::yield_now().await;
            challenge(&observed, true);
            gate.notify_one();
        };
        let (result, _) = tokio::join!(host.approve_inner(), arrival);
        assert_eq!(
            result,
            Err(if lost_guard {
                EngineError::FirewallVerification
            } else {
                EngineError::OpenVpnAuthenticationPending
            })
        );
        assert_eq!(observed.borrow().joins, 0);
        assert!(observed.borrow().approvals.is_empty());
        host.finish().await.unwrap();
        assert_eq!(observed.borrow().joins, 1);
    }
}
