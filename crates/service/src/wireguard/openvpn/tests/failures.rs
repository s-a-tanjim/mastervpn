use super::super::session::Session;
use super::session::phase;
use super::*;
use crate::executor::Executor;
use mastervpn_core::connection::model::{
    ConnectionPhase, FailureCode, ProtectionMode, ProtectionState,
};
use std::time::Duration;

#[tokio::test]
async fn host_observations_keep_typed_causes_and_join_before_retaining_guard() {
    let directory = Directory::new();
    let (host, observed, _cancel) = fixture(&directory);
    let mut host = host.begin(1000, &profile_ref()).await.unwrap();
    observed.borrow_mut().snapshot = Snapshot {
        phase: 4,
        event: 1,
        failure: 3,
        ..Default::default()
    };
    assert_eq!(
        host.observe().await,
        Err(EngineError::OpenVpnFailure(
            FailureCode::CertificateRejected
        ))
    );
    assert_eq!(observed.borrow().joins, 1);
    assert_eq!(host.backend.guard_state, Some(None));
    assert!(host.journal.record().is_some());
    host.finish().await.unwrap();
}

#[tokio::test]
async fn sticky_native_failures_never_become_transport_retries_after_progress() {
    for (code, expected) in [
        (2, FailureCode::AuthenticationRejected),
        (3, FailureCode::CertificateRejected),
        (4, FailureCode::UnsupportedConfiguration),
        (5, FailureCode::PolicyVerificationFailed),
        (6, FailureCode::EngineFailed),
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        // Native's latest event is ordinary progress; its persistent cause owns retry policy.
        observed.borrow_mut().snapshot.event = 1;
        observed.borrow_mut().snapshot.failure = code;
        let session = Session::new(
            host,
            1000,
            |_: &Configuration| -> Result<Engine, EngineError> {
                panic!("a non-retryable native failure must not create another handle")
            },
        );
        let (handle, executor) = Executor::new(1000, session).unwrap();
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
            let failed = handle.snapshots.borrow().clone();
            assert_eq!(failed.failure, Some(expected));
            assert_eq!(failed.retry_count, 0);
            assert_eq!(failed.protection, ProtectionState::Blocking);
            assert_eq!(observed.borrow().joins, 1);
            assert!(observed.borrow().approvals.is_empty());
            assert!(directory.path.join("device.json").exists());
            handle
                .disconnect(1000, failed.session.unwrap().id)
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn failure_during_offer_polling_keeps_cause_instead_of_retrying_closed_metadata() {
    for transport in [true, false] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().fail_on_offer_read = transport;
        observed.borrow_mut().fail_on_tun_read = !transport;
        let session = Session::new(
            host,
            1000,
            |_: &Configuration| -> Result<Engine, EngineError> {
                panic!("a certificate failure must not retry")
            },
        );
        let (handle, executor) = Executor::new(1000, session).unwrap();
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
            let failed = handle.snapshots.borrow().clone();
            assert_eq!(failed.failure, Some(FailureCode::CertificateRejected));
            assert_eq!(failed.retry_count, 0);
            assert_eq!(failed.protection, ProtectionState::Blocking);
            assert_eq!(observed.borrow().joins, 1);
            assert!(observed.borrow().tun_approvals.is_empty());
            assert!(directory.path.join("device.json").exists());
            handle
                .disconnect(1000, failed.session.unwrap().id)
                .await
                .unwrap();
            phase(&handle, ConnectionPhase::Disconnected).await;
            drop(handle);
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(controls, executor.run())
        })
        .await
        .unwrap();
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn transient_native_failures_rebuild_with_fresh_cause_free_handles() {
    for (code, expected) in [
        (1, FailureCode::Transport),
        (7, FailureCode::PeerUnreachable),
    ] {
        let directory = Directory::new();
        let (host, observed, _cancel) = fixture(&directory);
        observed.borrow_mut().snapshot.event = 1;
        observed.borrow_mut().snapshot.failure = code;
        let offer = observed.borrow().offer;
        let target = host.target;
        let next = Rc::new(RefCell::new(Observed {
            offer,
            tun_offer: tun_offer(&target),
            connect_on_tun: true,
            ..Default::default()
        }));
        let next_engine = next.clone();
        let prior = observed.clone();
        let path = directory.path.clone();
        let session = Session::new(host, 1000, move |_: &Configuration| {
            assert_eq!(prior.borrow().joins, 1);
            Ok(Engine {
                observed: next_engine.clone(),
                journal: path.clone(),
            })
        });
        let (handle, executor) = Executor::new(1000, session).unwrap();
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
            let waiting = handle.snapshots.borrow().clone();
            assert_eq!(waiting.failure, Some(expected));
            assert_eq!(waiting.protection, ProtectionState::Blocking);
            phase(&handle, ConnectionPhase::Connected).await;
            let connected = handle.snapshots.borrow().clone();
            assert_eq!(connected.failure, None);
            assert_eq!(connected.retry_count, 1);
            handle
                .disconnect(1000, connected.session.unwrap().id)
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
        assert_eq!(observed.borrow().joins, 1);
        assert_eq!(next.borrow().starts, 1);
        assert_eq!(next.borrow().joins, 1);
    }
}
