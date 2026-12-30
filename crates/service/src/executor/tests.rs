use super::*;
use std::sync::Mutex;
use tokio::sync::Semaphore;
mod authentication;
mod network_changes;

#[derive(Default)]
struct Log {
    events: Vec<&'static str>,
    configs: Vec<u32>,
    guard: bool,
    fail_prepare: Option<FailureCode>,
    inspections: Vec<bool>,
    depths: Vec<Depth>,
    fail_start: u32,
    fail_cleanup: bool,
    lose_guard: bool,
    reconnecting: bool,
    /// As on Windows and macOS.
    cleanup_leaves_guard: bool,
    fail_withdrawal: bool,
    /// Whether each withdrawal succeeded.
    withdrawals: Vec<bool>,
    statistics: Option<CounterSample>,
    inspection_gate: Option<Arc<Semaphore>>,
    // Like the Linux adapters, report a cancelled guard read as lost protection.
    cancelled_inspection_fails: bool,
    challenge: bool,
    answers: usize,
    answer_failure: Option<FailureCode>,
    answer_gate: Option<Arc<Semaphore>>,
}

struct Fake {
    log: Arc<Mutex<Log>>,
    gate: Option<(&'static str, Arc<Semaphore>)>,
}

impl Platform for Fake {
    type Configuration = u32;
    fn routing(config: &u32) -> Option<mastervpn_core::connection::model::SessionRouting> {
        Some(mastervpn_core::connection::model::SessionRouting {
            other_vpns: Vec::new(),
            dns: None,
            domains: None,
            mode: mastervpn_core::model::RoutingMode::Split,
            destination_count: *config,
            local_networks_excluded: false,
            incoming_allowed: false,
        })
    }
    fn cleanup_restores_guard(&self) -> bool {
        !self.log.lock().unwrap().cleanup_leaves_guard
    }
    fn reconnecting(&self) -> bool {
        self.log.lock().unwrap().reconnecting
    }
    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        let mut log = self.log.lock().unwrap();
        let failed = log.fail_withdrawal;
        log.withdrawals.push(!failed);
        if failed {
            Err(std::io::Error::other("refused"))
        } else {
            Ok(())
        }
    }
    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&u32>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        let action = &effect.action;
        let name = match action {
            Action::Prepare { .. } => "prepare",
            Action::ArmProtection => "arm",
            Action::StartTunnel => "start",
            Action::VerifyPolicy => "verify",
            Action::CancelAndReconcile { .. } => "cleanup",
            Action::WaitRetry { .. }
            | Action::WaitAuthentication { .. }
            | Action::AnswerAuthentication { .. } => {
                panic!("executor owns timers and response dispatch")
            }
        };
        self.log.lock().unwrap().events.push(name);
        if self.gate.as_ref().is_some_and(|(stage, _)| *stage == name) {
            let (_, gate) = self.gate.take().unwrap();
            while !*cancel.borrow() {
                cancel.changed().await.unwrap();
            }
            self.log
                .lock()
                .unwrap()
                .events
                .push("cancellation-observed");
            gate.acquire().await.unwrap().forget();
            self.log.lock().unwrap().events.push("old-work-finished");
        }
        let mut log = self.log.lock().unwrap();
        match action {
            Action::Prepare { .. } => {
                log.configs.push(*config.unwrap());
                log.fail_prepare
                    .take()
                    .map_or(Event::Prepared, Event::Failed)
            }
            Action::ArmProtection => {
                log.guard = true;
                Event::ProtectionArmed
            }
            Action::StartTunnel if log.fail_start > 0 => {
                log.fail_start -= 1;
                Event::Failed(FailureCode::Transport)
            }
            Action::StartTunnel => Event::TunnelStarted,
            Action::VerifyPolicy => {
                if log.challenge {
                    log.challenge = false;
                    return Event::AuthenticationRequired {
                        challenge: mastervpn_core::authentication::Challenge::new(
                            "Private provider prompt",
                            false,
                            true,
                        )
                        .unwrap(),
                        resources_removed: true,
                        protection: ProtectionState::Blocking,
                    };
                }
                let mut verification = verification_for_test();
                verification.statistics = log.statistics;
                if !log.guard {
                    verification.protection = ProtectionState::Off;
                }
                Event::Verified(verification)
            }
            Action::CancelAndReconcile { release_protection } => {
                if log.fail_cleanup {
                    return Event::Failed(FailureCode::CleanupIncomplete);
                }
                if *release_protection {
                    log.guard = false;
                    log.events.push("release");
                }
                Event::Reconciled {
                    resources_removed: true,
                    protection: if log.guard {
                        ProtectionState::Blocking
                    } else {
                        ProtectionState::Off
                    },
                }
            }
            _ => unreachable!(),
        }
    }
    async fn answer_authentication(
        &mut self,
        effect: &Effect,
        config: Option<&u32>,
        response: Zeroizing<String>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        assert!(matches!(effect.action, Action::AnswerAuthentication { .. }));
        assert_eq!(config, Some(&1));
        assert_eq!(response.as_str(), "synthetic-response");
        let gate = {
            let mut log = self.log.lock().unwrap();
            log.answers += 1;
            log.events.push("answer-started");
            log.answer_gate.take()
        };
        if let Some(gate) = gate {
            while !*cancel.borrow() {
                cancel.changed().await.unwrap();
            }
            self.log.lock().unwrap().events.push("answer-cancelled");
            gate.acquire().await.unwrap().forget();
            self.log.lock().unwrap().events.push("answer-joined");
        }
        let mut log = self.log.lock().unwrap();
        log.answer_failure
            .take()
            .map_or(Event::AuthenticationResumed, Event::Failed)
    }
    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        _: Option<&u32>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        let gate = self.log.lock().unwrap().inspection_gate.clone();
        if let Some(gate) = gate {
            self.log.lock().unwrap().events.push("inspection-started");
            // Deliberately finish after cancellation: the executor must join and
            // discard this completion before cleanup can mutate the device.
            gate.acquire().await.unwrap().forget();
        }
        let mut log = self.log.lock().unwrap();
        if log.cancelled_inspection_fails && *cancel.borrow() {
            log.events.push("inspection-interrupted");
            return Err(FailureCode::ProtectionLost);
        }
        log.inspections.push(connected);
        log.depths.push(depth);
        if log.lose_guard || (!connected && !log.guard) {
            Err(FailureCode::ProtectionLost)
        } else {
            Ok(if connected { log.statistics } else { None })
        }
    }
}

fn verification_for_test() -> mastervpn_core::connection::Verification {
    mastervpn_core::connection::Verification {
        tunnel_established: true,
        routes_verified: true,
        dns_verified: true,
        ipv6_verified: true,
        protection: ProtectionState::Enforcing,
        statistics: None,
        interface_luid: None,
    }
}

#[tokio::test]
async fn publishes_samples_and_marks_a_slow_inspection_stale_without_losing_command_control() {
    let gate = Arc::new(Semaphore::new(0));
    let log = Arc::new(Mutex::new(Log {
        statistics: Some(CounterSample {
            received_bytes: 100,
            sent_bytes: 20,
            handshake: None,
            latency: None,
            direct: None,
        }),
        inspection_gate: Some(gate.clone()),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    assert_eq!(connected.statistics.as_ref().unwrap().received_bytes, "100");
    assert!(connected.statistics.as_ref().unwrap().current);
    event(&log, "inspection-started").await;
    let mut snapshots = handle.snapshots.clone();
    let stale = tokio::time::timeout(Duration::from_secs(7), async {
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            if snapshot.statistics.as_ref().is_some_and(|s| !s.current) {
                break snapshot;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(stale.phase, ConnectionPhase::Connected);
    assert_eq!(stale.protection, ProtectionState::Enforcing);
    assert!(
        stale
            .statistics
            .unwrap()
            .download_bytes_per_second
            .is_none()
    );
    {
        let mut log = log.lock().unwrap();
        log.statistics.as_mut().unwrap().received_bytes = 200;
        log.inspection_gate = None;
    }
    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            if snapshot
                .statistics
                .as_ref()
                .is_some_and(|s| s.current && s.received_bytes == "200")
            {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    // Hold another sample, cancel it, and ensure its eventual counters never appear.
    {
        let mut log = log.lock().unwrap();
        log.events.clear();
        log.inspection_gate = Some(gate.clone());
        log.statistics.as_mut().unwrap().received_bytes = 9000;
    }
    event(&log, "inspection-started").await;
    let stopping = handle
        .disconnect(1000, connected.session.unwrap().id)
        .await
        .unwrap();
    assert_eq!(stopping.phase, ConnectionPhase::Disconnecting);
    assert!(!stopping.statistics.as_ref().unwrap().current);
    assert_eq!(stopping.statistics.unwrap().received_bytes, "200");
    assert!(!log.lock().unwrap().events.contains(&"cleanup"));
    gate.add_permits(1);
    let disconnected = phase(&handle, ConnectionPhase::Disconnected).await;
    assert!(disconnected.statistics.is_none());
    drop(handle);
    assert!(worker.await.unwrap().statistics.is_none());
}

fn profile() -> ProfileRef {
    ProfileRef::new("c3222a71-d5b3-4bee-960e-3c4e2a1c6c17", 1).unwrap()
}

#[tokio::test]
async fn clean_preflight_failure_keeps_its_reason_and_requires_no_protection_recovery() {
    let log = Arc::new(Mutex::new(Log {
        fail_prepare: Some(FailureCode::UnsupportedConfiguration),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::UnsupportedConfiguration));
    assert_eq!(failed.protection, ProtectionState::Off);
    assert!(!failed.cleanup_required);
    assert_eq!(log.lock().unwrap().events, ["prepare", "cleanup"]);
    drop(handle);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.failure, Some(FailureCode::ControllerStopped));
    assert_eq!(stopped.protection, ProtectionState::Off);
    assert!(!stopped.cleanup_required);
}

#[tokio::test]
async fn preflight_retry_waits_without_inspecting_a_guard_that_does_not_exist() {
    for mode in [ProtectionMode::WhileActive, ProtectionMode::Off] {
        let log = Arc::new(Mutex::new(Log {
            fail_prepare: Some(FailureCode::Transport),
            ..Log::default()
        }));
        let (handle, worker) = start(log.clone(), None);
        handle.connect(1000, profile(), mode, 1).await.unwrap();
        let waiting = phase(&handle, ConnectionPhase::Reconnecting).await;
        assert_eq!(waiting.protection, ProtectionState::Off);
        assert!(!waiting.cleanup_required);
        let connected = phase(&handle, ConnectionPhase::Connected).await;
        assert_eq!(connected.retry_count, 1);
        assert_eq!(
            connected.protection,
            if mode == ProtectionMode::WhileActive {
                ProtectionState::Enforcing
            } else {
                ProtectionState::Off
            }
        );
        assert!(!log.lock().unwrap().inspections.contains(&false));
        handle
            .disconnect(1000, connected.session.unwrap().id)
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        drop(handle);
        worker.await.unwrap();
    }
}

#[tokio::test]
async fn shutdown_during_unarmed_backoff_does_not_invent_missing_protection() {
    let log = Arc::new(Mutex::new(Log {
        fail_prepare: Some(FailureCode::Transport),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Reconnecting).await;
    drop(handle);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.failure, Some(FailureCode::ControllerStopped));
    assert_eq!(stopped.protection, ProtectionState::Off);
    assert!(!stopped.cleanup_required);
    assert!(!log.lock().unwrap().events.contains(&"arm"));
}

#[tokio::test]
async fn recovered_session_cleans_without_profile_secrets_and_never_auto_reconnects() {
    let log = Arc::new(Mutex::new(Log {
        guard: true,
        ..Log::default()
    }));
    let id = uuid::Uuid::new_v4();
    let manager = ConnectionManager::recover(1000, id, profile()).unwrap();
    let (handle, executor) = Executor::with_manager(
        1000,
        Fake {
            log: log.clone(),
            gate: None,
        },
        manager,
    )
    .unwrap();
    let worker = tokio::spawn(executor.run());
    assert!(handle.snapshots.borrow().cleanup_required);
    assert!(handle.snapshots.borrow().routing.is_none());
    assert!(matches!(
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 99)
            .await,
        Err(Error::Control(ControlError::RecoveryRequired))
    ));
    assert!(log.lock().unwrap().events.is_empty());
    handle.disconnect(1000, id.to_string()).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    assert!(handle.snapshots.borrow().routing.is_none());
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
    let log = log.lock().unwrap();
    assert_eq!(log.events, ["cleanup", "release"]);
    assert!(log.configs.is_empty());
}

#[tokio::test]
async fn stopping_a_recovery_controller_preserves_unverified_state_without_mutations() {
    let log = Arc::new(Mutex::new(Log::default()));
    let manager = ConnectionManager::recover(1000, uuid::Uuid::new_v4(), profile()).unwrap();
    let saved = manager.snapshot();
    let (handle, executor) = Executor::with_manager(
        1000,
        Fake {
            log: log.clone(),
            gate: None,
        },
        manager,
    )
    .unwrap();
    let worker = tokio::spawn(executor.run());
    drop(handle);
    assert_eq!(worker.await.unwrap(), saved);
    let log = log.lock().unwrap();
    assert!(log.events.is_empty());
    // Only what may not outlive the controller.
    assert_eq!(log.withdrawals, [true]);
}

#[test]
fn what_is_looked_at_follows_from_the_state() {
    use ConnectionPhase::{Connected, Disconnected, Failed, Preparing, Reconnecting};
    use ProtectionState::{Blocking, Degraded, Enforcing, Off};
    for (phase, protection, cleanup_required, look) in [
        (Failed, Blocking, false, Some(Look::Guard)),
        (Failed, Blocking, true, Some(Look::Leftovers)),
        (Failed, Degraded, false, Some(Look::Leftovers)),
        (Failed, Degraded, true, Some(Look::Leftovers)),
        (Failed, Off, false, None),
        (Connected, Enforcing, false, Some(Look::Connection)),
        (Reconnecting, Enforcing, false, Some(Look::Connection)),
        (Reconnecting, Blocking, false, None),
        (Reconnecting, Degraded, true, None),
        (Preparing, Blocking, false, None),
        (Disconnected, Off, false, None),
    ] {
        let snapshot = ConnectionSnapshot {
            phase,
            protection,
            cleanup_required,
            ..ConnectionManager::default().snapshot()
        };
        assert_eq!(Look::at(&snapshot), look, "{phase:?} {protection:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_whose_engine_reconnects_is_checked_as_before_and_comes_back() {
    let log = Arc::new(Mutex::new(Log {
        statistics: Some(CounterSample {
            received_bytes: 1,
            sent_bytes: 1,
            handshake: None,
            latency: None,
            direct: None,
        }),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    // An idle session: its counters never move.
    phase(&handle, ConnectionPhase::Connected).await;
    heartbeats(30).await;
    assert_eq!(handle.snapshots.borrow().phase, ConnectionPhase::Connected);

    log.lock().unwrap().reconnecting = true;
    let lost = phase(&handle, ConnectionPhase::Reconnecting).await;
    assert_eq!(lost.protection, ProtectionState::Enforcing);
    log.lock().unwrap().depths.clear();
    heartbeats(3).await;
    assert!(log.lock().unwrap().depths.contains(&Depth::Full));

    log.lock().unwrap().reconnecting = false;
    let back = phase(&handle, ConnectionPhase::Connected).await;
    assert_eq!((back.retry_count, back.session), (0, lost.session));
    // One start in all, so one sign-in.
    assert_eq!(
        log.lock().unwrap().events,
        ["prepare", "arm", "start", "verify"]
    );

    // The guard counts while it reconnects, too.
    log.lock().unwrap().reconnecting = true;
    phase(&handle, ConnectionPhase::Reconnecting).await;
    log.lock().unwrap().lose_guard = true;
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    drop(handle);
    worker.await.unwrap();
}

/// A session whose guard was lost while it was connected.
async fn failed_session(log: &Arc<Mutex<Log>>) -> (Handle<u32>, Worker) {
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    log.lock().unwrap().lose_guard = true;
    tokio::time::advance(HEARTBEAT).await;
    phase(&handle, ConnectionPhase::Failed).await;
    (handle, worker)
}

type Worker = tokio::task::JoinHandle<ConnectionSnapshot>;

async fn heartbeats(count: u32) {
    for _ in 0..count {
        tokio::time::advance(HEARTBEAT).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }
}

fn cleanups(log: &Mutex<Log>) -> usize {
    let log = log.lock().unwrap();
    log.events.iter().filter(|name| **name == "cleanup").count()
}

#[tokio::test(start_paused = true)]
async fn after_a_failed_cleanup_permits_go_and_are_retried_without_another_cleanup() {
    let log = Arc::new(Mutex::new(Log {
        fail_cleanup: true,
        fail_withdrawal: true,
        cleanup_leaves_guard: true,
        ..Log::default()
    }));
    let (handle, worker) = failed_session(&log).await;
    let failed = handle.snapshots.borrow().clone();
    assert_eq!(failed.protection, ProtectionState::Degraded);
    assert!(failed.cleanup_required);
    // At once, not at the next look.
    assert_eq!(log.lock().unwrap().withdrawals, [false]);
    heartbeats(3).await;
    log.lock().unwrap().fail_withdrawal = false;
    heartbeats(3).await;
    let withdrawals = log.lock().unwrap().withdrawals.clone();
    assert!(withdrawals.len() >= 6, "{withdrawals:?}");
    assert!(!withdrawals[1] && *withdrawals.last().unwrap());
    assert_eq!(cleanups(&log), 1);
    assert_eq!(*handle.snapshots.borrow(), failed);
    // Disconnect still ends it.
    log.lock().unwrap().fail_cleanup = false;
    let session = failed.session.unwrap().id;
    handle.disconnect(1000, session).await.unwrap();
    let off = phase(&handle, ConnectionPhase::Disconnected).await;
    assert_eq!(off.protection, ProtectionState::Off);
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_guard_a_cleanup_does_not_restore_is_cleaned_up_after_once() {
    for leaves_guard in [true, false] {
        let log = Arc::new(Mutex::new(Log {
            cleanup_leaves_guard: leaves_guard,
            ..Log::default()
        }));
        let (handle, worker) = failed_session(&log).await;
        heartbeats(4).await;
        let state = handle.snapshots.borrow().clone();
        assert_eq!(state.phase, ConnectionPhase::Failed);
        assert_eq!(state.failure, Some(FailureCode::ProtectionLost));
        if leaves_guard {
            assert_eq!(cleanups(&log), 1);
            assert_eq!(state.protection, ProtectionState::Degraded);
            assert!(state.cleanup_required);
            assert!(!log.lock().unwrap().withdrawals.is_empty());
        } else {
            // As on Linux, where each puts the guard back.
            assert!(cleanups(&log) > 1);
        }
        drop(handle);
        worker.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_recovered_session_is_tidied_without_an_attempt() {
    let log = Arc::new(Mutex::new(Log::default()));
    let manager = ConnectionManager::recover(1000, uuid::Uuid::new_v4(), profile()).unwrap();
    let fake = Fake {
        log: log.clone(),
        gate: None,
    };
    let (handle, executor) = Executor::with_manager(1000, fake, manager).unwrap();
    let worker = tokio::spawn(executor.run());
    heartbeats(2).await;
    assert!(!log.lock().unwrap().withdrawals.is_empty());
    assert!(log.lock().unwrap().events.is_empty());
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test]
async fn a_controller_that_stops_leaves_no_permit() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Blocking);
    let log = log.lock().unwrap();
    assert_eq!(log.withdrawals, [true]);
    assert!(!log.events.contains(&"release"));
}

fn start(
    log: Arc<Mutex<Log>>,
    gate: Option<(&'static str, Arc<Semaphore>)>,
) -> (Handle<u32>, tokio::task::JoinHandle<ConnectionSnapshot>) {
    let (handle, executor) = Executor::new(1000, Fake { log, gate }).unwrap();
    (handle, tokio::spawn(executor.run()))
}

async fn phase(handle: &Handle<u32>, expected: ConnectionPhase) -> ConnectionSnapshot {
    let mut snapshots = handle.snapshots.clone();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            if snapshot.phase == expected {
                return snapshot;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .unwrap()
}

async fn event(log: &Arc<Mutex<Log>>, expected: &str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !log.lock().unwrap().events.contains(&expected) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authenticates_commands_and_publishes_only_verified_connections() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, worker) = start(log.clone(), None);
    assert!(matches!(
        handle
            .connect(1001, profile(), ProtectionMode::WhileActive, 1)
            .await,
        Err(Error::Control(ControlError::PermissionDenied))
    ));
    assert!(log.lock().unwrap().events.is_empty());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    assert_eq!(connected.protection, ProtectionState::Enforcing);
    assert_eq!(
        log.lock().unwrap().events,
        ["prepare", "arm", "start", "verify"]
    );
    assert!(matches!(
        handle
            .disconnect(1001, connected.session.as_ref().unwrap().id.clone())
            .await,
        Err(Error::Control(ControlError::PermissionDenied))
    ));
    handle
        .disconnect(1000, connected.session.unwrap().id)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
}

#[tokio::test]
async fn cancellation_joins_late_mutations_before_cleanup_at_every_stage() {
    for stage in ["prepare", "arm", "start", "verify"] {
        let log = Arc::new(Mutex::new(Log::default()));
        let gate = Arc::new(Semaphore::new(0));
        let (handle, worker) = start(log.clone(), Some((stage, gate.clone())));
        let snapshot = handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await
            .unwrap();
        event(&log, stage).await;
        handle
            .disconnect(1000, snapshot.session.unwrap().id)
            .await
            .unwrap();
        event(&log, "cancellation-observed").await;
        assert!(!log.lock().unwrap().events.contains(&"cleanup"));
        assert_eq!(
            handle.snapshots.borrow().phase,
            ConnectionPhase::Disconnecting
        );
        gate.add_permits(1);
        phase(&handle, ConnectionPhase::Disconnected).await;
        let events = log.lock().unwrap().events.clone();
        assert!(
            events.iter().position(|e| *e == "old-work-finished")
                < events.iter().position(|e| *e == "cleanup")
        );
        drop(handle);
        worker.await.unwrap();
    }
}

#[tokio::test]
async fn transient_failure_retries_with_pinned_configuration_and_retained_protection() {
    let log = Arc::new(Mutex::new(Log {
        fail_start: 1,
        ..Default::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 7)
        .await
        .unwrap();
    event(&log, "cleanup").await;
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 99)
        .await
        .unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    assert_eq!(connected.retry_count, 1);
    assert_eq!(connected.routing.as_ref().unwrap().destination_count, 7);
    assert_eq!(log.lock().unwrap().configs, [7, 7]);
    assert!(!log.lock().unwrap().events.contains(&"release"));
    drop(handle);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.phase, ConnectionPhase::Failed);
    assert_eq!(stopped.failure, Some(FailureCode::ControllerStopped));
    assert_eq!(stopped.protection, ProtectionState::Blocking);
    assert_eq!(stopped.routing.as_ref().unwrap().destination_count, 7);
    assert!(!stopped.cleanup_required);
    assert!(log.lock().unwrap().guard);
}

#[tokio::test]
async fn a_failed_session_never_signs_in_again_with_the_first_callers_input() {
    let log = Arc::new(Mutex::new(Log {
        fail_prepare: Some(FailureCode::AuthenticationRejected),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    let connect = |config| handle.connect(1000, profile(), ProtectionMode::WhileActive, config);
    connect(1).await.unwrap();
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::AuthenticationRejected));
    assert!(matches!(
        connect(2).await,
        Err(Error::Control(ControlError::RecoveryRequired))
    ));
    assert_eq!(log.lock().unwrap().events, ["prepare", "cleanup"]);
    // Once it is cleared, the next Connect brings its own.
    let id = failed.session.unwrap().id;
    handle.disconnect(1000, id).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    log.lock().unwrap().fail_prepare = None;
    connect(2).await.unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    assert_eq!(connected.routing.unwrap().destination_count, 2);
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test]
async fn cleanup_failure_blocks_retry_and_explicit_disconnect_can_recover() {
    let log = Arc::new(Mutex::new(Log {
        fail_start: 1,
        fail_cleanup: true,
        ..Default::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert!(failed.cleanup_required);
    assert!(matches!(
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await,
        Err(Error::Control(ControlError::RecoveryRequired))
    ));
    assert_eq!(log.lock().unwrap().configs, [1]);
    log.lock().unwrap().fail_cleanup = false;
    handle
        .disconnect(1000, failed.session.unwrap().id)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test]
async fn shutdown_preserves_a_pending_explicit_release_after_joining_cleanup() {
    let log = Arc::new(Mutex::new(Log {
        fail_start: 1,
        ..Default::default()
    }));
    let gate = Arc::new(Semaphore::new(0));
    let (handle, worker) = start(log.clone(), Some(("cleanup", gate.clone())));
    let snapshot = handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    event(&log, "cleanup").await;
    handle
        .disconnect(1000, snapshot.session.unwrap().id)
        .await
        .unwrap();
    event(&log, "cancellation-observed").await;
    drop(handle);
    gate.add_permits(1);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.phase, ConnectionPhase::Disconnected);
    assert!(!log.lock().unwrap().guard);
}

#[tokio::test]
async fn guard_loss_during_backoff_stops_retry() {
    let log = Arc::new(Mutex::new(Log {
        fail_start: 1,
        ..Default::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    event(&log, "cleanup").await;
    log.lock().unwrap().lose_guard = true;
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    assert_eq!(log.lock().unwrap().configs, [1]);
    log.lock().unwrap().lose_guard = false;
    handle
        .disconnect(1000, failed.session.unwrap().id)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test]
async fn closing_during_backoff_keeps_the_guard_and_does_not_start_another_attempt() {
    let log = Arc::new(Mutex::new(Log {
        fail_start: 1,
        ..Default::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    event(&log, "cleanup").await;
    drop(handle);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.phase, ConnectionPhase::Failed);
    assert_eq!(stopped.failure, Some(FailureCode::ControllerStopped));
    assert_eq!(stopped.protection, ProtectionState::Blocking);
    assert_eq!(log.lock().unwrap().configs, [1]);
    assert!(!log.lock().unwrap().events.contains(&"release"));
}

#[tokio::test]
async fn closing_during_cancelled_setup_preserves_the_queued_explicit_disconnect() {
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(Semaphore::new(0));
    let (handle, worker) = start(log.clone(), Some(("start", gate.clone())));
    let snapshot = handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    event(&log, "start").await;
    handle
        .disconnect(1000, snapshot.session.unwrap().id)
        .await
        .unwrap();
    event(&log, "cancellation-observed").await;
    drop(handle);
    tokio::task::yield_now().await;
    gate.add_permits(1);
    let stopped = worker.await.unwrap();
    assert_eq!(stopped.phase, ConnectionPhase::Disconnected);
    assert_eq!(stopped.protection, ProtectionState::Off);
    assert!(!stopped.cleanup_required);
}

/// Runs a session whose start of the tunnel never ends. The process does.
#[cfg(desktop)]
fn start_hangs(disconnected: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let log = Arc::new(Mutex::new(Log::default()));
        let never = Arc::new(Semaphore::new(0));
        let (handle, _worker) = start(log.clone(), Some(("start", never)));
        let state = handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await
            .unwrap();
        while !log.lock().unwrap().events.contains(&"start") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if disconnected {
            let session = state.session.unwrap().id;
            handle.disconnect(1000, session).await.unwrap();
            tokio::time::sleep(Duration::from_secs(4 * 60)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(9 * 60)).await;
            // Slow so far, and still answering.
            assert!(handle.snapshots.borrow().session.is_some());
            tokio::time::sleep(Duration::from_secs(2 * 60)).await;
        }
    });
    unreachable!("the process went on");
}

#[cfg(desktop)]
#[test]
fn a_step_that_never_ends_ends_the_process() {
    if !crate::vital::ends_its_process("executor::tests::a_step_that_never_ends_ends_the_process") {
        start_hangs(false);
    }
}

#[cfg(desktop)]
#[test]
fn a_step_that_ignores_a_disconnect_ends_the_process() {
    if !crate::vital::ends_its_process(
        "executor::tests::a_step_that_ignores_a_disconnect_ends_the_process",
    ) {
        start_hangs(true);
    }
}
