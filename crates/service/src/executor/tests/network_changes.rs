use super::*;

fn observed(
    log: Arc<Mutex<Log>>,
) -> (
    Handle<u32>,
    watch::Sender<()>,
    tokio::task::JoinHandle<ConnectionSnapshot>,
) {
    let (handle, mut executor) = Executor::new(1000, Fake { log, gate: None }).unwrap();
    let (sender, receiver) = watch::channel(());
    executor.changes = Some(receiver);
    (handle, sender, tokio::spawn(executor.run()))
}

#[tokio::test(start_paused = true)]
async fn a_resume_from_sleep_checks_everything_at_once_and_a_lost_guard_ends_the_session() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, mut executor) = Executor::new(
        1000,
        Fake {
            log: log.clone(),
            gate: None,
        },
    )
    .unwrap();
    let (resumed, receiver) = watch::channel(());
    executor.resumes = Some(receiver);
    let worker = tokio::spawn(executor.run());
    // Without a session there is nothing to check, now or once connected.
    resumed.send_replace(());
    flush().await;
    assert!(log.lock().unwrap().inspections.is_empty());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    // Resuming twice, as when Windows also reports the user's return, before
    // the check runs asks for one check.
    log.lock().unwrap().depths.clear();
    resumed.send_replace(());
    resumed.send_replace(());
    flush().await;
    assert_eq!(log.lock().unwrap().depths, [Depth::Full]);
    assert_eq!(handle.snapshots.borrow().phase, ConnectionPhase::Connected);
    log.lock().unwrap().lose_guard = true;
    resumed.send_replace(());
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    assert_eq!(failed.protection, ProtectionState::Blocking);
    assert!(!log.lock().unwrap().events.contains(&"release"));
    drop(handle);
    worker.await.unwrap();
}

#[test]
fn a_check_passes_unless_it_reports_a_failure() {
    assert!(passed(None));
    assert!(passed(Some(&Event::StatisticsUnavailable)));
    assert!(!passed(Some(&Event::Failed(FailureCode::ProtectionLost))));
}

async fn flush() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn notifications_wake_verification_without_starting_or_replacing_a_session() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, changes, worker) = observed(log.clone());
    for _ in 0..10_000 {
        changes.send_replace(());
    }
    flush().await;
    assert!(log.lock().unwrap().events.is_empty());
    assert!(log.lock().unwrap().inspections.is_empty());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 7)
        .await
        .unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    let before = log.lock().unwrap().inspections.len();
    for _ in 0..10_000 {
        changes.send_replace(());
    }
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
    assert_eq!(log.lock().unwrap().configs, [7]);
    assert_eq!(handle.snapshots.borrow().session, connected.session);
    assert_eq!(handle.snapshots.borrow().phase, ConnectionPhase::Connected);
    // A notification itself is not a failure; only the fresh inspection can fail.
    log.lock().unwrap().lose_guard = true;
    changes.send_replace(());
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    // The adapter's completed reconciliation reports a retained blocking guard.
    assert_eq!(failed.protection, ProtectionState::Blocking);
    assert!(log.lock().unwrap().events.contains(&"cleanup"));
    assert!(!log.lock().unwrap().events.contains(&"release"));
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn changes_during_inspection_are_coalesced_and_disconnect_still_joins_the_old_work() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let connected = phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    let before = log.lock().unwrap().inspections.len();
    let gate = Arc::new(Semaphore::new(0));
    log.lock().unwrap().inspection_gate = Some(gate.clone());
    changes.send_replace(());
    flush().await;
    assert!(log.lock().unwrap().events.contains(&"inspection-started"));
    for _ in 0..10_000 {
        changes.send_replace(());
    }
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before);
    handle
        .disconnect(1000, connected.session.unwrap().id)
        .await
        .unwrap();
    flush().await;
    assert!(!log.lock().unwrap().events.contains(&"cleanup"));
    log.lock().unwrap().inspection_gate = None;
    gate.add_permits(1);
    phase(&handle, ConnectionPhase::Disconnected).await;
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
    assert_eq!(log.lock().unwrap().configs, [1]);
    assert!(!log.lock().unwrap().guard);
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_change_during_inspection_requests_one_fresh_inspection_after_it_finishes() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    let before = log.lock().unwrap().inspections.len();
    let gate = Arc::new(Semaphore::new(0));
    log.lock().unwrap().inspection_gate = Some(gate.clone());
    changes.send_replace(());
    flush().await;
    for _ in 0..10_000 {
        changes.send_replace(());
    }
    log.lock().unwrap().inspection_gate = None;
    gate.add_permits(1);
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 2);
    assert_eq!(log.lock().unwrap().configs, [1]);
    assert!(!log.lock().unwrap().events.contains(&"cleanup"));
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn lost_notifications_fall_back_to_polling_without_a_busy_loop() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    let before = log.lock().unwrap().inspections.len();
    drop(changes);
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    flush().await;
    assert_eq!(log.lock().unwrap().inspections.len(), before + 2);
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn resolver_and_kernel_sources_fail_independently_and_keep_command_control() {
    for lose_resolver in [false, true] {
        let log = Arc::new(Mutex::new(Log::default()));
        let (handle, mut executor) = Executor::new(
            1000,
            Fake {
                log: log.clone(),
                gate: None,
            },
        )
        .unwrap();
        let (kernel, kernel_events) = watch::channel(());
        let (resolver, resolver_events) = watch::channel(());
        executor.changes = Some(kernel_events);
        executor.resolver_changes = Some(resolver_events);
        let worker = tokio::spawn(executor.run());
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 7)
            .await
            .unwrap();
        let connected = phase(&handle, ConnectionPhase::Connected).await;
        flush().await;
        let before = log.lock().unwrap().inspections.len();
        let live = if lose_resolver {
            drop(resolver);
            kernel
        } else {
            drop(kernel);
            resolver
        };
        flush().await;
        assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
        flush().await;
        assert_eq!(log.lock().unwrap().inspections.len(), before + 1);
        for _ in 0..10_000 {
            live.send_replace(());
        }
        flush().await;
        assert_eq!(log.lock().unwrap().inspections.len(), before + 2);
        assert_eq!(log.lock().unwrap().configs, [7]);
        assert_eq!(handle.snapshots.borrow().session, connected.session);
        handle
            .disconnect(1000, connected.session.unwrap().id)
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        live.send_replace(());
        flush().await;
        assert_eq!(log.lock().unwrap().configs, [7]);
        assert!(!log.lock().unwrap().guard);
        drop(handle);
        worker.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn network_changes_do_not_resume_or_replay_a_waiting_authentication_exchange() {
    let log = Arc::new(Mutex::new(Log {
        challenge: true,
        ..Log::default()
    }));
    let (handle, changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let waiting = phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
    let session = waiting.session.unwrap().id;
    let prompt = handle.authentication(1000, session.clone()).await.unwrap();
    for _ in 0..10_000 {
        changes.send_replace(());
    }
    flush().await;
    tokio::time::advance(Duration::from_millis(250)).await;
    flush().await;
    assert_eq!(
        handle.snapshots.borrow().phase,
        ConnectionPhase::AwaitingAuthentication
    );
    assert_eq!(
        handle
            .authentication(1000, session.clone())
            .await
            .unwrap()
            .id,
        prompt.id
    );
    assert_eq!(log.lock().unwrap().answers, 0);
    assert_eq!(log.lock().unwrap().configs, [1]);
    assert!(log.lock().unwrap().inspections.contains(&false));
    handle.disconnect(1000, session).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn counters_every_second_and_a_full_check_on_the_heartbeat_or_any_change() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    flush().await;
    let before = log.lock().unwrap().depths.len();
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(1)).await;
        flush().await;
    }
    // Verification just checked everything, so the first seconds stay cheap.
    assert!(
        log.lock().unwrap().depths[before..]
            .iter()
            .all(|depth| *depth == Depth::Counters)
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    flush().await;
    assert_eq!(log.lock().unwrap().depths.last(), Some(&Depth::Full));
    tokio::time::advance(Duration::from_secs(1)).await;
    flush().await;
    assert_eq!(log.lock().unwrap().depths.last(), Some(&Depth::Counters));
    changes.send_replace(());
    flush().await;
    assert_eq!(log.lock().unwrap().depths.last(), Some(&Depth::Full));
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_retained_guard_without_a_session_is_read_on_the_heartbeat_only() {
    let log = Arc::new(Mutex::new(Log::default()));
    let (handle, _changes, worker) = observed(log.clone());
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    log.lock().unwrap().fail_cleanup = false;
    log.lock().unwrap().lose_guard = true;
    tokio::time::advance(HEARTBEAT).await;
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.protection, ProtectionState::Blocking);
    log.lock().unwrap().lose_guard = false;
    flush().await;
    let before = log.lock().unwrap().inspections.len();
    for _ in 0..10 {
        tokio::time::advance(Duration::from_secs(1)).await;
        flush().await;
    }
    let reads = log.lock().unwrap().inspections.len() - before;
    assert!((1..=3).contains(&reads), "{reads} guard reads in 10 s");
    drop(handle);
    worker.await.unwrap();
}
