use super::*;

fn clocked() -> (
    Handle<u32>,
    Arc<Mutex<Log>>,
    Arc<std::sync::atomic::AtomicU64>,
    tokio::task::JoinHandle<ConnectionSnapshot>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let log = Arc::new(Mutex::new(Log {
        challenge: true,
        ..Log::default()
    }));
    let (handle, mut executor) = Executor::new(
        1000,
        Fake {
            log: log.clone(),
            gate: None,
        },
    )
    .unwrap();
    let time = Arc::new(AtomicU64::new(1_000_000));
    let sample = time.clone();
    executor.state.clock = Arc::new(move || {
        let millis = sample.load(Ordering::Relaxed);
        (millis != u64::MAX).then(|| Duration::from_millis(millis))
    });
    (handle, log, time, tokio::spawn(executor.run()))
}

#[tokio::test(start_paused = true)]
async fn resume_or_clock_failure_refuses_late_replies_before_the_timer_runs() {
    use std::sync::atomic::Ordering;
    for after_sleep in [1_121_000, u64::MAX] {
        let (handle, log, clock, worker) = clocked();
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await
            .unwrap();
        let waiting = phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
        let session = waiting.session.unwrap().id;
        let prompt = handle.authentication(1000, session.clone()).await.unwrap();
        clock.store(after_sleep, Ordering::Relaxed);
        assert!(matches!(
            handle.authentication(1000, session.clone()).await,
            Err(Error::Control(ControlError::ChallengeExpired))
        ));
        assert!(matches!(
            handle
                .answer_authentication(
                    1000,
                    session.clone(),
                    prompt.id.to_string(),
                    "late-response".to_owned().into()
                )
                .await,
            Err(Error::Control(ControlError::ChallengeExpired))
        ));
        assert_eq!(log.lock().unwrap().answers, 0);
        tokio::time::advance(Duration::from_millis(250)).await;
        let failed = phase(&handle, ConnectionPhase::Failed).await;
        assert_eq!(failed.failure, Some(FailureCode::AuthenticationExpired));
        assert_eq!(failed.protection, ProtectionState::Blocking);
        assert_eq!(failed.retry_count, 0);
        assert_eq!(log.lock().unwrap().configs, [1]);
        assert!(!log.lock().unwrap().events.contains(&"release"));
        handle.disconnect(1000, session).await.unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        drop(handle);
        worker.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_short_suspend_reduces_remaining_time_without_replaying_an_accepted_reply() {
    use std::sync::atomic::Ordering;
    let (handle, log, clock, worker) = clocked();
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let waiting = phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
    let session = waiting.session.unwrap().id;
    let original = handle.authentication(1000, session.clone()).await.unwrap();
    clock.fetch_add(30_000, Ordering::Relaxed);
    let prompt = handle.authentication(1000, session.clone()).await.unwrap();
    assert_eq!(prompt.expires_in, Duration::from_secs(90));
    assert_eq!(prompt.id, original.id);
    handle
        .answer_authentication(
            1000,
            session.clone(),
            prompt.id.to_string(),
            "synthetic-response".to_owned().into(),
        )
        .await
        .unwrap();
    phase(&handle, ConnectionPhase::Connected).await;
    clock.store(u64::MAX, Ordering::Relaxed);
    handle
        .answer_authentication(
            1000,
            session.clone(),
            prompt.id.to_string(),
            "duplicate".to_owned().into(),
        )
        .await
        .unwrap();
    assert_eq!(log.lock().unwrap().answers, 1);
    handle.disconnect(1000, session).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    worker.await.unwrap();
}

#[tokio::test]
async fn owner_reads_prompt_and_reply_resumes_once_without_exposing_it_in_status() {
    for failure in [None, Some(FailureCode::Transport)] {
        let log = Arc::new(Mutex::new(Log {
            challenge: true,
            answer_failure: failure,
            ..Log::default()
        }));
        let (handle, worker) = start(log.clone(), None);
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await
            .unwrap();
        let waiting = phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
        let id = waiting.session.unwrap().id;
        assert!(matches!(
            handle.authentication(1001, id.clone()).await,
            Err(Error::Control(ControlError::PermissionDenied))
        ));
        assert!(matches!(
            handle
                .authentication(1000, uuid::Uuid::new_v4().to_string())
                .await,
            Err(Error::Control(ControlError::StaleSession))
        ));
        let prompt = handle.authentication(1000, id.clone()).await.unwrap();
        assert_eq!(prompt.challenge.prompt(), "Private provider prompt");
        assert!(!prompt.challenge.echo());
        assert!(prompt.expires_in <= Duration::from_secs(120));
        assert!(!prompt.expires_in.is_zero());
        let token = prompt.id.to_string();
        let (abandoned, receiver) = oneshot::channel();
        drop(receiver);
        handle
            .commands
            .send(Command::AnswerAuthentication {
                owner: 1000,
                session: id.clone(),
                challenge: token.clone(),
                response: "abandoned".to_owned().into(),
                reply: abandoned,
            })
            .await
            .unwrap();
        assert_eq!(
            handle.authentication(1000, id.clone()).await.unwrap().id,
            prompt.id
        );
        assert!(matches!(
            handle
                .answer_authentication(1000, id.clone(), token.clone(), "".to_owned().into())
                .await,
            Err(Error::Control(ControlError::InvalidResponse))
        ));
        assert_eq!(
            handle.authentication(1000, id.clone()).await.unwrap().id,
            prompt.id
        );
        handle
            .answer_authentication(
                1000,
                id.clone(),
                token.clone(),
                "synthetic-response".to_owned().into(),
            )
            .await
            .unwrap();
        let settled = phase(
            &handle,
            if failure.is_some() {
                ConnectionPhase::Failed
            } else {
                ConnectionPhase::Connected
            },
        )
        .await;
        assert_eq!(settled.failure, failure);
        assert_eq!(settled.retry_count, 0);
        assert_eq!(log.lock().unwrap().answers, 1);
        assert!(!serde_json::to_string(&settled).unwrap().contains("Private"));
        assert!(
            !serde_json::to_string(&settled)
                .unwrap()
                .contains("synthetic")
        );
        assert!(matches!(
            handle.authentication(1000, id.clone()).await,
            Err(Error::Control(ControlError::StaleChallenge))
        ));
        // Simulate a lost reply: a repeated answer returns the current state and
        // never delivers either response to the adapter a second time.
        let repeated = handle
            .answer_authentication(
                1000,
                id.clone(),
                token,
                "different-response".to_owned().into(),
            )
            .await
            .unwrap();
        assert_eq!(repeated.phase, settled.phase);
        assert_eq!(log.lock().unwrap().answers, 1);
        handle.disconnect(1000, id).await.unwrap();
        phase(&handle, ConnectionPhase::Disconnected).await;
        drop(handle);
        assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
    }
}

#[tokio::test]
async fn reply_cannot_supersede_a_failed_in_flight_guard_inspection() {
    let gate = Arc::new(Semaphore::new(0));
    let log = Arc::new(Mutex::new(Log {
        challenge: true,
        inspection_gate: Some(gate.clone()),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let id = phase(&handle, ConnectionPhase::AwaitingAuthentication)
        .await
        .session
        .unwrap()
        .id;
    event(&log, "inspection-started").await;
    let token = handle
        .authentication(1000, id.clone())
        .await
        .unwrap()
        .id
        .to_string();
    handle
        .answer_authentication(
            1000,
            id.clone(),
            token.clone(),
            "synthetic-response".to_owned().into(),
        )
        .await
        .unwrap();
    {
        let mut log = log.lock().unwrap();
        log.lose_guard = true;
        log.inspection_gate = None;
    }
    gate.add_permits(1);
    let failed = phase(&handle, ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    assert_eq!(failed.retry_count, 0);
    assert_eq!(log.lock().unwrap().answers, 0);
    let repeated = handle
        .answer_authentication(1000, id.clone(), token, "replay".to_owned().into())
        .await
        .unwrap();
    assert_eq!(repeated.phase, ConnectionPhase::Failed);
    handle.disconnect(1000, id).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
}

#[tokio::test]
async fn reply_during_an_intact_guard_inspection_resumes_instead_of_failing() {
    let gate = Arc::new(Semaphore::new(0));
    let log = Arc::new(Mutex::new(Log {
        challenge: true,
        inspection_gate: Some(gate.clone()),
        cancelled_inspection_fails: true,
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let id = phase(&handle, ConnectionPhase::AwaitingAuthentication)
        .await
        .session
        .unwrap()
        .id;
    event(&log, "inspection-started").await;
    let token = handle
        .authentication(1000, id.clone())
        .await
        .unwrap()
        .id
        .to_string();
    // The reply cancels the in-flight read, which the adapter reports as lost
    // protection although the guard is intact.
    handle
        .answer_authentication(
            1000,
            id.clone(),
            token,
            "synthetic-response".to_owned().into(),
        )
        .await
        .unwrap();
    log.lock().unwrap().inspection_gate = None;
    gate.add_permits(1);
    phase(&handle, ConnectionPhase::Connected).await;
    {
        let log = log.lock().unwrap();
        assert_eq!(log.answers, 1);
        assert!(log.events.contains(&"inspection-interrupted"));
        // The interrupted read is unrecorded; the first recorded one is its re-read.
        assert_eq!(log.inspections.first(), Some(&false));
    }
    handle.disconnect(1000, id).await.unwrap();
    phase(&handle, ConnectionPhase::Disconnected).await;
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
}

#[tokio::test]
async fn cancelling_an_answer_waits_for_native_completion_before_cleanup() {
    let gate = Arc::new(Semaphore::new(0));
    let log = Arc::new(Mutex::new(Log {
        challenge: true,
        answer_gate: Some(gate.clone()),
        ..Log::default()
    }));
    let (handle, worker) = start(log.clone(), None);
    handle
        .connect(1000, profile(), ProtectionMode::WhileActive, 1)
        .await
        .unwrap();
    let id = phase(&handle, ConnectionPhase::AwaitingAuthentication)
        .await
        .session
        .unwrap()
        .id;
    let token = handle
        .authentication(1000, id.clone())
        .await
        .unwrap()
        .id
        .to_string();
    handle
        .answer_authentication(
            1000,
            id.clone(),
            token.clone(),
            "synthetic-response".to_owned().into(),
        )
        .await
        .unwrap();
    event(&log, "answer-started").await;
    handle
        .answer_authentication(1000, id.clone(), token, "duplicate".to_owned().into())
        .await
        .unwrap();
    handle.disconnect(1000, id).await.unwrap();
    event(&log, "answer-cancelled").await;
    assert!(!log.lock().unwrap().events.contains(&"cleanup"));
    assert!(log.lock().unwrap().guard);
    assert_eq!(log.lock().unwrap().answers, 1);
    gate.add_permits(1);
    phase(&handle, ConnectionPhase::Disconnected).await;
    let events = log.lock().unwrap().events.clone();
    assert!(
        events.iter().position(|v| *v == "answer-joined").unwrap()
            < events.iter().position(|v| *v == "cleanup").unwrap()
    );
    drop(handle);
    assert_eq!(worker.await.unwrap().protection, ProtectionState::Off);
}

#[tokio::test]
async fn waiting_checks_the_guard_and_controller_loss_keeps_protection_for_release() {
    for lose_guard in [false, true] {
        let log = Arc::new(Mutex::new(Log {
            challenge: true,
            ..Log::default()
        }));
        let (handle, worker) = start(log.clone(), None);
        handle
            .connect(1000, profile(), ProtectionMode::WhileActive, 1)
            .await
            .unwrap();
        phase(&handle, ConnectionPhase::AwaitingAuthentication).await;
        if lose_guard {
            log.lock().unwrap().lose_guard = true;
            let failed = phase(&handle, ConnectionPhase::Failed).await;
            assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
            assert_eq!(failed.retry_count, 0);
        }
        drop(handle);
        let stopped = worker.await.unwrap();
        assert_eq!(stopped.phase, ConnectionPhase::Failed);
        assert_eq!(stopped.protection, ProtectionState::Blocking);
        assert_eq!(log.lock().unwrap().answers, 0);
        assert!(!log.lock().unwrap().events.contains(&"release"));
    }
}

#[tokio::test]
async fn authentication_timer_reports_expiry_without_restarting_its_deadline() {
    let log = Arc::new(Mutex::new(Log {
        guard: true,
        ..Log::default()
    }));
    let mut engine = Engine {
        platform: Fake {
            log: log.clone(),
            gate: None,
        },
        permits_left: false,
    };
    let mut manager = ConnectionManager::default();
    let effect = manager
        .connect(1000, profile(), ProtectionMode::WhileActive)
        .unwrap()
        .unwrap();
    let deadline = crate::clock::boot_time().unwrap() + Duration::from_millis(10);
    let action = Action::WaitAuthentication { deadline };
    let (_cancel, cancel) = watch::channel(false);
    let event = perform(
        &mut engine,
        Some(&Effect {
            attempt: effect.attempt,
            action,
        }),
        Situation::of(
            &ConnectionSnapshot {
                protection: ProtectionState::Blocking,
                ..ConnectionSnapshot::default()
            },
            Depth::Full,
        ),
        None,
        cancel,
        Arc::new(crate::clock::boot_time),
        None,
    )
    .await;
    assert!(matches!(event, Some(Event::AuthenticationExpired)));
    assert!(crate::clock::boot_time().unwrap() >= deadline);
    let (_cancel, cancel) = watch::channel(false);
    let event = perform(
        &mut engine,
        Some(&Effect {
            attempt: effect.attempt,
            action: Action::WaitAuthentication { deadline },
        }),
        Situation::of(&ConnectionSnapshot::default(), Depth::Full),
        None,
        cancel,
        Arc::new(|| None),
        None,
    )
    .await;
    // A clock failure is terminal even if the next manager sample recovers.
    // This also applies without a retained guard to inspect.
    assert!(matches!(
        event,
        Some(Event::Failed(FailureCode::AuthenticationExpired))
    ));
    assert_eq!(log.lock().unwrap().answers, 0);
}
