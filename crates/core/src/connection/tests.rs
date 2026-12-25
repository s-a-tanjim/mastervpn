use super::*;

#[test]
fn recovered_identity_requires_owner_cleanup_before_reconnection() {
    let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 7).unwrap();
    let id = Uuid::new_v4();
    let mut manager = ConnectionManager::recover(1000, id, profile.clone()).unwrap();
    let saved = manager.snapshot();
    assert_eq!(saved.phase, ConnectionPhase::Failed);
    assert_eq!(saved.protection, ProtectionState::Degraded);
    assert!(saved.cleanup_required);
    assert_eq!(saved.session.as_ref().unwrap().profile_revision, 7);
    assert_eq!(
        manager.connect(1001, profile.clone(), ProtectionMode::WhileActive),
        Err(ControlError::PermissionDenied)
    );
    assert_eq!(
        manager.connect(1000, profile.clone(), ProtectionMode::WhileActive),
        Err(ControlError::RecoveryRequired)
    );
    assert_eq!(
        manager.disconnect(1001, &id.to_string()),
        Err(ControlError::PermissionDenied)
    );
    assert_eq!(
        manager.disconnect(1000, &Uuid::new_v4().to_string()),
        Err(ControlError::StaleSession)
    );
    let cleanup = manager.disconnect(1000, &id.to_string()).unwrap().unwrap();
    assert_eq!(
        cleanup.action,
        Action::CancelAndReconcile {
            release_protection: true
        }
    );
    manager.report(
        cleanup.attempt,
        Event::Reconciled {
            resources_removed: true,
            protection: ProtectionState::Off,
        },
        Instant::now(),
    );
    assert_eq!(manager.snapshot().phase, ConnectionPhase::Disconnected);
    assert!(!manager.snapshot().cleanup_required);
    let next = manager
        .connect(1000, profile, ProtectionMode::WhileActive)
        .unwrap()
        .unwrap();
    assert_ne!(next.attempt.session_id(), id);
}

const OWNER: u32 = 1000;

#[test]
fn timeline_retains_state_changes_across_sessions_without_recording_traffic_or_identities() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::WhileActive);
    let attempt = network.finish_setup(prepare);
    let before = network.manager.snapshot().history;
    for n in 1..200 {
        network.now += Duration::from_secs(1);
        network
            .manager
            .report(attempt, Event::Observed(counters(n * 100, n)), network.now);
    }
    assert_eq!(network.manager.snapshot().history, before);
    let profile_id = network
        .manager
        .snapshot()
        .session
        .as_ref()
        .unwrap()
        .profile_id
        .clone();
    let session_id = network
        .manager
        .snapshot()
        .session
        .as_ref()
        .unwrap()
        .id
        .clone();
    let cleanup = network.disconnect();
    network.complete(cleanup);
    let history = network.manager.snapshot().history;
    assert_eq!(
        history.events.last().unwrap().phase,
        ConnectionPhase::Disconnected
    );
    let json = serde_json::to_string(&history).unwrap();
    for excluded in [
        profile_id.as_str(),
        session_id.as_str(),
        "receivedBytes",
        "statistics",
        "profile",
    ] {
        assert!(!json.contains(excluded));
    }
    for _ in 0..20 {
        let prepare = network.begin(ProtectionMode::WhileActive);
        network.finish_setup(prepare);
        let cleanup = network.disconnect();
        network.complete(cleanup);
    }
    let history = network.manager.snapshot().history;
    assert!(history.truncated);
    assert_eq!(history.events.len(), MAX_TRANSITIONS);
    for pair in history.events.windows(2) {
        assert!(
            pair[0].sequence.parse::<u64>().unwrap() < pair[1].sequence.parse::<u64>().unwrap()
        );
        assert!(
            pair[0].elapsed_millis.parse::<u64>().unwrap()
                <= pair[1].elapsed_millis.parse::<u64>().unwrap()
        );
    }
    assert!(history.events.iter().all(|event| {
        event
            .unix_millis
            .as_deref()
            .is_some_and(|millis| millis.parse::<u64>().is_ok_and(|millis| millis > 0))
    }));
    let recovered = ConnectionManager::recover(OWNER, Uuid::new_v4(), profile()).unwrap();
    let history = recovered.snapshot().history;
    assert!(!history.truncated);
    assert_eq!(history.events.len(), 1);
    assert_eq!(history.events[0].phase, ConnectionPhase::Failed);
    assert_eq!(history.events[0].protection, ProtectionState::Degraded);
    assert!(history.events[0].cleanup_required);
}

fn profile() -> ProfileRef {
    ProfileRef::new("11111111-1111-4111-8111-111111111111", 1).unwrap()
}

fn verified(protection: ProtectionState) -> Verification {
    Verification {
        tunnel_established: true,
        routes_verified: true,
        dns_verified: true,
        ipv6_verified: true,
        protection,
        statistics: None,
        interface_luid: None,
    }
}

fn counters(received_bytes: u64, sent_bytes: u64) -> CounterSample {
    CounterSample {
        received_bytes,
        sent_bytes,
        handshake: None,
        latency: None,
        direct: None,
    }
}

#[test]
fn statistics_require_verified_policy_and_ignore_completions_from_cancelled_attempts() {
    let mut network = FakeNetwork::new();
    let mut effect = network.begin(ProtectionMode::WhileActive);
    let old = effect.attempt;
    network
        .manager
        .report(old, Event::Observed(counters(100, 20)), network.now);
    assert!(network.manager.snapshot().statistics.is_none());
    while effect.action != Action::VerifyPolicy {
        effect = network.complete(effect).unwrap();
    }
    let mut evidence = verified(ProtectionState::Enforcing);
    evidence.statistics = Some(counters(100, 20));
    network
        .manager
        .report(old, Event::Verified(evidence), network.now);
    let first = network.manager.snapshot().statistics.unwrap();
    assert_eq!(first.received_bytes, "100");
    assert!(first.download_bytes_per_second.is_none());
    network.now += Duration::from_secs(1);
    network
        .manager
        .report(old, Event::Observed(counters(1100, 520)), network.now);
    let second = network.manager.snapshot().statistics.unwrap();
    assert_eq!(second.download_bytes_per_second.as_deref(), Some("1000"));
    assert_eq!(second.upload_bytes_per_second.as_deref(), Some("500"));
    let cleanup = network
        .manager
        .report(old, Event::Failed(FailureCode::Transport), network.now)
        .unwrap();
    let paused = network.manager.snapshot();
    assert!(!paused.statistics.as_ref().unwrap().current);
    network
        .manager
        .report(old, Event::Observed(counters(5000, 5000)), network.now);
    network
        .manager
        .report(old, Event::StatisticsUnavailable, network.now);
    assert_eq!(network.manager.snapshot(), paused);
    let wait = network.complete(cleanup).unwrap();
    let prepare = network.complete(wait).unwrap();
    let new = network.finish_setup(prepare);
    network
        .manager
        .report(new, Event::Observed(counters(40, 10)), network.now);
    let retried = network.manager.snapshot().statistics.unwrap();
    assert_eq!(retried.received_bytes, "1140");
    assert_eq!(retried.connected_millis, "1000");
    assert!(!retried.totals_complete);
    assert!(retried.download_bytes_per_second.is_none());
    let cleanup = network.disconnect();
    let stopping = network.manager.snapshot();
    network
        .manager
        .report(new, Event::Observed(counters(9000, 9000)), network.now);
    assert_eq!(network.manager.snapshot(), stopping);
    network.complete(cleanup);
    assert!(network.manager.snapshot().statistics.is_none());
}

#[test]
fn the_interface_is_named_only_while_connected() {
    let mut network = FakeNetwork::new();
    let mut effect = network.begin(ProtectionMode::WhileActive);
    let named = |network: &FakeNetwork| network.manager.snapshot().interface_luid;
    for luid in [7, 8] {
        while effect.action != Action::VerifyPolicy {
            effect = network.complete(effect).unwrap();
            assert_eq!(named(&network), None);
        }
        let mut evidence = verified(ProtectionState::Enforcing);
        evidence.interface_luid = Some(luid);
        let attempt = effect.attempt;
        network
            .manager
            .report(attempt, Event::Verified(evidence), network.now);
        assert_eq!(named(&network), Some(luid.to_string()));
        network
            .manager
            .report(attempt, Event::Observed(counters(1, 1)), network.now);
        assert_eq!(named(&network), Some(luid.to_string()));
        network.manager.report(
            attempt,
            Event::EngineReconnecting(counters(1, 1)),
            network.now,
        );
        assert_eq!(named(&network), Some(luid.to_string()));
        // Gone before the interface is, however the connection ends.
        effect = if luid == 7 {
            network
                .manager
                .report(attempt, Event::Failed(FailureCode::Transport), network.now)
                .unwrap()
        } else {
            network.disconnect()
        };
        assert_eq!(named(&network), None);
    }
}

#[test]
fn counters_do_not_override_failed_policy_verification() {
    let mut network = FakeNetwork::new();
    let mut effect = network.begin(ProtectionMode::WhileActive);
    while effect.action != Action::VerifyPolicy {
        effect = network.complete(effect).unwrap();
    }
    let mut evidence = verified(ProtectionState::Enforcing);
    evidence.statistics = Some(counters(u64::MAX, u64::MAX));
    evidence.dns_verified = false;
    assert!(
        network
            .manager
            .report(effect.attempt, Event::Verified(evidence), network.now)
            .is_some()
    );
    assert!(network.manager.snapshot().statistics.is_none());
    assert_ne!(network.manager.snapshot().phase, ConnectionPhase::Connected);
}

/// Test-only adapter. It reports successful effects without touching networking.
struct FakeNetwork {
    manager: ConnectionManager,
    now: Instant,
    history: Vec<Action>,
    mode: ProtectionMode,
}

impl FakeNetwork {
    fn new() -> Self {
        Self {
            manager: ConnectionManager::default(),
            now: Instant::now(),
            history: vec![],
            mode: ProtectionMode::Off,
        }
    }

    fn begin(&mut self, mode: ProtectionMode) -> Effect {
        self.mode = mode;
        self.manager
            .connect(OWNER, profile(), mode)
            .unwrap()
            .unwrap()
    }

    fn complete(&mut self, effect: Effect) -> Option<Effect> {
        self.history.push(effect.action.clone());
        let mode = self.mode;
        let event = match effect.action {
            Action::Prepare { .. } => Event::Prepared,
            Action::ArmProtection => Event::ProtectionArmed,
            Action::StartTunnel => Event::TunnelStarted,
            Action::VerifyPolicy => {
                Event::Verified(verified(if mode == ProtectionMode::WhileActive {
                    ProtectionState::Enforcing
                } else {
                    ProtectionState::Off
                }))
            }
            Action::CancelAndReconcile { release_protection } => Event::Reconciled {
                resources_removed: true,
                protection: if release_protection {
                    ProtectionState::Off
                } else {
                    ProtectionState::Blocking
                },
            },
            Action::WaitRetry { delay } => {
                self.now += delay;
                Event::RetryDue
            }
            Action::WaitAuthentication { .. } | Action::AnswerAuthentication { .. } => {
                panic!("use authentication fixture")
            }
        };
        self.manager.report(effect.attempt, event, self.now)
    }

    fn finish_setup(&mut self, effect: Effect) -> Attempt {
        let attempt = effect.attempt;
        let mut next = Some(effect);
        while let Some(effect) = next {
            assert!(!matches!(
                effect.action,
                Action::WaitRetry { .. } | Action::CancelAndReconcile { .. }
            ));
            next = self.complete(effect);
        }
        assert_eq!(self.manager.snapshot().phase, ConnectionPhase::Connected);
        attempt
    }

    fn disconnect(&mut self) -> Effect {
        let id = self.manager.snapshot().session.unwrap().id;
        self.manager.disconnect(OWNER, &id).unwrap().unwrap()
    }
}

#[test]
fn protection_precedes_tunnel_and_connected_requires_every_verification() {
    let mut network = FakeNetwork::new();
    let effect = network.begin(ProtectionMode::WhileActive);
    let effect = network.complete(effect).unwrap();
    assert_eq!(effect.action, Action::ArmProtection);
    let effect = network.complete(effect).unwrap();
    assert_eq!(effect.action, Action::StartTunnel);
    assert_eq!(
        network.manager.snapshot().protection,
        ProtectionState::Blocking
    );
    let effect = network.complete(effect).unwrap();
    assert_eq!(effect.action, Action::VerifyPolicy);
    assert_eq!(
        network.manager.snapshot().phase,
        ConnectionPhase::Authenticating
    );
    assert!(network.complete(effect).is_none());
    assert_eq!(network.manager.snapshot().phase, ConnectionPhase::Connected);
    assert_eq!(
        network.manager.snapshot().protection,
        ProtectionState::Enforcing
    );

    for missing in 0..5 {
        let mut network = FakeNetwork::new();
        let mut effect = network.begin(ProtectionMode::WhileActive);
        while effect.action != Action::VerifyPolicy {
            effect = network.complete(effect).unwrap();
        }
        let mut evidence = verified(ProtectionState::Enforcing);
        match missing {
            0 => evidence.tunnel_established = false,
            1 => evidence.routes_verified = false,
            2 => evidence.dns_verified = false,
            3 => evidence.ipv6_verified = false,
            _ => evidence.protection = ProtectionState::Off,
        }
        let cleanup = network
            .manager
            .report(effect.attempt, Event::Verified(evidence), network.now)
            .unwrap();
        assert_eq!(
            cleanup.action,
            Action::CancelAndReconcile {
                release_protection: false
            }
        );
        assert_eq!(
            network.manager.snapshot().failure,
            Some(FailureCode::PolicyVerificationFailed)
        );
        assert_ne!(network.manager.snapshot().phase, ConnectionPhase::Connected);
        assert!(network.complete(cleanup).is_none());
        assert_eq!(network.manager.snapshot().phase, ConnectionPhase::Failed);
        assert_eq!(
            network.manager.snapshot().protection,
            ProtectionState::Blocking
        );
    }
}

#[test]
fn single_attempt_sessions_keep_failure_cause_and_require_release_before_new_credentials() {
    for stage in 0..=4 {
        let mut network = FakeNetwork::new();
        network.mode = ProtectionMode::WhileActive;
        let first = network
            .manager
            .connect_with_retry(OWNER, profile(), network.mode, RetryPolicy::SingleAttempt)
            .unwrap()
            .unwrap();
        let attempt = first.attempt;
        let mut effect = Some(first);
        for _ in 0..stage {
            effect = network.complete(effect.unwrap());
        }
        // A duplicate request cannot relax the policy pinned by the first request.
        assert!(
            network
                .manager
                .connect(OWNER, profile(), network.mode)
                .unwrap()
                .is_none()
        );
        let cleanup = network
            .manager
            .report(attempt, Event::Failed(FailureCode::Transport), network.now)
            .unwrap();
        assert!(matches!(
            cleanup.action,
            Action::CancelAndReconcile {
                release_protection: false
            }
        ));
        let protection = if stage == 0 {
            ProtectionState::Off
        } else {
            ProtectionState::Blocking
        };
        assert!(
            network
                .manager
                .report(
                    cleanup.attempt,
                    Event::Reconciled {
                        resources_removed: true,
                        protection
                    },
                    network.now
                )
                .is_none()
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.phase, ConnectionPhase::Failed);
        assert_eq!(snapshot.failure, Some(FailureCode::Transport));
        assert_eq!(snapshot.retry_count, 0);
        assert_eq!(snapshot.protection, protection);
        assert_eq!(
            network.manager.connect(OWNER, profile(), network.mode),
            Err(ControlError::RecoveryRequired)
        );
        let cleanup = network.disconnect();
        assert!(network.complete(cleanup).is_none());
        assert!(
            network
                .manager
                .connect_with_retry(OWNER, profile(), network.mode, RetryPolicy::SingleAttempt)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn preflight_failure_preserves_its_cause_when_cleanup_confirms_no_guard_was_installed() {
    for code in [
        FailureCode::UnsupportedConfiguration,
        FailureCode::Transport,
        FailureCode::ControllerStopped,
    ] {
        let mut network = FakeNetwork::new();
        let prepare = network.begin(ProtectionMode::WhileActive);
        let cleanup = network
            .manager
            .report(prepare.attempt, Event::Failed(code), network.now)
            .unwrap();
        assert_eq!(
            cleanup.action,
            Action::CancelAndReconcile {
                release_protection: false
            }
        );
        let next = network.manager.report(
            cleanup.attempt,
            Event::Reconciled {
                resources_removed: true,
                protection: ProtectionState::Off,
            },
            network.now,
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.failure, Some(code));
        assert_eq!(snapshot.protection, ProtectionState::Off);
        assert!(!snapshot.cleanup_required);
        if code == FailureCode::Transport {
            assert!(matches!(next.unwrap().action, Action::WaitRetry { .. }));
            assert_eq!(snapshot.phase, ConnectionPhase::Reconnecting);
        } else {
            assert!(next.is_none());
            assert_eq!(snapshot.phase, ConnectionPhase::Failed);
        }
    }
}

#[test]
fn off_is_never_accepted_as_retained_protection_after_arming_or_a_protected_retry() {
    for retry in [false, true] {
        let mut network = FakeNetwork::new();
        let initial = network.begin(ProtectionMode::WhileActive);
        let failing = if retry {
            let attempt = network.finish_setup(initial);
            let cleanup = network
                .manager
                .report(attempt, Event::Failed(FailureCode::Transport), network.now)
                .unwrap();
            let waiting = network.complete(cleanup).unwrap();
            network.complete(waiting).unwrap()
        } else {
            // Arming may have changed the OS even if no completion was received.
            network.complete(initial).unwrap()
        };
        let cleanup = network
            .manager
            .report(
                failing.attempt,
                Event::Failed(FailureCode::ProtectionLost),
                network.now,
            )
            .unwrap();
        assert!(
            network
                .manager
                .report(
                    cleanup.attempt,
                    Event::Reconciled {
                        resources_removed: true,
                        protection: ProtectionState::Off
                    },
                    network.now
                )
                .is_none()
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
        assert!(snapshot.cleanup_required);
        assert_eq!(
            network
                .manager
                .connect(OWNER, profile(), ProtectionMode::WhileActive),
            Err(ControlError::RecoveryRequired)
        );
        // Shutdown cannot normalize this protection loss into a clean preflight failure.
        let shutdown = network
            .manager
            .report(
                cleanup.attempt,
                Event::Failed(FailureCode::ControllerStopped),
                network.now,
            )
            .unwrap();
        network.manager.report(
            shutdown.attempt,
            Event::Reconciled {
                resources_removed: true,
                protection: ProtectionState::Off,
            },
            network.now,
        );
        assert!(network.manager.snapshot().cleanup_required);
    }
}

#[test]
fn a_guard_that_never_came_up_fails_the_attempt_and_leaves_nothing_to_restore() {
    // What cleanup finds decides, not the report alone.
    for (resources_removed, protection, clean) in [
        (true, ProtectionState::Off, true),
        (false, ProtectionState::Off, false),
        (true, ProtectionState::Degraded, false),
    ] {
        let mut network = FakeNetwork::new();
        let prepare = network.begin(ProtectionMode::WhileActive);
        let arm = network.complete(prepare).unwrap();
        let cleanup = network
            .manager
            .report(
                arm.attempt,
                Event::NotArmed(FailureCode::ProtectionLost),
                network.now,
            )
            .unwrap();
        network.manager.report(
            cleanup.attempt,
            Event::Reconciled {
                resources_removed,
                protection,
            },
            network.now,
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.phase, ConnectionPhase::Failed);
        assert_eq!(snapshot.cleanup_required, !clean);
        assert_eq!(
            snapshot.failure,
            Some(if clean {
                FailureCode::ProtectionLost
            } else {
                FailureCode::CleanupIncomplete
            })
        );
        // As after any failure: Disconnect clears it, then Connect starts anew.
        let mode = ProtectionMode::WhileActive;
        let again = network.manager.connect(OWNER, profile(), mode);
        assert_eq!(again, Err(ControlError::RecoveryRequired));
        let cleanup = network.disconnect();
        assert!(network.complete(cleanup).is_none());
        let again = network.manager.connect(OWNER, profile(), mode);
        assert!(again.unwrap().is_some());
    }
}

#[test]
fn a_guard_that_was_up_before_is_not_excused_by_a_failed_arming() {
    let mut network = FakeNetwork::new();
    let initial = network.begin(ProtectionMode::WhileActive);
    let attempt = network.finish_setup(initial);
    let cleanup = network
        .manager
        .report(attempt, Event::Failed(FailureCode::Transport), network.now)
        .unwrap();
    let waiting = network.complete(cleanup).unwrap();
    let prepare = network.complete(waiting).unwrap();
    let arm = network.complete(prepare).unwrap();
    let cleanup = network
        .manager
        .report(
            arm.attempt,
            Event::NotArmed(FailureCode::ProtectionLost),
            network.now,
        )
        .unwrap();
    network.manager.report(
        cleanup.attempt,
        Event::Reconciled {
            resources_removed: true,
            protection: ProtectionState::Off,
        },
        network.now,
    );
    let snapshot = network.manager.snapshot();
    assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
    assert!(snapshot.cleanup_required);
}

#[test]
fn preflight_cleanup_still_requires_resource_removal_and_retains_any_committed_guard() {
    for (resources_removed, protection) in [
        (false, ProtectionState::Off),
        (true, ProtectionState::Blocking),
        (true, ProtectionState::Degraded),
    ] {
        let mut network = FakeNetwork::new();
        let initial = network.begin(ProtectionMode::WhileActive);
        let cleanup = network
            .manager
            .report(
                initial.attempt,
                Event::Failed(FailureCode::UnsupportedConfiguration),
                network.now,
            )
            .unwrap();
        network.manager.report(
            cleanup.attempt,
            Event::Reconciled {
                resources_removed,
                protection,
            },
            network.now,
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.protection, protection);
        assert_eq!(
            snapshot.cleanup_required,
            protection != ProtectionState::Blocking
        );
        assert_eq!(
            snapshot.failure,
            Some(if protection == ProtectionState::Blocking {
                FailureCode::UnsupportedConfiguration
            } else {
                FailureCode::CleanupIncomplete
            })
        );
    }
}

#[test]
fn ownership_revision_and_policy_lock_repeated_connects_are_idempotent() {
    let mut network = FakeNetwork::new();
    let effect = network.begin(ProtectionMode::WhileActive);
    let snapshot = network.manager.snapshot();
    assert!(
        network
            .manager
            .connect(OWNER, profile(), ProtectionMode::WhileActive)
            .unwrap()
            .is_none()
    );
    assert_eq!(network.manager.snapshot(), snapshot);
    assert_eq!(
        network
            .manager
            .connect(OWNER + 1, profile(), ProtectionMode::WhileActive),
        Err(ControlError::PermissionDenied)
    );
    let other_revision = ProfileRef::new(&profile().id(), 2).unwrap();
    assert_eq!(
        network
            .manager
            .connect(OWNER, other_revision, ProtectionMode::WhileActive),
        Err(ControlError::Busy)
    );
    assert_eq!(
        network
            .manager
            .connect(OWNER, profile(), ProtectionMode::Off),
        Err(ControlError::Busy)
    );
    assert_eq!(
        network
            .manager
            .disconnect(OWNER + 1, &snapshot.session.unwrap().id),
        Err(ControlError::PermissionDenied)
    );
    assert_eq!(
        network.manager.disconnect(OWNER, "old-session"),
        Err(ControlError::StaleSession)
    );
    network.finish_setup(effect);
    assert!(
        network
            .manager
            .connect(OWNER, profile(), ProtectionMode::WhileActive)
            .unwrap()
            .is_none()
    );
    assert!(ProfileRef::new("invalid", 1).is_err());
    assert!(ProfileRef::new(&Uuid::nil().to_string(), 1).is_err());
    assert!(ProfileRef::new(&profile().id(), 0).is_err());
}

#[test]
fn cancellation_at_each_stage_invalidates_late_callbacks_and_repeated_disconnects() {
    for completed_steps in 0..=4 {
        let mut network = FakeNetwork::new();
        let mut effect = network.begin(ProtectionMode::WhileActive);
        let old_attempt = effect.attempt;
        for _ in 0..completed_steps {
            if let Some(next) = network.complete(effect.clone()) {
                effect = next;
            }
        }
        let cleanup = network.disconnect();
        assert_ne!(cleanup.attempt, old_attempt);
        assert_eq!(
            cleanup.action,
            Action::CancelAndReconcile {
                release_protection: true
            }
        );
        let snapshot = network.manager.snapshot();
        let id = snapshot.session.as_ref().unwrap().id.clone();
        assert!(network.manager.disconnect(OWNER, &id).unwrap().is_none());
        for event in [
            Event::Prepared,
            Event::ProtectionArmed,
            Event::TunnelStarted,
            Event::Verified(verified(ProtectionState::Enforcing)),
            Event::Failed(FailureCode::Transport),
        ] {
            assert!(
                network
                    .manager
                    .report(old_attempt, event, network.now)
                    .is_none()
            );
            assert_eq!(network.manager.snapshot(), snapshot);
        }
        assert!(network.complete(cleanup.clone()).is_none());
        let disconnected = network.manager.snapshot();
        assert_eq!(disconnected.phase, ConnectionPhase::Disconnected);
        assert_eq!(disconnected.protection, ProtectionState::Off);
        assert!(!disconnected.cleanup_required);
        assert!(disconnected.session.is_none());
        assert!(network.complete(cleanup).is_none());
        assert!(network.manager.disconnect(OWNER, &id).unwrap().is_none());
    }
}

#[test]
fn cleanup_failure_blocks_retry_and_retains_owner_until_explicit_recovery() {
    for (removed, protection) in [
        (false, ProtectionState::Blocking),
        (true, ProtectionState::Off),
        (true, ProtectionState::Enforcing),
    ] {
        let mut network = FakeNetwork::new();
        let effect = network.begin(ProtectionMode::WhileActive);
        let attempt = network.finish_setup(effect);
        let cleanup = network
            .manager
            .report(attempt, Event::Failed(FailureCode::Transport), network.now)
            .unwrap();
        assert!(
            network
                .manager
                .report(
                    cleanup.attempt,
                    Event::Reconciled {
                        resources_removed: removed,
                        protection
                    },
                    network.now
                )
                .is_none()
        );
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.phase, ConnectionPhase::Failed);
        assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
        assert!(snapshot.cleanup_required);
        assert_ne!(snapshot.protection, ProtectionState::Enforcing);
        assert_eq!(
            network
                .manager
                .connect(OWNER, profile(), ProtectionMode::WhileActive),
            Err(ControlError::RecoveryRequired)
        );
        let recovery = network.disconnect();
        assert!(network.complete(recovery).is_none());
        assert_eq!(
            network.manager.snapshot().phase,
            ConnectionPhase::Disconnected
        );
    }
}

#[test]
fn cleanup_errors_are_visible_and_a_second_cleanup_can_be_cancelled_safely() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::WhileActive);
    let cleanup = network
        .manager
        .report(
            prepare.attempt,
            Event::Failed(FailureCode::Transport),
            network.now,
        )
        .unwrap();
    network.manager.report(
        cleanup.attempt,
        Event::Failed(FailureCode::Transport),
        network.now,
    );
    assert_eq!(
        network.manager.snapshot().failure,
        Some(FailureCode::CleanupIncomplete)
    );
    assert!(network.manager.snapshot().cleanup_required);
    let recovery = network.disconnect();
    let snapshot = network.manager.snapshot();
    assert!(
        network
            .manager
            .report(
                cleanup.attempt,
                Event::Reconciled {
                    resources_removed: true,
                    protection: ProtectionState::Blocking
                },
                network.now
            )
            .is_none()
    );
    assert_eq!(network.manager.snapshot(), snapshot);
    network.complete(recovery);
    assert_eq!(
        network.manager.snapshot().phase,
        ConnectionPhase::Disconnected
    );
}

#[test]
fn transient_retries_wait_for_cleanup_and_backoff_and_stop_at_the_budget() {
    let mut network = FakeNetwork::new();
    let mut prepare = network.begin(ProtectionMode::WhileActive);
    for retry in 1..=MAX_RETRIES + 1 {
        let cleanup = network
            .manager
            .report(
                prepare.attempt,
                Event::Failed(FailureCode::PeerUnreachable),
                network.now,
            )
            .unwrap();
        assert!(network.manager.snapshot().cleanup_required);
        let next = network.complete(cleanup);
        if retry > MAX_RETRIES {
            assert!(next.is_none());
            assert_eq!(network.manager.snapshot().phase, ConnectionPhase::Failed);
            assert_eq!(network.manager.snapshot().retry_count, MAX_RETRIES);
            break;
        }
        let waiting = next.unwrap();
        let Action::WaitRetry { delay } = waiting.action else {
            panic!("retry did not wait")
        };
        let cap = Duration::from_millis(1_000 << (retry - 1));
        assert!(delay >= cap / 2 && delay <= cap);
        assert_eq!(
            network.manager.snapshot().protection,
            ProtectionState::Blocking
        );
        let snapshot = network.manager.snapshot();
        network.now += Duration::from_millis(1);
        let rescheduled = network
            .manager
            .report(waiting.attempt, Event::RetryDue, network.now)
            .unwrap();
        assert_eq!(
            rescheduled.action,
            Action::WaitRetry {
                delay: delay - Duration::from_millis(1)
            }
        );
        assert_eq!(network.manager.snapshot(), snapshot);
        prepare = network.complete(rescheduled).unwrap();
        assert_eq!(network.manager.snapshot().retry_count, retry);
    }
    let snapshot = network.manager.snapshot();
    assert_eq!(
        network
            .manager
            .connect(OWNER, profile(), ProtectionMode::WhileActive),
        Err(ControlError::RecoveryRequired)
    );
    assert_eq!(network.manager.snapshot(), snapshot);
}

#[test]
fn new_server_settings_reconnect_at_once_a_bounded_number_of_times() {
    let mut network = FakeNetwork::new();
    let mut prepare = network.begin(ProtectionMode::WhileActive);
    for retry in 1..=MAX_RETRIES + 1 {
        // A connection that proves stable starts the retry budget over, never
        // the immediate one: a server cannot spin the client by staying up.
        let attempt = network.finish_setup(prepare);
        if retry <= 2 {
            network.now += STABLE_CONNECTION;
        }
        let cleanup = network
            .manager
            .report(
                attempt,
                Event::Failed(FailureCode::ServerSettingsChanged),
                network.now,
            )
            .unwrap();
        assert_eq!(
            cleanup.action,
            Action::CancelAndReconcile {
                release_protection: false
            }
        );
        let waiting = network.complete(cleanup).unwrap();
        assert_eq!(
            network.manager.snapshot().protection,
            ProtectionState::Blocking
        );
        let Action::WaitRetry { delay } = waiting.action else {
            panic!("retry did not wait")
        };
        assert_eq!(delay.is_zero(), retry <= MAX_IMMEDIATE_RETRIES, "{retry}");
        prepare = network.complete(waiting).unwrap();
    }
    assert_eq!(network.manager.snapshot().retry_count, MAX_RETRIES);
    let cleanup = network
        .manager
        .report(
            prepare.attempt,
            Event::Failed(FailureCode::ServerSettingsChanged),
            network.now,
        )
        .unwrap();
    assert!(network.complete(cleanup).is_none());
    assert_eq!(network.manager.snapshot().phase, ConnectionPhase::Failed);
}

#[test]
fn cancellation_and_guard_loss_during_backoff_never_start_the_scheduled_retry() {
    for guard_loss in [false, true] {
        let mut network = FakeNetwork::new();
        let prepare = network.begin(ProtectionMode::WhileActive);
        let cleanup = network
            .manager
            .report(
                prepare.attempt,
                Event::Failed(FailureCode::Transport),
                network.now,
            )
            .unwrap();
        let waiting = network.complete(cleanup).unwrap();
        let recovery = if guard_loss {
            let recovery = network
                .manager
                .report(
                    waiting.attempt,
                    Event::Failed(FailureCode::ProtectionLost),
                    network.now,
                )
                .unwrap();
            assert_eq!(
                network.manager.snapshot().protection,
                ProtectionState::Degraded
            );
            recovery
        } else {
            network.disconnect()
        };
        let snapshot = network.manager.snapshot();
        assert!(network.complete(waiting).is_none());
        assert_eq!(network.manager.snapshot(), snapshot);
        assert!(network.complete(recovery).is_none());
        assert_eq!(
            network.manager.snapshot().phase,
            if guard_loss {
                ConnectionPhase::Failed
            } else {
                ConnectionPhase::Disconnected
            }
        );
    }
}

#[test]
fn authentication_certificate_and_policy_failures_do_not_retry_automatically() {
    for failure in [
        FailureCode::AuthenticationRejected,
        FailureCode::CertificateRejected,
        FailureCode::EngineFailed,
        FailureCode::UnsupportedConfiguration,
        FailureCode::PolicyVerificationFailed,
        FailureCode::ProtectionLost,
        FailureCode::ProxyAuthenticationRejected,
        FailureCode::ProxyRefused,
    ] {
        let mut network = FakeNetwork::new();
        let prepare = network.begin(ProtectionMode::WhileActive);
        let cleanup = network
            .manager
            .report(prepare.attempt, Event::Failed(failure), network.now)
            .unwrap();
        // Neither another Connect during the cleanup nor one after it signs in.
        let connect_again = |network: &mut FakeNetwork| {
            let mode = ProtectionMode::WhileActive;
            let again = network.manager.connect(OWNER, profile(), mode);
            assert_eq!(again, Err(ControlError::RecoveryRequired));
        };
        connect_again(&mut network);
        assert!(network.complete(cleanup).is_none());
        connect_again(&mut network);
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.phase, ConnectionPhase::Failed);
        assert_eq!(snapshot.failure, Some(failure));
        assert_eq!(snapshot.retry_count, 0);
        assert_eq!(snapshot.protection, ProtectionState::Blocking);
    }
}

#[test]
fn protection_off_skips_guard_and_stable_connections_reset_retry_budget() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::Off);
    let cleanup = network
        .manager
        .report(
            prepare.attempt,
            Event::Failed(FailureCode::Transport),
            network.now,
        )
        .unwrap();
    assert_eq!(
        cleanup.action,
        Action::CancelAndReconcile {
            release_protection: true
        }
    );
    let waiting = network.complete(cleanup).unwrap();
    let prepare = network.complete(waiting).unwrap();
    let attempt = network.finish_setup(prepare);
    assert_eq!(network.manager.snapshot().protection, ProtectionState::Off);
    assert!(!network.history.contains(&Action::ArmProtection));
    assert_eq!(network.manager.snapshot().retry_count, 1);
    network.now += STABLE_CONNECTION;
    network
        .manager
        .report(attempt, Event::Failed(FailureCode::Transport), network.now);
    assert_eq!(network.manager.snapshot().retry_count, 1);
}

#[test]
fn an_engine_that_reconnects_by_itself_keeps_its_attempt_and_guard() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::WhileActive);
    let attempt = network.finish_setup(prepare);
    for (event, phase) in [
        (
            Event::EngineReconnecting(counters(1, 1)),
            ConnectionPhase::Reconnecting,
        ),
        (Event::StatisticsUnavailable, ConnectionPhase::Reconnecting),
        (Event::Observed(counters(2, 2)), ConnectionPhase::Connected),
        (
            Event::EngineReconnecting(counters(2, 2)),
            ConnectionPhase::Reconnecting,
        ),
    ] {
        // Nothing is undone or signed in again.
        assert_eq!(network.manager.report(attempt, event, network.now), None);
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.phase, phase);
        assert_eq!(snapshot.protection, ProtectionState::Enforcing);
        assert_eq!((snapshot.retry_count, snapshot.failure), (0, None));
    }
    // Giving up is the failure it is for a connected session.
    let cleanup = network
        .manager
        .report(attempt, Event::Failed(FailureCode::Transport), network.now)
        .unwrap();
    assert_eq!(
        cleanup.action,
        Action::CancelAndReconcile {
            release_protection: false
        }
    );
    let snapshot = network.manager.snapshot();
    assert_eq!(snapshot.phase, ConnectionPhase::Reconnecting);
    assert_eq!(snapshot.protection, ProtectionState::Degraded);
    assert_eq!(snapshot.retry_count, 1);
}

#[test]
fn new_sessions_have_new_identity_and_snapshot_sequence_keeps_increasing() {
    let mut network = FakeNetwork::new();
    let old = network.begin(ProtectionMode::WhileActive);
    let first = network.manager.snapshot();
    let cleanup = network.disconnect();
    network.complete(cleanup);
    network.begin(ProtectionMode::WhileActive);
    let current = network.manager.snapshot();
    assert_ne!(
        current.session.as_ref().unwrap().id,
        first.session.unwrap().id
    );
    assert!(current.sequence.parse::<u64>().unwrap() > first.sequence.parse::<u64>().unwrap());
    network
        .manager
        .report(old.attempt, Event::Prepared, network.now);
    assert_eq!(network.manager.snapshot(), current);
}

#[test]
fn out_of_order_callbacks_cannot_skip_preparation_protection_or_verification() {
    let mut network = FakeNetwork::new();
    let mut effect = network.begin(ProtectionMode::WhileActive);
    for wrong_events in [
        vec![
            Event::ProtectionArmed,
            Event::TunnelStarted,
            Event::Verified(verified(ProtectionState::Enforcing)),
        ],
        vec![
            Event::Prepared,
            Event::TunnelStarted,
            Event::Verified(verified(ProtectionState::Enforcing)),
        ],
        vec![
            Event::Prepared,
            Event::ProtectionArmed,
            Event::Verified(verified(ProtectionState::Enforcing)),
        ],
        vec![
            Event::Prepared,
            Event::ProtectionArmed,
            Event::TunnelStarted,
        ],
    ] {
        let snapshot = network.manager.snapshot();
        for event in wrong_events {
            assert!(
                network
                    .manager
                    .report(effect.attempt, event, network.now)
                    .is_none()
            );
            assert_eq!(network.manager.snapshot(), snapshot);
        }
        if let Some(next) = network.complete(effect.clone()) {
            effect = next;
        }
    }
    assert_eq!(network.manager.snapshot().phase, ConnectionPhase::Connected);
}

/// A session of the system's own client, without protection of ours.
#[test]
fn an_interruption_waits_for_the_systems_client_without_stopping_it() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::Off);
    let attempt = network.finish_setup(prepare);
    let verify = network
        .manager
        .report(
            attempt,
            Event::Interrupted(FailureCode::PeerUnreachable),
            network.now,
        )
        .unwrap();
    // The same attempt goes on: no cleanup, which would stop the client.
    assert_eq!(verify.attempt, attempt);
    assert_eq!(verify.action, Action::VerifyPolicy);
    let snapshot = network.manager.snapshot();
    assert_eq!(snapshot.phase, ConnectionPhase::Reconnecting);
    assert_eq!(snapshot.failure, Some(FailureCode::PeerUnreachable));
    assert_eq!(snapshot.protection, ProtectionState::Off);
    assert_eq!(snapshot.retry_count, 0);

    network.manager.report(
        attempt,
        Event::Verified(verified(ProtectionState::Off)),
        network.now,
    );
    let snapshot = network.manager.snapshot();
    assert_eq!(snapshot.phase, ConnectionPhase::Connected);
    assert_eq!(snapshot.failure, None);

    network.manager.report(
        attempt,
        Event::Interrupted(FailureCode::Transport),
        network.now,
    );
    // The client gave up.
    let cleanup = network
        .manager
        .report(
            attempt,
            Event::Failed(FailureCode::AuthenticationRejected),
            network.now,
        )
        .unwrap();
    assert_eq!(
        cleanup.action,
        Action::CancelAndReconcile {
            release_protection: true
        }
    );
}

/// No desktop adapter reports an interruption; one that did would lose nothing
/// of its protection.
#[test]
fn an_interruption_of_a_protected_session_is_a_failure() {
    let after = |event: Event| {
        let mut network = FakeNetwork::new();
        let prepare = network.begin(ProtectionMode::WhileActive);
        let attempt = network.finish_setup(prepare);
        let action = network
            .manager
            .report(attempt, event, network.now)
            .unwrap()
            .action;
        let snapshot = network.manager.snapshot();
        assert_eq!(snapshot.protection, ProtectionState::Degraded);
        (action, snapshot.phase, snapshot.failure)
    };
    for code in [
        FailureCode::Transport,
        FailureCode::AuthenticationRejected,
        FailureCode::PolicyVerificationFailed,
    ] {
        assert_eq!(after(Event::Interrupted(code)), after(Event::Failed(code)));
    }
}

#[test]
fn an_interruption_means_nothing_before_a_connection() {
    let mut network = FakeNetwork::new();
    let prepare = network.begin(ProtectionMode::Off);
    let before = network.manager.snapshot();
    let effect = network.manager.report(
        prepare.attempt,
        Event::Interrupted(FailureCode::Transport),
        network.now,
    );
    assert!(effect.is_none());
    assert_eq!(network.manager.snapshot(), before);
}

#[test]
fn a_recovered_session_without_protection_claims_none() {
    let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 2).unwrap();
    let id = Uuid::new_v4();
    let mut manager = ConnectionManager::recover_unprotected(OWNER, id, profile.clone()).unwrap();
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.history.events.len(), 1);
    assert_eq!(snapshot.history.events[0].protection, ProtectionState::Off);
    assert_eq!(snapshot.phase, ConnectionPhase::Failed);
    assert_eq!(snapshot.protection, ProtectionState::Off);
    assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
    assert!(snapshot.cleanup_required);
    assert_eq!(
        manager.connect(OWNER, profile, ProtectionMode::Off),
        Err(ControlError::RecoveryRequired)
    );
    let cleanup = manager.disconnect(OWNER, &id.to_string()).unwrap().unwrap();
    manager.report(
        cleanup.attempt,
        Event::Reconciled {
            resources_removed: true,
            protection: ProtectionState::Off,
        },
        Instant::now(),
    );
    assert_eq!(manager.snapshot().phase, ConnectionPhase::Disconnected);
}
