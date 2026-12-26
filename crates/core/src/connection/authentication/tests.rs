use super::*;
use crate::connection::Verification;

fn later(time: Time, elapsed: Duration) -> Time {
    Time::new(
        time.monotonic + elapsed,
        time.authentication.map(|now| now + elapsed),
    )
}

#[test]
fn suspended_time_expires_a_prompt_even_when_active_time_does_not_advance() {
    let (mut manager, verify, now) = verifying();
    let wait = manager.report(verify.attempt, required(true), now).unwrap();
    let offer = challenge(&manager, now);
    let partial = Time::new(
        now.monotonic,
        now.authentication.map(|now| now + Duration::from_secs(30)),
    );
    assert_eq!(
        challenge(&manager, partial).expires_in,
        Duration::from_secs(90)
    );
    let resumed = Time::new(
        now.monotonic,
        now.authentication.map(|now| now + CHALLENGE_LIFETIME),
    );
    assert!(matches!(
        manager.authentication(OWNER, &session(&manager), resumed),
        Err(ControlError::ChallengeExpired)
    ));
    assert_eq!(
        manager.answer_authentication(
            OWNER,
            &session(&manager),
            &offer.id.to_string(),
            "too-late",
            resumed
        ),
        Err(ControlError::ChallengeExpired)
    );
    let cleanup = manager
        .report(wait.attempt, Event::AuthenticationExpired, resumed)
        .unwrap();
    reconcile(&mut manager, cleanup, resumed, false);
    assert_eq!(
        manager.snapshot().failure,
        Some(FailureCode::AuthenticationExpired)
    );
    assert_eq!(manager.snapshot().protection, ProtectionState::Blocking);
}

#[test]
fn a_missing_or_unrepresentable_clock_cannot_offer_or_extend_authentication() {
    for clock in [None, Some(Duration::MAX)] {
        let (mut manager, verify, now) = verifying();
        let time = Time::new(now.monotonic, clock);
        let cleanup = manager
            .report(verify.attempt, required(true), time)
            .unwrap();
        assert_eq!(
            manager.snapshot().failure,
            Some(FailureCode::UnsupportedConfiguration)
        );
        assert!(
            manager
                .authentication(OWNER, &session(&manager), time)
                .is_err()
        );
        reconcile(&mut manager, cleanup, time, false);
        assert_eq!(manager.snapshot().retry_count, 0);
    }
    let (mut manager, verify, now) = verifying();
    let wait = manager.report(verify.attempt, required(true), now).unwrap();
    let offer = challenge(&manager, now);
    let unavailable = Time::from(now.monotonic);
    assert!(matches!(
        manager.authentication(OWNER, &session(&manager), unavailable),
        Err(ControlError::ChallengeExpired)
    ));
    assert_eq!(
        manager.answer_authentication(
            OWNER,
            &session(&manager),
            &offer.id.to_string(),
            "unused",
            unavailable
        ),
        Err(ControlError::ChallengeExpired)
    );
    let cleanup = manager
        .report(wait.attempt, Event::AuthenticationExpired, unavailable)
        .unwrap();
    reconcile(&mut manager, cleanup, unavailable, false);
    assert_eq!(
        manager.snapshot().failure,
        Some(FailureCode::AuthenticationExpired)
    );
}

#[test]
fn challenge_expiry_is_independent_of_the_clock_used_for_statistics_and_retries() {
    let (mut manager, verify, now) = verifying();
    manager.report(verify.attempt, required(true), now).unwrap();
    let time = Time::new(
        now.monotonic + Duration::from_secs(3600),
        now.authentication,
    );
    assert_eq!(challenge(&manager, time).expires_in, CHALLENGE_LIFETIME);
}

const OWNER: u32 = 1000;
const PROMPT: &str = "Private provider prompt · 確認";

fn verifying() -> (ConnectionManager, Effect, Time) {
    let mut manager = ConnectionManager::default();
    let profile = ProfileRef::new(&Uuid::new_v4().to_string(), 1).unwrap();
    let now = Time::new(Instant::now(), Some(Duration::from_secs(1000)));
    let mut effect = manager
        .connect(OWNER, profile, ProtectionMode::WhileActive)
        .unwrap()
        .unwrap();
    for event in [
        Event::Prepared,
        Event::ProtectionArmed,
        Event::TunnelStarted,
    ] {
        effect = manager.report(effect.attempt, event, now).unwrap();
    }
    assert_eq!(effect.action, Action::VerifyPolicy);
    (manager, effect, now)
}
fn required(response_required: bool) -> Event {
    Event::AuthenticationRequired {
        challenge: Challenge::new(PROMPT, true, response_required).unwrap(),
        resources_removed: true,
        protection: ProtectionState::Blocking,
    }
}
fn session(manager: &ConnectionManager) -> String {
    manager.snapshot().session.unwrap().id
}
fn challenge(manager: &ConnectionManager, now: Time) -> ChallengeOffer {
    manager
        .authentication(OWNER, &session(manager), now)
        .unwrap()
}
fn verified() -> Event {
    Event::Verified(Verification {
        tunnel_established: true,
        routes_verified: true,
        dns_verified: true,
        ipv6_verified: true,
        protection: ProtectionState::Enforcing,
        statistics: None,
        interface_luid: None,
    })
}
fn reconcile(manager: &mut ConnectionManager, effect: Effect, now: Time, release: bool) {
    assert_eq!(
        effect.action,
        Action::CancelAndReconcile {
            release_protection: release
        }
    );
    assert!(
        manager
            .report(
                effect.attempt,
                Event::Reconciled {
                    resources_removed: true,
                    protection: if release {
                        ProtectionState::Off
                    } else {
                        ProtectionState::Blocking
                    }
                },
                now
            )
            .is_none()
    );
}

#[test]
fn owner_bound_prompt_is_private_and_reply_is_single_use_even_after_transport_failure() {
    let (mut manager, verifying, now) = verifying();
    let wait = manager
        .report(verifying.attempt, required(true), now)
        .unwrap();
    let id = session(&manager);
    assert_eq!(
        manager.snapshot().phase,
        ConnectionPhase::AwaitingAuthentication
    );
    assert_eq!(manager.snapshot().protection, ProtectionState::Blocking);
    assert!(!manager.snapshot().cleanup_required);
    assert!(matches!(
        manager.authentication(1001, &id, now),
        Err(ControlError::PermissionDenied)
    ));
    assert!(matches!(
        manager.authentication(OWNER, &Uuid::new_v4().to_string(), now),
        Err(ControlError::StaleSession)
    ));
    let offer = challenge(&manager, now);
    assert_eq!(offer.challenge.prompt(), PROMPT);
    assert!(offer.challenge.echo() && offer.challenge.response_required());
    assert_eq!(offer.expires_in, CHALLENGE_LIFETIME);
    assert_eq!(
        challenge(&manager, later(now, Duration::from_secs(1))).id,
        offer.id
    );
    let public = serde_json::to_string(&manager.snapshot()).unwrap();
    assert!(!public.contains(PROMPT) && !public.contains(&offer.id.to_string()));
    for response in ["".to_owned(), "private\0response".into(), "x".repeat(4097)] {
        assert_eq!(
            manager.answer_authentication(OWNER, &id, &offer.id.to_string(), &response, now),
            Err(ControlError::InvalidResponse)
        );
        assert_eq!(challenge(&manager, now).id, offer.id);
    }
    let answer = manager
        .answer_authentication(OWNER, &id, &offer.id.to_string(), "private-response", now)
        .unwrap()
        .unwrap();
    assert_eq!(
        answer.action,
        Action::AnswerAuthentication {
            challenge_id: offer.id
        }
    );
    assert!(matches!(
        manager.authentication(OWNER, &id, now),
        Err(ControlError::StaleChallenge)
    ));
    assert!(
        manager
            .answer_authentication(OWNER, &id, &offer.id.to_string(), "different-response", now)
            .unwrap()
            .is_none()
    );
    assert!(
        manager
            .report(
                wait.attempt,
                Event::AuthenticationExpired,
                later(now, CHALLENGE_LIFETIME)
            )
            .is_none()
    );
    let verify = manager
        .report(answer.attempt, Event::AuthenticationResumed, now)
        .unwrap();
    assert_eq!(verify.action, Action::VerifyPolicy);
    assert!(manager.report(verify.attempt, verified(), now).is_none());
    assert_eq!(manager.snapshot().phase, ConnectionPhase::Connected);
    let cleanup = manager
        .report(verify.attempt, Event::Failed(FailureCode::Transport), now)
        .unwrap();
    reconcile(&mut manager, cleanup, now, false);
    assert_eq!(manager.snapshot().phase, ConnectionPhase::Failed);
    assert_eq!(manager.snapshot().failure, Some(FailureCode::Transport));
    assert_eq!(manager.snapshot().retry_count, 0);
    assert!(
        !serde_json::to_string(&manager.snapshot())
            .unwrap()
            .contains("private")
    );
    assert!(
        manager
            .answer_authentication(OWNER, &id, &offer.id.to_string(), "replay", now)
            .unwrap()
            .is_none()
    );
}

#[test]
fn deadline_cannot_be_extended_by_reads_invalid_answers_or_early_timer_events() {
    let (mut manager, verify, now) = verifying();
    let wait = manager.report(verify.attempt, required(true), now).unwrap();
    let offer = challenge(&manager, now);
    let early = later(now, CHALLENGE_LIFETIME - Duration::from_nanos(1));
    let same_wait = manager
        .report(wait.attempt, Event::AuthenticationExpired, early)
        .unwrap();
    assert_eq!(same_wait, wait);
    assert_eq!(
        challenge(&manager, early).expires_in,
        Duration::from_nanos(1)
    );
    let expired = later(now, CHALLENGE_LIFETIME);
    assert!(matches!(
        manager.authentication(OWNER, &session(&manager), expired),
        Err(ControlError::ChallengeExpired)
    ));
    assert_eq!(
        manager.answer_authentication(
            OWNER,
            &session(&manager),
            &offer.id.to_string(),
            "code",
            expired
        ),
        Err(ControlError::ChallengeExpired)
    );
    let cleanup = manager
        .report(wait.attempt, Event::AuthenticationExpired, expired)
        .unwrap();
    reconcile(&mut manager, cleanup, expired, false);
    assert_eq!(
        manager.snapshot().failure,
        Some(FailureCode::AuthenticationExpired)
    );
    assert!(matches!(
        manager.authentication(OWNER, &session(&manager), expired),
        Err(ControlError::StaleChallenge)
    ));
}

#[test]
fn cancellation_and_controller_loss_invalidate_prompts_and_late_completions() {
    for answered in [false, true] {
        for disconnect in [false, true] {
            let (mut manager, verify, now) = verifying();
            let wait = manager.report(verify.attempt, required(true), now).unwrap();
            let id = session(&manager);
            let offer = challenge(&manager, now);
            let old = if answered {
                manager
                    .answer_authentication(OWNER, &id, &offer.id.to_string(), "code", now)
                    .unwrap()
                    .unwrap()
            } else {
                wait
            };
            let cleanup = if disconnect {
                manager.disconnect(OWNER, &id).unwrap().unwrap()
            } else {
                manager
                    .report(
                        old.attempt,
                        Event::Failed(FailureCode::ControllerStopped),
                        now,
                    )
                    .unwrap()
            };
            assert!(matches!(
                manager.authentication(OWNER, &id, now),
                Err(ControlError::StaleChallenge)
            ));
            assert!(
                manager
                    .report(old.attempt, Event::AuthenticationResumed, now)
                    .is_none()
            );
            assert!(manager.report(old.attempt, required(true), now).is_none());
            reconcile(&mut manager, cleanup, now, disconnect);
            assert_eq!(
                manager.snapshot().phase,
                if disconnect {
                    ConnectionPhase::Disconnected
                } else {
                    ConnectionPhase::Failed
                }
            );
            assert_eq!(manager.snapshot().retry_count, 0);
        }
    }
}

#[test]
fn only_quiesced_resources_and_verified_retained_protection_can_authorize_a_prompt() {
    for (removed, protection) in [
        (false, ProtectionState::Blocking),
        (true, ProtectionState::Off),
        (true, ProtectionState::Enforcing),
        (true, ProtectionState::Degraded),
    ] {
        let (mut manager, verify, now) = verifying();
        let cleanup = manager
            .report(
                verify.attempt,
                Event::AuthenticationRequired {
                    challenge: Challenge::new(PROMPT, false, true).unwrap(),
                    resources_removed: removed,
                    protection,
                },
                now,
            )
            .unwrap();
        assert_eq!(
            manager.snapshot().failure,
            Some(FailureCode::PolicyVerificationFailed)
        );
        assert!(
            manager
                .authentication(OWNER, &session(&manager), now)
                .is_err()
        );
        reconcile(&mut manager, cleanup, now, false);
        assert_eq!(manager.snapshot().retry_count, 0);
    }
}

#[test]
fn challenge_rounds_are_bounded_and_old_tokens_cannot_answer_a_new_prompt() {
    let (mut manager, mut verify, now) = verifying();
    let mut old: Option<String> = None;
    for _ in 0..MAX_CHALLENGES {
        let wait = manager
            .report(verify.attempt, required(false), now)
            .unwrap();
        let offer = challenge(&manager, now);
        assert!(!offer.challenge.response_required());
        if let Some(old) = old {
            assert_eq!(
                manager.answer_authentication(OWNER, &session(&manager), &old, "", now),
                Err(ControlError::StaleChallenge)
            );
        }
        assert_eq!(
            manager.answer_authentication(1001, &session(&manager), &offer.id.to_string(), "", now),
            Err(ControlError::PermissionDenied)
        );
        assert_eq!(
            manager.answer_authentication(
                OWNER,
                &Uuid::new_v4().to_string(),
                &offer.id.to_string(),
                "",
                now
            ),
            Err(ControlError::StaleSession)
        );
        assert!(
            manager
                .report(
                    wait.attempt,
                    required(false),
                    later(now, Duration::from_secs(1))
                )
                .is_none()
        );
        assert_eq!(challenge(&manager, now).id, offer.id);
        let answer = manager
            .answer_authentication(OWNER, &session(&manager), &offer.id.to_string(), "", now)
            .unwrap()
            .unwrap();
        verify = manager
            .report(answer.attempt, Event::AuthenticationResumed, now)
            .unwrap();
        old = Some(offer.id.to_string());
    }
    let cleanup = manager
        .report(verify.attempt, required(false), now)
        .unwrap();
    assert_eq!(
        manager.snapshot().failure,
        Some(FailureCode::UnsupportedConfiguration)
    );
    reconcile(&mut manager, cleanup, now, false);
    assert_eq!(manager.snapshot().phase, ConnectionPhase::Failed);
}

#[test]
fn reauthentication_pauses_connected_statistics_and_requires_new_policy_verification() {
    let (mut manager, verify, now) = verifying();
    assert!(manager.report(verify.attempt, verified(), now).is_none());
    let wait = manager
        .report(
            verify.attempt,
            required(true),
            later(now, Duration::from_secs(1)),
        )
        .unwrap();
    assert_eq!(
        manager.snapshot().phase,
        ConnectionPhase::AwaitingAuthentication
    );
    assert!(
        manager
            .snapshot()
            .statistics
            .as_ref()
            .is_none_or(|s| !s.current)
    );
    assert!(manager.report(wait.attempt, verified(), now).is_none());
    let cleanup = manager
        .report(
            wait.attempt,
            Event::Failed(FailureCode::ProtectionLost),
            now,
        )
        .unwrap();
    reconcile(&mut manager, cleanup, now, false);
    assert_eq!(
        manager.snapshot().failure,
        Some(FailureCode::ProtectionLost)
    );
}
