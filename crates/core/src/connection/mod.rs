//! Serialized lifecycle decisions. Platform effects are executed by the controller,
//! never by the UI. Events are trusted adapter reports, not deserializable IPC input.
mod authentication;
mod history;
use crate::authentication::Challenge;
pub use authentication::ChallengeOffer;
use authentication::PendingChallenge;
pub mod model;
mod telemetry;
use history::History;
pub use history::MAX_TRANSITIONS;
use telemetry::Meter;
pub use telemetry::{CounterSample, DirectSample, HandshakeSample, LatencySample};

use model::{
    ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionMode, ProtectionState,
    SessionIdentity,
};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

const MAX_RETRIES: u32 = 5;
/// Retries in one session that start at once, because its server only changed
/// its settings. Later ones wait like any other, so no server can spin us.
const MAX_IMMEDIATE_RETRIES: u32 = 3;
const STABLE_CONNECTION: Duration = Duration::from_secs(60);

/// Active-time measurements and a separate, suspend-inclusive monotonic clock.
/// Platforms must supply the latter to offer or answer authentication challenges.
#[derive(Debug, Clone, Copy)]
pub struct Time {
    monotonic: Instant,
    authentication: Option<Duration>,
}

impl Time {
    pub fn new(monotonic: Instant, authentication: Option<Duration>) -> Self {
        Self {
            monotonic,
            authentication,
        }
    }
}

impl From<Instant> for Time {
    fn from(monotonic: Instant) -> Self {
        Self::new(monotonic, None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRef {
    id: Uuid,
    revision: u32,
}

impl ProfileRef {
    pub fn new(id: &str, revision: u32) -> Result<Self, ControlError> {
        let id = Uuid::parse_str(id).map_err(|_| ControlError::InvalidProfile)?;
        if id.is_nil() || revision == 0 {
            return Err(ControlError::InvalidProfile);
        }
        Ok(Self { id, revision })
    }

    pub fn id(&self) -> String {
        self.id.to_string()
    }
    pub fn revision(&self) -> u32 {
        self.revision
    }
}

/// Opaque identity for a controller operation. Keep it on every asynchronous
/// completion so work from an older attempt cannot change the current session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    session: Uuid,
    generation: Uuid,
}

impl Attempt {
    pub fn session_id(self) -> Uuid {
        self.session
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ControlError {
    #[error("The session belongs to another OS user.")]
    PermissionDenied,
    #[error("Disconnect the current session before selecting another profile or policy.")]
    Busy,
    #[error("The request refers to an older session. Refresh the current status.")]
    StaleSession,
    #[error("Restore networking before starting another connection.")]
    RecoveryRequired,
    #[error("The profile identity or revision is invalid.")]
    InvalidProfile,
    #[error("The authentication challenge is no longer current. Refresh the session.")]
    StaleChallenge,
    #[error("The authentication challenge expired. Disconnect and try again.")]
    ChallengeExpired,
    #[error("Enter a required response of at most 4096 UTF-8 bytes without null characters.")]
    InvalidResponse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub attempt: Attempt,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Validate prerequisites and journal intent without changing devices or network policy.
    Prepare {
        profile: ProfileRef,
    },
    ArmProtection,
    StartTunnel,
    VerifyPolicy,
    /// Cancel and JOIN any older operation before reconciling owned resources.
    /// If release_protection is false, retain any committed traffic guard.
    /// Only an unarmed preflight may finish without a guard in protected mode.
    CancelAndReconcile {
        release_protection: bool,
    },
    WaitRetry {
        delay: Duration,
    },
    /// The adapter has quiesced the old engine and verified retained protection.
    WaitAuthentication {
        /// Absolute value in the platform's suspend-inclusive clock domain.
        deadline: Duration,
    },
    /// The response travels separately from this loggable effect.
    AnswerAuthentication {
        challenge_id: Uuid,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct Verification {
    pub tunnel_established: bool,
    pub routes_verified: bool,
    pub dns_verified: bool,
    pub ipv6_verified: bool,
    pub protection: ProtectionState,
    pub statistics: Option<CounterSample>,
    /// The LUID of the tunnel's interface, where the system has them (Windows).
    pub interface_luid: Option<u64>,
}

impl Verification {
    fn satisfies(self, mode: ProtectionMode) -> bool {
        self.tunnel_established
            && self.routes_verified
            && self.dns_verified
            && self.ipv6_verified
            && self.protection
                == match mode {
                    ProtectionMode::Off => ProtectionState::Off,
                    ProtectionMode::WhileActive => ProtectionState::Enforcing,
                }
    }
}

#[derive(Clone)]
pub enum Event {
    Prepared,
    ProtectionArmed,
    /// Arming failed as a whole: nothing of the guard was ever in force, so the
    /// attempt ends like a failed preflight. Cleanup still has to confirm it.
    NotArmed(FailureCode),
    TunnelStarted,
    Verified(Verification),
    Observed(CounterSample),
    /// The engine lost its server and reconnects by itself, with everything
    /// else in place. The next `Observed` says that it has.
    EngineReconnecting(CounterSample),
    StatisticsUnavailable,
    Failed(FailureCode),
    /// The system's own client, which runs a session without protection of
    /// ours, lost the server and tries again by itself. Nothing is cleaned up:
    /// that would stop the client, and what it still blocks would be let out.
    /// Only `mobile::ikev2` of the controller reports it.
    Interrupted(FailureCode),
    /// A failed session's guard is not as it should be, and another cleanup
    /// would not put it back.
    GuardDegraded(FailureCode),
    Reconciled {
        resources_removed: bool,
        protection: ProtectionState,
    },
    RetryDue,
    /// Publish only after joining the old engine and removing its owned tunnel
    /// resources while retaining the guard. Native cookies remain with the adapter.
    AuthenticationRequired {
        challenge: Challenge,
        resources_removed: bool,
        protection: ProtectionState,
    },
    AuthenticationResumed,
    AuthenticationExpired,
    /// A dynamic exchange failed before a prompt could be safely published.
    /// Pin single-attempt semantics while preserving the actual failure cause.
    AuthenticationFailed(FailureCode),
}

#[derive(Clone, Copy)]
enum AfterCleanup {
    Disconnected,
    Failed,
    Retry { delay: Duration },
}

#[derive(Clone, Copy)]
enum Stage {
    Idle,
    Preparing,
    Arming,
    Starting,
    Verifying,
    Connected {
        since: Instant,
    },
    Cleaning {
        destination: AfterCleanup,
        allow_off: bool,
    },
    WaitingRetry {
        deadline: Instant,
    },
    AwaitingAuthentication,
    AnsweringAuthentication,
    Failed,
}

/// Chosen by the trusted configuration owner, never by an IPC retry flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryPolicy {
    Automatic,
    /// A fresh session and credentials are required after this attempt ends.
    SingleAttempt,
}

struct Session {
    owner: u32,
    profile: ProfileRef,
    mode: ProtectionMode,
    retry_policy: RetryPolicy,
    attempt: Attempt,
    meter: Meter,
    challenge: Option<PendingChallenge>,
    answered_challenge: Option<Uuid>,
    challenge_count: u8,
    immediate_retries: u32,
}

pub struct ConnectionManager {
    session: Option<Session>,
    stage: Stage,
    snapshot: ConnectionSnapshot,
    sequence: u64,
    history: History,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self {
            session: None,
            stage: Stage::Idle,
            snapshot: ConnectionSnapshot::default(),
            sequence: 0,
            history: History::default(),
        }
    }
}

impl ConnectionManager {
    /// Restore identity from a trusted ownership journal, never from an IPC claim.
    /// No connection or protection is considered verified until reconciliation.
    pub fn recover(owner: u32, id: Uuid, profile: ProfileRef) -> Result<Self, ControlError> {
        if owner == 0 || owner == u32::MAX {
            return Err(ControlError::PermissionDenied);
        }
        if id.is_nil() {
            return Err(ControlError::StaleSession);
        }
        let mut recovered = Self {
            session: Some(Session {
                owner,
                profile: profile.clone(),
                mode: ProtectionMode::WhileActive,
                retry_policy: RetryPolicy::SingleAttempt,
                meter: Meter::default(),
                challenge: None,
                answered_challenge: None,
                challenge_count: 0,
                immediate_retries: 0,
                attempt: Attempt {
                    session: id,
                    generation: Uuid::new_v4(),
                },
            }),
            stage: Stage::Failed,
            snapshot: ConnectionSnapshot {
                routing: None,
                web_sign_in: None,
                interface_luid: None,
                session: Some(SessionIdentity {
                    id: id.to_string(),
                    profile_id: profile.id(),
                    profile_revision: profile.revision(),
                }),
                phase: ConnectionPhase::Failed,
                protection: ProtectionState::Degraded,
                sequence: "1".into(),
                cleanup_required: true,
                retry_count: 0,
                failure: Some(FailureCode::CleanupIncomplete),
                statistics: None,
                history: model::ConnectionHistory::default(),
            },
            sequence: 1,
            history: History::default(),
        };
        recovered.snapshot.history = recovered.history.record(&recovered.snapshot);
        Ok(recovered)
    }

    /// [`recover`](Self::recover) for a session that the system's own client
    /// runs, and that never had protection of ours.
    pub fn recover_unprotected(
        owner: u32,
        id: Uuid,
        profile: ProfileRef,
    ) -> Result<Self, ControlError> {
        let mut recovered = Self::recover(owner, id, profile)?;
        if let Some(session) = &mut recovered.session {
            session.mode = ProtectionMode::Off;
        }
        recovered.snapshot.protection = ProtectionState::Off;
        // The one entry there is said otherwise.
        recovered.history = History::default();
        recovered.snapshot.history = recovered.history.record(&recovered.snapshot);
        Ok(recovered)
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        self.snapshot.clone()
    }

    pub fn connect(
        &mut self,
        owner: u32,
        profile: ProfileRef,
        mode: ProtectionMode,
    ) -> Result<Option<Effect>, ControlError> {
        self.connect_with_retry(owner, profile, mode, RetryPolicy::Automatic)
    }

    /// Retry policy is pinned with the first accepted configuration. Repeated
    /// Connect cannot change it or restart a failed session: that would sign in
    /// again with the first request's credentials, rejected or not, instead of
    /// the ones it carries.
    pub fn connect_with_retry(
        &mut self,
        owner: u32,
        profile: ProfileRef,
        mode: ProtectionMode,
        retry_policy: RetryPolicy,
    ) -> Result<Option<Effect>, ControlError> {
        if owner == 0 || owner == u32::MAX {
            return Err(ControlError::PermissionDenied);
        }
        if let Some(session) = &self.session {
            if session.owner != owner {
                return Err(ControlError::PermissionDenied);
            }
            if session.profile != profile || session.mode != mode {
                return Err(ControlError::Busy);
            }
            match self.stage {
                Stage::Failed
                | Stage::Cleaning {
                    destination: AfterCleanup::Failed,
                    ..
                } => return Err(ControlError::RecoveryRequired),
                Stage::Cleaning {
                    destination: AfterCleanup::Disconnected,
                    ..
                } => return Err(ControlError::Busy),
                _ => return Ok(None),
            }
        }
        let id = Uuid::new_v4();
        self.snapshot = ConnectionSnapshot {
            session: Some(SessionIdentity {
                id: id.to_string(),
                profile_id: profile.id(),
                profile_revision: profile.revision,
            }),
            ..ConnectionSnapshot::default()
        };
        self.session = Some(Session {
            owner,
            profile,
            mode,
            retry_policy,
            meter: Meter::default(),
            challenge: None,
            answered_challenge: None,
            challenge_count: 0,
            immediate_retries: 0,
            attempt: Attempt {
                session: id,
                generation: Uuid::new_v4(),
            },
        });
        Ok(Some(self.prepare()))
    }

    pub fn disconnect(
        &mut self,
        owner: u32,
        session_id: &str,
    ) -> Result<Option<Effect>, ControlError> {
        let Some(session) = &self.session else {
            return Ok(None);
        };
        if session.owner != owner {
            return Err(ControlError::PermissionDenied);
        }
        if session.attempt.session.to_string() != session_id {
            return Err(ControlError::StaleSession);
        }
        if matches!(
            self.stage,
            Stage::Cleaning {
                destination: AfterCleanup::Disconnected,
                ..
            }
        ) {
            return Ok(None);
        }
        self.pause_statistics(Instant::now());
        self.session.as_mut().unwrap().challenge = None;
        self.bump_attempt();
        self.stage = Stage::Cleaning {
            destination: AfterCleanup::Disconnected,
            allow_off: false,
        };
        self.snapshot.phase = ConnectionPhase::Disconnecting;
        self.snapshot.cleanup_required = true;
        if self.snapshot.protection != ProtectionState::Off {
            self.snapshot.protection = ProtectionState::Degraded;
        }
        self.changed();
        Ok(Some(self.effect(Action::CancelAndReconcile {
            release_protection: true,
        })))
    }

    /// The controller serializes calls and executes at most one platform effect
    /// at a time. CancelAndReconcile must quiesce previous work before cleanup.
    pub fn report(
        &mut self,
        attempt: Attempt,
        event: Event,
        time: impl Into<Time>,
    ) -> Option<Effect> {
        let time = time.into();
        let now = time.monotonic;
        if self
            .session
            .as_ref()
            .is_none_or(|session| session.attempt != attempt)
        {
            return None;
        }
        let mode = self.session.as_ref().unwrap().mode;
        match (self.stage, event) {
            (Stage::Verifying | Stage::Connected { .. }, Event::AuthenticationFailed(code)) => {
                self.session.as_mut().unwrap().retry_policy = RetryPolicy::SingleAttempt;
                self.fail(code, now)
            }
            (Stage::Preparing, Event::Prepared) if mode == ProtectionMode::WhileActive => {
                self.stage = Stage::Arming;
                self.changed();
                Some(self.effect(Action::ArmProtection))
            }
            (Stage::Preparing, Event::Prepared) | (Stage::Arming, Event::ProtectionArmed) => {
                if mode == ProtectionMode::WhileActive {
                    self.snapshot.protection = ProtectionState::Blocking;
                }
                self.stage = Stage::Starting;
                self.snapshot.phase = ConnectionPhase::Authenticating;
                self.changed();
                Some(self.effect(Action::StartTunnel))
            }
            (Stage::Arming, Event::NotArmed(code)) => {
                self.stage = Stage::Preparing;
                self.fail(code, now)
            }
            (Stage::Starting, Event::TunnelStarted) => {
                self.stage = Stage::Verifying;
                self.changed();
                Some(self.effect(Action::VerifyPolicy))
            }
            (
                Stage::Verifying | Stage::Connected { .. },
                Event::AuthenticationRequired {
                    challenge,
                    resources_removed,
                    protection,
                },
            ) => self.wait_for_authentication(challenge, resources_removed, protection, time),
            (Stage::AnsweringAuthentication, Event::AuthenticationResumed) => {
                self.stage = Stage::Verifying;
                self.changed();
                Some(self.effect(Action::VerifyPolicy))
            }
            (Stage::AwaitingAuthentication, Event::AuthenticationExpired) => {
                let deadline = self
                    .session
                    .as_ref()
                    .unwrap()
                    .challenge
                    .as_ref()
                    .unwrap()
                    .deadline;
                if time.authentication.is_some_and(|now| now < deadline) {
                    Some(self.effect(Action::WaitAuthentication { deadline }))
                } else {
                    self.fail(FailureCode::AuthenticationExpired, now)
                }
            }
            (Stage::Verifying, Event::Verified(verification)) => {
                if !verification.satisfies(mode) {
                    return self.fail(FailureCode::PolicyVerificationFailed, now);
                }
                self.stage = Stage::Connected { since: now };
                self.snapshot.phase = ConnectionPhase::Connected;
                self.snapshot.protection = verification.protection;
                self.snapshot.failure = None;
                self.snapshot.interface_luid =
                    verification.interface_luid.map(|luid| luid.to_string());
                let meter = &mut self.session.as_mut().unwrap().meter;
                meter.start(now);
                if let Some(sample) = verification.statistics {
                    meter.observe(sample, now);
                }
                self.snapshot.statistics = meter.snapshot();
                self.changed();
                None
            }
            (Stage::Connected { .. }, Event::Observed(sample)) => {
                self.observed(ConnectionPhase::Connected, sample, now);
                None
            }
            (Stage::Connected { .. }, Event::EngineReconnecting(sample)) => {
                self.observed(ConnectionPhase::Reconnecting, sample, now);
                None
            }
            (Stage::Connected { .. }, Event::StatisticsUnavailable) => {
                let meter = &mut self.session.as_mut().unwrap().meter;
                meter.unavailable(now);
                self.snapshot.statistics = meter.snapshot();
                self.changed();
                None
            }
            (Stage::Connected { .. }, Event::Interrupted(code)) => {
                if mode == ProtectionMode::WhileActive {
                    return self.fail(code, now);
                }
                self.pause_statistics(now);
                self.stage = Stage::Verifying;
                self.snapshot.phase = ConnectionPhase::Reconnecting;
                self.snapshot.failure = Some(code);
                self.changed();
                Some(self.effect(Action::VerifyPolicy))
            }
            (
                Stage::Preparing
                | Stage::Arming
                | Stage::Starting
                | Stage::Verifying
                | Stage::AwaitingAuthentication
                | Stage::AnsweringAuthentication
                | Stage::Connected { .. },
                Event::Failed(code),
            ) => self.fail(code, now),
            (
                Stage::WaitingRetry { .. } | Stage::Failed,
                Event::Failed(
                    code @ (FailureCode::ProtectionLost | FailureCode::ControllerStopped),
                ),
            ) => self.fail(code, now),
            (Stage::Failed, Event::GuardDegraded(code)) => {
                self.snapshot.protection = ProtectionState::Degraded;
                self.snapshot.cleanup_required = true;
                self.snapshot.failure = Some(code);
                self.changed();
                None
            }
            (Stage::Cleaning { .. }, Event::Failed(_)) => {
                self.stage = Stage::Failed;
                self.snapshot.phase = ConnectionPhase::Failed;
                self.snapshot.cleanup_required = true;
                self.snapshot.failure = Some(FailureCode::CleanupIncomplete);
                if mode == ProtectionMode::WhileActive {
                    self.snapshot.protection = ProtectionState::Degraded;
                }
                self.changed();
                None
            }
            (
                Stage::Cleaning {
                    destination,
                    allow_off,
                },
                Event::Reconciled {
                    resources_removed,
                    protection,
                },
            ) => {
                let expected = if matches!(destination, AfterCleanup::Disconnected)
                    || mode == ProtectionMode::Off
                {
                    ProtectionState::Off
                } else {
                    ProtectionState::Blocking
                };
                self.snapshot.protection = match protection {
                    ProtectionState::Enforcing => ProtectionState::Degraded,
                    other => other,
                };
                if !resources_removed
                    || (protection != expected
                        && !(allow_off && protection == ProtectionState::Off))
                {
                    self.stage = Stage::Failed;
                    self.snapshot.phase = ConnectionPhase::Failed;
                    self.snapshot.cleanup_required = true;
                    self.snapshot.failure = Some(FailureCode::CleanupIncomplete);
                    self.changed();
                    return None;
                }
                self.snapshot.cleanup_required = false;
                let action = match destination {
                    AfterCleanup::Disconnected => {
                        self.session = None;
                        self.stage = Stage::Idle;
                        self.snapshot = ConnectionSnapshot::default();
                        None
                    }
                    AfterCleanup::Failed => {
                        self.stage = Stage::Failed;
                        self.snapshot.phase = ConnectionPhase::Failed;
                        None
                    }
                    AfterCleanup::Retry { delay } => {
                        self.stage = Stage::WaitingRetry {
                            deadline: now + delay,
                        };
                        Some(Action::WaitRetry { delay })
                    }
                };
                self.changed();
                action.map(|action| self.effect(action))
            }
            (Stage::WaitingRetry { deadline }, Event::RetryDue) if now >= deadline => {
                self.bump_attempt();
                Some(self.prepare())
            }
            (Stage::WaitingRetry { deadline }, Event::RetryDue) => {
                Some(self.effect(Action::WaitRetry {
                    delay: deadline - now,
                }))
            }
            _ => None,
        }
    }

    fn observed(&mut self, phase: ConnectionPhase, sample: CounterSample, now: Instant) {
        let meter = &mut self.session.as_mut().unwrap().meter;
        meter.observe(sample, now);
        self.snapshot.statistics = meter.snapshot();
        self.snapshot.phase = phase;
        self.changed();
    }

    fn prepare(&mut self) -> Effect {
        self.stage = Stage::Preparing;
        self.snapshot.phase = ConnectionPhase::Preparing;
        self.snapshot.failure = None;
        // This remains true until the adapter confirms every owned resource was reconciled.
        self.snapshot.cleanup_required = true;
        self.changed();
        self.effect(Action::Prepare {
            profile: self.session.as_ref().unwrap().profile.clone(),
        })
    }

    fn fail(&mut self, code: FailureCode, now: Instant) -> Option<Effect> {
        self.session.as_mut().unwrap().challenge = None;
        self.pause_statistics(now);
        // Prepare has no networking mutations before arming. A later retry may
        // already retain a guard, so stage alone cannot authorize protection Off.
        let allow_off = self.snapshot.protection == ProtectionState::Off
            && (matches!(self.stage, Stage::Preparing)
                || (matches!(self.stage, Stage::WaitingRetry { .. } | Stage::Failed)
                    && !self.snapshot.cleanup_required));
        if let Stage::Connected { since } = self.stage
            && now.saturating_duration_since(since) >= STABLE_CONNECTION
        {
            self.snapshot.retry_count = 0;
        }
        self.snapshot.failure = Some(code);
        if self.session.as_ref().unwrap().mode == ProtectionMode::WhileActive {
            self.snapshot.protection = ProtectionState::Degraded;
        }
        self.bump_attempt();
        let destination = if self.session.as_ref().unwrap().retry_policy == RetryPolicy::Automatic
            && code.retryable()
            && self.snapshot.retry_count < MAX_RETRIES
        {
            self.snapshot.retry_count += 1;
            self.snapshot.phase = ConnectionPhase::Reconnecting;
            let session = self.session.as_mut().unwrap();
            let delay = if code == FailureCode::ServerSettingsChanged
                && session.immediate_retries < MAX_IMMEDIATE_RETRIES
            {
                session.immediate_retries += 1;
                Duration::ZERO
            } else {
                retry_delay(self.snapshot.retry_count)
            };
            AfterCleanup::Retry { delay }
        } else {
            self.snapshot.phase = ConnectionPhase::Disconnecting;
            AfterCleanup::Failed
        };
        self.stage = Stage::Cleaning {
            destination,
            allow_off,
        };
        self.snapshot.cleanup_required = true;
        self.changed();
        Some(self.effect(Action::CancelAndReconcile {
            release_protection: self.session.as_ref().unwrap().mode == ProtectionMode::Off,
        }))
    }

    fn bump_attempt(&mut self) {
        let session = self.session.as_mut().unwrap();
        session.attempt.generation = Uuid::new_v4();
    }

    fn pause_statistics(&mut self, now: Instant) {
        let meter = &mut self.session.as_mut().unwrap().meter;
        meter.pause(now);
        self.snapshot.statistics = meter.snapshot();
    }

    fn effect(&self, action: Action) -> Effect {
        Effect {
            attempt: self.session.as_ref().unwrap().attempt,
            action,
        }
    }

    fn changed(&mut self) {
        if !matches!(self.stage, Stage::Connected { .. }) {
            // From here on Windows may give the LUID to another interface.
            self.snapshot.interface_luid = None;
        }
        self.sequence += 1;
        self.snapshot.sequence = self.sequence.to_string();
        self.snapshot.history = self.history.record(&self.snapshot);
    }
}

fn retry_delay(retry: u32) -> Duration {
    let base = 1_000_u64 << (retry - 1);
    let random = Uuid::new_v4();
    let jitter = u16::from_be_bytes([random.as_bytes()[0], random.as_bytes()[1]]) as u64;
    Duration::from_millis(base / 2 + jitter % (base / 2 + 1))
}

#[cfg(test)]
mod tests;
