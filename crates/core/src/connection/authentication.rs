use super::*;

use crate::authentication::CHALLENGE_LIFETIME;
const MAX_CHALLENGES: u8 = 5;

pub(super) struct PendingChallenge {
    id: Uuid,
    prompt: Challenge,
    pub(super) deadline: Duration,
}

/// Read explicitly by the authenticated session owner; never include in status,
/// transition history, diagnostics or logs. No native cookie leaves its adapter.
pub struct ChallengeOffer {
    pub id: Uuid,
    pub challenge: Challenge,
    pub expires_in: Duration,
}

impl ConnectionManager {
    /// Whether `owner` controls the session it names.
    pub fn check_owner(&self, owner: u32, session_id: &str) -> Result<(), ControlError> {
        self.authentication_owner(owner, session_id).map(drop)
    }

    fn authentication_owner(&self, owner: u32, session_id: &str) -> Result<&Session, ControlError> {
        let session = self.session.as_ref().ok_or(ControlError::StaleSession)?;
        if session.owner != owner {
            return Err(ControlError::PermissionDenied);
        }
        if session.attempt.session.to_string() != session_id {
            return Err(ControlError::StaleSession);
        }
        Ok(session)
    }

    pub fn authentication(
        &self,
        owner: u32,
        session_id: &str,
        time: impl Into<Time>,
    ) -> Result<ChallengeOffer, ControlError> {
        let session = self.authentication_owner(owner, session_id)?;
        let pending = session
            .challenge
            .as_ref()
            .filter(|_| matches!(self.stage, Stage::AwaitingAuthentication))
            .ok_or(ControlError::StaleChallenge)?;
        let now = time
            .into()
            .authentication
            .ok_or(ControlError::ChallengeExpired)?;
        if now >= pending.deadline {
            return Err(ControlError::ChallengeExpired);
        }
        Ok(ChallengeOffer {
            id: pending.id,
            challenge: pending.prompt.clone(),
            expires_in: pending.deadline - now,
        })
    }

    /// Validate a response before consuming the prompt. The executor owns the
    /// secret bytes; the manager records only acceptance and its effect identity.
    pub fn answer_authentication(
        &mut self,
        owner: u32,
        session_id: &str,
        challenge_id: &str,
        response: &str,
        time: impl Into<Time>,
    ) -> Result<Option<Effect>, ControlError> {
        let session = self.authentication_owner(owner, session_id)?;
        let id = Uuid::parse_str(challenge_id).map_err(|_| ControlError::StaleChallenge)?;
        if session.answered_challenge == Some(id) {
            return Ok(None);
        }
        let pending = session
            .challenge
            .as_ref()
            .filter(|_| matches!(self.stage, Stage::AwaitingAuthentication))
            .ok_or(ControlError::StaleChallenge)?;
        if pending.id != id {
            return Err(ControlError::StaleChallenge);
        }
        let now = time
            .into()
            .authentication
            .ok_or(ControlError::ChallengeExpired)?;
        if now >= pending.deadline {
            return Err(ControlError::ChallengeExpired);
        }
        if response.len() > 4096
            || response.contains('\0')
            || (pending.prompt.response_required() && response.is_empty())
        {
            return Err(ControlError::InvalidResponse);
        }
        let session = self.session.as_mut().unwrap();
        session.challenge = None;
        session.answered_challenge = Some(id);
        self.bump_attempt();
        self.stage = Stage::AnsweringAuthentication;
        self.snapshot.phase = ConnectionPhase::Authenticating;
        self.snapshot.cleanup_required = true;
        self.changed();
        Ok(Some(
            self.effect(Action::AnswerAuthentication { challenge_id: id }),
        ))
    }

    pub(super) fn wait_for_authentication(
        &mut self,
        challenge: Challenge,
        resources_removed: bool,
        protection: ProtectionState,
        time: Time,
    ) -> Option<Effect> {
        let now = time.monotonic;
        let session = self.session.as_mut().unwrap();
        session.retry_policy = RetryPolicy::SingleAttempt;
        if session.challenge_count >= MAX_CHALLENGES {
            return self.fail(FailureCode::UnsupportedConfiguration, now);
        }
        let expected = if session.mode == ProtectionMode::WhileActive {
            ProtectionState::Blocking
        } else {
            ProtectionState::Off
        };
        if !resources_removed || protection != expected {
            return self.fail(FailureCode::PolicyVerificationFailed, now);
        }
        let Some(deadline) = time
            .authentication
            .and_then(|now| now.checked_add(CHALLENGE_LIFETIME))
        else {
            return self.fail(FailureCode::UnsupportedConfiguration, now);
        };
        session.challenge = Some(PendingChallenge {
            id: Uuid::new_v4(),
            prompt: challenge,
            deadline,
        });
        session.challenge_count += 1;
        // Once a newer challenge exists, an old acknowledgement cannot mask it.
        session.answered_challenge = None;
        self.pause_statistics(now);
        self.bump_attempt();
        self.stage = Stage::AwaitingAuthentication;
        self.snapshot.phase = ConnectionPhase::AwaitingAuthentication;
        self.snapshot.protection = protection;
        self.snapshot.cleanup_required = false;
        self.snapshot.failure = None;
        self.changed();
        Some(self.effect(Action::WaitAuthentication { deadline }))
    }
}

#[cfg(test)]
mod tests;
