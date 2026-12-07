//! A joined native owner retains the cookie while the host retains protection.
use super::*;

pub(super) struct Pending<S: ObservedEngine> {
    engine: S,
    generation: u64,
}

impl<S: ObservedEngine> Drop for Pending<S> {
    fn drop(&mut self) {
        self.engine.stop_join();
    }
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>>
    Session<S, B, F>
{
    pub(super) async fn suspend_authentication(&mut self) -> Result<Event, FailureCode> {
        if self.pending.is_some() || self.profile.is_none() {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let auth = self.auth_status().map_err(failure)?;
        if auth.state() != AuthState::Dynamic {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let challenge = auth.challenge().unwrap().clone();
        let generation = auth.generation();
        self.host.current().map_err(failure)?;
        self.host.journal.verify_scope().map_err(failure)?;
        self.host
            .backend
            .block_guard(
                self.host.id,
                &self.host.policy,
                self.host.tunnel.as_ref().map(|t| t.device.index),
            )
            .await
            .map_err(|_| FailureCode::ProtectionLost)?;

        // Core can publish CRV1 just before its reactor exits. Never block in
        // join on a running worker or cancel away the cookie to make it joinable.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            self.host.current().map_err(failure)?;
            self.host
                .backend
                .verify_guard(self.host.id, &self.host.policy, None)
                .await
                .map_err(|_| FailureCode::ProtectionLost)?;
            let engine = self.host.engine.as_mut().ok_or(FailureCode::Transport)?;
            let raw = engine.snapshot().map_err(failure)?;
            let value = EngineObservation::compile(&raw)
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            if let Some(cause) = value.failure() {
                return Err(cause);
            }
            if value.generation() > 1 {
                return Err(FailureCode::PolicyVerificationFailed);
            }
            if matches!(value.phase(), EnginePhase::Finished | EnginePhase::Failed) {
                if let Err(error) = engine.join_authentication(generation) {
                    return Err(engine
                        .failure()
                        .map_err(failure)?
                        .unwrap_or_else(|| failure(error)));
                }
                break;
            }
            if value.phase() != EnginePhase::Running || value.connected() {
                return Err(FailureCode::PolicyVerificationFailed);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = super::super::super::backend::cancelled(self.host.cancellation.clone()) => {
                    return Err(FailureCode::Transport);
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
        let pending = Pending {
            engine: self.host.engine.take().unwrap(),
            generation,
        };
        // The joined owner is kept alive, but has no network activity. Drop it
        // on any cleanup error; a prompt never hides incomplete host recovery.
        self.host
            .reconcile(false)
            .await
            .map_err(|_| FailureCode::CleanupIncomplete)?;
        if !self.host.retry_ready {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        self.pending = Some(pending);
        Ok(Event::AuthenticationRequired {
            challenge,
            resources_removed: true,
            protection: ProtectionState::Blocking,
        })
    }

    pub(super) async fn resume_authentication(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        response: Zeroizing<String>,
    ) -> Result<(), FailureCode> {
        // Taking once also discards the cookie on cancellation or preparation
        // failure. A failed exchange requires explicit release and new input.
        let mut pending = self
            .pending
            .take()
            .ok_or(FailureCode::PolicyVerificationFailed)?;
        let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
        config
            .profile()
            .validate_at(std::time::SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        let profile = self
            .profile
            .as_ref()
            .ok_or(FailureCode::PolicyVerificationFailed)?;
        self.host
            .prepare(self.owner, effect.attempt.session_id(), profile)
            .await
            .map_err(failure)?;
        self.host.current().map_err(failure)?;
        self.host.engine = Some(
            pending
                .engine
                .continue_authentication(config, pending.generation, &response)
                .map_err(failure)?,
        );
        drop(response);
        // The old owner must be destroyed before any new native activity starts.
        drop(pending);
        self.host.arm().await.map_err(failure)?;
        self.host.start().await.map_err(failure)
    }
}
