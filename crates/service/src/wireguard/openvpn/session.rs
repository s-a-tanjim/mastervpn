//! Pinned OpenVPN configuration driven by the same executor as WireGuard.
//! The native factory stays on the owning thread; it must return fresh, unstarted
//! handles, and must reject credentials that cannot safely be used for a retry.
use super::*;
use crate::{
    executor::{Depth, Executor, HEARTBEAT, Platform},
    openvpn_server::attempt_limit,
    sign_in::SignIn,
};
use mastervpn_core::connection::{
    Action, CounterSample, Effect, Event, Verification,
    model::{ConnectionPhase, FailureCode, ProtectionMode, ProtectionState},
};
use mastervpn_core::openvpn::auth::{AuthState, AuthStatus};
use std::{error::Error, sync::Arc, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::Instant,
};
use zeroize::Zeroizing;

mod authentication;
mod web_sign_in;
use authentication::Pending;

enum Progress {
    Observation(EngineObservation),
    Authentication(Event),
}

pub(super) struct Session<S: ObservedEngine, B: TunBackend, F> {
    host: Protected<S, B>,
    owner: u32,
    create: F,
    profile: Option<ProfileRef>,
    pending: Option<Pending<S>>,
    authentication_seen: bool,
    sign_in: Option<Arc<SignIn>>,
    /// When the server first held this attempt for a web sign-in.
    signing_in: Option<Instant>,
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>>
    Session<S, B, F>
{
    pub(super) fn new(host: Protected<S, B>, owner: u32, create: F) -> Self {
        Self {
            host,
            owner,
            create,
            profile: None,
            pending: None,
            authentication_seen: false,
            sign_in: None,
            signing_in: None,
        }
    }

    fn cancellation(&mut self, cancel: watch::Receiver<bool>) {
        self.host.cancellation = cancel.clone();
        self.host.backend.set_cancellation(cancel);
    }

    fn failed_event(&self, code: FailureCode) -> Event {
        if self.authentication_seen {
            Event::AuthenticationFailed(code)
        } else {
            Event::Failed(code)
        }
    }

    async fn progress(&mut self) -> Result<Progress, FailureCode> {
        let result = self.progress_inner().await;
        // Even a failed host check can race with challenge arrival. Preserve its
        // real cause, but never replay the initial credentials after that exchange.
        if self
            .auth_status()
            .is_ok_and(|auth| auth.state() == AuthState::Dynamic)
        {
            self.authentication_seen = true;
        }
        match result {
            Err(EngineError::OpenVpnAuthenticationPending) => {
                self.authentication_seen = true;
                self.suspend_authentication()
                    .await
                    .map(Progress::Authentication)
            }
            Err(EngineError::OpenVpnTunnelClosed) => {
                // Core closes its tunnel before publishing why. Prefer a cause
                // published since; otherwise it ended like a transport loss.
                let cause = self
                    .host
                    .engine
                    .as_mut()
                    .and_then(|engine| engine.snapshot().ok())
                    .and_then(|raw| EngineObservation::compile(&raw).ok())
                    .and_then(|value| value.failure());
                Err(cause.unwrap_or(FailureCode::Transport))
            }
            Err(error) => Err(failure(error)),
            Ok(value) => Ok(Progress::Observation(value)),
        }
    }

    fn auth_status(&mut self) -> Result<AuthStatus, EngineError> {
        let raw = self
            .host
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .auth_offer()?;
        AuthStatus::read(&raw)
            .map_err(|_| EngineError::OpenVpnFailure(FailureCode::PolicyVerificationFailed))
    }

    async fn progress_inner(&mut self) -> Result<EngineObservation, EngineError> {
        self.in_time()?;
        let raw = self
            .host
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .snapshot()?;
        let pending = EngineObservation::compile(&raw).map_err(|_| EngineError::OpenVpn)?;
        if let Some(cause) = pending.failure() {
            return Err(EngineError::OpenVpnFailure(cause));
        }
        // The latest progress event can overwrite a challenge notification.
        // Read the persistent, generation-bound authentication state as well.
        let auth = self.auth_status()?;
        match auth.state() {
            AuthState::Dynamic => return Err(EngineError::OpenVpnAuthenticationPending),
            AuthState::Waiting => return self.await_sign_in().await,
            AuthState::Static => {
                return Err(EngineError::OpenVpnFailure(
                    FailureCode::UnsupportedConfiguration,
                ));
            }
            AuthState::Invalid => {
                return Err(EngineError::OpenVpnFailure(
                    FailureCode::PolicyVerificationFailed,
                ));
            }
            _ => {}
        }
        self.close_sign_in().await?;
        match raw.event {
            // The latest event can still be the request the user has met.
            2 if self.signing_in.is_none() => {
                return Err(EngineError::OpenVpnFailure(
                    FailureCode::UnsupportedConfiguration,
                ));
            }
            3 => {
                return Err(EngineError::OpenVpnFailure(
                    FailureCode::AuthenticationRejected,
                ));
            }
            4..=6 => {
                return Err(EngineError::OpenVpnFailure(
                    FailureCode::PolicyVerificationFailed,
                ));
            }
            _ => {}
        }
        // A completed native connection may already have closed its offers.
        // Reconcile that loss before polling or approving any replacement offer.
        if pending.generation() == 1 && !pending.connected() {
            return Err(EngineError::OpenVpnFailure(FailureCode::Transport));
        }
        // The executor owns cleanup. Keep the native owner alive until we can
        // distinguish a terminal challenge from an ordinary closed offer.
        self.host.approve_inner().await?;
        let result = self.host.negotiate_inner().await;
        self.host.dns_uncertain |= result == Err(EngineError::DnsUncertain);
        result?;
        let observation = self.host.observe_inner().await?;
        if observation.generation() != 0 && !observation.connected() {
            return Err(EngineError::OpenVpnFailure(FailureCode::Transport));
        }
        Ok(observation)
    }
}

impl<S: ObservedEngine, B: TunBackend, F: FnMut(&Configuration) -> Result<S, EngineError>> Platform
    for Session<S, B, F>
{
    type Configuration = Configuration;

    fn routing(
        config: &Configuration,
    ) -> Option<mastervpn_core::connection::model::SessionRouting> {
        Some(config.session_routing())
    }
    fn retry_policy(config: &Configuration) -> mastervpn_core::connection::RetryPolicy {
        config.retry_policy()
    }
    fn sign_in(config: &Configuration) -> Option<&SignIn> {
        config.sign_in().map(AsRef::as_ref)
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        self.cancellation(cancel.clone());
        let result = async {
            match &effect.action {
                Action::Prepare { profile } => {
                    let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
                    config.profile().validate_at(std::time::SystemTime::now())
                        .map_err(|_| FailureCode::CertificateRejected)?;
                    self.host.backend.set_other_vpns(config.other_vpns.clone());
                    self.host.backend.set_app_rules(config.app_rules.clone());
                    self.host.backend.pin_other_vpns().await.map_err(failure)?;
                    let target = config.prepare_target(
                        self.host.journal.record().is_none() && !self.host.guard_armed
                            && !self.host.retry_ready && self.host.engine.is_none() && self.host.tunnel.is_none(),
                        &cancel,
                    ).await.map_err(failure)?;
                    if self.host.journal.record().is_none() {
                        self.authentication_seen = false;
                        self.pending = None;
                        // A completed session cannot retain an old policy or identity.
                        self.host.target = target;
                        self.host.routes = config.routes.clone();
                        self.host.dns_servers = config.dns_servers.clone();
                        self.host.policy = config.guard_policy(&target).map_err(failure)?;
                        self.host.backend.set_domains(config.domains.clone());
                        self.host.id = routing::session_id();
                        if self.host.engine.is_none() {
                            self.host.engine = Some((self.create)(config).map_err(failure)?);
                        }
                    }
                    self.host.prepare(self.owner, effect.attempt.session_id(), profile)
                        .await.map_err(failure)?;
                    if self.host.engine.is_none() {
                        self.host.engine = Some((self.create)(config).map_err(failure)?);
                    }
                    self.sign_in = config.sign_in().cloned();
                    self.profile = Some(profile.clone());
                    Ok(Event::Prepared)
                }
                Action::ArmProtection => {
                    self.host.arm().await.map_err(failure)?;
                    Ok(Event::ProtectionArmed)
                }
                Action::StartTunnel => {
                    self.host.start().await.map_err(failure)?;
                    Ok(Event::TunnelStarted)
                }
                Action::VerifyPolicy => {
                    let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
                    let limit = attempt_limit(config.profile());
                    let mut deadline = Instant::now() + limit;
                    // The engine is polled every 20 ms; the host check need not be.
                    self.host.freshness.max_age = Duration::from_secs(1);
                    loop {
                        let observation = match self.progress().await? {
                            Progress::Observation(value) => value,
                            Progress::Authentication(event) => return Ok(event),
                        };
                        if observation.connected() {
                            // Report Connected only after a fresh host check.
                            self.host.verify().await.map_err(failure)?;
                            self.host.backend.dns_settled();
                            let mut statistics = observation.statistics();
                            if let Some(sample) = &mut statistics {
                                sample.direct = self.host.backend.direct_counters(self.host.id).await;
                            }
                            return Ok(Event::Verified(Verification {
                                tunnel_established: true, routes_verified: true,
                                dns_verified: true, ipv6_verified: true,
                                protection: ProtectionState::Enforcing,
                                statistics,
                                interface_luid: None,
                            }));
                        }
                        if self.sign_in.as_ref().is_some_and(|sign_in| sign_in.waiting()) {
                            // It has its own limit; what follows starts anew.
                            deadline = Instant::now() + limit;
                        }
                        if Instant::now() >= deadline {
                            return Err(FailureCode::PeerUnreachable);
                        }
                        tokio::select! {
                            _ = super::super::backend::cancelled(cancel.clone()) => return Err(FailureCode::Transport),
                            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                        }
                    }
                }
                Action::CancelAndReconcile { release_protection } => {
                    self.pending = None;
                    self.host.reconcile(*release_protection).await
                        .map_err(super::super::session::cleanup_failure)?;
                    Ok(Event::Reconciled {
                        resources_removed: true,
                        protection: if self.host.retry_ready { ProtectionState::Blocking } else { ProtectionState::Off },
                    })
                }
                Action::WaitRetry { .. } | Action::WaitAuthentication { .. } | Action::AnswerAuthentication { .. } => unreachable!("the executor owns timers and response dispatch"),
            }
        }.await;
        let result = if matches!(effect.action, Action::VerifyPolicy) {
            self.end_sign_in(result).await
        } else {
            result
        };
        // Authentication is discovered only while verifying or observing.
        result.unwrap_or_else(|code| {
            if matches!(effect.action, Action::VerifyPolicy) {
                self.failed_event(code)
            } else {
                Event::Failed(code)
            }
        })
    }

    async fn inspect(
        &mut self,
        connected: bool,
        _: Depth,
        _: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        self.cancellation(cancel);
        if connected {
            // Connected polling must use observe(), which can publish a challenge.
            Err(FailureCode::PolicyVerificationFailed)
        } else {
            self.host.journal.verify_scope().map_err(failure)?;
            self.host
                .backend
                .verify_guard(self.host.id, &self.host.policy, None)
                .await
                .map_err(|_| FailureCode::ProtectionLost)?;
            Ok(None)
        }
    }

    async fn observe(
        &mut self,
        depth: Depth,
        _: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        self.cancellation(cancel);
        // Between full checks the engine's own state and counters suffice.
        self.host.freshness.max_age = HEARTBEAT;
        if depth == Depth::Full {
            self.host.freshness.expire();
        }
        match self.progress().await {
            Ok(Progress::Authentication(event)) => event,
            Ok(Progress::Observation(value)) if value.connected() => {
                let latency = self.host.backend.latency();
                let Some(mut sample) = value.statistics() else {
                    return Event::StatisticsUnavailable;
                };
                sample.latency = latency;
                // The engine's counters were just read; these join that sample.
                sample.direct = self.host.backend.direct_counters(self.host.id).await;
                Event::Observed(sample)
            }
            Ok(_) => self.failed_event(FailureCode::PeerUnreachable),
            Err(code) => self.failed_event(code),
        }
    }

    async fn answer_authentication(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        response: Zeroizing<String>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        self.cancellation(cancel);
        match self.resume_authentication(effect, config, response).await {
            Ok(()) => Event::AuthenticationResumed,
            Err(code) => Event::Failed(code),
        }
    }
}

fn failure(error: EngineError) -> FailureCode {
    super::super::session::failure(error)
}

/// Exercise preparation, guarded startup, verified observations, bounded retry,
/// cancellation and cleanup through the shared executor in isolated namespaces.
/// `create` owns the immutable validated input and returns a new unstarted engine
/// each time. Its credential policy must reject replay of one-time responses.
/// No `Send` requirement: executor and controls are joined on the caller's thread.
pub async fn run_session_lab<
    S: ObservedEngine,
    F: FnMut(&Configuration) -> Result<S, EngineError>,
>(
    owner: u32,
    profile: ProfileRef,
    config: Configuration,
    mut create: F,
) -> Result<(), Box<dyn Error>> {
    require_isolation()?;
    if owner == 0 || owner == u32::MAX {
        return Err(EngineError::SessionOwnership.into());
    }
    let journal = Journal::open_transport(crate::wireguard::Deployment::Lab.openvpn_journal())?;
    if journal.record().is_some() {
        return Err(EngineError::ProtectionRetained.into());
    }
    // This standalone entry point remains numeric-only; the controller owns DNS preparation.
    let target = config.target()?;
    let policy = config.guard_policy(&target)?;
    let (_cancel, cancellation) = watch::channel(false);
    let mut backend = LinuxBackend::for_recovery(cancellation.clone())?;
    backend.set_domains(config.domains.clone());
    let host = Protected {
        engine: Some(create(&config)?),
        backend,
        journal,
        id: routing::session_id(),
        target,
        routes: config.routes.clone(),
        dns_servers: config.dns_servers.clone(),
        policy,
        cancellation,
        tunnel: None,
        retry_ready: false,
        dns_uncertain: false,
        guard_armed: false,
        freshness: Default::default(),
    };
    let (handle, executor) = Executor::new(owner, Session::new(host, owner, create))?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let controls = async move {
        let result = async {
            handle.connect(owner, profile, ProtectionMode::WhileActive, config).await?;
            let mut snapshots = handle.snapshots.clone();
            let deadline = tokio::time::sleep(Duration::from_secs(120));
            tokio::pin!(deadline);
            let mut stopping = false;
            loop {
                let snapshot = snapshots.borrow_and_update().clone();
                lab::emit(serde_json::json!({"event": "connection", "snapshot": snapshot}))?;
                if stopping && snapshot.phase == ConnectionPhase::Disconnected { break; }
                if snapshot.phase == ConnectionPhase::Failed {
                    return Err("The OpenVPN session failed. Inspect its snapshot; retained protection requires explicit recovery.".into());
                }
                tokio::select! {
                    result = snapshots.changed() => { result.map_err(|_| "The OpenVPN executor stopped unexpectedly.")?; }
                    _ = async { tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {}, _ = &mut deadline => {} } }, if !stopping => {
                        let session = snapshot.session.ok_or("The session identity is missing.")?;
                        handle.disconnect(owner, session.id).await?;
                        stopping = true;
                    }
                }
            }
            lab::emit(serde_json::json!({"event": "stopped"}))?;
            Ok::<(), Box<dyn Error>>(())
        }.await;
        drop(handle); // Closing controls still awaits executor reconciliation below.
        result
    };
    let (result, _) = tokio::join!(controls, executor.run_with_network_changes());
    result
}
