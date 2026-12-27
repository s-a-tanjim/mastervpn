//! The remote-access protocols of a phone, one session at a time: SSTP on the
//! app's own TUN ([`PhoneSstp`]), IKEv2 in the system's client ([`PhoneIkev2`]).
use super::{ikev2::PhoneIkev2, sstp::PhoneSstp, system_ikev2::SystemSession};
use crate::{
    executor::{Depth, Platform},
    remote_access::Request,
};
use mastervpn_core::{
    connection::{
        Action, CounterSample, Effect, Event, RetryPolicy,
        model::{FailureCode, ProtectionMode, ProtectionState, SessionRouting},
    },
    remote_access::RemoteProtocol,
};
use std::sync::Arc;
use tokio::sync::watch;

/// Whether the app itself holds the traffic of a session. It cannot for one
/// that the system runs.
pub(super) fn protection_mode(protocol: RemoteProtocol) -> ProtectionMode {
    match protocol {
        RemoteProtocol::Ikev2 => ProtectionMode::Off,
        _ => ProtectionMode::WhileActive,
    }
}

pub(super) struct PhoneRemote {
    sstp: PhoneSstp,
    ikev2: PhoneIkev2,
}

impl PhoneRemote {
    pub(super) fn new(sstp: PhoneSstp, ikev2: PhoneIkev2) -> Self {
        Self { sstp, ikev2 }
    }

    async fn execute_ikev2(
        &mut self,
        effect: &Effect,
        config: &Request,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        match &effect.action {
            Action::Prepare { profile } => {
                let session = SystemSession::new(effect.attempt.session_id(), profile);
                self.ikev2.prepare(session, config, &cancel).await
            }
            Action::StartTunnel => self.ikev2.start(config).await,
            Action::VerifyPolicy => self.ikev2.verify(config, cancel).await,
            // There is no protection to arm, and the client has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        }
    }
}

impl Platform for PhoneRemote {
    /// Shared with the thread that asks the system.
    type Configuration = Arc<Request>;

    fn cleanup_restores_guard(&self) -> bool {
        self.sstp.cleanup_restores_guard()
    }

    fn routing(config: &Arc<Request>) -> Option<SessionRouting> {
        PhoneSstp::routing(config)
    }

    fn retry_policy(config: &Arc<Request>) -> RetryPolicy {
        match config.protocol() {
            // The system tries again by itself.
            RemoteProtocol::Ikev2 => RetryPolicy::SingleAttempt,
            _ => PhoneSstp::retry_policy(config),
        }
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Arc<Request>>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        let ikev2 = config.is_some_and(|config| config.protocol() == RemoteProtocol::Ikev2);
        if matches!(effect.action, Action::CancelAndReconcile { .. })
            && (ikev2 || self.ikev2.holds_session())
        {
            return match self.ikev2.stop().await {
                Ok(()) => Event::Reconciled {
                    resources_removed: true,
                    protection: ProtectionState::Off,
                },
                Err(code) => Event::Failed(code),
            };
        }
        match config {
            Some(request) if request.protocol() == RemoteProtocol::Ikev2 => {
                let result = self.execute_ikev2(effect, request, cancel).await;
                result.unwrap_or_else(Event::Failed)
            }
            _ => self.sstp.execute(effect, config, cancel).await,
        }
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Arc<Request>>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        self.sstp.inspect(connected, depth, config, cancel).await
    }

    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&Arc<Request>>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        match config {
            Some(request) if request.protocol() == RemoteProtocol::Ikev2 => {
                self.ikev2.observe(request).await
            }
            _ => self.sstp.observe(depth, config, cancel).await,
        }
    }
}
