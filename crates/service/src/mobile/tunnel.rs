//! WireGuard session adapter for phones.
//!
//! [`PhoneTunnel`] implements the executor's `Platform` trait, so the shared
//! connection state machine drives it as it drives the desktops' adapters.
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: refuse without the user's permission for a VPN and settings
//!    the system could not apply, look up hostname endpoints when the user
//!    approved it (no TUN exists yet).
//! 2. `ArmProtection`: establish the TUN with the session's addresses, routes
//!    and DNS. Nothing reads it, so its networks are blocked. A retry finds it
//!    in force and keeps it. The system takes the settings as a whole, so a
//!    failure leaves nothing in force (`NotArmed`); the cleanup checks that.
//! 3. `StartTunnel`: start gotatun on the TUN, on a socket the system keeps
//!    out of it.
//! 4. `VerifyPolicy`: wait for a handshake while the system still reports the
//!    session's settings.
//! 5. `CancelAndReconcile`: stop gotatun. The TUN stays open, and blocks,
//!    unless the state machine releases it.
//!
//! Protection is never inferred: `Blocking` and `Enforcing` are reported only
//! while the system says that the session's settings are in force. Once it says
//! that the VPN is gone, the session ends ([`PhoneTunnel::state`]).
use super::{
    HostFailure, TunnelHost, TunnelSettings,
    host::{IPV6_MINIMUM_MTU, ask},
    socket::ProtectedSockets,
    tun::{OpenTun, TunReader, TunWriter},
};
use crate::{
    executor::Depth,
    liveness::{Counters, Liveness},
    session_config::Session,
    userspace_wireguard::{self, HANDSHAKE_POLL, HANDSHAKE_WAIT},
};
use futures_util::future::join_all;
use gotatun::{
    device::Device,
    x25519::{PublicKey, StaticSecret},
};
use mastervpn_core::connection::{
    Action, CounterSample, Effect, Event, HandshakeSample, Verification,
    model::{FailureCode, ProtectionState, SessionRouting},
};
use std::{sync::Arc, time::Instant};
use tokio::sync::watch;
use uuid::Uuid;

/// The established TUN and what it was established with.
struct Armed {
    session: Uuid,
    settings: TunnelSettings,
    tun: Arc<OpenTun>,
}

struct Running {
    device: Device<(ProtectedSockets, TunWriter, TunReader)>,
    peers: Vec<PublicKey>,
}

/// What the system says of the session's VPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VpnState {
    InForce,
    /// Other settings are in force, or the TUN no longer works.
    Changed,
    /// There is no VPN.
    Ended,
}

pub(super) struct PhoneTunnel {
    host: Arc<dyn TunnelHost>,
    armed: Option<Armed>,
    running: Option<Running>,
    /// Handshake details from the last full check, shown between full checks.
    handshake: Option<HandshakeSample>,
    liveness: Liveness,
    network: watch::Receiver<()>,
    /// The session whose VPN the system ended; the controller disconnects it.
    ended: watch::Sender<Option<Uuid>>,
}

impl PhoneTunnel {
    pub(super) fn new(
        host: Arc<dyn TunnelHost>,
        network: watch::Receiver<()>,
        ended: watch::Sender<Option<Uuid>>,
    ) -> Self {
        Self {
            host,
            armed: None,
            running: None,
            handshake: None,
            liveness: Liveness::default(),
            network,
            ended,
        }
    }

    async fn prepare(
        &self,
        config: &Session,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        if self.armed.is_none() && !ask(&self.host, |host| host.permitted()).await? {
            crate::log_error!("tunnel", "{}.", HostFailure::NotPermitted);
            return Err(FailureCode::ProtectionLost);
        }
        self.require_applicable(TunnelSettings::of(config)).await?;
        if config.endpoints.get().is_none() {
            if self.armed.is_some() {
                // Never resolve through, or around, an established TUN.
                return Err(FailureCode::CleanupIncomplete);
            }
            let resolved = crate::bootstrap::resolve(&config.wireguard, cancel).await?;
            config
                .endpoints
                .set(resolved)
                .map_err(|_| FailureCode::EndpointResolutionFailed)?;
        }
        Ok(Event::Prepared)
    }

    /// Refuses settings the host would refuse, while the reason can be told.
    async fn require_applicable(&self, settings: TunnelSettings) -> Result<(), FailureCode> {
        if settings.mtu < IPV6_MINIMUM_MTU
            && ask(&self.host, move |host| host.configures_ipv6(&settings)).await?
        {
            crate::log_error!(
                "tunnel",
                "This session needs IPv6 on the tunnel, and so an MTU of at least {IPV6_MINIMUM_MTU}."
            );
            return Err(FailureCode::UnsupportedConfiguration);
        }
        Ok(())
    }

    async fn arm(&mut self, session: Uuid, config: &Session) -> Result<Event, FailureCode> {
        if self.armed.is_some() {
            self.require_in_force().await?;
            return Ok(Event::ProtectionArmed);
        }
        let settings = TunnelSettings::of(config);
        let wanted = settings.clone();
        let tun = ask(&self.host, move |host| host.establish(&wanted))
            .await?
            .and_then(|tun| {
                OpenTun::new(tun).map_err(|error| HostFailure::System(error.to_string()))
            })
            .map_err(|error| {
                crate::log_error!("tunnel", "The VPN could not be established: {error}.");
                match error {
                    HostFailure::AppsMissing => FailureCode::AppsMissing,
                    HostFailure::NotPermitted | HostFailure::System(_) => {
                        FailureCode::ProtectionLost
                    }
                }
            })?;
        self.armed = Some(Armed {
            session,
            settings,
            tun: Arc::new(tun),
        });
        self.require_in_force().await?;
        Ok(Event::ProtectionArmed)
    }

    async fn start(&mut self, config: &Session) -> Result<Event, FailureCode> {
        // A failed attempt's gotatun is replaced, never reused.
        self.stop_wireguard().await;
        let armed = self.armed.as_ref().ok_or(FailureCode::ProtectionLost)?;
        // The socket made below is on the current network.
        self.network.mark_unchanged();
        let keys = config.keys()?;
        let peers = config.peers()?;
        let public_keys = peers.iter().map(|peer| peer.public_key).collect();
        let reader = TunReader::new(
            armed.tun.clone(),
            armed.settings.routes.clone(),
            armed.settings.mtu,
        );
        let device = gotatun::device::build()
            .with_udp(ProtectedSockets::new(self.host.clone()))
            .with_ip_pair(TunWriter(armed.tun.clone()), reader)
            .with_private_key(StaticSecret::from(*keys.private))
            .with_peers(peers)
            .with_listen_port(config.wireguard.listen_port().unwrap_or(0))
            .build()
            .await
            .map_err(|error| {
                crate::log_error!("tunnel", "WireGuard could not start: {error}.");
                FailureCode::EngineFailed
            })?;
        self.running = Some(Running {
            device,
            peers: public_keys,
        });
        Ok(Event::TunnelStarted)
    }

    async fn verify(&mut self, cancel: watch::Receiver<bool>) -> Result<Event, FailureCode> {
        let sample = self.first_handshake(cancel).await?;
        self.require_in_force().await?;
        self.liveness = Liveness::default();
        self.handshake = sample.handshake;
        Ok(Event::Verified(Verification {
            tunnel_established: true,
            // The system took routes, DNS and both address families in one
            // declaration and reports it in force; `TunReader` drops what the
            // session blocks.
            routes_verified: true,
            dns_verified: true,
            ipv6_verified: true,
            protection: ProtectionState::Enforcing,
            statistics: Some(sample),
            interface_luid: None,
        }))
    }

    /// Asks every peer for a handshake and waits for one of them. WireGuard
    /// starts none by itself while no app sends anything.
    async fn first_handshake(
        &self,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<CounterSample, FailureCode> {
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_WAIT;
        let handshakes = join_all(
            running
                .peers
                .iter()
                .map(|peer| running.device.force_handshake(peer)),
        );
        tokio::pin!(handshakes);
        let mut asked = false;
        loop {
            let sample = userspace_wireguard::sample(&running.device).await;
            if sample.handshake.is_some_and(|h| h.handshaken_peers > 0) {
                return Ok(sample);
            }
            self.require_in_force().await?;
            if tokio::time::Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = &mut handshakes, if !asked => asked = true,
                _ = tokio::time::sleep(HANDSHAKE_POLL) => {}
            }
        }
    }

    /// Asks the system, and tells the controller when the VPN is gone: the
    /// user turned it off or another app took over, so the session is over.
    async fn state(&self) -> Result<VpnState, FailureCode> {
        let applied = ask(&self.host, |host| host.applied()).await?;
        let Some(armed) = &self.armed else {
            return Ok(match applied {
                Some(_) => VpnState::Changed,
                None => VpnState::Ended,
            });
        };
        Ok(match applied {
            Some(settings) if settings == armed.settings && !armed.tun.ended() => VpnState::InForce,
            Some(_) => VpnState::Changed,
            None => {
                crate::log_warn!("tunnel", "The system ended the VPN.");
                self.ended.send_replace(Some(armed.session));
                VpnState::Ended
            }
        })
    }

    async fn require_in_force(&self) -> Result<(), FailureCode> {
        match self.state().await? {
            VpnState::InForce => Ok(()),
            VpnState::Changed | VpnState::Ended => Err(FailureCode::ProtectionLost),
        }
    }

    /// Gives WireGuard a new socket after a change of network; iOS ties one to
    /// the network it was made on. Its sessions with the peers go on.
    async fn follow_network(&mut self, config: &Session) -> Result<(), FailureCode> {
        if !self.network.has_changed().unwrap_or(false) {
            return Ok(());
        }
        self.network.mark_unchanged();
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let rebind = async |port| {
            running.device.set_listen_port(port).await.map_err(|error| {
                crate::log_error!("tunnel", "WireGuard has no socket: {error}.");
                FailureCode::Transport
            })
        };
        // Any port first: asking for the current one would change nothing.
        rebind(0).await?;
        match config.wireguard.listen_port() {
            Some(port) => rebind(port).await,
            None => Ok(()),
        }
    }

    async fn stop_wireguard(&mut self) {
        if let Some(running) = self.running.take() {
            running.device.stop().await;
        }
        self.handshake = None;
    }

    /// Stops WireGuard. The TUN stays, unless told to release it or the system
    /// already ended the VPN.
    async fn reconcile(
        &mut self,
        release_protection: bool,
    ) -> Result<ProtectionState, FailureCode> {
        self.stop_wireguard().await;
        if !release_protection && self.armed.is_some() {
            match self.state().await? {
                VpnState::InForce => return Ok(ProtectionState::Blocking),
                VpnState::Changed => return Ok(ProtectionState::Degraded),
                VpnState::Ended => {}
            }
        }
        self.release().await?;
        Ok(ProtectionState::Off)
    }

    /// Ends the VPN, and makes sure that the system agrees.
    async fn release(&mut self) -> Result<(), FailureCode> {
        if let Some(armed) = self.armed.take()
            && let Err(tun) = OpenTun::close(armed.tun).await
        {
            crate::log_error!("tunnel", "The TUN is still in use.");
            self.armed = Some(Armed { tun, ..armed });
            return Err(FailureCode::CleanupIncomplete);
        }
        ask(&self.host, |host| host.release()).await?;
        if ask(&self.host, |host| host.applied()).await?.is_some() {
            crate::log_error!("tunnel", "The system still reports the VPN in force.");
            return Err(FailureCode::CleanupIncomplete);
        }
        Ok(())
    }
}

impl crate::executor::Platform for PhoneTunnel {
    type Configuration = Session;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    fn routing(config: &Session) -> Option<SessionRouting> {
        Some(config.routing())
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Session>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(code) => Event::Failed(code),
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { .. } => self.prepare(config, &cancel).await,
            Action::ArmProtection => self.arm(effect.attempt.session_id(), config).await,
            Action::StartTunnel => self.start(config).await,
            Action::VerifyPolicy => self.verify(cancel).await,
            // The executor owns timers and response dispatch; WireGuard has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        match result {
            Ok(event) => event,
            Err(code) if effect.action == Action::ArmProtection && self.armed.is_none() => {
                Event::NotArmed(code)
            }
            Err(code) => Event::Failed(code),
        }
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Session>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        if depth == Depth::Full || !connected {
            self.require_in_force().await?;
        }
        if !connected {
            return Ok(None);
        }
        if depth == Depth::Full {
            self.follow_network(config.ok_or(FailureCode::CleanupIncomplete)?)
                .await?;
        }
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let mut sample = userspace_wireguard::sample(&running.device).await;
        if depth == Depth::Counters {
            sample.handshake = self.handshake;
            return Ok(Some(sample));
        }
        self.handshake = sample.handshake;
        if !ask(&self.host, |host| host.underlying()).await?.online {
            // Without any network no peer can answer: the session blocks until
            // there is one, and the peer's silence is measured from then.
            self.liveness = Liveness::default();
            return Ok(Some(sample));
        }
        let handshake = sample.handshake.ok_or(FailureCode::PeerUnreachable)?;
        let counters = Counters {
            received_bytes: sample.received_bytes,
            sent_bytes: sample.sent_bytes,
            latest_handshake: handshake.latest_unix_seconds,
        };
        if handshake.handshaken_peers == 0
            || self.liveness.unreachable(Instant::now(), counters, false)
        {
            return Err(FailureCode::PeerUnreachable);
        }
        Ok(Some(sample))
    }
}
