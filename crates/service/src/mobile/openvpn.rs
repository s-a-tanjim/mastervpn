//! OpenVPN session adapter for phones, driven by the shared connection state
//! machine through the executor's `Platform` trait. The OpenVPN 3 Core engine
//! ([`crate::openvpn_engine`]) runs in this process and never configures the
//! system or holds its TUN.
//!
//! 1. `Prepare`: refuse without the user's permission for a VPN, look up the
//!    server's name when the user approved it (no VPN exists yet), and make a
//!    fresh engine handle with the pinned server and the credentials.
//! 2. `ArmProtection`: establish a [`placeholder`] with the user's routes. It
//!    blocks: nobody reads its TUN.
//! 3. `StartTunnel`: once the device has a network, start the engine.
//! 4. `VerifyPolicy`: poll the engine. It offers each socket before it connects
//!    it; the system keeps the socket out of the VPN, or the attempt ends with
//!    nothing sent. A proxy's sign-in takes more than one socket. The settings
//!    the server pushes are checked against the user's selection, which is the
//!    only source of routes. Only once the system reports them in force does
//!    the engine get packets, through a [`pump`](super::pump) that filters them;
//!    a session with names gets their resolver ([`names`]) with it.
//! 5. `CancelAndReconcile`: end the engine while the pump still takes what it
//!    writes, then stop the pump. The VPN stays, and blocks, unless the state
//!    machine releases it.
//!
//! A dynamic (CRV1) challenge, as on a desktop: the handle that was asked is
//! joined with its challenge kept, and the prompt is published behind the
//! blocking VPN. The answer goes to a fresh handle without credentials. After a
//! challenge, failures end the session: the original credentials are never
//! replayed.
//!
//! A web sign-in needs a way out of the VPN for the page, which a phone does
//! not have. Profiles that allow one are refused, and the server is never told
//! that this client can do one.
use super::{
    TunnelHost, TunnelSettings,
    host::{ask, blocked, underlying},
    names::{self, PhoneNames},
    pump::{self, Filter, Pump},
    vpn::{Vpn, own_addresses, placeholder},
};
use crate::{
    executor::Depth,
    names::state::DomainState,
    openvpn_engine::{Engine, Library, Start},
    openvpn_plan::{carried_routes, plan},
    openvpn_server::attempt_limit,
    openvpn_session_config::OpenVpnSession,
};
use ipnet::IpNet;
use pyxis_core::{
    connection::{
        Action, CounterSample, Effect, Event, RetryPolicy, Verification,
        model::{FailureCode, ProtectionState, SessionRouting},
    },
    domain::{AutomaticNames, Carriable},
    openvpn::{
        TunPlan,
        auth::{AuthState, AuthStatus},
        observation::{EngineObservation, EnginePhase},
        transport::ProtectedReview,
    },
    policy::RoutePlan,
};
use std::{
    os::fd::{AsFd, AsRawFd},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

/// How often the engine is polled while connecting.
const POLL: Duration = Duration::from_millis(50);
/// How long an engine that was asked a challenge may take to end by itself.
const CHALLENGED_END: Duration = Duration::from_secs(1);
/// On Apple's systems Core has packets behind the address family of a `utun`.
const FAMILY_HEADER: bool = cfg!(target_vendor = "apple");
/// The states of an offer (`experiments/openvpn/adapter.h`).
const TRANSPORT_REVIEW: u32 = 1;
const TUN_REVIEW: u32 = 2;
const TUN_APPROVED: u32 = 8;
const TUN_HANDED_OFF: u32 = 9;

/// The engine has the packets of the tunnel it proposed.
struct Tunnel {
    pump: Pump,
    names: Option<PhoneNames>,
    generation: u64,
}

/// A joined handle that was asked a dynamic challenge: the only holder of the
/// server's state for the answer. It has no network activity.
struct Pending {
    engine: Engine,
    generation: u64,
}

/// What one poll of the engine found.
enum Progress {
    Observed(EngineObservation),
    /// The server asked a dynamic challenge.
    Challenged,
}

pub(super) struct PhoneOpenVpn {
    // Field order is drop order: the engine ends before its pump.
    engine: Option<Engine>,
    pending: Option<Pending>,
    tunnel: Option<Tunnel>,
    vpn: Vpn,
    library: Arc<Library>,
    /// A challenge was asked in this session: failures end it, never retry
    /// with the original credentials.
    authentication_seen: bool,
    network: watch::Receiver<()>,
    /// The device's addresses when the engine connected. The connection does
    /// not outlive them.
    from: Vec<IpNet>,
}

impl PhoneOpenVpn {
    pub(super) fn new(
        library: Arc<Library>,
        host: Arc<dyn TunnelHost>,
        network: watch::Receiver<()>,
        ended: watch::Sender<Option<Uuid>>,
    ) -> Self {
        Self {
            engine: None,
            pending: None,
            tunnel: None,
            vpn: Vpn::new(host, ended),
            library,
            authentication_seen: false,
            network,
            from: Vec::new(),
        }
    }

    async fn prepare(
        &mut self,
        config: &OpenVpnSession,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        self.vpn.require_permission().await?;
        validate_dates(config)?;
        // Never resolve through, or around, an established VPN.
        let clean = !self.vpn.is_up();
        if clean {
            self.authentication_seen = false;
        }
        if config.domains.is_some() {
            names::await_usable(&self.vpn, &mut self.network, cancel).await?;
        }
        let target = config.prepare_target(clean, cancel).await?;
        self.vpn.require_reachable([target.address().ip()]).await?;
        // A fresh, unstarted handle for every attempt.
        self.stop_engine().await;
        let response = config.take_response()?;
        let source = config.profile().engine_source();
        let input = Start {
            profile: source.as_bytes(),
            pin: config.pin().ok_or(FailureCode::CleanupIncomplete)?,
            username: config.username(),
            password: config.password(),
            response: &response,
            web_sign_in: false,
        };
        let engine = Engine::create(self.library.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        self.engine = Some(engine);
        Ok(Event::Prepared)
    }

    async fn arm(&mut self, session: Uuid, config: &OpenVpnSession) -> Result<Event, FailureCode> {
        let routes = config.routes.destinations();
        let routes = match &config.domains {
            Some(state) => names::held_routes(routes, state),
            None => routes.to_vec(),
        };
        let settings = placeholder(
            &routes,
            blocked_by(config, &config.routes),
            config.packages.clone(),
        );
        self.vpn.arm(session, settings).await?;
        Ok(Event::ProtectionArmed)
    }

    async fn start(&mut self, cancel: watch::Receiver<bool>) -> Result<Event, FailureCode> {
        let network = &mut self.network;
        let underlying = self.vpn.wait_for_network(network, cancel).await?;
        self.from = underlying.addresses;
        // The wait can be long.
        self.vpn.require_in_force().await?;
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        engine.start().map_err(|_| FailureCode::EngineFailed)?;
        Ok(Event::TunnelStarted)
    }

    /// What the engine published of its attempt. Errors are the failure to
    /// report.
    fn published(&mut self) -> Result<Progress, FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let raw = engine.snapshot().map_err(|_| FailureCode::EngineFailed)?;
        let observation =
            EngineObservation::compile(&raw).map_err(|_| FailureCode::EngineFailed)?;
        if let Some(cause) = observation.failure() {
            return Err(cause);
        }
        match authentication(engine)?.state() {
            AuthState::Dynamic => {
                self.authentication_seen = true;
                return Ok(Progress::Challenged);
            }
            AuthState::Waiting => {
                crate::log_warn!("engine", "The server waits for a sign-in at a web page.");
                return Err(FailureCode::SignInUnsupported);
            }
            AuthState::Static => {
                crate::log_warn!(
                    "engine",
                    "The server asked for an answer this profile lacks."
                );
                return Err(FailureCode::UnsupportedConfiguration);
            }
            AuthState::Invalid => {
                crate::log_error!("engine", "The engine reported an invalid sign-in state.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
            AuthState::None | AuthState::Cancelled | AuthState::Consumed => {}
        }
        match raw.event {
            2 => return Err(FailureCode::UnsupportedConfiguration),
            3 => return Err(FailureCode::AuthenticationRejected),
            event @ 4..=6 => {
                crate::log_error!("engine", "The engine raised policy event {event}.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
            _ => {}
        }
        Ok(Progress::Observed(observation))
    }

    /// Why a connection is lost: Core publishes a refusal or a challenge just
    /// before it closes the tunnel, so that a look can find the tunnel closed
    /// and have missed the cause. A lost connection alone is tried again with
    /// the password.
    fn lost(&mut self) -> Result<Progress, FailureCode> {
        match self.published()? {
            Progress::Challenged => Ok(Progress::Challenged),
            Progress::Observed(_) => Err(FailureCode::Transport),
        }
    }

    /// One poll of the engine: reviews whatever it proposes and reports its
    /// state.
    async fn progress(&mut self, config: &OpenVpnSession) -> Result<Progress, FailureCode> {
        match self.review(config).await {
            Err(FailureCode::Transport) => self.lost(),
            progress => progress,
        }
    }

    async fn review(&mut self, config: &OpenVpnSession) -> Result<Progress, FailureCode> {
        let observation = match self.published()? {
            Progress::Observed(observation) => observation,
            Progress::Challenged => return Ok(Progress::Challenged),
        };
        // Finished without a cause, or reconnected inside this handle: a fresh
        // attempt behind the VPN handles both.
        if observation.phase() != EnginePhase::Running
            || observation.generation() > 1
            || (observation.generation() == 1 && !observation.connected())
        {
            return Err(FailureCode::Transport);
        }
        self.review_transport(config).await?;
        self.review_tunnel(config).await?;
        if observation.connected() {
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
            let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
            if offer.state != TUN_HANDED_OFF
                || offer.error != 0
                || offer.generation != tunnel.generation
            {
                return Err(FailureCode::Transport);
            }
        }
        Ok(Progress::Observed(observation))
    }

    /// Has the system keep a pending socket out of the VPN, before the engine
    /// may connect it.
    async fn review_transport(&mut self, config: &OpenVpnSession) -> Result<(), FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine
            .transport_offer()
            .map_err(|_| FailureCode::EngineFailed)?;
        if offer.state != TRANSPORT_REVIEW {
            return Ok(());
        }
        let target = config.target().ok_or(FailureCode::EngineFailed)?;
        let review = ProtectedReview::compile(&offer, &target).map_err(|error| {
            crate::log_error!("engine", "The transport proposal was refused: {error:?}");
            FailureCode::PolicyVerificationFailed
        })?;
        self.vpn.require_in_force().await?;
        let refused = |_| {
            crate::log_error!("engine", "The engine's socket changed under review.");
            FailureCode::PolicyVerificationFailed
        };
        let socket = engine
            .lend_transport(review.generation())
            .map_err(refused)?;
        // The duplicate is closed with this call.
        let protected = ask(self.vpn.host(), move |host| {
            host.protect(socket.as_raw_fd())
        })
        .await?;
        if !protected {
            crate::log_error!(
                "engine",
                "The system did not keep the connection out of the tunnel."
            );
            // The attempt is over whether or not the engine still listens.
            let _ = engine.reject_transport(review.generation());
            return Err(FailureCode::EngineFailed);
        }
        engine
            .approve_protected(review.generation())
            .map_err(refused)
    }

    /// Checks a pending tunnel proposal, has the system apply it and gives the
    /// engine its packets. Later proposals end the attempt.
    async fn review_tunnel(&mut self, config: &OpenVpnSession) -> Result<(), FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let plan = {
            let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
            if let Some(tunnel) = &self.tunnel {
                // Core closes its tunnel when its connection ends: the end of
                // this attempt, not a renegotiation.
                let open = matches!(offer.state, TUN_APPROVED | TUN_HANDED_OFF);
                return if open && offer.generation == tunnel.generation {
                    Ok(())
                } else {
                    Err(FailureCode::Transport)
                };
            }
            if offer.state != TUN_REVIEW {
                return Ok(());
            }
            let target = config.target().ok_or(FailureCode::EngineFailed)?;
            plan(config, &offer, target)?
        };
        let settings = pushed_settings(config, &plan)?;
        let dns = plan.dns().servers();
        let settings = match &config.domains {
            Some(state) => {
                names::require_apart(&settings, dns)?;
                state.replace_carriable(Carriable::new(&settings.addresses, None));
                state.set_vpn_names(plan.domains().to_vec());
                names::with_resolver(settings, state)
            }
            None => settings,
        };
        self.vpn.require_applicable(settings.clone()).await?;
        // The TUN is free: no pump runs before this succeeded.
        self.vpn.replace(settings).await?;
        let (tun, settings) = self.vpn.current()?;
        let filter = Filter {
            carried: settings.routes.clone(),
            own: own_addresses(settings),
        };
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Packets cannot be moved: {error}.");
            FailureCode::EngineFailed
        };
        let (link, end) = pump::link().map_err(failed)?;
        let (names, path) = match &config.domains {
            Some(state) => {
                let (host, network) = (self.vpn.host(), &self.network);
                let started = PhoneNames::start(state, host, tun, settings, dns, network).await?;
                (Some(started.0), Some(started.1))
            }
            None => (None, None),
        };
        let pump = Pump::start(tun.clone(), link, FAMILY_HEADER, filter, path).map_err(failed)?;
        // Recorded at once, so that a failure below still stops the pump.
        self.tunnel = Some(Tunnel {
            pump,
            names,
            generation: plan.generation(),
        });
        engine
            .approve_packets(plan.generation(), end.as_fd())
            .map_err(|_| {
                crate::log_error!("engine", "The engine refused its packets' way.");
                FailureCode::PolicyVerificationFailed
            })
    }

    async fn verify(
        &mut self,
        config: &OpenVpnSession,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let deadline = Instant::now() + attempt_limit(config.profile());
        loop {
            let observation = match self.progress(config).await? {
                Progress::Observed(observation) => observation,
                Progress::Challenged => return self.suspend_authentication(&mut cancel).await,
            };
            self.vpn.require_in_force().await?;
            if observation.connected() {
                if let Some(names) = self.names() {
                    names.require_running()?;
                }
                return Ok(Event::Verified(Verification {
                    tunnel_established: true,
                    // The system took routes, DNS and both address families in
                    // one declaration and reports it in force; the pump drops
                    // what the session blocks. A resolver of ours runs.
                    routes_verified: true,
                    dns_verified: true,
                    ipv6_verified: true,
                    protection: ProtectionState::Enforcing,
                    statistics: observation.statistics(),
                    interface_luid: None,
                }));
            }
            if Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            pause(&mut cancel).await?;
        }
    }

    fn names(&self) -> Option<&PhoneNames> {
        self.tunnel.as_ref()?.names.as_ref()
    }

    /// One look at a connected session.
    async fn look(
        &mut self,
        depth: Depth,
        config: &OpenVpnSession,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        if depth == Depth::Full {
            self.vpn.require_in_force().await?;
        }
        let mut progress = self.progress(config).await?;
        if depth == Depth::Full && matches!(progress, Progress::Observed(_)) {
            match self.look_at_network().await {
                Err(FailureCode::Transport) => progress = self.lost()?,
                looked => looked?,
            }
        }
        let observation = match progress {
            Progress::Observed(observation) => observation,
            Progress::Challenged => return self.suspend_authentication(cancel).await,
        };
        if !observation.connected() {
            return Err(FailureCode::PeerUnreachable);
        }
        Ok(match observation.statistics() {
            Some(sample) => Event::Observed(sample),
            None => Event::StatisticsUnavailable,
        })
    }

    /// `Transport` when the device moved to a network that takes another attempt.
    async fn look_at_network(&mut self) -> Result<(), FailureCode> {
        self.follow_network().await?;
        match self.names() {
            Some(names) => names.check().await,
            None => Ok(()),
        }
    }

    /// The engine's socket ends with the address it was connected from: another
    /// attempt at once, instead of after the server was silent for long. An
    /// address the device only gained changes nothing. Without any network
    /// there is nothing to try yet.
    async fn follow_network(&mut self) -> Result<(), FailureCode> {
        if !self.network.has_changed().unwrap_or(false) {
            return Ok(());
        }
        self.network.mark_unchanged();
        let underlying = underlying(self.vpn.host()).await?;
        let kept = |address| underlying.addresses.contains(address);
        if underlying.online && !self.from.iter().all(kept) {
            crate::log_info!(
                "engine",
                "The device has another network: connecting again."
            );
            return Err(FailureCode::Transport);
        }
        Ok(())
    }

    /// Keeps the engine that was asked a dynamic challenge, joined, and stops
    /// the tunnel's packets behind the VPN; then the prompt can be published.
    async fn suspend_authentication(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let auth = authentication(engine)?;
        let challenge = auth
            .challenge()
            .filter(|_| auth.state() == AuthState::Dynamic)
            .ok_or(FailureCode::PolicyVerificationFailed)?
            .clone();
        let generation = auth.generation();
        // Core can publish the challenge just before its worker exits. Wait
        // for that; never cancel the worker, which would discard the challenge.
        let deadline = Instant::now() + CHALLENGED_END;
        loop {
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let raw = engine.snapshot().map_err(|_| FailureCode::EngineFailed)?;
            let value = EngineObservation::compile(&raw)
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            if let Some(cause) = value.failure() {
                return Err(cause);
            }
            match value.phase() {
                EnginePhase::Finished | EnginePhase::Failed => break,
                EnginePhase::Running if !value.connected() => {}
                _ => return Err(FailureCode::PolicyVerificationFailed),
            }
            if Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            pause(cancel).await?;
        }
        let mut engine = self.engine.take().ok_or(FailureCode::EngineFailed)?;
        // Off this runtime's threads, one of which may carry its last packets.
        let (engine, joined) = tokio::task::spawn_blocking(move || {
            let joined = engine.join_authentication(generation);
            (engine, joined)
        })
        .await
        .map_err(|_| FailureCode::EngineFailed)?;
        if joined.is_err() {
            crate::log_error!("engine", "The engine could not keep its challenge.");
            self.engine = Some(engine);
            return Err(FailureCode::PolicyVerificationFailed);
        }
        self.stop_engine().await;
        self.pending = Some(Pending { engine, generation });
        // A prompt is only shown while the VPN holds the session's networks.
        self.vpn.require_in_force().await?;
        crate::log_info!("engine", "The server asked a sign-in challenge.");
        Ok(Event::AuthenticationRequired {
            challenge,
            resources_removed: true,
            protection: ProtectionState::Blocking,
        })
    }

    /// A fresh handle that has the answer to the kept challenge.
    fn answered(
        &self,
        config: &OpenVpnSession,
        pending: &mut Pending,
        response: &str,
    ) -> Result<Engine, FailureCode> {
        let source = config.profile().engine_source();
        let input = Start {
            profile: source.as_bytes(),
            pin: config.pin().ok_or(FailureCode::CleanupIncomplete)?,
            username: "",
            password: "",
            response: "",
            web_sign_in: false,
        };
        let mut next = Engine::create_for_answer(self.library.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        pending
            .engine
            .answer_authentication(pending.generation, &mut next, response)
            .map_err(|_| {
                crate::log_error!("engine", "The engine refused the challenge answer.");
                FailureCode::PolicyVerificationFailed
            })?;
        Ok(next)
    }

    /// Answers the kept challenge into a fresh handle and starts it. The
    /// original credentials are not submitted again.
    async fn resume_authentication(
        &mut self,
        session: Uuid,
        config: &OpenVpnSession,
        response: Zeroizing<String>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        // Taken once: a failed answer needs a new attempt.
        let mut pending = self
            .pending
            .take()
            .ok_or(FailureCode::PolicyVerificationFailed)?;
        validate_dates(config)?;
        let next = self.answered(config, &mut pending, &response)?;
        drop(response);
        // The handle that was asked is destroyed before the new one starts.
        destroy(pending.engine).await;
        self.engine = Some(next);
        self.arm(session, config).await?;
        self.start(cancel).await?;
        Ok(Event::AuthenticationResumed)
    }

    /// After a challenge, a failure ends the session instead of retrying.
    fn failed_event(&self, code: FailureCode) -> Event {
        if self.authentication_seen {
            Event::AuthenticationFailed(code)
        } else {
            Event::Failed(code)
        }
    }

    /// Ends the engine, then the pump, which lets the TUN go. In this order:
    /// the engine waits while its packets' way is full, so somebody must take
    /// them until it is gone.
    async fn stop_engine(&mut self) {
        // A kept challenge goes with any cleanup.
        if let Some(pending) = self.pending.take() {
            destroy(pending.engine).await;
        }
        if let Some(engine) = self.engine.take() {
            destroy(engine).await;
        }
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.pump.stop().await;
            if let Some(names) = tunnel.names {
                names.stop().await;
            }
        }
    }
}

/// Destroying an engine joins its worker, which may wait for the pump: never on
/// a thread that the pump needs.
async fn destroy(engine: Engine) {
    if tokio::task::spawn_blocking(move || drop(engine))
        .await
        .is_err()
    {
        crate::log_error!("engine", "Ending the engine failed.");
    }
}

/// Until the next poll, or the end of the attempt.
async fn pause(cancel: &mut watch::Receiver<bool>) -> Result<(), FailureCode> {
    tokio::select! {
        _ = cancel.changed() => Err(FailureCode::ControllerStopped),
        _ = tokio::time::sleep(POLL) => Ok(()),
    }
}

fn authentication(engine: &mut Engine) -> Result<AuthStatus, FailureCode> {
    let raw = engine.auth_offer().map_err(|_| FailureCode::EngineFailed)?;
    AuthStatus::read(&raw).map_err(|error| {
        crate::log_error!(
            "engine",
            "The engine's sign-in state was refused: {error:?}"
        );
        FailureCode::PolicyVerificationFailed
    })
}

fn validate_dates(config: &OpenVpnSession) -> Result<(), FailureCode> {
    config
        .profile()
        .validate_at(SystemTime::now())
        .map_err(|_| FailureCode::CertificateRejected)
}

fn blocked_by(config: &OpenVpnSession, routes: &RoutePlan) -> Vec<IpNet> {
    blocked(routes, config.packages.as_ref(), &config.local)
}

/// What the server assigned, for the routes the user chose.
fn pushed_settings(config: &OpenVpnSession, plan: &TunPlan) -> Result<TunnelSettings, FailureCode> {
    let routes = carried_routes(config, plan)?;
    Ok(TunnelSettings {
        // Without the server's prefix length, which would add a route to its
        // whole network.
        addresses: plan
            .addresses()
            .iter()
            .map(|assigned| assigned.address.addr())
            .filter(|address| plan.carries(address.is_ipv4()))
            .map(IpNet::from)
            .collect(),
        routes: routes.destinations().to_vec(),
        blocked: blocked_by(config, &routes),
        dns_servers: plan.dns().servers().to_vec(),
        search_domains: AutomaticNames::new(plan.domains(), &[])
            .vpn()
            .iter()
            .map(|domain| domain.name().to_owned())
            .collect(),
        mtu: plan.mtu(),
        apps: config.packages.clone(),
    })
}

impl crate::executor::Platform for PhoneOpenVpn {
    type Configuration = OpenVpnSession;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    fn routing(config: &OpenVpnSession) -> Option<SessionRouting> {
        Some(match &config.domains {
            Some(state) => DomainState::session_routing(&config.routes, Some(state), &[]),
            None => config.routes.summary(),
        })
    }

    fn retry_policy(config: &OpenVpnSession) -> RetryPolicy {
        config.retry_policy()
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&OpenVpnSession>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            self.stop_engine().await;
            return match self.vpn.reconcile(release_protection).await {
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
            Action::StartTunnel => self.start(cancel).await,
            Action::VerifyPolicy => self.verify(config, cancel).await,
            // The executor owns timers and response dispatch.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        match (result, &effect.action) {
            (Ok(event), _) => event,
            (Err(code), Action::ArmProtection) if !self.vpn.is_up() => Event::NotArmed(code),
            // Challenges surface only while verifying or observing.
            (Err(code), Action::VerifyPolicy) => self.failed_event(code),
            (Err(code), _) => Event::Failed(code),
        }
    }

    /// Only the guard is read here; [`Self::observe`] looks at a connection.
    async fn inspect(
        &mut self,
        _connected: bool,
        _depth: Depth,
        _config: Option<&OpenVpnSession>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        self.vpn.require_in_force().await?;
        Ok(None)
    }

    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&OpenVpnSession>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        let result = match config {
            Some(config) => self.look(depth, config, &mut cancel).await,
            None => Err(FailureCode::CleanupIncomplete),
        };
        result.unwrap_or_else(|code| self.failed_event(code))
    }

    async fn answer_authentication(
        &mut self,
        effect: &Effect,
        config: Option<&OpenVpnSession>,
        response: Zeroizing<String>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        let session = effect.attempt.session_id();
        let result = match config {
            Some(config) => {
                self.resume_authentication(session, config, response, cancel)
                    .await
            }
            None => Err(FailureCode::UnsupportedConfiguration),
        };
        result.unwrap_or_else(|code| {
            crate::log_warn!("engine", "Answering the sign-in challenge failed: {code:?}");
            Event::Failed(code)
        })
    }
}

#[cfg(test)]
mod tests;
