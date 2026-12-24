//! OpenVPN session adapter for macOS. UNVERIFIED on a real Mac: see the
//! module root.
//!
//! [`MacOpenVpn`] implements the executor's `Platform` trait like the
//! WireGuard [`super::tunnel::MacTunnel`], with the OpenVPN 3 Core engine
//! (`libmastervpn_openvpn.dylib`, see [`super::openvpn_engine`]) in place of
//! gotatun, on a utun the controller creates ([`super::utun`]). The engine
//! never configures macOS; this module does, through the same [`super::net`]
//! and [`super::guard`] code as WireGuard.
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: refuse if a guard from an earlier session remains, pin
//!    other VPN software ([`super::other_vpns`]), look the server's name up
//!    when the user approved it (before any guard exists), journal the
//!    session, create, pin and authenticate a fresh engine handle.
//! 2. `ArmProtection`: load the pf anchor. It passes the pinned server's
//!    address, port and protocol, and blocks the rest.
//! 3. `StartTunnel`: start the engine.
//! 4. `VerifyPolicy`: poll the engine. Its transport socket is reviewed and
//!    bound to the physical interface that reaches the server
//!    (`IP_BOUND_IF`), so it never loops into the tunnel. Its tunnel
//!    proposal is checked against the user's selection (`TunPlan`); this
//!    module then creates and configures a utun (addresses, MTU, routes,
//!    DNS), permits it in the guard and lends it to the engine. Connected is
//!    reported only after a fresh check.
//! 5. `CancelAndReconcile`: join the engine, withdraw the tunnel permit, close
//!    the utun (the kernel removes its addresses and routes), remove the DNS
//!    entry, and release the guard only on an explicit Disconnect.
//!
//! A dynamic (CRV1) challenge, as on Linux: the asking handle is joined with
//! its challenge kept, the tunnel is removed under the retained guard, and
//! the prompt is published. The answer goes to a fresh handle without
//! credentials, which is then armed and started. After a challenge, failures
//! end the attempt: the original credentials are never replayed.
//!
//! A web sign-in (`AUTH_PENDING`), as on Linux: the server holds the attempt,
//! Status shows the page's host, and only the user's own request opens a
//! window in the guard for its sites ([`super::sign_in`]). What happens next is
//! decided in [`crate::web_sign_in_step`]. The window is closed and the
//! ordinary guard verified before the tunnel's settings are looked at, and
//! before a failure is reported.
//!
//! Not built: a reconnect inside one engine handle, which fails the attempt so
//! the executor's guarded retry starts a fresh one.
//!
//! With name rules or split DNS the forwarder ([`crate::names::forwarder`])
//! starts once the utun is configured, relays to the server's (or the
//! replacement) DNS servers, and is the only one published.
use super::{
    guard::{self, Guard, GuardError, Names, Policy, Scope},
    names::{self, MacHost},
    net,
    openvpn_engine::{self, Engine, Library},
    other_vpns,
    sign_in::Window,
    utun::Utun,
};
use crate::{
    executor::Depth,
    names::{darwin::LISTEN, forwarder::Forwarder, state::DomainState},
    openvpn_server::attempt_limit,
    other_vpns::Yield,
    session_journal::{Journal, Record},
    sign_in::SignIn,
    web_sign_in_step::{self, Standing, Step, step},
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        Action, CounterSample, Effect, Event, ProfileRef, Verification,
        model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
    },
    domain::Carriable,
    model::Protocol,
    openvpn::{
        TunPlan, TunPolicyError,
        abi::TunOffer,
        auth::{AuthState, AuthStatus},
        observation::{EngineObservation, EnginePhase},
        remote::{TransportProtocol, TransportTarget},
        transport::InterfaceReview,
        web_sign_in::SignInRequest,
    },
    policy::{PolicyError, RoutePlan},
};
use std::{
    net::IpAddr,
    num::NonZeroU32,
    os::fd::AsFd,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};

pub type OpenVpnConfiguration = crate::openvpn_session_config::OpenVpnSession;

/// How often the engine is polled while connecting.
const POLL: Duration = Duration::from_millis(20);
/// How often the guard and other VPNs are checked while the server holds the
/// attempt for a web sign-in.
const HELD_CHECK: Duration = Duration::from_secs(1);

/// The engine, loaded once by the service. Without it the service offers no
/// OpenVPN.
pub fn load_engine() -> std::io::Result<Arc<Library>> {
    Library::load_beside_executable()
}

/// The guard for one session: everything off the tunnel is blocked (full
/// tunnel) or the selected destinations are (split), except the pinned server
/// over its own protocol.
fn policy(config: &OpenVpnConfiguration, target: TransportTarget) -> Policy {
    let server = vec![target.address()];
    let tcp = target.protocol() == TransportProtocol::Tcp;
    Policy {
        scope: if config.routes.is_full_tunnel() {
            Scope::Full
        } else {
            // Blocked from the start, so a family the server later leaves
            // out (`carried_by`) can never leave outside the tunnel.
            Scope::Protected(
                config
                    .routes
                    .destinations()
                    .iter()
                    .chain(config.routes.blocked())
                    .copied()
                    .collect(),
            )
        },
        endpoints: if tcp { Vec::new() } else { server.clone() },
        tcp_endpoints: if tcp { server } else { Vec::new() },
        esp: Vec::new(),
        gre: Vec::new(),
        local: config.local.clone(),
        // The plan refuses a tunnel without DNS it carries (`DnsRequired`).
        block_dns: true,
        names: config.domains.as_ref().map(|state| Names {
            split: state.lookup().asks_direct(),
        }),
        others: other_vpns::guarded(&config.other_vpns),
        dns_only: Vec::new(),
    }
}

/// The utun lent to the engine, with what was configured on it.
struct Tunnel {
    // Field order is drop order: the forwarder relays through the utun.
    forwarder: Option<Forwarder<MacHost>>,
    /// Ruled names looked up once the engine has the utun.
    priming: Option<JoinHandle<()>>,
    utun: Utun,
    generation: u64,
    routes: Vec<IpNet>,
    /// What is published: the forwarder, else the tunnel's servers.
    dns: Vec<IpAddr>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(priming) = self.priming.take() {
            priming.abort();
        }
    }
}

/// A joined handle that asked a dynamic challenge: the only holder of the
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

/// The physical interface the transport socket is bound to.
struct Bound {
    interface: String,
    index: NonZeroU32,
    /// Whether it also carried the default route when the socket was bound.
    default: bool,
}

pub struct MacOpenVpn {
    // Field order is drop order: the engine joins before its utun closes.
    engine: Option<Engine>,
    pending: Option<Pending>,
    /// A challenge was asked in this session: failures end it, never retry
    /// with the original credentials.
    authentication_seen: bool,
    tunnel: Option<Tunnel>,
    bound: Option<Bound>,
    guard: Option<Guard>,
    /// A web sign-in's, from before it opens until it is closed.
    window: Option<Window>,
    /// When the server first held this attempt for a web sign-in.
    held: Option<Instant>,
    /// When the held attempt's guard was last checked.
    held_check: Option<Instant>,
    target: Option<TransportTarget>,
    library: Arc<Library>,
    directory: PathBuf,
    journal: Option<Journal>,
}

impl MacOpenVpn {
    pub fn new(library: Arc<Library>, directory: PathBuf, journal: Option<Journal>) -> Self {
        Self {
            engine: None,
            pending: None,
            authentication_seen: false,
            tunnel: None,
            bound: None,
            guard: None,
            window: None,
            held: None,
            held_check: None,
            target: None,
            library,
            directory,
            journal,
        }
    }

    async fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
        config: &OpenVpnConfiguration,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        config
            .profile()
            .validate_at(std::time::SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        let clean = self.guard.is_none() && self.tunnel.is_none();
        if clean
            && guard::retained()
                .await
                .map_err(|_| FailureCode::EngineFailed)?
        {
            // An earlier session's guard is still loaded: an explicit
            // Disconnect (or "restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if clean {
            self.authentication_seen = false;
            self.pending = None;
        }
        other_vpns::pin_found(&config.other_vpns).await?;
        let target = config.prepare_target(clean, cancel).await?;
        if self.target.is_some_and(|pinned| pinned != target) {
            return Err(FailureCode::CleanupIncomplete);
        }
        self.target = Some(target);
        if let Some(journal) = &self.journal {
            let record = Record::for_protocol(session, profile, Protocol::OpenVPN)
                .map_err(|_| FailureCode::CleanupIncomplete)?;
            journal
                .write(&record)
                .map_err(|_| FailureCode::CleanupIncomplete)?;
        }
        // A fresh, unstarted handle for every attempt.
        self.engine = None;
        let response = config.take_response()?;
        let source = config.profile().engine_source();
        let input = openvpn_engine::Start {
            profile: source.as_bytes(),
            pin: config.pin().ok_or(FailureCode::CleanupIncomplete)?,
            username: config.username(),
            password: config.password(),
            response: &response,
            web_sign_in: config.sign_in().is_some(),
        };
        let engine = Engine::create(self.library.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        self.engine = Some(engine);
        Ok(Event::Prepared)
    }

    async fn arm(&mut self, config: &OpenVpnConfiguration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let target = self.target.ok_or(FailureCode::CleanupIncomplete)?;
            let guard = Guard::arm(&policy(config, target), &self.directory)
                .await
                .map_err(|error| match error {
                    GuardError::Retained => FailureCode::CleanupIncomplete,
                    GuardError::Platform(error) => {
                        crate::log_error!("guard", "The pf guard could not be loaded: {error}");
                        FailureCode::ProtectionLost
                    }
                })?;
            let guard = self.guard.insert(guard);
            if let Some(state) = &config.domains {
                guard.attach_domains(state.clone()).await.map_err(|error| {
                    crate::log_error!("guard", "The pf tables could not be filled: {error}");
                    FailureCode::ProtectionLost
                })?;
            }
            super::lockdown::session_armed().await.map_err(|error| {
                crate::log_error!(
                    "lockdown",
                    "The standing guard could not let the session's guard decide: {error}"
                );
                FailureCode::ProtectionLost
            })?;
        }
        Ok(Event::ProtectionArmed)
    }

    async fn start(&mut self) -> Result<Event, FailureCode> {
        if !self.guard_intact().await {
            return Err(FailureCode::ProtectionLost);
        }
        self.engine
            .as_mut()
            .ok_or(FailureCode::EngineFailed)?
            .start()
            .map_err(|_| FailureCode::EngineFailed)?;
        Ok(Event::TunnelStarted)
    }

    /// Every rule we loaded is still there. After a controller restart the
    /// guard object is gone, so only the presence of our rules can be read.
    async fn guard_intact(&self) -> bool {
        match &self.guard {
            Some(guard) => guard.verify().await,
            None => guard::retained().await.unwrap_or(false),
        }
    }

    /// One poll of the engine: reviews whatever it proposes and reports its
    /// state. Errors are the failure to report.
    async fn progress(&mut self, config: &OpenVpnConfiguration) -> Result<Progress, FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let raw = engine.snapshot().map_err(|_| FailureCode::EngineFailed)?;
        let observation =
            EngineObservation::compile(&raw).map_err(|_| FailureCode::EngineFailed)?;
        if let Some(cause) = observation.failure() {
            return Err(cause);
        }
        let auth = engine.auth_offer().map_err(|_| FailureCode::EngineFailed)?;
        let state = AuthStatus::read(&auth)
            .map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The engine's sign-in state was refused: {error:?}"
                );
                FailureCode::PolicyVerificationFailed
            })?
            .state();
        match state {
            AuthState::Dynamic => {
                self.authentication_seen = true;
                return Ok(Progress::Challenged);
            }
            AuthState::Waiting => self.await_sign_in(config).await?,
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
            _ => {
                self.follow(config, web_sign_in_step::Event::Released)
                    .await?;
            }
        }
        match raw.event {
            // The latest event can still be the request the user has met.
            2 if self.held.is_none() => return Err(FailureCode::UnsupportedConfiguration),
            3 => return Err(FailureCode::AuthenticationRejected),
            event @ 4..=6 => {
                crate::log_error!("engine", "The engine raised policy event {event}.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
            _ => {}
        }
        if observation.phase() != EnginePhase::Running || observation.generation() > 1 {
            // Finished without a cause, or reconnected inside this handle:
            // a fresh guarded attempt handles both.
            return Err(FailureCode::Transport);
        }
        if observation.generation() == 1 && !observation.connected() {
            return Err(FailureCode::Transport);
        }
        if state == AuthState::Waiting {
            self.review_transport().await?;
            return Ok(Progress::Observed(observation));
        }
        if !self.guard_intact().await {
            return Err(FailureCode::ProtectionLost);
        }
        self.review_transport().await?;
        self.review_tunnel(config).await?;
        if observation.connected() {
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
            let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
            if offer.state != 9 || offer.error != 0 || offer.generation != tunnel.generation {
                return Err(FailureCode::Transport);
            }
        }
        Ok(Progress::Observed(observation))
    }

    /// One look at an attempt the server holds for a web sign-in.
    async fn await_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if self.tunnel.is_some() {
            // The window's guard has no tunnel in it.
            crate::log_warn!("engine", "The server asked for a sign-in after the tunnel.");
            return Err(FailureCode::SignInUnsupported);
        }
        self.held.get_or_insert_with(Instant::now);
        if self
            .held_check
            .is_none_or(|checked| checked.elapsed() >= HELD_CHECK)
        {
            self.check_held(config).await?;
            self.held_check = Some(Instant::now());
        }
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let raw = engine
            .sign_in_offer()
            .map_err(|_| FailureCode::EngineFailed)?;
        let request = SignInRequest::read(&raw).map_err(|error| {
            crate::log_error!(
                "engine",
                "The server's sign-in request was refused: {error}"
            );
            FailureCode::PolicyVerificationFailed
        })?;
        if let SignInRequest::Refused(reason) = &request {
            crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
        }
        self.follow(config, web_sign_in_step::Event::Held(&request))
            .await?;
        self.follow(config, web_sign_in_step::Event::Asked).await
    }

    /// What ends a held attempt besides its server: a changed guard or DNS
    /// entry, and another VPN that would refuse Connect.
    async fn check_held(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        if self.window.as_ref().is_some_and(|open| !open.published()) {
            crate::log_error!("dns", "The sign-in's DNS entry differs from the window's.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        other_vpns::check(&config.other_vpns, &[], self.guard.as_mut()).await
    }

    /// Carries out what [`step`] decides for `event`. A failure ends the
    /// attempt, and [`Self::verify`] then closes the window.
    async fn follow(
        &mut self,
        config: &OpenVpnConfiguration,
        event: web_sign_in_step::Event<'_>,
    ) -> Result<(), FailureCode> {
        let sign_in = config.sign_in();
        let held = self.held.map(|since| since.elapsed());
        let asked = matches!(event, web_sign_in_step::Event::Asked);
        let request = match sign_in {
            Some(sign_in) if asked => sign_in.requested(),
            _ => None,
        };
        if asked && request.is_none() {
            return Ok(());
        }
        let decided = step(Standing::of(sign_in.map(AsRef::as_ref), held), event);
        match (decided, sign_in, event, request) {
            (Step::Wait | Step::Proceed, ..) => Ok(()),
            (
                Step::Show,
                Some(sign_in),
                web_sign_in_step::Event::Held(SignInRequest::Page { page, timeout }),
                _,
            ) => sign_in
                .begin(page.clone(), *timeout)
                .ok_or(FailureCode::Transport),
            (Step::Open, Some(sign_in), _, Some(request)) => {
                let others = config.other_vpns.clone();
                let window = Window::new(request.sites, request.ends, others)?;
                let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
                self.window.insert(window).open(guard).await?;
                // Opening takes time, and no page is handed out late.
                if sign_in.expired() {
                    return Err(FailureCode::SignInTimedOut);
                }
                sign_in.opened(request.reply);
                Ok(())
            }
            (Step::Answer, Some(sign_in), _, Some(request)) => {
                sign_in.opened(request.reply);
                Ok(())
            }
            (Step::Close, ..) => self.close_sign_in(config).await,
            (Step::End(code), ..) => Err(code),
            // No other step comes without what it needs.
            _ => Err(FailureCode::PolicyVerificationFailed),
        }
    }

    /// Ends the sign-in and its window. The guard is the ordinary one,
    /// verified, before anything of the tunnel is made.
    async fn close_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if let Some(sign_in) = config.sign_in() {
            sign_in.end();
        }
        self.close_window().await.map_err(|_| {
            crate::log_error!("guard", "The sign-in window could not be closed.");
            FailureCode::PolicyVerificationFailed
        })
    }

    async fn close_window(&mut self) -> Result<(), FailureCode> {
        if let Some(window) = self.window.as_mut() {
            let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
            window.close(guard).await?;
            self.window = None;
        }
        Ok(())
    }

    /// Bind a pending transport socket to the interface that reaches the
    /// server outside the tunnel.
    async fn review_transport(&mut self) -> Result<(), FailureCode> {
        let target = self.target.ok_or(FailureCode::EngineFailed)?;
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine
            .transport_offer()
            .map_err(|_| FailureCode::EngineFailed)?;
        if offer.state != 1 {
            return Ok(());
        }
        // Asked before any tunnel route exists; a tunnel (ours or another
        // VPN's) is never a way out.
        let interface = net::route_to(target.address().ip())
            .await
            .map_err(|_| FailureCode::Transport)?
            .map(|route| route.interface)
            .filter(|interface| !net::carried_by_tunnel(interface))
            .ok_or(FailureCode::Transport)?;
        let index = net::interface_index(&interface).map_err(|_| FailureCode::Transport)?;
        let default = net::default_route(target.address().is_ipv6())
            .await
            .map_err(|_| FailureCode::Transport)?
            .is_some_and(|route| route.interface == interface);
        let review = InterfaceReview::compile(&offer, &target, index).map_err(|error| {
            crate::log_error!("engine", "The transport proposal was refused: {error:?}");
            FailureCode::PolicyVerificationFailed
        })?;
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        engine
            .approve_transport(review.generation(), review.interface().get())
            .map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The engine refused the transport interface: {error:?}"
                );
                FailureCode::PolicyVerificationFailed
            })?;
        self.bound = Some(Bound {
            interface,
            index,
            default,
        });
        Ok(())
    }

    /// Check a pending tunnel proposal, build the utun it describes and lend
    /// it to the engine. Later proposals end the attempt.
    async fn review_tunnel(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
        if let Some(tunnel) = &self.tunnel {
            // Core closes its tunnel (state 7) when its connection ends: the
            // end of this attempt, not a renegotiation.
            if !matches!(offer.state, 8 | 9) || offer.generation != tunnel.generation {
                return Err(FailureCode::Transport);
            }
            return Ok(());
        }
        if offer.state != 2 {
            return Ok(());
        }
        let target = self.target.ok_or(FailureCode::EngineFailed)?;
        let plan = plan(config, &offer, target)?;
        let utun = Utun::create().map_err(|error| {
            crate::log_error!("engine", "The utun could not be created: {error}");
            FailureCode::EngineFailed
        })?;
        let yielded = Yield::to(
            &config.other_vpns,
            plan.dns().servers(),
            config.domains.as_deref(),
        );
        let routes = yielded.destinations(&carried_routes(config, &plan)?);
        // Recorded at once, so a failure below still closes the utun.
        let tunnel = self.tunnel.insert(Tunnel {
            forwarder: None,
            priming: None,
            utun,
            generation: plan.generation(),
            routes: routes.clone(),
            dns: plan.dns().servers().to_vec(),
        });
        let interface = tunnel.utun.name().to_owned();
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Configuring the utun failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        let addresses: Vec<IpNet> = plan
            .addresses()
            .iter()
            .filter(|address| plan.carries(address.address.addr().is_ipv4()))
            .map(|address| address.address)
            .collect();
        net::configure_interface(&interface, &addresses, plan.mtu())
            .await
            .map_err(failed)?;
        for destination in &routes {
            net::add_route(&interface, *destination)
                .await
                .map_err(failed)?;
        }
        if let Some(state) = &config.domains {
            state.set_carriable(Carriable::new(&addresses, None));
            state.set_vpn_names(plan.domains().to_vec());
            let family = |ipv4| plan.carries(ipv4).then_some(interface.as_str());
            let host =
                MacHost::new(family(true), family(false), &self.directory).map_err(failed)?;
            let forwarder = names::start_forwarder(state, plan.dns().servers(), host)
                .await
                .map_err(failed)?;
            let tunnel = self.tunnel.as_mut().ok_or(FailureCode::EngineFailed)?;
            tunnel.forwarder = Some(forwarder);
            tunnel.dns = vec![IpAddr::V4(LISTEN)];
        }
        let published = self
            .tunnel
            .as_ref()
            .map(|tunnel| tunnel.dns.clone())
            .unwrap_or_default();
        net::set_dns(
            &published,
            plan.domains(),
            &claims(config),
            std::slice::from_ref(&interface),
        )
        .map_err(failed)?;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit(
                vec![guard::Tunnel {
                    interface: interface.clone(),
                    addresses: addresses.iter().map(IpNet::addr).collect(),
                }],
                yielded.dns_only(),
            )
            .await
            .map_err(|error| {
                crate::log_error!("guard", "The guard could not permit the tunnel: {error}");
                FailureCode::ProtectionLost
            })?;
        let tunnel = self.tunnel.as_mut().ok_or(FailureCode::EngineFailed)?;
        self.engine
            .as_mut()
            .ok_or(FailureCode::EngineFailed)?
            .approve_tun(plan.generation(), tunnel.utun.fd().as_fd())
            .map_err(|error| {
                crate::log_error!("engine", "The engine refused the utun: {error:?}");
                FailureCode::PolicyVerificationFailed
            })?;
        if let Some(state) = &config.domains {
            tunnel.priming = Some(names::prime(state.clone()));
        }
        Ok(())
    }

    /// Routes on the utun, published DNS, the guard and the transport's
    /// interface.
    async fn verify_host(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
        // First: a conflict explains whatever else it breaks.
        let links = [tunnel.utun.name().to_owned()];
        other_vpns::check(&config.other_vpns, &links, self.guard.as_mut()).await?;
        let routed = net::routes_on(tunnel.utun.name(), &tunnel.routes)
            .await
            .map_err(|error| {
                crate::log_error!("tunnel", "Reading routes failed: {error}");
                FailureCode::PolicyVerificationFailed
            })?;
        if !routed {
            crate::log_error!(
                "tunnel",
                "Traffic is not routed through {}.",
                tunnel.utun.name()
            );
            return Err(FailureCode::PolicyVerificationFailed);
        }
        if let Some(state) = &config.domains {
            names::check(state, tunnel.forwarder.as_ref()).await?;
        }
        let published = net::dns_published(&tunnel.dns, &claims(config))
            .map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if !published {
            crate::log_error!("tunnel", "The published DNS differs from the session's.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        // The physical network changed under the transport: reconnect afresh.
        if let (Some(bound), Some(target)) = (&self.bound, self.target)
            && !self.still_bound(bound, target).await?
        {
            crate::log_info!(
                "tunnel",
                "The network changed; the server is no longer reached through {}.",
                bound.interface
            );
            return Err(FailureCode::Transport);
        }
        Ok(())
    }

    /// The bound interface still exists under its index and, when it carried
    /// the default route at binding, still does.
    async fn still_bound(
        &self,
        bound: &Bound,
        target: TransportTarget,
    ) -> Result<bool, FailureCode> {
        if net::interface_index(&bound.interface).ok() != Some(bound.index) {
            return Ok(false);
        }
        if !bound.default {
            return Ok(true);
        }
        let current = net::default_route(target.address().is_ipv6())
            .await
            .map_err(|_| FailureCode::Transport)?;
        Ok(current.is_some_and(|route| route.interface == bound.interface))
    }

    /// However the attempt ends, its sign-in ends too.
    async fn verify(
        &mut self,
        config: &OpenVpnConfiguration,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let result = self.connect(config, cancel).await;
        let held = self.held.take().map(|since| since.elapsed());
        self.held_check = None;
        let standing = Standing::of(config.sign_in().map(AsRef::as_ref), held);
        let result =
            result.map_err(
                |code| match step(standing, web_sign_in_step::Event::Ended(code)) {
                    Step::End(code) => code,
                    _ => code,
                },
            );
        self.close_sign_in(config).await?;
        result
    }

    async fn connect(
        &mut self,
        config: &OpenVpnConfiguration,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let limit = attempt_limit(config.profile());
        let mut deadline = tokio::time::Instant::now() + limit;
        loop {
            let observation = match self.progress(config).await? {
                Progress::Observed(observation) => observation,
                Progress::Challenged => return self.suspend_authentication(&mut cancel).await,
            };
            if observation.connected() {
                self.verify_host(config).await?;
                return Ok(Event::Verified(Verification {
                    tunnel_established: true,
                    routes_verified: true,
                    // The entry is published and the guard blocks every other
                    // resolver; whether macOS prefers it is qualified separately.
                    dns_verified: true,
                    ipv6_verified: true,
                    protection: ProtectionState::Enforcing,
                    statistics: observation.statistics(),
                }));
            }
            if config.sign_in().is_some_and(|sign_in| sign_in.waiting()) {
                // It has its own limit; what follows starts anew.
                deadline = tokio::time::Instant::now() + limit;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(POLL) => {}
            }
        }
    }

    /// Keep the engine that asked a dynamic challenge, joined, and remove the
    /// tunnel under the retained guard; then the prompt can be published.
    async fn suspend_authentication(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        if self.pending.is_some() {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let raw = engine.auth_offer().map_err(|_| FailureCode::EngineFailed)?;
        let auth = AuthStatus::read(&raw).map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if auth.state() != AuthState::Dynamic {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let challenge = auth
            .challenge()
            .ok_or(FailureCode::PolicyVerificationFailed)?
            .clone();
        let generation = auth.generation();
        // Core can publish the challenge just before its worker exits. Wait
        // for that; never cancel the worker, which would discard the challenge.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            if !self.guard_intact().await {
                return Err(FailureCode::ProtectionLost);
            }
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let raw = engine.snapshot().map_err(|_| FailureCode::EngineFailed)?;
            let value = EngineObservation::compile(&raw)
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            if let Some(cause) = value.failure() {
                return Err(cause);
            }
            if value.generation() > 1 {
                return Err(FailureCode::PolicyVerificationFailed);
            }
            if matches!(value.phase(), EnginePhase::Finished | EnginePhase::Failed) {
                engine.join_authentication(generation).map_err(|_| {
                    crate::log_error!("engine", "The engine could not keep its challenge.");
                    FailureCode::PolicyVerificationFailed
                })?;
                break;
            }
            if value.phase() != EnginePhase::Running || value.connected() {
                return Err(FailureCode::PolicyVerificationFailed);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(POLL) => {}
            }
        }
        let engine = self.engine.take().ok_or(FailureCode::EngineFailed)?;
        let pending = Pending { engine, generation };
        // A prompt never hides incomplete cleanup: on error the joined
        // handle is dropped with its challenge.
        let protection = self
            .reconcile(false)
            .await
            .map_err(|_| FailureCode::CleanupIncomplete)?;
        if protection != ProtectionState::Blocking {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        self.pending = Some(pending);
        crate::log_info!("engine", "The server asked a sign-in challenge.");
        Ok(Event::AuthenticationRequired {
            challenge,
            resources_removed: true,
            protection: ProtectionState::Blocking,
        })
    }

    /// Answer the kept challenge into a fresh handle and start it. The
    /// original credentials are not submitted again.
    async fn resume_authentication(
        &mut self,
        config: Option<&OpenVpnConfiguration>,
        response: zeroize::Zeroizing<String>,
    ) -> Result<(), FailureCode> {
        // Taken once: a failed answer needs a new attempt.
        let mut pending = self
            .pending
            .take()
            .ok_or(FailureCode::PolicyVerificationFailed)?;
        let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
        config
            .profile()
            .validate_at(std::time::SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        // The guard and the new handle must still name the same endpoint.
        if self.target.is_none() || self.target != config.target() {
            return Err(FailureCode::CleanupIncomplete);
        }
        let source = config.profile().engine_source();
        let input = openvpn_engine::Start {
            profile: source.as_bytes(),
            pin: config.pin().ok_or(FailureCode::CleanupIncomplete)?,
            username: "",
            password: "",
            response: "",
            web_sign_in: config.sign_in().is_some(),
        };
        let mut next = Engine::create_for_answer(self.library.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        pending
            .engine
            .answer_authentication(pending.generation, &mut next, &response)
            .map_err(|_| {
                crate::log_error!("engine", "The engine refused the challenge answer.");
                FailureCode::PolicyVerificationFailed
            })?;
        drop(response);
        // The asking handle is destroyed before the new one starts.
        drop(pending);
        self.engine = Some(next);
        self.arm(config).await?;
        self.start().await?;
        Ok(())
    }

    /// After a challenge, a failure ends the session instead of retrying.
    fn failed_event(&self, code: FailureCode) -> Event {
        if self.authentication_seen {
            Event::AuthenticationFailed(code)
        } else {
            Event::Failed(code)
        }
    }

    /// Remove owned tunnel resources; keep the guard unless told to release.
    async fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // A kept challenge goes with any cleanup.
        self.pending = None;
        // The forwarder stops first: it relays through the utun.
        if let Some(tunnel) = self.tunnel.as_mut() {
            tunnel.forwarder = None;
        }
        // Join the engine before its utun closes.
        self.engine = None;
        self.bound = None;
        if release_protection {
            // The whole anchor goes below, its tables with it.
            self.window = None;
        } else if self.close_window().await.is_err() {
            return Err(std::io::Error::other("the sign-in window is still open"));
        }
        net::remove_dns()?;
        names::remove_owned(&self.directory).await?;
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel().await?;
        }
        // Closed only once the permit is gone, so no other program can get
        // the same utun name while pf still passes it.
        self.tunnel = None;
        if release_protection {
            // A restarted controller has no guard object, only rules.
            super::lockdown::release_session(self.guard.take(), &self.directory).await?;
            self.target = None;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        // Without a guard object, rules may still be retained from an earlier run.
        if self.guard.is_some() || guard::retained().await.unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
        self.target = None;
        self.forget_session()?;
        Ok(ProtectionState::Off)
    }

    /// No rules and no tunnel remain: nothing is left to recover.
    fn forget_session(&self) -> std::io::Result<()> {
        match &self.journal {
            Some(journal) => journal.clear(),
            None => Ok(()),
        }
    }
}

/// The server's proposal checked against the user's selection, with the
/// user's replacement DNS servers in place of the pushed ones.
fn plan(
    config: &OpenVpnConfiguration,
    offer: &TunOffer,
    target: TransportTarget,
) -> Result<TunPlan, FailureCode> {
    let plan = TunPlan::compile_with_dns(
        offer,
        config.routes.destinations(),
        target.address().ip(),
        &config.dns_servers,
    )
    .map_err(|error| match error {
        TunPolicyError::Policy(PolicyError::DnsRequired) => {
            crate::log_error!(
                "engine",
                "The server assigned no DNS server the tunnel carries."
            );
            FailureCode::DnsMissing
        }
        error => {
            crate::log_error!(
                "engine",
                "The server's tunnel settings were refused: {error}"
            );
            FailureCode::PolicyVerificationFailed
        }
    })?;
    if let Some(note) = plan.unoffered() {
        crate::log_warn!("engine", "{note}");
    }
    Ok(plan)
}

/// The domains other VPNs claim, sent to the forwarder.
fn claims(config: &OpenVpnConfiguration) -> Vec<String> {
    config
        .domains
        .as_ref()
        .map(|state| state.other_vpn_domains())
        .unwrap_or_default()
}

/// The selection, less a family the tunnel does not carry (still blocked by
/// the guard), plus the resolvers' host routes.
fn carried_routes(config: &OpenVpnConfiguration, plan: &TunPlan) -> Result<RoutePlan, FailureCode> {
    config
        .routes
        .clone()
        .carried_by(plan.carries(true), plan.carries(false))
        .and_then(|routes| routes.with_resolvers(plan.dns().servers()))
        .map_err(|error| {
            crate::log_error!(
                "engine",
                "The server's tunnel settings were refused: {error}"
            );
            FailureCode::PolicyVerificationFailed
        })
}

impl crate::executor::Platform for MacOpenVpn {
    type Configuration = OpenVpnConfiguration;

    fn routing(config: &OpenVpnConfiguration) -> Option<SessionRouting> {
        if let Some(state) = &config.domains {
            return Some(SessionRouting {
                other_vpns: config.other_vpns.summary(),
                ..DomainState::session_routing(&config.routes, Some(state), &config.dns_servers)
            });
        }
        let mut routing = config.routes.summary();
        routing.other_vpns = config.other_vpns.summary();
        // Replacement servers are known before the tunnel is up; pushed ones
        // are not.
        if !config.dns_servers.is_empty() {
            routing.dns = Some(SessionDns {
                tunnel: config
                    .dns_servers
                    .iter()
                    .map(|address| ResolverActivity {
                        address: address.to_string(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            });
        }
        Some(routing)
    }

    fn sign_in(config: &OpenVpnConfiguration) -> Option<&SignIn> {
        config.sign_in().map(AsRef::as_ref)
    }

    fn retry_policy(config: &OpenVpnConfiguration) -> mastervpn_core::connection::RetryPolicy {
        config.retry_policy()
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&OpenVpnConfiguration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(error) => {
                    crate::log_error!("engine", "Cleaning up the session failed: {error}");
                    Event::Failed(FailureCode::CleanupIncomplete)
                }
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { profile } => {
                self.prepare(effect.attempt.session_id(), profile, config, &cancel)
                    .await
            }
            Action::ArmProtection => self.arm(config).await,
            Action::StartTunnel => self.start().await,
            Action::VerifyPolicy => self.verify(config, cancel).await,
            // The executor owns timers and response dispatch.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && !guard::retained().await.unwrap_or(true)
        {
            // Failed before anything was loaded: leave no trace of the session.
            self.engine = None;
            self.target = None;
            let _ = self.forget_session();
        }
        // Challenges surface only while verifying or observing.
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
        depth: Depth,
        config: Option<&OpenVpnConfiguration>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        if (depth == Depth::Full || !connected) && !self.guard_intact().await {
            return Err(FailureCode::ProtectionLost);
        }
        if !connected {
            return Ok(None);
        }
        let config = config.ok_or(FailureCode::CleanupIncomplete)?;
        // A challenge while connected is published by `observe`.
        let Progress::Observed(observation) = self.progress(config).await? else {
            return Err(FailureCode::PolicyVerificationFailed);
        };
        if !observation.connected() {
            return Err(FailureCode::PeerUnreachable);
        }
        if depth == Depth::Full {
            self.verify_host(config).await?;
        }
        Ok(observation.statistics())
    }

    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&OpenVpnConfiguration>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        let result = async {
            if depth == Depth::Full && !self.guard_intact().await {
                return Err(FailureCode::ProtectionLost);
            }
            let config = config.ok_or(FailureCode::CleanupIncomplete)?;
            let observation = match self.progress(config).await? {
                Progress::Observed(observation) => observation,
                Progress::Challenged => return self.suspend_authentication(&mut cancel).await,
            };
            if !observation.connected() {
                return Err(FailureCode::PeerUnreachable);
            }
            if depth == Depth::Full {
                self.verify_host(config).await?;
            }
            Ok(match observation.statistics() {
                Some(sample) => Event::Observed(sample),
                None => Event::StatisticsUnavailable,
            })
        }
        .await;
        result.unwrap_or_else(|code| self.failed_event(code))
    }

    async fn answer_authentication(
        &mut self,
        _: &Effect,
        config: Option<&OpenVpnConfiguration>,
        response: zeroize::Zeroizing<String>,
        _: watch::Receiver<bool>,
    ) -> Event {
        match self.resume_authentication(config, response).await {
            Ok(()) => Event::AuthenticationResumed,
            Err(code) => {
                crate::log_warn!("engine", "Answering the sign-in challenge failed: {code:?}");
                Event::Failed(code)
            }
        }
    }
}

/// Which engine a recovered session goes back to. An OpenVPN session whose
/// engine is not installed goes to WireGuard's executor: its Disconnect
/// releases the same anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    WireGuard,
    OpenVpn,
    Remote,
}

pub(super) fn owner_of(protocol: &Protocol, openvpn_available: bool) -> Owner {
    match protocol {
        Protocol::OpenVPN if openvpn_available => Owner::OpenVpn,
        Protocol::OpenVPN | Protocol::WireGuard => Owner::WireGuard,
        _ => Owner::Remote,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_ipc::OpenVpnInput;
    use zeroize::Zeroizing;

    fn input(source: String, destinations: &[&str], allow_lan: bool) -> OpenVpnInput {
        OpenVpnInput {
            source: source.into(),
            remote: Some(0),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            allow_lan,
            other_vpns: Vec::new(),
            app_rules: None,
            destinations: destinations.iter().map(|d| (*d).to_owned()).collect(),
            domains: None,
            dns: None,
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Zeroizing::new(String::new()),
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: Default::default(),
            proxy_password: Default::default(),
        }
    }

    fn fixture() -> String {
        include_str!("../../../../experiments/openvpn/fixture.ovpn").to_owned()
    }

    fn config(destinations: &[&str], allow_lan: bool) -> OpenVpnConfiguration {
        OpenVpnConfiguration::parse_excluding(
            input(fixture(), destinations, allow_lan),
            &["192.0.2.0/24".parse().unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn the_guard_passes_only_the_pinned_server_over_its_protocol() {
        let full = config(&["0.0.0.0/0", "::/0"], false);
        let target = full.target().unwrap();
        let policy = policy(&full, target);
        assert_eq!(policy.scope, Scope::Full);
        assert!(policy.local.is_empty() && policy.block_dns);
        assert_eq!(policy.endpoints, vec![target.address()]);
        assert!(policy.tcp_endpoints.is_empty() && policy.esp.is_empty() && policy.gre.is_empty());

        // Leaving the attached network off the tunnel carves it out of the
        // protected set, which the local permit then admits.
        let lan = config(&["0.0.0.0/0", "::/0"], true);
        let lan_policy = super::policy(&lan, lan.target().unwrap());
        assert!(matches!(lan_policy.scope, Scope::Protected(ref protected)
            if !protected.contains(&"192.0.2.0/24".parse().unwrap())));
        assert_eq!(
            lan_policy.local,
            vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]
        );

        let split = config(&["10.8.0.0/24"], false);
        let policy = super::policy(&split, split.target().unwrap());
        assert!(matches!(policy.scope, Scope::Protected(ref protected)
            if protected.contains(&"10.8.0.0/24".parse().unwrap())));
    }

    #[test]
    fn a_tcp_server_is_passed_over_tcp_only() {
        let source = fixture().replace("proto udp", "proto tcp-client");
        assert_ne!(source, fixture(), "the fixture names its protocol");
        let tcp = OpenVpnConfiguration::parse_excluding(
            input(source, &["0.0.0.0/0", "::/0"], false),
            &[],
        )
        .unwrap();
        let target = tcp.target().unwrap();
        assert_eq!(target.protocol(), TransportProtocol::Tcp);
        let policy = policy(&tcp, target);
        assert!(policy.endpoints.is_empty());
        assert_eq!(policy.tcp_endpoints, vec![target.address()]);
    }

    #[test]
    fn a_recovered_session_goes_back_to_the_engine_that_owned_it() {
        assert_eq!(owner_of(&Protocol::OpenVPN, true), Owner::OpenVpn);
        assert_eq!(owner_of(&Protocol::OpenVPN, false), Owner::WireGuard);
        assert_eq!(owner_of(&Protocol::WireGuard, true), Owner::WireGuard);
        for protocol in [
            Protocol::IKEv2,
            Protocol::L2TP,
            Protocol::PPTP,
            Protocol::SSTP,
        ] {
            assert_eq!(owner_of(&protocol, true), Owner::Remote);
            assert_eq!(owner_of(&protocol, false), Owner::Remote);
        }
    }

    /// The CI job runs this against the library it just built:
    /// MASTERVPN_OPENVPN_DYLIB=<path> cargo test -p mastervpn-service --lib -- --ignored engine_dylib
    #[test]
    #[ignore = "needs a built libmastervpn_openvpn.dylib"]
    fn engine_dylib_creates_pins_and_joins_a_handle() {
        let path = std::env::var_os("MASTERVPN_OPENVPN_DYLIB").expect("MASTERVPN_OPENVPN_DYLIB");
        let library = Library::load(std::path::Path::new(&path)).unwrap();
        let session = config(&["0.0.0.0/0", "::/0"], false);
        let response = session.take_response().unwrap();
        let source = session.profile().engine_source();
        let input = openvpn_engine::Start {
            profile: source.as_bytes(),
            pin: session.pin().unwrap(),
            username: session.username(),
            password: session.password(),
            response: &response,
            web_sign_in: false,
        };
        let mut engine = Engine::create(library, &input).unwrap();
        assert_eq!(engine.transport_offer().unwrap().state, 0);
        assert_eq!(engine.tun_offer().unwrap().state, 0);
        let raw = engine.snapshot().unwrap();
        let observation = EngineObservation::compile(&raw).unwrap();
        assert!(!observation.connected());
        assert_eq!(observation.failure(), None);
        // Refused before the engine runs: no offer is pending.
        assert!(engine.approve_transport(1, 1).is_err());
        drop(engine);
    }
}
