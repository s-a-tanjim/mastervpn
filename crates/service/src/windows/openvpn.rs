//! OpenVPN session adapter for Windows.
//!
//! [`WindowsOpenVpn`] implements the executor's `Platform` trait like the
//! WireGuard [`super::tunnel::WindowsTunnel`], with the OpenVPN 3 Core engine
//! (`mastervpn_openvpn.dll`, see [`super::openvpn_engine`]) in place of
//! WireGuardNT and a Wintun adapter ([`super::wintun`]) as its device. The
//! engine never configures Windows; this module does, through the same
//! [`super::net`] and [`super::wfp`] code as WireGuard.
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: refuse if filters from an earlier session remain, pin other
//!    VPN software ([`super::other_vpns`]), look the
//!    server's name up when the user approved it (before any guard exists, as
//!    on Linux), journal the session, create, pin and authenticate a fresh
//!    engine handle.
//! 2. `ArmProtection`: install the WFP guard. Its server permit admits only
//!    this service's sockets to the pinned address, port and protocol.
//! 3. `StartTunnel`: start the engine.
//! 4. `VerifyPolicy`: poll the engine. Its transport socket is reviewed and
//!    bound to the physical interface that currently reaches the server
//!    (`IP_UNICAST_IF`), so it never loops into the tunnel. Its tunnel
//!    proposal is checked against the user's selection (`TunPlan`), then this
//!    module creates and configures the Wintun adapter (addresses, MTU,
//!    metric, routes, DNS), permits it in the guard and lends the started
//!    session to the engine. Connected is reported only after a fresh check.
//! 5. `CancelAndReconcile`: join the engine, end the session, close the
//!    adapter (Windows removes its addresses and routes), withdraw the tunnel
//!    permit, and release the guard only on an explicit Disconnect.
//!
//! A dynamic (CRV1) challenge, as on Linux and macOS: the asking handle is
//! joined with its challenge kept, the tunnel is removed under the retained
//! guard, and the prompt is published. The answer goes to a fresh handle
//! without credentials, which is then armed and started. After a challenge,
//! failures end the attempt: the original credentials are never replayed.
//!
//! A web sign-in holds the attempt inside `VerifyPolicy`: what happens next is
//! [`crate::web_sign_in_step`]'s, and [`super::sign_in`] opens the window for
//! the page's sites. The window is closed and the ordinary guard verified
//! before the tunnel is made, and however the attempt ends.
//!
//! Not built: a reconnect inside one engine handle, which fails the attempt so
//! the executor's guarded retry starts a fresh one.
use super::{
    names::{self, WinHost},
    net,
    openvpn_engine::{self, Engine, Library},
    other_vpns,
    ras::PublishedDns,
    sign_in::{Computer, Window},
    store::{Journal, Record},
    wfp::{self, Endpoint, Guard, GuardError, Others, Persistence, Policy, Scope, Transport},
    wintun,
};
use crate::{
    clock::boot_time,
    executor::Depth,
    latency::Probe,
    names::{forwarder::Forwarder, state::DomainState},
    openvpn_server::attempt_limit,
    other_vpns::Yield,
    session_config::FEATURES,
    sign_in::SignIn,
    sign_in_windows::Health,
    web_sign_in_step::{Event as Turn, Standing, Step, step},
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
    policy::PolicyError,
};
use mastervpn_ipc::ControllerFeature;
use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use windows_sys::{
    Win32::{
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6},
    },
    core::GUID,
};

/// The OpenVPN adapter's fixed identity, distinct from WireGuard's.
pub(super) const ADAPTER_GUID: GUID = GUID::from_u128(0x3c1f6a52_8e0d_4b7a_9c41_d2e8a0b5f613);
const ADAPTER_NAME: &str = "MasterVPN OpenVPN";
/// How often other VPNs and an open window are checked while the server holds
/// an attempt for a web sign-in.
const HELD_CHECK: Duration = Duration::from_secs(1);

pub type OpenVpnConfiguration = crate::openvpn_session_config::OpenVpnSession;

/// The libraries this platform needs; loaded once by the service. Without
/// them the service offers no OpenVPN.
#[derive(Clone)]
pub struct Libraries {
    engine: Arc<Library>,
    wintun: Arc<wintun::Library>,
    /// The service's WFP application ID: the engine runs in this process.
    application: Vec<u8>,
}

impl Libraries {
    pub fn load() -> std::io::Result<Self> {
        let exe = std::env::current_exe()?;
        Ok(Self {
            engine: Library::load_beside_executable()?,
            wintun: wintun::Library::load_beside_executable()?,
            application: wfp::application_id(&exe)?,
        })
    }
}

/// The guard for one session: everything off the tunnel is blocked (full
/// tunnel) or the selected destinations are (split), except this service's
/// connection to the pinned server.
fn policy(
    config: &OpenVpnConfiguration,
    target: TransportTarget,
    application: &[u8],
    others: Others,
) -> Policy {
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
        endpoints: vec![Endpoint {
            address: target.address(),
            transport: match target.protocol() {
                TransportProtocol::Udp => Transport::Udp,
                TransportProtocol::Tcp => Transport::Tcp,
            },
            application: Some(application.to_vec()),
            account: None,
        }],
        local: config.local.clone(),
        others,
    }
}

/// The adapter lent to the engine. Field order is drop order: the forwarder
/// (which relays through the adapter) stops first, and the session ends
/// before the adapter closes.
struct Tunnel {
    forwarder: Option<Forwarder<WinHost>>,
    /// Ruled names looked up once the engine has the adapter.
    priming: Option<JoinHandle<()>>,
    session: wintun::Session,
    adapter: wintun::Adapter,
    generation: u64,
    routes: Vec<IpNet>,
    /// Measures latency to the tunnel's DNS servers.
    latency: Option<Probe>,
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

pub struct WindowsOpenVpn {
    // Field order is drop order: the engine joins before its tunnel goes.
    engine: Option<Engine>,
    pending: Option<Pending>,
    /// A challenge was asked in this session: failures end it, never retry
    /// with the original credentials.
    authentication_seen: bool,
    tunnel: Option<Tunnel>,
    /// Since when the server has held this attempt for a web sign-in, also once
    /// it no longer does.
    held: Option<Instant>,
    held_checked: Option<Instant>,
    /// Lets the sign-in's sites out; never beside a tunnel.
    window: Option<Window>,
    /// The physical interface the transport socket is bound to.
    bound: Option<(u32, NET_LUID_LH)>,
    guard: Option<Guard>,
    /// The DNS servers set on the tunnel's interface, until they are gone.
    dns: Option<PublishedDns>,
    target: Option<TransportTarget>,
    libraries: Libraries,
    journal: Option<Journal>,
    persistence: Persistence,
    /// Where learned direct routes are recorded.
    directory: std::path::PathBuf,
}

impl WindowsOpenVpn {
    pub fn new(libraries: Libraries, journal: Option<Journal>) -> Self {
        Self {
            engine: None,
            pending: None,
            authentication_seen: false,
            tunnel: None,
            held: None,
            held_checked: None,
            window: None,
            bound: None,
            guard: None,
            dns: None,
            target: None,
            libraries,
            journal,
            // As for WireGuard: protection outlives a crash (see wfp.rs).
            persistence: Persistence::UntilReboot,
            directory: super::store::directory_path(),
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
        if clean && wfp::retained().map_err(|_| FailureCode::EngineFailed)? {
            // An earlier session's guard is still installed: an explicit
            // Disconnect (or "Restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if clean {
            self.authentication_seen = false;
            self.pending = None;
        }
        other_vpns::pin_found(&config.other_vpns)?;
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
            // Before any filter exists: the installer refuses to replace the
            // service while it is set.
            super::store::set_session_flag(true).map_err(|_| FailureCode::CleanupIncomplete)?;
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
        let engine = Engine::create(self.libraries.engine.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        self.engine = Some(engine);
        Ok(Event::Prepared)
    }

    fn arm(&mut self, config: &OpenVpnConfiguration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let target = self.target.ok_or(FailureCode::CleanupIncomplete)?;
            let others = other_vpns::guarded(&config.other_vpns)?;
            let policy = policy(config, target, &self.libraries.application, others);
            super::lockdown::arm_session(&policy, self.persistence, &mut self.guard).map_err(
                |error| match error {
                    GuardError::Retained => FailureCode::CleanupIncomplete,
                    GuardError::Platform(_) => FailureCode::ProtectionLost,
                },
            )?;
        }
        Ok(Event::ProtectionArmed)
    }

    fn start(&mut self) -> Result<Event, FailureCode> {
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        self.engine
            .as_mut()
            .ok_or(FailureCode::EngineFailed)?
            .start()
            .map_err(|_| FailureCode::EngineFailed)?;
        Ok(Event::TunnelStarted)
    }

    fn guard_intact(&self) -> bool {
        match &self.guard {
            Some(guard) => guard.verify(),
            None => wfp::retained().unwrap_or(false),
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
        match AuthStatus::read(&auth)
            .map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The engine's sign-in state was refused: {error:?}"
                );
                FailureCode::PolicyVerificationFailed
            })?
            .state()
        {
            AuthState::Dynamic => {
                self.authentication_seen = true;
                return Ok(Progress::Challenged);
            }
            AuthState::Waiting => {
                self.await_sign_in(config).await?;
                self.keep_transport(&observation)?;
                return Ok(Progress::Observed(observation));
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
            _ => {}
        }
        self.leave_sign_in(config).await?;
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
        self.keep_transport(&observation)?;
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

    /// The engine still runs its first connection, behind the guard, and its
    /// transport socket is bound.
    fn keep_transport(&mut self, observation: &EngineObservation) -> Result<(), FailureCode> {
        if observation.phase() != EnginePhase::Running || observation.generation() > 1 {
            // Finished without a cause, or reconnected inside this handle:
            // a fresh guarded attempt handles both.
            return Err(FailureCode::Transport);
        }
        if observation.generation() == 1 && !observation.connected() {
            return Err(FailureCode::Transport);
        }
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        self.review_transport()
    }

    /// Where the attempt stands with its sign-in, read just before each
    /// decision.
    fn standing(&self, config: &OpenVpnConfiguration) -> Standing {
        let held = self.held.map(|since| since.elapsed());
        Standing::of(config.sign_in().map(AsRef::as_ref), held)
    }

    /// One look at an attempt the server holds for a web sign-in.
    async fn await_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if self.tunnel.is_some() {
            crate::log_warn!(
                "engine",
                "The server asked for a web sign-in while connected."
            );
            return Err(FailureCode::SignInUnsupported);
        }
        self.held.get_or_insert_with(Instant::now);
        let request = if config.sign_in().is_some() {
            self.check_held(config).await?;
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let offer = engine
                .sign_in_offer()
                .map_err(|_| FailureCode::EngineFailed)?;
            SignInRequest::read(&offer).map_err(|_| FailureCode::PolicyVerificationFailed)?
        } else {
            SignInRequest::Pending
        };
        match step(self.standing(config), Turn::Held(&request)) {
            Step::End(code) => {
                match &request {
                    SignInRequest::Refused(reason) => crate::log_warn!(
                        "engine",
                        "The server's sign-in page was refused: {reason}."
                    ),
                    _ if code == FailureCode::SignInUnsupported => {
                        crate::log_warn!("engine", "The server waits for a sign-in without a page.")
                    }
                    _ => {}
                }
                return Err(match code {
                    // No setting of the profile helps while it cannot be on.
                    FailureCode::SignInDisabled
                        if !FEATURES.contains(&ControllerFeature::WebSignIn) =>
                    {
                        FailureCode::SignInUnsupported
                    }
                    code => code,
                });
            }
            Step::Show => {
                if let (Some(sign_in), SignInRequest::Page { page, timeout }) =
                    (config.sign_in(), request)
                {
                    sign_in.begin(page, timeout).ok_or(FailureCode::Transport)?;
                }
            }
            _ => {}
        }
        self.open_sign_in(config).await
    }

    /// Another VPN that takes every name ends a sign-in as it refuses Connect,
    /// and an open window is as it was made.
    async fn check_held(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if self
            .held_checked
            .is_some_and(|checked| checked.elapsed() < HELD_CHECK)
        {
            return Ok(());
        }
        other_vpns::pin_found(&config.other_vpns)?;
        if let Some(window) = &mut self.window {
            match window.check().await {
                Ok(Health::Intact) => {}
                // Its thread ends it at the sign-in's deadline.
                Ok(Health::Over) => return Err(FailureCode::SignInTimedOut),
                Ok(Health::Changed) => {
                    crate::log_error!("dns", "Something else changed the sign-in window.");
                    return Err(FailureCode::PolicyVerificationFailed);
                }
                Err(error) => {
                    crate::log_error!("dns", "The sign-in window could not be read: {error}");
                    return Err(FailureCode::PolicyVerificationFailed);
                }
            }
        }
        self.held_checked = Some(Instant::now());
        Ok(())
    }

    /// Opens the window once the user asks for the page, and hands it out.
    async fn open_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        let Some(sign_in) = config.sign_in() else {
            return Ok(());
        };
        let Some(request) = sign_in.requested() else {
            return Ok(());
        };
        match step(self.standing(config), Turn::Asked) {
            Step::Open => {
                if !self.guard_intact() {
                    return Err(FailureCode::ProtectionLost);
                }
                self.window
                    .insert(Window::new(Computer::new(config.other_vpns.clone())))
                    .open(request.sites, request.ends, boot_time)
                    .await
                    // Time that ran out meanwhile is no fault of the window.
                    .map_err(|code| {
                        if sign_in.expired() {
                            FailureCode::SignInTimedOut
                        } else {
                            code
                        }
                    })?;
                if !self.guard_intact() {
                    return Err(FailureCode::ProtectionLost);
                }
            }
            Step::Answer => {}
            Step::End(code) => return Err(code),
            _ => return Ok(()),
        }
        sign_in.opened(request.reply);
        Ok(())
    }

    /// The server holds the attempt no longer: no sign-in may be left when the
    /// tunnel is made.
    async fn leave_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        match step(self.standing(config), Turn::Released) {
            Step::Close => self.close_sign_in(config).await,
            Step::End(code) => Err(code),
            _ => Ok(()),
        }
    }

    /// Ends the sign-in and its window. The guard is the ordinary one,
    /// verified, once this returns.
    async fn close_sign_in(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if let Some(sign_in) = config.sign_in() {
            sign_in.end();
        }
        if self.window.is_none() {
            return Ok(());
        }
        self.close_window().await.map_err(|error| {
            crate::log_error!("dns", "The sign-in window could not be closed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        if self.guard_intact() {
            Ok(())
        } else {
            Err(FailureCode::ProtectionLost)
        }
    }

    /// Kept after an error, so that cleanup tries again.
    async fn close_window(&mut self) -> std::io::Result<()> {
        if let Some(window) = &mut self.window {
            window.close().await?;
            self.window = None;
        }
        Ok(())
    }

    /// However the attempt ended, its sign-in ends too.
    async fn end_sign_in(
        &mut self,
        config: &OpenVpnConfiguration,
        result: Result<Event, FailureCode>,
    ) -> Result<Event, FailureCode> {
        let result = result.map_err(
            |code| match step(self.standing(config), Turn::Ended(code)) {
                Step::End(code) => code,
                _ => code,
            },
        );
        self.held = None;
        self.held_checked = None;
        self.close_sign_in(config).await?;
        result
    }

    /// Bind a pending transport socket to the interface that reaches the
    /// server outside the tunnel.
    fn review_transport(&mut self) -> Result<(), FailureCode> {
        let target = self.target.ok_or(FailureCode::EngineFailed)?;
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine
            .transport_offer()
            .map_err(|_| FailureCode::EngineFailed)?;
        if offer.state != 1 {
            return Ok(());
        }
        let (index, luid) = net::best_interface(
            target.address().ip(),
            &[ADAPTER_GUID, super::tunnel::ADAPTER_GUID],
        )
        .map_err(|_| FailureCode::Transport)?;
        let index = NonZeroU32::new(index).ok_or(FailureCode::Transport)?;
        let review = InterfaceReview::compile(&offer, &target, index).map_err(|error| {
            crate::log_error!("engine", "The transport proposal was refused: {error:?}");
            FailureCode::PolicyVerificationFailed
        })?;
        engine
            .approve_transport(review.generation(), review.interface().get())
            .map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The engine refused the transport interface: {error:?}"
                );
                FailureCode::PolicyVerificationFailed
            })?;
        self.bound = Some((index.get(), luid));
        Ok(())
    }

    /// Check a pending tunnel proposal, build the adapter it describes and
    /// lend it to the engine. Later proposals end the attempt.
    async fn review_tunnel(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
        if let Some(tunnel) = &self.tunnel {
            // Core closes the adapter's session (state 7) when its connection
            // ends: the end of this attempt, not a renegotiation.
            if !matches!(offer.state, 8 | 9) || offer.generation != tunnel.generation {
                return Err(FailureCode::Transport);
            }
            return Ok(());
        }
        if offer.state != 2 {
            return Ok(());
        }
        let target = self.target.ok_or(FailureCode::EngineFailed)?;
        let tunnel = self.build_tunnel(config, &offer, target).await?;
        let generation = tunnel.generation;
        self.tunnel = Some(tunnel);
        let tunnel = self.tunnel.as_mut().expect("just set");
        self.engine
            .as_mut()
            .ok_or(FailureCode::EngineFailed)?
            .approve_tun(generation, &tunnel.session)
            .map_err(|error| {
                crate::log_error!("engine", "The engine refused the tunnel session: {error:?}");
                FailureCode::PolicyVerificationFailed
            })?;
        if let Some(state) = &config.domains {
            tunnel.priming = Some(names::prime(state.clone()));
        }
        Ok(())
    }

    async fn build_tunnel(
        &mut self,
        config: &OpenVpnConfiguration,
        offer: &TunOffer,
        target: TransportTarget,
    ) -> Result<Tunnel, FailureCode> {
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
        let routes = config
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
            })?;
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Configuring the tunnel adapter failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        let adapter =
            wintun::Adapter::create(self.libraries.wintun.clone(), ADAPTER_NAME, &ADAPTER_GUID)
                .map_err(|error| {
                    crate::log_error!("engine", "The tunnel adapter could not be created: {error}");
                    FailureCode::EngineFailed
                })?;
        let luid = adapter.luid();
        for address in plan.addresses() {
            net::add_address(luid, address.address).map_err(failed)?;
        }
        for (ipv4, family) in [(true, AF_INET), (false, AF_INET6)] {
            if plan.carries(ipv4) {
                net::set_mtu(luid, family, u32::from(plan.mtu())).map_err(failed)?;
                net::set_interface_metric(luid, family, 0).map_err(failed)?;
            }
        }
        let yielded = Yield::to(
            &config.other_vpns,
            plan.dns().servers(),
            config.domains.as_deref(),
        );
        let destinations = yielded.destinations(&routes);
        for destination in &destinations {
            net::add_route(luid, *destination).map_err(failed)?;
        }
        let mut forwarder = None;
        let mut published = plan.dns().servers().to_vec();
        if let Some(state) = &config.domains {
            let logged = |error: std::io::Error| {
                crate::log_error!("engine", "The DNS forwarder could not start: {error}");
                FailureCode::PolicyVerificationFailed
            };
            let addresses: Vec<IpNet> = plan
                .addresses()
                .iter()
                .map(|address| address.address)
                .collect();
            state.set_carriable(Carriable::new(&addresses, None));
            state.set_vpn_names(plan.domains().to_vec());
            let host = WinHost::new(
                luid,
                net::index_of(luid).map_err(logged)?,
                (plan.carries(true), plan.carries(false)),
                names::application_id().map_err(logged)?,
                self.persistence,
                &self.directory,
            )
            .map_err(logged)?;
            forwarder = Some(
                names::start_forwarder(state, plan.dns().servers(), host)
                    .await
                    .map_err(logged)?,
            );
            published = vec![IpAddr::V4(names::LISTEN)];
        }
        let dns = self
            .dns
            .insert(PublishedDns::set(luid, &published).map_err(failed)?);
        let session = adapter.start_session().map_err(|error| {
            crate::log_error!("engine", "The tunnel session could not start: {error}");
            FailureCode::EngineFailed
        })?;
        dns.confirm().await.map_err(failed)?;
        let addresses: Vec<IpAddr> = plan
            .addresses()
            .iter()
            .map(|address| address.address.addr())
            .collect();
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit_tunnel(luid, &addresses, &yielded.dns_only())
            .map_err(|_| FailureCode::ProtectionLost)?;
        Ok(Tunnel {
            forwarder,
            priming: None,
            session,
            adapter,
            generation: plan.generation(),
            routes: destinations,
            latency: net::index_of(luid)
                .ok()
                .and_then(|index| Probe::start(index, plan.dns().servers())),
        })
    }

    /// The engine's counters with the tunnel's latency.
    fn sample(&self, observation: &EngineObservation) -> Option<CounterSample> {
        let mut sample = observation.statistics()?;
        sample.latency = self
            .tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.latency.as_ref())
            .and_then(Probe::latest);
        Some(sample)
    }

    /// Routes on the adapter, the guard and the transport's interface.
    async fn verify_host(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        // First: a conflict explains whatever else it breaks.
        let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
        other_vpns::check(
            &config.other_vpns,
            tunnel.adapter.luid(),
            self.guard.as_mut(),
        )?;
        if let Some(state) = &config.domains {
            let forwarder = self
                .tunnel
                .as_ref()
                .and_then(|tunnel| tunnel.forwarder.as_ref());
            names::check(state, forwarder).await?;
        }
        let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
        let present = net::routes_on(tunnel.adapter.luid())
            .map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if !tunnel.routes.iter().all(|route| present.contains(route)) {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        // The physical network changed under the transport: reconnect afresh.
        if let Some((index, luid)) = self.bound
            && !net::interface_up(index, luid)
        {
            return Err(FailureCode::Transport);
        }
        Ok(())
    }

    async fn verify(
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
                    // Read back when it was set; off-tunnel DNS is blocked by
                    // the guard.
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
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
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
            if !self.guard_intact() {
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
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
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
    fn resume_authentication(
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
        let mut next = Engine::create_for_answer(self.libraries.engine.clone(), &input)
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
        self.arm(config)?;
        self.start()?;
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
        // Before the guard its filters are beside.
        self.close_window().await?;
        // Join the engine before its session ends and its adapter closes.
        self.engine = None;
        self.tunnel = None;
        if let Some(dns) = &self.dns {
            dns.confirm_gone()?;
            self.dns = None;
        }
        // Learned direct routes are on the physical interface.
        names::remove_owned(&self.directory)?;
        self.bound = None;
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel()?;
        }
        if release_protection {
            // Without a guard object (a restarted service), only filters remain.
            super::lockdown::release_session(self.guard.take())?;
            self.target = None;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        if self.guard.is_some() || wfp::retained().unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
        self.target = None;
        self.forget_session()?;
        Ok(ProtectionState::Off)
    }

    fn forget_session(&self) -> std::io::Result<()> {
        if let Some(journal) = &self.journal {
            journal.clear()?;
        }
        super::store::set_session_flag(false)
    }
}

impl crate::executor::Platform for WindowsOpenVpn {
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

    fn retry_policy(config: &OpenVpnConfiguration) -> mastervpn_core::connection::RetryPolicy {
        config.retry_policy()
    }

    fn sign_in(config: &OpenVpnConfiguration) -> Option<&SignIn> {
        config.sign_in().map(AsRef::as_ref)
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
            Action::ArmProtection => self.arm(config),
            Action::StartTunnel => self.start(),
            Action::VerifyPolicy => {
                let result = self.verify(config, cancel).await;
                self.end_sign_in(config, result).await
            }
            // The executor owns timers and response dispatch.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && !wfp::retained().unwrap_or(true)
        {
            // Failed before anything was installed: leave no trace of the session.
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
        if (depth == Depth::Full || !connected) && !self.guard_intact() {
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
        Ok(self.sample(&observation))
    }

    async fn observe(
        &mut self,
        depth: Depth,
        config: Option<&OpenVpnConfiguration>,
        mut cancel: watch::Receiver<bool>,
    ) -> Event {
        let result = async {
            if depth == Depth::Full && !self.guard_intact() {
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
            Ok(match self.sample(&observation) {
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
        match self.resume_authentication(config, response) {
            Ok(()) => Event::AuthenticationResumed,
            Err(code) => {
                crate::log_warn!("engine", "Answering the sign-in challenge failed: {code:?}");
                Event::Failed(code)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_ipc::OpenVpnInput;
    use zeroize::Zeroizing;

    fn config(destinations: &[&str], allow_lan: bool) -> OpenVpnConfiguration {
        let input = OpenVpnInput {
            source: include_str!("../../../../experiments/openvpn/fixture.ovpn")
                .to_owned()
                .into(),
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
        };
        OpenVpnConfiguration::parse_excluding(input, &["192.0.2.0/24".parse().unwrap()]).unwrap()
    }

    #[test]
    fn the_guard_admits_only_the_service_to_the_pinned_server() {
        let full = config(&["0.0.0.0/0", "::/0"], false);
        let target = full.target().unwrap();
        let policy = policy(&full, target, &[9, 9], Others::default());
        assert_eq!(policy.scope, Scope::Full);
        assert!(policy.local.is_empty());
        // Leaving the attached network off the tunnel carves it out of the
        // protected set, which the local permit then admits.
        let lan = config(&["0.0.0.0/0", "::/0"], true);
        let lan_policy = super::policy(&lan, lan.target().unwrap(), &[9], Others::default());
        assert!(matches!(lan_policy.scope, Scope::Protected(ref protected)
            if !protected.contains(&"192.0.2.0/24".parse().unwrap())));
        assert_eq!(
            lan_policy.local,
            vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]
        );
        assert_eq!(policy.endpoints.len(), 1);
        assert_eq!(policy.endpoints[0].address, target.address());
        assert_eq!(policy.endpoints[0].transport, Transport::Udp);
        assert_eq!(
            policy.endpoints[0].application.as_deref(),
            Some(&[9u8, 9][..])
        );
        let split = config(&["10.8.0.0/24"], false);
        let policy = super::policy(&split, split.target().unwrap(), &[9], Others::default());
        assert!(matches!(policy.scope, Scope::Protected(ref protected)
            if protected.contains(&"10.8.0.0/24".parse().unwrap())));
        assert!(policy.local.is_empty());
    }

    /// CI (`openvpn-windows`) runs this against the DLL it just built:
    /// MASTERVPN_OPENVPN_DLL=<path> cargo test -p mastervpn-service --lib -- --ignored engine_dll
    #[test]
    #[ignore = "needs a built mastervpn_openvpn.dll"]
    fn engine_dll_creates_pins_and_joins_a_handle() {
        let path = std::env::var_os("MASTERVPN_OPENVPN_DLL").expect("MASTERVPN_OPENVPN_DLL");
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
