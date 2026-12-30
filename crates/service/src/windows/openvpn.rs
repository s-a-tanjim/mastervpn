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
//! 5. `CancelAndReconcile`: withdraw the tunnel permit, join the engine, end
//!    the session, close the adapter (Windows removes its addresses and
//!    routes), and release the guard only on an explicit Disconnect.
//!
//! A dynamic (CRV1) challenge, as on Linux and macOS: the asking handle is
//! joined with its challenge kept, the tunnel is removed under the retained
//! guard, and the prompt is published. The answer goes to a fresh handle
//! without credentials, which is then armed and started. After a challenge,
//! failures end the attempt: the original credentials are never replayed.
//!
//! A web sign-in holds the attempt inside `VerifyPolicy`:
//! [`crate::held_sign_in`] carries it out, and [`super::sign_in`] opens the
//! window for the page's sites. The window is closed and the ordinary guard
//! verified before the tunnel is made, and however the attempt ends.
//!
//! Not built: a reconnect inside one engine handle, which fails the attempt so
//! the executor's guarded retry starts a fresh one.
use super::{
    names::{self, WinHost},
    net,
    openvpn_engine::{self, Engine, Library},
    other_vpns,
    ras::PublishedDns,
    route_check,
    sign_in::{self, Window},
    store::{Journal, Record},
    uplink,
    wfp::{self, Endpoint, Guard, Others, Persistence, Policy, Scope, Transport},
    wintun,
};
use crate::{
    executor::Depth,
    held_sign_in::{Attempt, Held},
    interface_end,
    latency::Probe,
    logging::step_failed,
    names::{forwarder::Forwarder, state::DomainState},
    openvpn_server::attempt_limit,
    other_vpns::Yield,
    sign_in::SignIn,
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
use std::{
    net::IpAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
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
        incoming: config.routes.admits_incoming(),
    }
}

/// The adapter lent to the engine. Field order is drop order: the session ends
/// before the adapter closes.
struct Tunnel {
    /// Ruled names looked up once the engine has the adapter.
    priming: Option<JoinHandle<()>>,
    session: wintun::Session,
    adapter: wintun::Adapter,
    generation: u64,
    /// What was set on the adapter.
    addresses: Vec<IpNet>,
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
    /// Relays through the tunnel's adapter.
    forwarder: Option<Forwarder<WinHost>>,
    tunnel: Option<Tunnel>,
    /// The web sign-in of this attempt.
    held: Held,
    /// Lets the sign-in's sites out; never beside a tunnel.
    window: Option<Window>,
    /// The physical interface the transport socket is bound to.
    bound: Option<(u32, NET_LUID_LH)>,
    guard: Option<Guard>,
    /// The DNS servers set on the tunnel's interface, until they are gone.
    dns: Option<PublishedDns>,
    target: Option<TransportTarget>,
    libraries: Libraries,
    journal: Journal,
    persistence: Persistence,
    /// Where learned direct routes are recorded.
    directory: PathBuf,
}

impl WindowsOpenVpn {
    /// `directory` is the service's data directory.
    pub fn new(libraries: Libraries, directory: &Path) -> Self {
        Self {
            engine: None,
            pending: None,
            authentication_seen: false,
            forwarder: None,
            tunnel: None,
            held: Held::default(),
            window: None,
            bound: None,
            guard: None,
            dns: None,
            target: None,
            libraries,
            journal: Journal::in_directory(directory),
            // As for WireGuard: protection outlives a crash (see wfp.rs).
            persistence: Persistence::UntilReboot,
            directory: directory.to_owned(),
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
            && wfp::retained().map_err(step_failed(
                "Looking for an earlier session's guard",
                FailureCode::EngineFailed,
            ))?
        {
            // An earlier session's guard is still installed: an explicit
            // Disconnect (or "Restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if clean {
            self.authentication_seen = false;
            self.pending = None;
        }
        let link = self.tunnel.as_ref().map(|tunnel| tunnel.adapter.luid());
        other_vpns::pin_found(&config.other_vpns, link, self.guard.as_mut())?;
        let target = config.prepare_target(clean, cancel).await?;
        if self.target.is_some_and(|pinned| pinned != target) {
            return Err(FailureCode::CleanupIncomplete);
        }
        self.target = Some(target);
        let record = Record::for_protocol(session, profile, Protocol::OpenVPN)
            .map_err(|_| FailureCode::CleanupIncomplete)?;
        self.journal.write(&record).map_err(step_failed(
            "Writing the session journal",
            FailureCode::CleanupIncomplete,
        ))?;
        // Before any filter exists: the installer refuses to replace the
        // service while it is set.
        super::store::set_session_flag(true).map_err(step_failed(
            "Marking the session for the installer",
            FailureCode::CleanupIncomplete,
        ))?;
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
        let engine = Engine::create(self.libraries.engine.clone(), &input).map_err(step_failed(
            "Preparing the OpenVPN engine",
            FailureCode::UnsupportedConfiguration,
        ))?;
        self.engine = Some(engine);
        Ok(Event::Prepared)
    }

    fn arm(&mut self, config: &OpenVpnConfiguration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let target = self.target.ok_or(FailureCode::CleanupIncomplete)?;
            let others = other_vpns::guarded(&config.other_vpns)?;
            let policy = policy(config, target, &self.libraries.application, others);
            super::lockdown::arm_session(&policy, self.persistence, &mut self.guard)
                .map_err(wfp::not_armed)?;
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
            .map_err(step_failed(
                "Starting the OpenVPN engine",
                FailureCode::EngineFailed,
            ))?;
        Ok(Event::TunnelStarted)
    }

    fn guard_intact(&self) -> bool {
        wfp::intact(self.guard.as_ref())
    }

    /// One poll of the engine: reviews whatever it proposes and reports its
    /// state. Errors are the failure to report.
    async fn progress(&mut self, config: &OpenVpnConfiguration) -> Result<Progress, FailureCode> {
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let raw = engine.snapshot().map_err(step_failed(
            "Reading the OpenVPN engine's state",
            FailureCode::EngineFailed,
        ))?;
        let observation = EngineObservation::compile(&raw).map_err(step_failed(
            "Reading the OpenVPN engine's state",
            FailureCode::EngineFailed,
        ))?;
        if let Some(cause) = observation.failure() {
            return Err(cause);
        }
        let auth = engine.auth_offer().map_err(step_failed(
            "Reading the OpenVPN engine's sign-in state",
            FailureCode::EngineFailed,
        ))?;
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
        self.attempt(config).leave().await?;
        match raw.event {
            // The latest event can still be the request the user has met.
            2 if !self.held.ever() => return Err(FailureCode::UnsupportedConfiguration),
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
            let offer = engine.tun_offer().map_err(step_failed(
                "Reading the OpenVPN engine's tunnel proposal",
                FailureCode::EngineFailed,
            ))?;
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

    /// The current attempt, as its web sign-in sees it.
    fn attempt<'a>(
        &'a mut self,
        config: &'a OpenVpnConfiguration,
    ) -> Attempt<'a, sign_in::Gate<'a>> {
        Attempt {
            sign_in: config.sign_in().map(AsRef::as_ref),
            held: &mut self.held,
            gate: sign_in::Gate {
                window: &mut self.window,
                guard: self.guard.as_mut(),
                others: &config.other_vpns,
            },
        }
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
        let request = if config.sign_in().is_some() {
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let offer = engine.sign_in_offer().map_err(step_failed(
                "Reading the OpenVPN engine's web sign-in request",
                FailureCode::EngineFailed,
            ))?;
            SignInRequest::read(&offer).map_err(step_failed(
                "Reading the OpenVPN engine's web sign-in request",
                FailureCode::PolicyVerificationFailed,
            ))?
        } else {
            SignInRequest::Pending
        };
        self.attempt(config).wait(request).await
    }

    /// Bind a pending transport socket to the interface that reaches the
    /// server outside the tunnel.
    fn review_transport(&mut self) -> Result<(), FailureCode> {
        let target = self.target.ok_or(FailureCode::EngineFailed)?;
        let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
        let offer = engine.transport_offer().map_err(step_failed(
            "Reading the OpenVPN engine's transport proposal",
            FailureCode::EngineFailed,
        ))?;
        if offer.state != 1 {
            return Ok(());
        }
        let (index, luid) = uplink::interface_to(target.address().ip()).map_err(|error| {
            crate::log_warn!("engine", "The VPN server cannot be reached: {error}");
            FailureCode::Transport
        })?;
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
        let offer = engine.tun_offer().map_err(step_failed(
            "Reading the OpenVPN engine's tunnel proposal",
            FailureCode::EngineFailed,
        ))?;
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
        let addresses: Vec<IpNet> = plan
            .addresses()
            .iter()
            .map(|address| address.address)
            .collect();
        let held: Vec<IpAddr> = addresses.iter().map(IpNet::addr).collect();
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .protect_tunnel(luid, &held)
            .map_err(step_failed(
                "Protecting the tunnel's addresses",
                FailureCode::ProtectionLost,
            ))?;
        net::refuse_autoconfiguration(luid).map_err(failed)?;
        for address in &addresses {
            net::add_address(luid, *address).map_err(failed)?;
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
        let routes = net::add_routes(luid, &yielded.destinations(&routes)).map_err(failed)?;
        let mut published = plan.dns().servers().to_vec();
        if let Some(state) = &config.domains {
            let logged = |error: std::io::Error| {
                crate::log_error!("engine", "The DNS forwarder could not start: {error}");
                FailureCode::PolicyVerificationFailed
            };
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
            self.forwarder = Some(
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
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit_tunnel(luid, &yielded.dns_only())
            .map_err(step_failed(
                "Permitting the tunnel in the guard",
                FailureCode::ProtectionLost,
            ))?;
        Ok(Tunnel {
            priming: None,
            session,
            adapter,
            generation: plan.generation(),
            addresses,
            routes,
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

    /// Routes on the adapter, that Windows follows them, the guard and the
    /// transport's interface.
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
            config.domains.as_deref(),
        )?;
        if let Some(state) = &config.domains {
            names::check(state, self.forwarder.as_ref()).await?;
        }
        let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
        let present = net::routes_on(tunnel.adapter.luid()).map_err(step_failed(
            "Reading the tunnel's routes",
            FailureCode::PolicyVerificationFailed,
        ))?;
        if !tunnel.routes.iter().all(|route| present.contains(route)) {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        // The physical network changed under the transport: reconnect afresh.
        if let Some((index, luid)) = self.bound
            && !net::interface_up(index, luid)
        {
            return Err(FailureCode::Transport);
        }
        let luid = tunnel.adapter.luid();
        let names = config.domains.as_deref();
        route_check::only_ours(luid, &tunnel.addresses, &tunnel.routes, names).await?;
        route_check::followed(luid, &tunnel.routes).await
    }

    async fn verify(
        &mut self,
        config: &OpenVpnConfiguration,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let limit = attempt_limit(config.profile());
        let mut deadline = tokio::time::Instant::now() + limit;
        let mut looks = crate::other_vpns::Pace::start();
        loop {
            if looks.due() {
                other_vpns::recheck(&config.other_vpns, self.guard.as_mut())?;
            }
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
                    interface_luid: self
                        .tunnel
                        .as_ref()
                        .map(|tunnel| net::luid_value(tunnel.adapter.luid())),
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
        let raw = engine.auth_offer().map_err(step_failed(
            "Reading the OpenVPN engine's sign-in state",
            FailureCode::EngineFailed,
        ))?;
        let auth = AuthStatus::read(&raw).map_err(step_failed(
            "Reading the OpenVPN engine's sign-in state",
            FailureCode::PolicyVerificationFailed,
        ))?;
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
            let raw = engine.snapshot().map_err(step_failed(
                "Reading the OpenVPN engine's state",
                FailureCode::EngineFailed,
            ))?;
            let value = EngineObservation::compile(&raw).map_err(step_failed(
                "Reading the OpenVPN engine's state",
                FailureCode::PolicyVerificationFailed,
            ))?;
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
        let protection = self.reconcile(false).await.map_err(step_failed(
            "Removing the tunnel for the sign-in challenge",
            FailureCode::CleanupIncomplete,
        ))?;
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
        let mut next = Engine::create_for_answer(self.libraries.engine.clone(), &input).map_err(
            step_failed(
                "Preparing the OpenVPN engine",
                FailureCode::UnsupportedConfiguration,
            ),
        )?;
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
        let closed = sign_in::close_window(&mut self.window).await;
        interface_end::end(self).await?;
        closed?;
        if let Some(dns) = &self.dns {
            dns.confirm_gone()?;
            self.dns = None;
        }
        // Learned direct routes are on the physical interface.
        names::remove_owned(&self.directory)?;
        self.bound = None;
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
        self.journal.clear()?;
        super::store::set_session_flag(false)
    }
}

impl interface_end::Engine for WindowsOpenVpn {
    fn withdraw_permits(&mut self) -> std::io::Result<()> {
        self.guard.as_mut().map_or(Ok(()), Guard::revoke_tunnel)
    }

    async fn remove_interface(&mut self) -> std::io::Result<()> {
        if let Some(forwarder) = self.forwarder.take() {
            forwarder.stop().await;
        }
        // Join the engine before its session ends and its adapter closes.
        self.engine = None;
        self.tunnel = None;
        Ok(())
    }
}

impl crate::executor::Platform for WindowsOpenVpn {
    type Configuration = OpenVpnConfiguration;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        wfp::withdraw_permits(self.guard.as_mut()).await
    }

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
                self.attempt(config).end(result).await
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
            if let Some(config) = config {
                other_vpns::recheck(&config.other_vpns, self.guard.as_mut())?;
            }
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
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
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
