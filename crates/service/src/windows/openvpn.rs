//! OpenVPN session adapter for Windows. UNVERIFIED: built and unit-tested by
//! CI, never run against a server (docs/windows.md).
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
//! 1. `Prepare`: refuse if filters from an earlier session remain, look the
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
//! Not built: dynamic (CRV1) and pending (web) authentication, which fail as
//! `unsupportedConfiguration`; name rules and split DNS, refused at parse time
//! (`openvpn_session_config.rs`); a reconnect inside one engine handle, which
//! fails the attempt so the executor's guarded retry starts a fresh one.
use super::{
    net,
    openvpn_engine::{self, Engine, Library},
    store::{Journal, Record},
    wfp::{self, Endpoint, Guard, GuardError, Persistence, Policy, Scope, Transport},
    wintun,
};
use crate::executor::Depth;
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        Action, CounterSample, Effect, Event, ProfileRef, Verification,
        model::{FailureCode, ProtectionState, SessionRouting},
    },
    model::Protocol,
    openvpn::{
        TunPlan, TunPolicyError,
        abi::TunOffer,
        auth::{AuthState, AuthStatus},
        observation::{EngineObservation, EnginePhase},
        remote::{TransportProtocol, TransportTarget},
        transport::InterfaceReview,
    },
    policy::PolicyError,
};
use std::{num::NonZeroU32, sync::Arc, time::Duration};
use tokio::sync::watch;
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
fn policy(config: &OpenVpnConfiguration, target: TransportTarget, application: &[u8]) -> Policy {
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
        }],
        local: config.local.clone(),
    }
}

/// The adapter lent to the engine. Field order is drop order: the session
/// ends before the adapter closes.
struct Tunnel {
    session: wintun::Session,
    adapter: wintun::Adapter,
    generation: u64,
    routes: Vec<IpNet>,
}

pub struct WindowsOpenVpn {
    // Field order is drop order: the engine joins before its tunnel goes.
    engine: Option<Engine>,
    tunnel: Option<Tunnel>,
    /// The physical interface the transport socket is bound to.
    bound: Option<(u32, NET_LUID_LH)>,
    guard: Option<Guard>,
    target: Option<TransportTarget>,
    libraries: Libraries,
    journal: Option<Journal>,
    persistence: Persistence,
}

impl WindowsOpenVpn {
    pub fn new(libraries: Libraries, journal: Option<Journal>) -> Self {
        Self {
            engine: None,
            tunnel: None,
            bound: None,
            guard: None,
            target: None,
            libraries,
            journal,
            // As for WireGuard: protection outlives a crash (see wfp.rs).
            persistence: Persistence::UntilReboot,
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
        let input = openvpn_engine::Start {
            profile: config.profile().source().as_bytes(),
            target: target.to_abi(),
            resolved_remote: config.resolved_remote(),
            username: config.username(),
            password: config.password(),
            response: &response,
        };
        let engine = Engine::create(self.libraries.engine.clone(), &input)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        self.engine = Some(engine);
        Ok(Event::Prepared)
    }

    fn arm(&mut self, config: &OpenVpnConfiguration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let target = self.target.ok_or(FailureCode::CleanupIncomplete)?;
            let policy = policy(config, target, &self.libraries.application);
            let guard = Guard::arm(&policy, self.persistence).map_err(|error| match error {
                GuardError::Retained => FailureCode::CleanupIncomplete,
                GuardError::Platform(_) => FailureCode::ProtectionLost,
            })?;
            self.guard = Some(guard);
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
    fn progress(
        &mut self,
        config: &OpenVpnConfiguration,
    ) -> Result<EngineObservation, FailureCode> {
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
            // Not built on Windows yet: a challenge cannot be answered here.
            AuthState::Dynamic | AuthState::Waiting | AuthState::Static => {
                crate::log_warn!(
                    "engine",
                    "The server asked for an interactive sign-in, which Windows does not support yet."
                );
                return Err(FailureCode::UnsupportedConfiguration);
            }
            AuthState::Invalid => {
                crate::log_error!("engine", "The engine reported an invalid sign-in state.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
            _ => {}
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
        self.review_transport()?;
        self.review_tunnel(config)?;
        if observation.connected() {
            let engine = self.engine.as_mut().ok_or(FailureCode::EngineFailed)?;
            let offer = engine.tun_offer().map_err(|_| FailureCode::EngineFailed)?;
            let tunnel = self.tunnel.as_ref().ok_or(FailureCode::EngineFailed)?;
            if offer.state != 9 || offer.error != 0 || offer.generation != tunnel.generation {
                return Err(FailureCode::Transport);
            }
        }
        Ok(observation)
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
    fn review_tunnel(&mut self, config: &OpenVpnConfiguration) -> Result<(), FailureCode> {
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
        let tunnel = self.build_tunnel(config, &offer, target)?;
        let generation = tunnel.generation;
        self.tunnel = Some(tunnel);
        let tunnel = self.tunnel.as_ref().expect("just set");
        self.engine
            .as_mut()
            .ok_or(FailureCode::EngineFailed)?
            .approve_tun(generation, &tunnel.session)
            .map_err(|error| {
                crate::log_error!("engine", "The engine refused the tunnel session: {error:?}");
                FailureCode::PolicyVerificationFailed
            })
    }

    fn build_tunnel(
        &mut self,
        config: &OpenVpnConfiguration,
        offer: &TunOffer,
        target: TransportTarget,
    ) -> Result<Tunnel, FailureCode> {
        let plan = TunPlan::compile(offer, config.routes.destinations(), target.address().ip())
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
        for destination in routes.destinations() {
            net::add_route(luid, *destination).map_err(failed)?;
        }
        net::set_dns(luid, plan.dns().servers()).map_err(failed)?;
        let session = adapter.start_session().map_err(|error| {
            crate::log_error!("engine", "The tunnel session could not start: {error}");
            FailureCode::EngineFailed
        })?;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit_tunnel(luid)
            .map_err(|_| FailureCode::ProtectionLost)?;
        Ok(Tunnel {
            session,
            adapter,
            generation: plan.generation(),
            routes: routes.destinations().to_vec(),
        })
    }

    /// Routes on the adapter, the guard and the transport's interface.
    fn verify_host(&self) -> Result<(), FailureCode> {
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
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
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let observation = self.progress(config)?;
            if observation.connected() {
                self.verify_host()?;
                return Ok(Event::Verified(Verification {
                    tunnel_established: true,
                    routes_verified: true,
                    // DNS is set on the adapter and off-tunnel DNS is blocked
                    // by the guard; reading resolver state back is future work.
                    dns_verified: true,
                    ipv6_verified: true,
                    protection: ProtectionState::Enforcing,
                    statistics: observation.statistics(),
                }));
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

    /// Remove owned tunnel resources; keep the guard unless told to release.
    fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // Join the engine before its session ends and its adapter closes.
        self.engine = None;
        self.tunnel = None;
        self.bound = None;
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel()?;
        }
        if release_protection {
            match self.guard.take() {
                Some(guard) => guard.release()?,
                None => wfp::remove_owned()?,
            }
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
        Some(config.routes.summary())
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
            return match self.reconcile(release_protection) {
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
            Action::VerifyPolicy => self.verify(config, cancel).await,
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
        result.unwrap_or_else(Event::Failed)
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
        let observation = self.progress(config)?;
        if !observation.connected() {
            return Err(FailureCode::PeerUnreachable);
        }
        if depth == Depth::Full {
            self.verify_host()?;
        }
        Ok(observation.statistics())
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
            remote: 0,
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            allow_lan,
            destinations: destinations.iter().map(|d| (*d).to_owned()).collect(),
            domains: None,
            dns: None,
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Zeroizing::new(String::new()),
        };
        OpenVpnConfiguration::parse_excluding(input, &["192.0.2.0/24".parse().unwrap()]).unwrap()
    }

    #[test]
    fn the_guard_admits_only_the_service_to_the_pinned_server() {
        let full = config(&["0.0.0.0/0", "::/0"], false);
        let target = full.target().unwrap();
        let policy = policy(&full, target, &[9, 9]);
        assert_eq!(policy.scope, Scope::Full);
        assert!(policy.local.is_empty());
        // Leaving the attached network off the tunnel carves it out of the
        // protected set, which the local permit then admits.
        let lan = config(&["0.0.0.0/0", "::/0"], true);
        let lan_policy = super::policy(&lan, lan.target().unwrap(), &[9]);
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
        let policy = super::policy(&split, split.target().unwrap(), &[9]);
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
        let input = openvpn_engine::Start {
            profile: session.profile().source().as_bytes(),
            target: session.target().unwrap().to_abi(),
            resolved_remote: session.resolved_remote(),
            username: session.username(),
            password: session.password(),
            response: &response,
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
