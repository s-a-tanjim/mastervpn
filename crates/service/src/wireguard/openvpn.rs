//! Isolated OpenVPN transport and negotiated TUN protection.
//! The normal IPC controller does not expose this experiment yet.
use super::{
    Backend, EngineError,
    backend::LinuxBackend,
    firewall::GuardPolicy,
    journal::{Journal, SessionOwner},
    lab, routing,
};
use mastervpn_core::{
    connection::ProfileRef,
    openvpn::{
        TunPlan,
        abi::{AuthOffer, SignInOffer, Snapshot, TransportOffer, TunOffer},
        observation::{EngineObservation, EnginePhase},
        remote::TransportTarget,
        transport::TransportReview,
    },
    policy::RoutePlan,
};
use std::os::fd::{AsFd, BorrowedFd};

mod configuration;
mod controller;
#[cfg(feature = "openvpn-native")]
pub mod native;
mod session;
pub(super) mod tun;
pub use configuration::Configuration;
#[cfg(feature = "openvpn-native")]
pub(crate) use controller::executor;
pub use controller::serve_lab;
pub use session::run_session_lab;
use tokio::sync::watch;
pub(super) use tun::name as tun_name;
use tun::{TunBackend, TunDevice};
use uuid::Uuid;

/// Whether the linked engine, of ABI version `found`, may be used. The log
/// says why it may not.
#[cfg(any(feature = "openvpn-native", test))]
fn engine_fits(found: u32) -> bool {
    use mastervpn_core::openvpn::abi::ABI_VERSION;
    if found != ABI_VERSION {
        crate::log_error!(
            "service",
            "OpenVPN is unavailable: libmastervpn_openvpn.so has ABI {found}, expected {ABI_VERSION}"
        );
    }
    found == ABI_VERSION
}

/// What Status reports for a linked engine of ABI version `found`.
#[cfg(any(feature = "openvpn-native", test))]
pub(crate) fn unavailable(found: u32) -> Option<mastervpn_core::model::UnavailableProtocol> {
    use mastervpn_core::model::{Protocol, UnavailableProtocol, UnavailableReason};
    (!engine_fits(found)).then_some(UnavailableProtocol {
        protocol: Protocol::OpenVPN,
        reason: UnavailableReason::EngineNotLoaded,
    })
}

pub fn require_isolation() -> Result<(), EngineError> {
    lab::require_isolation().map_err(|_| EngineError::IsolationRequired)
}

/// A serialized native handle owned by this host. Implementations must never
/// approve sockets or TUN autonomously. `stop_join` must finish all engine activity before returning;
/// if native ownership cannot be joined, terminate the process instead of
/// returning and permitting guard recovery while an engine is still alive.
pub trait TransportEngine {
    fn start(&mut self) -> Result<(), EngineError>;
    fn transport_offer(&mut self) -> Result<TransportOffer, EngineError>;
    /// Persistent authentication metadata, including after socket/TUN offers close.
    fn auth_offer(&mut self) -> Result<AuthOffer, EngineError>;
    /// The server's request for a web sign-in while it holds the attempt.
    fn sign_in_offer(&mut self) -> Result<SignInOffer, EngineError>;
    fn approve_transport(&mut self, generation: u64, mark: u32) -> Result<(), EngineError>;
    /// Read the persistent cause on this same owner, including after an offer closes.
    fn failure(
        &mut self,
    ) -> Result<Option<mastervpn_core::connection::model::FailureCode>, EngineError>;
    fn stop_join(&mut self);
}

/// TUN offers and descriptor approval on the same owned native handle.
/// Approval borrows the descriptor; Core must duplicate it before returning.
pub trait TunnelEngine: TransportEngine {
    fn tun_offer(&mut self) -> Result<TunOffer, EngineError>;
    fn approve_tun(&mut self, generation: u64, fd: BorrowedFd<'_>) -> Result<(), EngineError>;
}

/// Statistics and connection events from the same owned native handle.
pub trait ObservedEngine: TunnelEngine {
    fn snapshot(&mut self) -> Result<Snapshot, EngineError>;
    /// Join a terminal native owner without cancelling its pending challenge.
    /// On error the host must stop/join normally before reconciling any resources.
    fn join_authentication(&mut self, _generation: u64) -> Result<(), EngineError> {
        Err(EngineError::InvalidConfiguration)
    }
    /// Transfer the joined owner's challenge to a fresh, independently parsed
    /// and endpoint-pinned handle. Never resubmit the configuration's credentials.
    /// This consumes the native generation, but does not start or approve traffic.
    fn continue_authentication(
        &mut self,
        _configuration: &Configuration,
        _generation: u64,
        _response: &str,
    ) -> Result<Self, EngineError>
    where
        Self: Sized,
    {
        Err(EngineError::InvalidConfiguration)
    }
}

struct Tunnel {
    device: TunDevice,
    plan: TunPlan,
    /// The selection narrowed to the families this tunnel carries.
    routes: RoutePlan,
}

/// Owns engine shutdown and a locked recovery journal. Dropping joins the
/// engine and leaves the guard for explicit recovery; only `finish` releases it.
pub struct GuardedTransport<S: TransportEngine> {
    inner: Protected<S, LinuxBackend>,
}

struct Protected<S: TransportEngine, B: TunBackend> {
    engine: Option<S>,
    backend: B,
    journal: Journal,
    id: Uuid,
    target: TransportTarget,
    routes: RoutePlan,
    /// DNS servers that replace the server's; empty keeps them.
    dns_servers: Vec<std::net::IpAddr>,
    policy: GuardPolicy,
    cancellation: watch::Receiver<bool>,
    tunnel: Option<Tunnel>,
    retry_ready: bool,
    dns_uncertain: bool,
    guard_armed: bool,
    freshness: Freshness,
}

/// When the full host check last passed, so polling the engine does not
/// repeat it many times a second. Anything that approves or changes host
/// state checks afresh; so does any change of the tunnel device.
#[derive(Debug)]
pub(super) struct Freshness {
    checked: Option<(tokio::time::Instant, Option<u32>)>,
    /// How old a passed check may be and still count.
    pub max_age: std::time::Duration,
}

impl Default for Freshness {
    fn default() -> Self {
        Self {
            checked: None,
            max_age: std::time::Duration::ZERO,
        }
    }
}

impl Freshness {
    fn valid(&self, index: Option<u32>) -> bool {
        self.checked
            .is_some_and(|(at, checked)| checked == index && at.elapsed() < self.max_age)
    }
    /// The next cached check runs in full.
    pub fn expire(&mut self) {
        self.checked = None;
    }
}

impl<S: TransportEngine, B: TunBackend> Drop for Protected<S, B> {
    fn drop(&mut self) {
        self.stop();
        if let Some(tunnel) = self.tunnel.take() {
            self.backend.close_tun(tunnel.device);
        }
    }
}

impl<S: TransportEngine, B: TunBackend> Protected<S, B> {
    fn stop(&mut self) {
        if let Some(mut engine) = self.engine.take() {
            engine.stop_join();
        }
    }
    fn current(&self) -> Result<(), EngineError> {
        self.journal.verify_scope()?;
        if *self.cancellation.borrow() {
            return Err(EngineError::Cancelled);
        }
        Ok(())
    }
    async fn begin(mut self, owner: u32, profile: &ProfileRef) -> Result<Self, EngineError> {
        self.prepare(owner, self.id, profile).await?;
        self.arm().await?;
        self.start().await?;
        Ok(self)
    }
    async fn prepare(
        &mut self,
        owner: u32,
        session: Uuid,
        profile: &ProfileRef,
    ) -> Result<(), EngineError> {
        self.current()?;
        if self.journal.record().is_some() && !self.retry_ready {
            return Err(EngineError::ProtectionRetained);
        }
        self.journal
            .session(SessionOwner::new(owner, session, profile)?)?;
        self.backend
            .routes_available(routing::table_id(self.id).get(), &self.routes)
            .await?;
        if self.retry_ready {
            if self.engine.is_some() || self.tunnel.is_some() || self.dns_uncertain {
                return Err(EngineError::CleanupIncomplete);
            }
            self.backend
                .verify_guard(self.id, &self.policy, None)
                .await?;
            // Recheck after the retry delay, before discarding old recovery metadata.
            cleanup(
                &mut self.backend,
                &mut self.journal,
                &mut self.tunnel,
                false,
            )
            .await?;
        } else {
            let pinned = self.backend.pin_other_vpns().await?;
            let resolver = self.backend.resolver_user().await?;
            self.policy = self
                .policy
                .clone()
                .with_other_vpns(pinned)?
                .with_app_rules(self.backend.app_rules())?
                .with_resolver_user(resolver)?;
            self.backend.guard_available(self.id).await?;
        }
        self.current()?;
        if self.retry_ready {
            self.retry_ready = false;
            self.policy = self.journal.prepare_transport_retry()?;
            // Without the addresses of the last link, which is gone.
            self.backend
                .block_guard(self.id, &self.policy, None)
                .await?;
        } else {
            self.journal
                .prepare_transport(self.id, self.policy.clone())?;
        }
        Ok(())
    }
    async fn arm(&mut self) -> Result<(), EngineError> {
        self.current()?;
        if self.journal.record().is_none() {
            return Err(EngineError::JournalInvalid);
        }
        if self.guard_armed {
            self.backend
                .verify_guard(self.id, &self.policy, None)
                .await?;
        } else {
            self.backend.arm_guard(self.id, &self.policy).await?;
            self.guard_armed = true;
        }
        self.current()
    }
    async fn start(&mut self) -> Result<(), EngineError> {
        self.verify().await?;
        self.engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .start()?;
        Ok(())
    }
    /// The full host check, or the last one if it is still fresh.
    async fn verify_cached(&mut self) -> Result<(), EngineError> {
        if self
            .freshness
            .valid(self.tunnel.as_ref().map(|t| t.device.index))
        {
            return self.current();
        }
        self.verify().await
    }
    async fn verify(&mut self) -> Result<(), EngineError> {
        self.freshness.expire();
        self.verify_host().await?;
        self.freshness.checked = Some((
            tokio::time::Instant::now(),
            self.tunnel.as_ref().map(|t| t.device.index),
        ));
        Ok(())
    }
    async fn verify_host(&mut self) -> Result<(), EngineError> {
        self.current()?;
        if let Some(tunnel) = &self.tunnel {
            let index = tunnel.device.index;
            if self
                .backend
                .inspect_tun(self.id, Some(index), Some(tunnel.plan.mtu()))
                .await?
                != Some(index)
            {
                return Err(EngineError::NotRunning);
            }
            let addresses: Vec<_> = tunnel.plan.addresses().iter().map(|a| a.address).collect();
            let alone = tunnel.routes.admits_incoming();
            self.backend
                .verify_addresses(index, &addresses, alone)
                .await?;
            self.backend
                .verify_routes(
                    Some(index),
                    routing::table_id(self.id).get(),
                    &tunnel.routes,
                )
                .await?;
            let dns = self.policy.link_dns().ok_or(EngineError::JournalInvalid)?;
            self.backend.verify_dns(index, &dns).await?;
        } else {
            self.backend
                .routes_available(routing::table_id(self.id).get(), &self.routes)
                .await?;
        }
        self.backend
            .verify_guard(
                self.id,
                &self.policy,
                self.tunnel.as_ref().map(|t| t.device.index),
            )
            .await?;
        self.current()
    }
    async fn failed(&mut self) -> Result<(), EngineError> {
        self.freshness.expire();
        self.stop();
        self.backend.stop_forwarder().await;
        self.backend.stop_latency();
        self.journal.verify_scope()?;
        self.backend
            .block_guard(
                self.id,
                &self.policy,
                self.tunnel.as_ref().map(|t| t.device.index),
            )
            .await
            .map_err(|_| EngineError::FirewallVerification)
    }
    fn engine_failure(&mut self) -> Result<(), EngineError> {
        match self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .failure()?
        {
            Some(cause) => Err(EngineError::OpenVpnFailure(cause)),
            None => {
                use mastervpn_core::openvpn::auth::{AuthState, AuthStatus};
                let auth = self.engine.as_mut().unwrap().auth_offer()?;
                let auth = AuthStatus::read(&auth).map_err(|_| EngineError::OpenVpn)?;
                if auth.state() == AuthState::Dynamic {
                    Err(EngineError::OpenVpnAuthenticationPending)
                } else {
                    Ok(())
                }
            }
        }
    }
    async fn approve(&mut self) -> Result<bool, EngineError> {
        let result = self.approve_inner().await;
        if result.is_err() {
            self.failed().await?;
        }
        result
    }
    async fn approve_inner(&mut self) -> Result<bool, EngineError> {
        self.current()?;
        let offer = self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .transport_offer()?;
        // Even while Core waits or uses an approved socket, observe guard loss.
        // Releasing a socket always follows a fresh check.
        let pending = !matches!(offer.state, 0 | 2 | 3);
        if pending {
            self.verify().await?;
        } else {
            self.verify_cached().await?;
        }
        // The worker can fail during awaited policy inspection and close the
        // copied offer. Preserve its typed cause before treating that as bad metadata.
        self.engine_failure()?;
        if !pending {
            return Ok(false);
        }
        let review = TransportReview::compile(
            &offer,
            &self.target,
            self.journal.namespace(),
            routing::table_id(self.id),
        )
        .map_err(|_| EngineError::OpenVpn)?;
        self.current()?;
        let result = self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .approve_transport(review.generation(), review.mark().get());
        if result.is_err() {
            self.engine_failure()?;
        }
        result?;
        Ok(true)
    }
    async fn finish(&mut self) -> Result<(), EngineError> {
        self.reconcile(true).await
    }
    async fn reconcile(&mut self, release: bool) -> Result<(), EngineError> {
        self.stop();
        self.retry_ready = false;
        if self.dns_uncertain && !release {
            return Err(EngineError::DnsUncertain);
        }
        cleanup(
            &mut self.backend,
            &mut self.journal,
            &mut self.tunnel,
            release,
        )
        .await?;
        self.retry_ready = !release && self.journal.record().is_some();
        self.guard_armed = self.retry_ready;
        if release {
            self.policy = self.policy.clone().transport_only()?;
            self.dns_uncertain = false;
        }
        Ok(())
    }
}

impl<S: TransportEngine> GuardedTransport<S> {
    /// The caller supplies a validated profile's numeric target and explicit user
    /// destinations. Hostnames and implicit server-assigned destinations are unsupported.
    /// This entry point is root-only and requires isolated network/mount namespaces.
    pub async fn begin_lab(
        engine: S,
        owner: u32,
        profile: &ProfileRef,
        target: TransportTarget,
        routes: RoutePlan,
        cancellation: watch::Receiver<bool>,
    ) -> Result<Self, EngineError> {
        require_isolation()?;
        let journal = Journal::open_transport(super::Deployment::Lab.openvpn_journal())?;
        let policy = GuardPolicy::openvpn(&routes, &target)?;
        let backend = LinuxBackend::for_recovery(cancellation.clone())?;
        let inner = Protected {
            engine: Some(engine),
            backend,
            journal,
            id: routing::session_id(),
            target,
            routes,
            dns_servers: Vec::new(),
            policy,
            cancellation,
            tunnel: None,
            retry_ready: false,
            dns_uncertain: false,
            guard_armed: false,
            freshness: Default::default(),
        };
        Ok(Self {
            inner: inner.begin(owner, profile).await?,
        })
    }
    /// Reinspect owned firewall policy and routing before releasing a pending socket.
    /// Errors join the engine and retain the guard/journal for explicit cleanup.
    pub async fn approve_pending(&mut self) -> Result<bool, EngineError> {
        self.inner.approve().await
    }
    pub async fn finish(mut self) -> Result<(), EngineError> {
        self.inner.finish().await
    }
}

impl<S: ObservedEngine> GuardedTransport<S> {
    /// Connected is returned only with a matching handed-off TUN and freshly
    /// verified host policy. This lab refuses an internal reconnect on this handle.
    pub async fn observe(&mut self) -> Result<EngineObservation, EngineError> {
        self.inner.observe().await
    }
}

impl<S: ObservedEngine, B: TunBackend> Protected<S, B> {
    async fn observe(&mut self) -> Result<EngineObservation, EngineError> {
        let result = self.observe_inner().await;
        if result.is_err() {
            self.failed().await?;
        }
        result
    }
    async fn observe_inner(&mut self) -> Result<EngineObservation, EngineError> {
        self.verify_cached().await?;
        self.engine_failure()?;
        let engine = self.engine.as_mut().ok_or(EngineError::NotRunning)?;
        let value =
            EngineObservation::compile(&engine.snapshot()?).map_err(|_| EngineError::OpenVpn)?;
        if let Some(cause) = value.failure() {
            return Err(EngineError::OpenVpnFailure(cause));
        }
        if value.phase() != EnginePhase::Running || value.generation() > 1 {
            return Err(EngineError::OpenVpn);
        }
        if value.connected() {
            let offer = engine.tun_offer()?;
            self.engine_failure()?;
            let tunnel = self.tunnel.as_ref().ok_or(EngineError::OpenVpn)?;
            if tunnel_closed(&offer, tunnel) {
                return Err(EngineError::OpenVpnTunnelClosed);
            }
            if offer.state != 9 || offer.error != 0 || offer.generation != tunnel.plan.generation()
            {
                return Err(EngineError::OpenVpn);
            }
        }
        self.current()?;
        Ok(value)
    }
}

/// Core closes the TUN it was handed (state 7, same generation) when its
/// connection ends, for example on a keepalive timeout, before it publishes
/// why. That is the end of this connection, not a renegotiation attempt.
fn tunnel_closed(offer: &TunOffer, tunnel: &Tunnel) -> bool {
    offer.state == 7 && offer.error == 0 && offer.generation == tunnel.plan.generation()
}

/// The system log's only record of why a server's settings were turned down; the
/// messages name the rule, never an address.
fn refused(error: impl std::fmt::Display) -> EngineError {
    crate::log_error!(
        "engine",
        "The server's tunnel settings were refused: {error}"
    );
    EngineError::OpenVpn
}

impl<S: TunnelEngine> GuardedTransport<S> {
    /// Validate and apply the first negotiated proposal, then lend its owned TUN
    /// to Core. Further renegotiations require a new guarded session.
    pub async fn approve_tunnel(&mut self) -> Result<bool, EngineError> {
        self.inner.negotiate().await
    }
}

impl<S: TunnelEngine, B: TunBackend> Protected<S, B> {
    async fn negotiate(&mut self) -> Result<bool, EngineError> {
        let result = self.negotiate_inner().await;
        self.dns_uncertain |= result == Err(EngineError::DnsUncertain);
        if result.is_err() {
            self.failed().await?;
        }
        result
    }
    async fn owned_tun(&mut self, index: u32) -> Result<(), EngineError> {
        self.current()?;
        if self.backend.inspect_tun(self.id, Some(index), None).await? != Some(index) {
            return Err(EngineError::OwnershipChanged);
        }
        self.current()
    }
    async fn negotiate_inner(&mut self) -> Result<bool, EngineError> {
        self.current()?;
        let offer = self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .tun_offer()?;
        // Building or replacing a tunnel always follows a fresh check.
        let settled = match &self.tunnel {
            Some(tunnel) => {
                matches!(offer.state, 8 | 9)
                    && offer.generation == tunnel.plan.generation()
                    && !tunnel_closed(&offer, tunnel)
            }
            None => matches!(offer.state, 0 | 1),
        };
        if settled {
            self.verify_cached().await?;
        } else {
            self.verify().await?;
        }
        self.engine_failure()?;
        if let Some(tunnel) = &self.tunnel {
            if tunnel_closed(&offer, tunnel) {
                return Err(EngineError::OpenVpnTunnelClosed);
            }
            if !matches!(offer.state, 8 | 9) || offer.generation != tunnel.plan.generation() {
                return Err(EngineError::OpenVpn);
            }
            return Ok(false);
        }
        if matches!(offer.state, 0 | 1) {
            return Ok(false);
        }
        let plan = TunPlan::compile_with_dns(
            &offer,
            self.routes.destinations(),
            self.target.address().ip(),
            &self.dns_servers,
        )
        .map_err(|error| match error {
            // Without a DNS server the tunnel carries, no name could be
            // looked up; the profile needs servers of its own.
            mastervpn_core::openvpn::TunPolicyError::Policy(
                mastervpn_core::policy::PolicyError::DnsRequired,
            ) => {
                crate::log_error!(
                    "engine",
                    "The server assigned no DNS server the tunnel carries."
                );
                EngineError::OpenVpnFailure(
                    mastervpn_core::connection::model::FailureCode::DnsMissing,
                )
            }
            error => refused(error),
        })?;
        if let Some(note) = plan.unoffered() {
            crate::log_warn!("engine", "{note}");
        }
        let routes = self
            .routes
            .clone()
            .carried_by(plan.carries(true), plan.carries(false))
            .and_then(|routes| routes.with_resolvers(plan.dns().servers()))
            .map_err(refused)?;
        self.backend.dns_available().await?;
        self.current()?;
        let addresses: Vec<_> = plan.addresses().iter().map(|a| a.address).collect();
        self.policy = self
            .journal
            .prepare_tun(plan.dns().clone(), &addresses, &routes)?;
        // Holds the addresses to the tunnel before any link has them.
        self.backend
            .block_guard(self.id, &self.policy, None)
            .await?;
        self.current()?;
        let device = self.backend.create_tun(self.id, plan.mtu()).await?;
        let index = device.index;
        self.tunnel = Some(Tunnel {
            device,
            plan,
            routes,
        });
        self.journal.record_index(index)?;
        for address in &addresses {
            self.owned_tun(index).await?;
            self.backend
                .address(index, address.addr(), address.prefix_len())
                .await?;
        }
        self.owned_tun(index).await?;
        self.backend.activate(index).await?;
        let alone = self.tunnel.as_ref().unwrap().routes.admits_incoming();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            self.owned_tun(index).await?;
            match self
                .backend
                .verify_addresses(index, &addresses, alone)
                .await
            {
                Err(EngineError::AddressNotReady) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await
                }
                result => {
                    result?;
                    break;
                }
            }
        }
        self.backend.tunnel_addresses(&addresses);
        let names = self.tunnel.as_ref().unwrap().plan.domains().to_vec();
        self.backend.vpn_names(&names);
        self.owned_tun(index).await?;
        if self.policy.domains().is_some() {
            self.backend
                .start_forwarder(self.id, &self.policy, index)
                .await?;
        }
        let dns = self.policy.link_dns().ok_or(EngineError::JournalInvalid)?;
        self.backend.apply_dns(index, &dns).await?;
        self.owned_tun(index).await?;
        let routes = &self.tunnel.as_ref().unwrap().routes;
        self.backend
            .apply_routes(index, routing::table_id(self.id).get(), routes)
            .await?;
        self.owned_tun(index).await?;
        self.backend
            .permit_guard(self.id, &self.policy, index)
            .await?;
        self.backend.start_latency(&self.policy, index);
        self.backend.prime_domains();
        self.verify().await?;
        self.engine_failure()?;
        let tunnel = self.tunnel.as_ref().unwrap();
        let result = self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .approve_tun(tunnel.plan.generation(), tunnel.device.fd.as_fd());
        if result.is_err() {
            self.engine_failure()?;
        }
        result?;
        Ok(true)
    }
}

async fn cleanup<B: TunBackend>(
    backend: &mut B,
    journal: &mut Journal,
    tunnel: &mut Option<Tunnel>,
    release: bool,
) -> Result<(), EngineError> {
    journal.verify_scope()?;
    backend.stop_forwarder().await;
    backend.stop_latency();
    let Some(record) = journal.record().cloned() else {
        return if tunnel.is_none() {
            Ok(())
        } else {
            Err(EngineError::JournalInvalid)
        };
    };
    let id = record.device_id;
    let policy = record.guard.ok_or(EngineError::JournalInvalid)?;
    let index = record.interface_index.map(|index| index.get());
    if policy.dns().is_some() || !release {
        backend.block_guard(id, &policy, index).await?;
    }
    if let Some(dns) = policy.link_dns() {
        let found = backend.inspect_tun(id, index, None).await?;
        if let Some(found) = found {
            if tunnel.as_ref().map(|t| t.device.index) != Some(found) {
                return Err(EngineError::ProtectionRetained);
            }
            backend.clear_dns(found, &dns).await;
        }
        backend.remove_rules(routing::table_id(id).get()).await?;
        if let Some(tunnel) = tunnel.take() {
            backend.close_tun(tunnel.device);
        }
        if backend.inspect_tun(id, index, None).await?.is_some() {
            return Err(EngineError::CleanupIncomplete);
        }
        if let Some(index) = index {
            backend.dns_removed(index).await;
        }
    }
    backend
        .verify_routes_removed(routing::table_id(id).get())
        .await?;
    journal.verify_scope()?;
    if !release {
        backend.verify_guard(id, &policy, None).await?;
        return journal.verify_scope();
    }
    backend.release_guard(id, &policy).await?;
    journal.clear()
}

/// Explicit cleanup after a joined owner or process exit. The exclusive journal
/// lock prevents recovery while a live guarded engine owns this session.
pub async fn recover_lab(owner: u32) -> Result<(), EngineError> {
    require_isolation()?;
    let mut journal = Journal::open_transport(super::Deployment::Lab.openvpn_journal())?;
    let Some(record) = journal.record() else {
        return Ok(());
    };
    if record.session.as_ref().map(|session| session.uid) != Some(owner) {
        return Err(EngineError::SessionOwnership);
    }
    let (_cancel, cancellation) = watch::channel(false);
    let mut backend = LinuxBackend::for_recovery(cancellation)?;
    cleanup(&mut backend, &mut journal, &mut None, true).await
}

#[cfg(test)]
mod tests;
