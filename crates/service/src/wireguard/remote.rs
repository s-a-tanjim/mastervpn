//! IKEv2, L2TP, PPTP and SSTP on Linux. strongSwan's charon, xl2tpd and pppd
//! run as private helper processes, SSTP as a thread of this service, inside
//! the same guard, routing table and DNS handling as the other engines.
//!
//! UNVERIFIED: the helpers' configuration, the hook and the guard's IPsec
//! and helper rules have unit tests only; no live server has been reached.
use super::{
    Backend, EngineError,
    backend::LinuxBackend,
    domains::DomainState,
    firewall::{GuardPolicy, GuardRemote, HelperTransport},
    journal::{ChildRecord, Journal, RemoteRecord, SessionOwner},
    routing,
};
use crate::executor::{Depth, Executor, Platform};
use mastervpn_core::{
    connection::{
        Action, ConnectionManager, CounterSample, Effect, Event, ProfileRef, Verification,
        model::{FailureCode, ProtectionState},
    },
    policy::{DnsPlan, RoutePlan},
    remote_access::{RemoteProtocol, ipv4_server},
};
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV4},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

mod helpers;
mod ppp;
mod sstp;
mod strongswan;
#[cfg(test)]
mod tests;

pub(crate) use crate::remote_access::Request as Configuration;
pub(super) use helpers::Report;

/// How a link's settings reach the service: the hook's report, once the
/// helper has brought the link up.
pub(super) struct Session<'a> {
    /// The session's private directory: sockets, configuration, reports.
    pub dir: &'a Path,
    pub link: &'a str,
    pub server: IpAddr,
    /// The routing mark of the session's own transport; also the xfrm
    /// interface id and the IPsec request id.
    pub mark: u32,
    /// The TUN for an engine that moves the packets itself (SSTP).
    pub device: Option<OwnedFd>,
}

/// One protocol's helpers. `stop` must have ended every helper when it
/// returns: the host removes the link and the guard's permit next.
pub(super) trait Engine {
    /// Starts the helpers; returns each started process for the journal.
    async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError>;
    /// The link's settings once it is up; `None` while negotiating. An error
    /// carries the failure's cause, also once connected.
    async fn poll(&mut self) -> Result<Option<Report>, EngineError>;
    async fn stop(&mut self);
}

/// Link operations beyond the shared backend's.
pub(super) trait LinkBackend: Backend {
    fn set_cancellation(&mut self, cancellation: watch::Receiver<bool>);
    /// Creates an xfrm interface for IPsec SAs with `if_id`; returns its index.
    async fn create_xfrm(&mut self, name: &str, if_id: u32, mtu: u16) -> Result<u32, EngineError>;
    /// Creates a TUN that lasts as long as the returned descriptor.
    async fn create_device(&mut self, name: &str, mtu: u16) -> Result<OwnedFd, EngineError>;
    async fn limit_mtu(&mut self, index: u32, mtu: u16) -> Result<(), EngineError>;
    /// The named link's index (checked against `index` when given) and its
    /// counters (received, sent).
    async fn inspect_link(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<(u32, Option<(u64, u64)>)>, EngineError>;
    /// Removes the IPsec state and policies of `reqid`.
    async fn flush_ipsec(&mut self, reqid: u32) -> Result<(), EngineError>;
}

pub(super) fn link_name(protocol: RemoteProtocol, id: Uuid) -> String {
    let prefix = match protocol {
        RemoteProtocol::Ikev2 => "mvpi",
        RemoteProtocol::L2tp | RemoteProtocol::Pptp | RemoteProtocol::Sstp => "mvpp",
    };
    format!("{prefix}{}", &id.simple().to_string()[..11])
}

/// The guard for `protocol` to `server`: IKE on UDP 500 and 4500 from the
/// session's marked sockets, and the helpers' own transports. `port` is
/// SSTP's; the others have fixed ones.
pub(super) fn guard_policy(
    protocol: RemoteProtocol,
    server: IpAddr,
    port: Option<u16>,
    routes: &RoutePlan,
    id: Uuid,
    domains: Option<&DomainState>,
) -> Result<GuardPolicy, EngineError> {
    let mark = routing::table_id(id).get();
    let ike = [SocketAddr::new(server, 500), SocketAddr::new(server, 4500)];
    let (endpoints, reqid, helpers): (&[SocketAddr], _, _) = match protocol {
        RemoteProtocol::Ikev2 => (&ike, Some(mark), Vec::new()),
        RemoteProtocol::L2tp => {
            let server = ipv4_server(server).ok_or(EngineError::InvalidConfiguration)?;
            (
                &ike,
                Some(mark),
                vec![HelperTransport::L2tp(SocketAddrV4::new(server, 1701))],
            )
        }
        RemoteProtocol::Pptp => {
            let server = ipv4_server(server).ok_or(EngineError::InvalidConfiguration)?;
            (
                &[],
                None,
                vec![
                    HelperTransport::PptpControl(SocketAddrV4::new(server, 1723)),
                    HelperTransport::Gre(server),
                ],
            )
        }
        RemoteProtocol::Sstp => {
            let (Some(server), Some(port)) = (ipv4_server(server), port) else {
                return Err(EngineError::InvalidConfiguration);
            };
            (
                &[],
                None,
                vec![HelperTransport::Sstp(SocketAddrV4::new(server, port))],
            )
        }
    };
    let policy = GuardPolicy::remote_access(
        routes,
        endpoints,
        GuardRemote {
            link: link_name(protocol, id),
            reqid,
            helpers,
        },
    )?;
    match domains {
        Some(state) => policy
            .with_domains(state.rules().clone(), super::domains::forwarder_address())?
            .with_split_dns(state.lookup().asks_direct()),
        None => Ok(policy),
    }
}

/// The session's name rules, when it has any.
fn domain_state(config: &Configuration) -> Option<Arc<DomainState>> {
    let rules = config.domains.clone()?;
    let state = DomainState::with_lookup(rules, config.routes.clone(), None, config.lookup.clone());
    state.set_other_vpns(config.other_vpns.clone());
    Some(state)
}

struct Link {
    index: u32,
    addresses: Vec<ipnet::IpNet>,
    /// The selection narrowed to the families the link carries.
    routes: RoutePlan,
}

/// Owns the helpers and the recovery journal. Dropping stops the helpers and
/// leaves the guard for explicit recovery; only `reconcile(true)` releases it.
pub(super) struct Host<E: Engine, B: LinkBackend> {
    engine: Option<E>,
    backend: B,
    journal: Journal,
    /// Where session directories live: the journal's own directory.
    root: PathBuf,
    id: Uuid,
    protocol: RemoteProtocol,
    server: IpAddr,
    routes: RoutePlan,
    /// Replace the DNS servers the server assigns; empty keeps them.
    dns_servers: Vec<IpAddr>,
    policy: GuardPolicy,
    cancellation: watch::Receiver<bool>,
    link: Option<Link>,
    retry_ready: bool,
    dns_uncertain: bool,
    guard_armed: bool,
}

impl<E: Engine, B: LinkBackend> Host<E, B> {
    fn mark(&self) -> u32 {
        routing::table_id(self.id).get()
    }

    fn link_name(&self) -> String {
        link_name(self.protocol, self.id)
    }

    fn dir(&self) -> PathBuf {
        session_dir(&self.root, self.id)
    }

    fn current(&self) -> Result<(), EngineError> {
        self.journal.verify_scope()?;
        if *self.cancellation.borrow() {
            return Err(EngineError::Cancelled);
        }
        Ok(())
    }

    async fn stop(&mut self) {
        if let Some(mut engine) = self.engine.take() {
            engine.stop().await;
        }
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
            .routes_available(self.mark(), &self.routes)
            .await?;
        if self.retry_ready {
            if self.engine.is_some() || self.link.is_some() || self.dns_uncertain {
                return Err(EngineError::CleanupIncomplete);
            }
            self.backend
                .verify_guard(self.id, &self.policy, None)
                .await?;
            cleanup(&mut self.backend, &mut self.journal, &self.root, false).await?;
            self.current()?;
            self.retry_ready = false;
            self.policy = self.journal.prepare_remote_retry()?;
        } else {
            let pinned = self.backend.pin_other_vpns().await?;
            self.policy = self
                .policy
                .clone()
                .with_other_vpns(pinned)?
                .with_app_rules(self.backend.app_rules())?;
            self.backend.guard_available(self.id).await?;
            self.current()?;
            let remote = RemoteRecord {
                protocol: self.protocol.model(),
                if_id: (self.protocol == RemoteProtocol::Ikev2).then(|| self.mark()),
                children: Vec::new(),
            };
            self.journal
                .prepare_remote(self.id, self.policy.clone(), remote)?;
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

    async fn start(&mut self, mut engine: E) -> Result<(), EngineError> {
        self.current()?;
        self.backend
            .verify_guard(self.id, &self.policy, None)
            .await?;
        let name = self.link_name();
        if self.backend.inspect_link(&name, None).await?.is_some() {
            return Err(EngineError::AlreadyExists);
        }
        let dir = self.dir();
        helpers::create_dir(&dir)?;
        if self.protocol == RemoteProtocol::Ikev2 {
            // The link exists before charon so its SAs bind to it at once.
            let mtu = self.mtu();
            self.backend.create_xfrm(&name, self.mark(), mtu).await?;
        }
        let device = if self.protocol == RemoteProtocol::Sstp {
            Some(self.backend.create_device(&name, self.mtu()).await?)
        } else {
            None
        };
        self.current()?;
        let session = Session {
            dir: &dir,
            link: &name,
            server: self.server,
            mark: self.mark(),
            device,
        };
        let started = engine.start(&session).await;
        // Record whatever started, even when a later helper failed.
        self.engine = Some(engine);
        let children = started?;
        for child in children {
            self.journal.record_child(child)?;
        }
        self.current()
    }

    fn mtu(&self) -> u16 {
        1400
    }

    /// Polls the helpers; once the link is up, configures and permits it.
    /// `Ok(true)` once the link is up and verified.
    async fn negotiate(&mut self) -> Result<bool, EngineError> {
        let result = self.negotiate_inner().await;
        self.dns_uncertain |= result == Err(EngineError::DnsUncertain);
        if result.is_err() {
            self.failed().await?;
        }
        result
    }

    async fn negotiate_inner(&mut self) -> Result<bool, EngineError> {
        self.current()?;
        let report = self
            .engine
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .poll()
            .await?;
        if self.link.is_some() {
            self.verify().await?;
            return Ok(true);
        }
        let Some(report) = report else {
            self.backend
                .verify_guard(self.id, &self.policy, None)
                .await?;
            return Ok(false);
        };
        let name = self.link_name();
        if report.link.as_deref().is_some_and(|link| link != name) {
            return Err(EngineError::OwnershipChanged);
        }
        let (index, _) = self
            .backend
            .inspect_link(&name, None)
            .await?
            .ok_or(EngineError::NotRunning)?;
        let addresses = report.addresses()?;
        let carries_v4 = addresses.iter().any(|address| address.addr().is_ipv4());
        let carries_v6 = addresses.iter().any(|address| address.addr().is_ipv6());
        let servers = if self.dns_servers.is_empty() {
            report.dns.clone()
        } else {
            self.dns_servers.clone()
        };
        let servers: Vec<IpAddr> = servers
            .into_iter()
            .filter(|server| {
                if server.is_ipv4() {
                    carries_v4
                } else {
                    carries_v6
                }
            })
            .collect();
        if servers.is_empty() {
            crate::log_error!(
                "engine",
                "The server assigned no DNS server the tunnel carries."
            );
            return Err(EngineError::RemoteFailure(FailureCode::DnsMissing));
        }
        let dns = DnsPlan::assigned(&servers).map_err(|_| EngineError::InvalidConfiguration)?;
        let routes = self
            .routes
            .clone()
            .carried_by(carries_v4, carries_v6)
            .and_then(|routes| routes.with_resolvers(&servers))
            .map_err(|_| EngineError::RoutingVerification)?;
        self.backend.dns_available().await?;
        self.current()?;
        self.policy = self.journal.prepare_link(dns, &addresses)?;
        self.journal.record_index(index)?;
        if let Some(mtu) = report.mtu.filter(|mtu| *mtu < self.mtu()) {
            self.owned(index).await?;
            self.backend.limit_mtu(index, mtu).await?;
        }
        if matches!(self.protocol, RemoteProtocol::Ikev2 | RemoteProtocol::Sstp) {
            // charon leaves its virtual addresses to us (install_virtual_ip =
            // no), and SSTP's link is ours.
            for address in &addresses {
                self.owned(index).await?;
                self.backend
                    .address(index, address.addr(), address.prefix_len())
                    .await?;
            }
            self.owned(index).await?;
            self.backend.activate(index).await?;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            self.owned(index).await?;
            match self.backend.verify_addresses(index, &addresses).await {
                Err(EngineError::AddressNotReady) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                result => {
                    result?;
                    break;
                }
            }
        }
        self.link = Some(Link {
            index,
            addresses: addresses.clone(),
            routes,
        });
        self.backend.tunnel_addresses(&addresses);
        if self.policy.domains().is_some() {
            self.backend
                .start_forwarder(self.id, &self.policy, index)
                .await?;
        }
        let dns = self.policy.link_dns().ok_or(EngineError::JournalInvalid)?;
        self.backend.apply_dns(index, &dns).await?;
        self.owned(index).await?;
        let routes = &self.link.as_ref().unwrap().routes;
        self.backend
            .apply_routes(index, routing::table_id(self.id).get(), routes)
            .await?;
        self.owned(index).await?;
        self.backend
            .permit_guard(self.id, &self.policy, index)
            .await?;
        self.backend.start_latency(&self.policy, index);
        self.backend.prime_domains();
        self.verify().await?;
        Ok(true)
    }

    async fn owned(&mut self, index: u32) -> Result<(), EngineError> {
        self.current()?;
        let name = self.link_name();
        match self.backend.inspect_link(&name, Some(index)).await? {
            Some((found, _)) if found == index => self.current(),
            Some(_) => Err(EngineError::OwnershipChanged),
            None => Err(EngineError::NotRunning),
        }
    }

    /// A helper that is shutting down (pppd after its echo requests went
    /// unanswered, say) removes its link's addresses and routes before it
    /// reports its own failure. The check then fails first, but the helper's
    /// exit is the cause, and unlike a changed route table it is retryable.
    /// Waits for the helper's report briefly; otherwise the check's error stands.
    /// A guard that failed its own check is never a helper's doing: that
    /// error stands at once, so the guard is blocked without delay.
    async fn helper_failure(&mut self, error: EngineError) -> EngineError {
        const GRACE: Duration = Duration::from_secs(6);
        if matches!(
            error,
            EngineError::FirewallHelperUnavailable
                | EngineError::FirewallConflict
                | EngineError::FirewallVerification
        ) {
            return error;
        }
        let deadline = tokio::time::Instant::now() + GRACE;
        while tokio::time::Instant::now() < deadline && self.current().is_ok() {
            match self.engine.as_mut() {
                Some(engine) => {
                    if let Err(reported) = engine.poll().await {
                        return reported;
                    }
                }
                None => break,
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        error
    }

    /// The full host check.
    async fn verify(&mut self) -> Result<(), EngineError> {
        self.current()?;
        let index = self.link.as_ref().map(|link| link.index);
        if let Some(link) = &self.link {
            let (index, addresses) = (link.index, link.addresses.clone());
            self.owned(index).await?;
            self.backend.verify_addresses(index, &addresses).await?;
            let routes = self.link.as_ref().unwrap().routes.clone();
            self.backend
                .verify_routes(index, routing::table_id(self.id).get(), &routes)
                .await?;
            let dns = self.policy.link_dns().ok_or(EngineError::JournalInvalid)?;
            self.backend.verify_dns(index, &dns).await?;
        }
        self.backend
            .verify_guard(self.id, &self.policy, index)
            .await?;
        self.current()
    }

    /// Counters of the link's inner traffic, and of traffic outside it.
    async fn sample(&mut self) -> Result<CounterSample, EngineError> {
        let index = self.link.as_ref().ok_or(EngineError::NotRunning)?.index;
        let name = self.link_name();
        let (_, counters) = self
            .backend
            .inspect_link(&name, Some(index))
            .await?
            .ok_or(EngineError::NotRunning)?;
        let (received_bytes, sent_bytes) = counters.unwrap_or_default();
        let direct = self.backend.direct_counters(self.id).await;
        Ok(CounterSample {
            received_bytes,
            sent_bytes,
            handshake: None,
            latency: self.backend.latency(),
            direct,
        })
    }

    async fn failed(&mut self) -> Result<(), EngineError> {
        self.stop().await;
        self.backend.stop_forwarder();
        self.backend.stop_latency();
        self.journal.verify_scope()?;
        self.backend
            .block_guard(
                self.id,
                &self.policy,
                self.link.as_ref().map(|link| link.index),
            )
            .await
            .map_err(|_| EngineError::FirewallVerification)
    }

    async fn reconcile(&mut self, release: bool) -> Result<(), EngineError> {
        self.stop().await;
        self.link = None;
        self.retry_ready = false;
        if self.dns_uncertain && !release {
            return Err(EngineError::DnsUncertain);
        }
        let result = cleanup(&mut self.backend, &mut self.journal, &self.root, release).await;
        self.dns_uncertain |= result == Err(EngineError::DnsUncertain);
        result?;
        self.retry_ready = !release && self.journal.record().is_some();
        self.guard_armed = self.retry_ready;
        if release {
            self.policy = self.policy.clone().transport_only()?;
            self.dns_uncertain = false;
        }
        Ok(())
    }
}

fn session_dir(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("s{}", id.simple()))
}

/// Removes what the journal records, helpers first. Without `release` the
/// guard stays, blocking, for a retry or explicit recovery.
async fn cleanup<B: LinkBackend>(
    backend: &mut B,
    journal: &mut Journal,
    root: &Path,
    release: bool,
) -> Result<(), EngineError> {
    journal.verify_scope()?;
    backend.stop_forwarder();
    backend.stop_latency();
    let Some(record) = journal.record().cloned() else {
        return Ok(());
    };
    let id = record.device_id;
    let policy = record.guard.ok_or(EngineError::JournalInvalid)?;
    let remote = policy
        .remote()
        .cloned()
        .ok_or(EngineError::JournalInvalid)?;
    let protocol = record
        .remote
        .as_ref()
        .and_then(|remote| RemoteProtocol::from_model(&remote.protocol))
        .ok_or(EngineError::JournalInvalid)?;
    let index = record.interface_index.map(|index| index.get());
    backend.block_guard(id, &policy, index).await?;
    // Helpers first: a live pppd or charon could recreate what is removed next.
    for child in record.remote.iter().flat_map(|remote| &remote.children) {
        helpers::terminate(*child).await?;
    }
    journal.clear_children()?;
    let found = backend.inspect_link(&remote.link, None).await?;
    if let Some(dns) = policy.link_dns()
        && let Some((found, _)) = found
    {
        if index.is_some_and(|index| index != found) {
            return Err(EngineError::OwnershipChanged);
        }
        backend.clear_dns(found, &dns).await?;
    }
    backend.remove_rules(routing::table_id(id).get()).await?;
    if let Some((found, _)) = found {
        backend.delete(found).await?;
    }
    if backend.inspect_link(&remote.link, None).await?.is_some() {
        return Err(EngineError::CleanupIncomplete);
    }
    if let Some(reqid) = remote.reqid {
        backend.flush_ipsec(reqid).await?;
    }
    if let Some(index) = index.or(found.map(|(index, _)| index))
        && policy.link_dns().is_some()
    {
        backend.dns_removed(index).await?;
    }
    backend
        .verify_routes_removed(routing::table_id(id).get())
        .await?;
    helpers::remove_dir(&session_dir(root, id))?;
    let _ = protocol;
    journal.verify_scope()?;
    if !release {
        backend.verify_guard(id, &policy, None).await?;
        return journal.verify_scope();
    }
    backend.release_guard(id, &policy).await?;
    journal.clear()
}

/// Creates a protocol's engine for one attempt.
pub(super) trait Factory {
    type Engine: Engine;
    fn create(&mut self, config: &Configuration) -> Result<Self::Engine, EngineError>;
}

enum State<E: Engine, B: LinkBackend> {
    /// No connection since the service started: only recovery is possible.
    Dormant(Option<Box<(B, Journal)>>),
    Active(Box<Host<E, B>>),
}

pub(super) struct RemotePlatform<F: Factory, B: LinkBackend> {
    state: State<F::Engine, B>,
    factory: F,
    owner: u32,
    root: PathBuf,
    resolve: bool,
}

impl<F: Factory, B: LinkBackend> RemotePlatform<F, B> {
    pub(super) fn new(
        owner: u32,
        backend: B,
        journal: Journal,
        root: PathBuf,
        factory: F,
    ) -> Result<(Self, ConnectionManager), EngineError> {
        let manager = if let Some(record) = journal.record() {
            let session = record
                .session
                .as_ref()
                .ok_or(EngineError::SessionOwnership)?;
            if session.uid != owner {
                return Err(EngineError::SessionOwnership);
            }
            session.manager()?
        } else {
            ConnectionManager::default()
        };
        Ok((
            Self {
                state: State::Dormant(Some(Box::new((backend, journal)))),
                factory,
                owner,
                root,
                resolve: true,
            },
            manager,
        ))
    }

    /// The server's address: the profile's, or one lookup before any guard.
    async fn server(
        &self,
        config: &Configuration,
        clean: bool,
        cancel: &watch::Receiver<bool>,
    ) -> Result<IpAddr, EngineError> {
        if let Some(address) = config.server.get() {
            return Ok(*address);
        }
        if !clean {
            return Err(EngineError::ProtectionRetained);
        }
        if !config.allow_bootstrap_dns || !self.resolve {
            return Err(EngineError::EndpointResolution);
        }
        let host = config.profile.server().host();
        let resolver = super::bootstrap::SystemLookup::connect()
            .await
            .map_err(|_| EngineError::EndpointResolution)?;
        let answers = super::bootstrap::resolve_host(&host, &resolver, cancel)
            .await
            .map_err(|error| {
                if error == EngineError::Cancelled {
                    error
                } else {
                    EngineError::EndpointResolution
                }
            })?;
        let protocol = config.protocol();
        let address = answers
            .into_iter()
            .find(|address| address.is_ipv4() || protocol == RemoteProtocol::Ikev2)
            .ok_or(EngineError::EndpointResolution)?;
        config
            .server
            .set(address)
            .map_err(|_| EngineError::InvalidConfiguration)?;
        Ok(address)
    }

    async fn prepare(
        &mut self,
        effect: &Effect,
        profile: &ProfileRef,
        config: &Configuration,
        cancel: watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        let (backend, clean) = match &mut self.state {
            State::Dormant(context) => {
                let (backend, journal) = context
                    .as_deref_mut()
                    .expect("dormant platform owns its context");
                if journal.record().is_some() {
                    return Err(EngineError::ProtectionRetained);
                }
                (backend, true)
            }
            State::Active(host) => {
                let clean = host.journal.record().is_none()
                    && !host.guard_armed
                    && !host.retry_ready
                    && host.engine.is_none()
                    && host.link.is_none();
                (&mut host.backend, clean)
            }
        };
        LinkBackend::set_cancellation(backend, cancel.clone());
        backend.set_other_vpns(config.other_vpns.clone());
        backend.set_app_rules(config.app_rules.clone());
        backend.pin_other_vpns().await?;
        let server = self.server(config, clean, &cancel).await?;
        let fresh = match &self.state {
            State::Dormant(_) => true,
            State::Active(host) => host.journal.record().is_none(),
        };
        if fresh {
            // A completed session cannot keep an old policy or identity.
            let (mut backend, journal) =
                match std::mem::replace(&mut self.state, State::Dormant(None)) {
                    State::Dormant(context) => *context.expect("dormant platform owns its context"),
                    State::Active(host) => {
                        let host = *host;
                        let Host {
                            backend, journal, ..
                        } = host;
                        (backend, journal)
                    }
                };
            let id = routing::session_id();
            let domains = domain_state(config);
            let policy = match guard_policy(
                config.protocol(),
                server,
                config.profile.sstp_port(),
                &config.routes,
                id,
                domains.as_deref(),
            ) {
                Ok(policy) => policy,
                Err(error) => {
                    self.state = State::Dormant(Some(Box::new((backend, journal))));
                    return Err(error);
                }
            };
            backend.set_domains(domains);
            self.state = State::Active(Box::new(Host {
                engine: None,
                backend,
                journal,
                root: self.root.clone(),
                id,
                protocol: config.protocol(),
                server,
                routes: config.routes.clone(),
                dns_servers: if config.dns_servers.is_empty() {
                    config.profile.dns_servers().to_vec()
                } else {
                    config.dns_servers.clone()
                },
                policy,
                cancellation: cancel.clone(),
                link: None,
                retry_ready: false,
                dns_uncertain: false,
                guard_armed: false,
            }));
        }
        let State::Active(host) = &mut self.state else {
            unreachable!("an active host was just installed")
        };
        host.cancellation = cancel.clone();
        LinkBackend::set_cancellation(&mut host.backend, cancel);
        host.prepare(self.owner, effect.attempt.session_id(), profile)
            .await
    }
}

/// The failure an error stands for.
fn failure(error: EngineError) -> FailureCode {
    super::session::failure(error)
}

impl<F: Factory, B: LinkBackend> Platform for RemotePlatform<F, B> {
    type Configuration = Configuration;

    fn routing(
        config: &Configuration,
    ) -> Option<mastervpn_core::connection::model::SessionRouting> {
        let servers = if config.dns_servers.is_empty() {
            config.profile.dns_servers()
        } else {
            &config.dns_servers
        };
        Some(mastervpn_core::connection::model::SessionRouting {
            other_vpns: config.other_vpns.summary(),
            ..DomainState::session_routing(&config.routes, None, servers)
        })
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        let result = async {
            if let Action::Prepare { profile } = &effect.action {
                let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
                config
                    .profile
                    .validate_at(std::time::SystemTime::now())
                    .map_err(|_| FailureCode::CertificateRejected)?;
                self.prepare(effect, profile, config, cancel.clone())
                    .await
                    .map_err(failure)?;
                return Ok(Event::Prepared);
            }
            let host = match &mut self.state {
                State::Active(host) => host,
                State::Dormant(context) => {
                    let (backend, journal) = context.as_deref_mut().unwrap();
                    LinkBackend::set_cancellation(backend, cancel);
                    return match effect.action {
                        Action::CancelAndReconcile { release_protection } => {
                            cleanup(backend, journal, &self.root, release_protection)
                                .await
                                .map_err(|_| FailureCode::CleanupIncomplete)?;
                            Ok(Event::Reconciled {
                                resources_removed: true,
                                protection: if journal.record().is_some() {
                                    ProtectionState::Blocking
                                } else {
                                    ProtectionState::Off
                                },
                            })
                        }
                        _ => Err(FailureCode::PolicyVerificationFailed),
                    };
                }
            };
            host.cancellation = cancel.clone();
            LinkBackend::set_cancellation(&mut host.backend, cancel.clone());
            match &effect.action {
                Action::Prepare { .. } => unreachable!(),
                Action::ArmProtection => {
                    host.arm().await.map_err(failure)?;
                    Ok(Event::ProtectionArmed)
                }
                Action::StartTunnel => {
                    let config = config.ok_or(FailureCode::UnsupportedConfiguration)?;
                    let engine = self.factory.create(config).map_err(failure)?;
                    host.start(engine).await.map_err(failure)?;
                    Ok(Event::TunnelStarted)
                }
                Action::VerifyPolicy => {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
                    loop {
                        if host.negotiate().await.map_err(failure)? {
                            let statistics = host.sample().await.ok();
                            return Ok(Event::Verified(Verification {
                                tunnel_established: true,
                                routes_verified: true,
                                dns_verified: true,
                                ipv6_verified: true,
                                protection: ProtectionState::Enforcing,
                                statistics,
                            }));
                        }
                        if tokio::time::Instant::now() >= deadline {
                            let _ = host.failed().await;
                            return Err(FailureCode::PeerUnreachable);
                        }
                        tokio::select! {
                            _ = super::backend::cancelled(cancel.clone()) => return Err(FailureCode::Transport),
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
                Action::CancelAndReconcile { release_protection } => {
                    host.reconcile(*release_protection)
                        .await
                        .map_err(|_| FailureCode::CleanupIncomplete)?;
                    Ok(Event::Reconciled {
                        resources_removed: true,
                        protection: if host.retry_ready {
                            ProtectionState::Blocking
                        } else {
                            ProtectionState::Off
                        },
                    })
                }
                Action::WaitRetry { .. }
                | Action::WaitAuthentication { .. }
                | Action::AnswerAuthentication { .. } => {
                    unreachable!("the executor owns timers and response dispatch")
                }
            }
        }
        .await;
        result.unwrap_or_else(Event::Failed)
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        _: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        match &mut self.state {
            State::Active(host) => {
                host.cancellation = cancel.clone();
                LinkBackend::set_cancellation(&mut host.backend, cancel);
                if connected {
                    // The helpers report a dropped link or their own exit.
                    let polled = match host.engine.as_mut() {
                        Some(engine) => engine.poll().await,
                        None => Err(EngineError::NotRunning),
                    };
                    if let Err(error) = polled {
                        let _ = host.failed().await;
                        return Err(failure(error));
                    }
                    if depth == Depth::Full
                        && let Err(error) = host.verify().await
                    {
                        let error = host.helper_failure(error).await;
                        let _ = host.failed().await;
                        return Err(failure(error));
                    }
                    host.sample().await.map(Some).map_err(failure)
                } else {
                    host.journal
                        .verify_scope()
                        .map_err(|_| FailureCode::ProtectionLost)?;
                    host.backend
                        .verify_guard(host.id, &host.policy, None)
                        .await
                        .map_err(|_| FailureCode::ProtectionLost)?;
                    Ok(None)
                }
            }
            State::Dormant(context) => {
                if connected {
                    return Err(FailureCode::PolicyVerificationFailed);
                }
                let (backend, journal) = context.as_deref_mut().unwrap();
                LinkBackend::set_cancellation(backend, cancel);
                journal
                    .verify_scope()
                    .map_err(|_| FailureCode::ProtectionLost)?;
                let record = journal.record().ok_or(FailureCode::ProtectionLost)?;
                let guard = record.guard.as_ref().ok_or(FailureCode::ProtectionLost)?;
                backend
                    .verify_guard(record.device_id, guard, None)
                    .await
                    .map_err(|_| FailureCode::ProtectionLost)?;
                Ok(None)
            }
        }
    }
}

/// What one helper needs: where it may be installed, and the Debian and
/// Ubuntu packages that install it.
struct Need {
    found: fn() -> bool,
    candidates: &'static [&'static str],
    packages: &'static [&'static str],
}

const CHARON: Need = Need {
    found: || strongswan::charon().is_ok(),
    candidates: strongswan::CHARON,
    // The lab qualified charon with both plugin sets; the crypto plugins it
    // loads (aes, sha2, curve25519, gcm…) come from them, not from charon.
    packages: &[
        "charon-systemd",
        "libstrongswan-standard-plugins",
        "libstrongswan-extra-plugins",
    ],
};
const EAP_MSCHAPV2: Need = Need {
    found: || root_owned(strongswan::EAP_MSCHAPV2),
    candidates: strongswan::EAP_MSCHAPV2,
    packages: &["libcharon-extauth-plugins"],
};
const EAP_IDENTITY: Need = Need {
    found: || root_owned(strongswan::EAP_IDENTITY),
    candidates: strongswan::EAP_IDENTITY,
    packages: &["libcharon-extra-plugins"],
};
const PPPD: Need = Need {
    found: || ppp::pppd().is_ok(),
    candidates: ppp::PPPD,
    packages: &["ppp"],
};
const XL2TPD: Need = Need {
    found: || ppp::xl2tpd().is_ok(),
    candidates: ppp::XL2TPD,
    packages: &["xl2tpd"],
};
const PPTP: Need = Need {
    found: || ppp::pptp().is_ok(),
    candidates: ppp::PPTP,
    packages: &["pptp-linux"],
};

/// A plugin charon loads: present, root-owned and not writable by others.
fn root_owned(candidates: &[&str]) -> bool {
    use std::os::unix::fs::MetadataExt;
    candidates.iter().any(|candidate| {
        std::fs::metadata(candidate).is_ok_and(|metadata| {
            metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        })
    })
}

/// What each protocol with an engine here needs, in the order the UI lists them.
const NEEDS: [(mastervpn_core::model::Protocol, &[&Need]); 4] = [
    (
        mastervpn_core::model::Protocol::IKEv2,
        &[&CHARON, &EAP_MSCHAPV2, &EAP_IDENTITY],
    ),
    (
        mastervpn_core::model::Protocol::L2TP,
        &[&CHARON, &PPPD, &XL2TPD],
    ),
    (mastervpn_core::model::Protocol::PPTP, &[&PPPD, &PPTP]),
    // This service's own client.
    (mastervpn_core::model::Protocol::SSTP, &[]),
];

/// The protocols whose helpers are installed, and why each of the others is
/// not. Cheap enough to run for every status.
pub(crate) fn availability() -> crate::Availability {
    assess(
        &NEEDS,
        |need| (need.found)(),
        |path| std::path::Path::new(path).exists(),
    )
}

/// A helper that is present but refused is reported by its path, since a
/// package would not fix it; otherwise the missing packages are listed once
/// each, in order.
fn assess(
    table: &[(mastervpn_core::model::Protocol, &[&Need])],
    found: impl Fn(&Need) -> bool,
    exists: impl Fn(&str) -> bool,
) -> crate::Availability {
    use mastervpn_core::model::{UnavailableProtocol, UnavailableReason};
    let mut result = crate::Availability::default();
    for (protocol, needs) in table {
        let mut packages: Vec<String> = Vec::new();
        let mut untrusted = None;
        for need in needs.iter().filter(|need| !found(need)) {
            match need.candidates.iter().find(|candidate| exists(candidate)) {
                Some(path) => {
                    untrusted.get_or_insert_with(|| (*path).to_string());
                }
                None => {
                    for package in need.packages {
                        if !packages.iter().any(|known| known == package) {
                            packages.push((*package).to_string());
                        }
                    }
                }
            }
        }
        let reason = match untrusted {
            Some(path) => UnavailableReason::UntrustedHelper { path },
            None if packages.is_empty() => {
                result.available.push(protocol.clone());
                continue;
            }
            None => UnavailableReason::MissingPackages { packages },
        };
        result.unavailable.push(UnavailableProtocol {
            protocol: protocol.clone(),
            reason,
        });
    }
    result
}

/// The production factory: strongSwan for IKEv2 and L2TP's IPsec, pppd for
/// their PPP, pptp for PPTP and the service itself for SSTP.
struct Helpers;

impl Factory for Helpers {
    type Engine = helpers::Any;
    fn create(&mut self, config: &Configuration) -> Result<helpers::Any, EngineError> {
        helpers::Any::new(config)
    }
}

/// The IKEv2, L2TP, PPTP and SSTP controller. Restores a saved session's owner
/// without parsing credentials or starting helpers.
pub(crate) fn controller(
    owner: u32,
    deployment: super::Deployment,
) -> Result<
    (
        crate::executor::Handle<Configuration>,
        tokio::task::JoinHandle<mastervpn_core::connection::model::ConnectionSnapshot>,
    ),
    EngineError,
> {
    deployment
        .require()
        .map_err(|_| EngineError::IsolationRequired)?;
    let root = deployment.remote_journal();
    let journal = Journal::open_remote(root)?;
    let (_cancel, cancelled) = watch::channel(false);
    let backend = LinuxBackend::for_recovery(cancelled)?;
    let (platform, manager) =
        RemotePlatform::new(owner, backend, journal, root.to_path_buf(), Helpers)?;
    let (handle, executor) = Executor::with_manager(owner, platform, manager)
        .map_err(|_| EngineError::SessionOwnership)?;
    Ok((handle, tokio::spawn(executor.run_with_network_changes())))
}
