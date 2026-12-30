//! Linux networking adapters and lifecycle execution, exposed only through
//! isolated labs until native qualification and production IPC integration.
pub(crate) mod app_rules;
pub(crate) mod backend;
mod bootstrap;
mod deployment;
pub(crate) mod dns;
/// The shared domain-rule state, under its Linux name.
pub(crate) use crate::names::state as domains;
mod firewall;
mod journal;
mod lab;
pub mod lockdown;
mod names_host;
pub mod openvpn;
pub(crate) mod process;
pub(crate) mod remote;
mod routing;
mod session;
mod sign_in;
mod stats;
pub use deployment::Deployment;
pub(crate) use dns::changes::Monitor as ResolverMonitor;
pub(crate) use lab::require_isolation;
pub use lab::{recover_lab, run_lab};
pub use session::run_session_lab;
pub(crate) use session::{Configuration, controller};

use crate::other_vpns::{OtherVpn, OtherVpns};
use firewall::GuardPolicy;
use journal::Journal;
use mastervpn_core::{
    app_rules::AppRules,
    policy::{DnsPlan, RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use stats::DeviceStats;
use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EngineError {
    #[error("The approved VPN endpoint lookup could not be completed.")]
    EndpointResolution,
    #[error("The OpenVPN engine operation failed or its proposal was invalid.")]
    OpenVpn,
    #[error("The OpenVPN engine is waiting for authentication continuation.")]
    OpenVpnAuthenticationPending,
    #[error("The OpenVPN engine reported a connection failure.")]
    OpenVpnFailure(mastervpn_core::connection::model::FailureCode),
    #[error("The OpenVPN engine closed its established tunnel; the connection ended.")]
    OpenVpnTunnelClosed,
    #[error("The remote-access engine reported a connection failure.")]
    RemoteFailure(mastervpn_core::connection::model::FailureCode),
    #[error("The WireGuard helper is missing or fails ownership/permissions checks.")]
    HelperUnavailable,
    #[error("The Linux networking operation failed. Check kernel support and CAP_NET_ADMIN.")]
    Netlink,
    #[error("An interface already uses the requested name; it was not changed.")]
    AlreadyExists,
    #[error("The interface identity or ownership changed. No foreign interface was removed.")]
    OwnershipChanged,
    #[error("The VPN engine or device is not running.")]
    NotRunning,
    #[error("The profile cannot be applied to this VPN engine or device.")]
    InvalidConfiguration,
    #[error("The WireGuard helper failed. Its output was withheld to protect credentials.")]
    HelperFailed,
    #[error("The networking operation exceeded its deadline.")]
    Timeout,
    #[error("The networking operation was cancelled.")]
    Cancelled,
    #[error("The WireGuard helper returned too much output.")]
    OutputLimit,
    #[error("The WireGuard statistics were invalid or did not match the configured peers.")]
    InvalidStatistics,
    #[error("The device could not be fully removed. Recovery is required before retrying.")]
    CleanupIncomplete,
    #[error("Another process owns the VPN recovery journal.")]
    JournalInUse,
    #[error(
        "The VPN recovery journal is invalid or has unsafe permissions. No recovery was attempted."
    )]
    JournalInvalid,
    #[error(
        "The VPN recovery journal belongs to a different boot or network namespace. No recovery was attempted."
    )]
    JournalScopeMismatch,
    #[error(
        "The VPN recovery journal could not be read or committed. Cleanup must be verified before retrying."
    )]
    JournalIo,
    #[error(
        "The existing routing policy conflicts with this adapter. No existing rules or tables were replaced."
    )]
    RoutingConflict,
    #[error("The installed routes or policy rules did not match the requested configuration.")]
    RoutingVerification,
    #[error(
        "Strict reverse-path filtering is not supported by the current routing adapter. Host settings were not changed."
    )]
    ReversePathFiltering,
    #[error("A Tailscale exit node takes everything else.")]
    TailscaleExitNode,
    #[error("Tailscale's DNS server answers every name.")]
    TailscaleDns,
    #[error("Another interface's DNS servers answer every name.")]
    OtherDns,
    #[error("A VPN to keep reachable has no tunnel this session can pin.")]
    OtherVpnChanged,
    #[error("A VPN to keep reachable takes too many networks or too much of the Internet.")]
    OtherVpnTooWide,
    #[error("The sockets of the apps set apart could not be marked.")]
    AppRules,
    #[error("The nftables helper is missing or fails ownership/permissions checks.")]
    FirewallHelperUnavailable,
    #[error(
        "The traffic guard needs the arp family and the fib and ct matches of nftables, which this kernel or nft lacks. Check its modules nf_tables, nft_ct, nft_fib_inet, nft_fib_ipv4 and nft_fib_ipv6."
    )]
    FirewallUnsupported,
    #[error("The existing firewall state conflicts with the requested traffic guard.")]
    FirewallConflict,
    #[error("The traffic guard could not be verified. Protection must be treated as uncertain.")]
    FirewallVerification,
    #[error("A journaled traffic guard requires explicit recovery before another lab session.")]
    ProtectionRetained,
    #[error("The systemd-resolved service or trusted system bus is unavailable.")]
    DnsUnavailable,
    #[error("The resolver configuration conflicts with global DNS through the tunnel.")]
    DnsConflict,
    #[error("The per-link DNS configuration could not be verified.")]
    DnsVerification,
    #[error(
        "A DNS mutation has an uncertain outcome. The interface and guard require explicit recovery."
    )]
    DnsUncertain,
    #[error("The tunnel address is still completing duplicate-address detection.")]
    AddressNotReady,
    #[error("The saved session belongs to another owner or requires administrator recovery.")]
    SessionOwnership,
    #[error(
        "Networking commands require root and isolated mount/network namespaces in this experimental build."
    )]
    IsolationRequired,
}

/// Whether a check found the guard itself missing or changed.
fn guard_failed(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::FirewallHelperUnavailable
            | EngineError::FirewallConflict
            | EngineError::FirewallVerification
    )
}

impl From<crate::other_vpns::Refused> for EngineError {
    fn from(refused: crate::other_vpns::Refused) -> Self {
        match refused {
            crate::other_vpns::Refused::Changed => Self::OtherVpnChanged,
            crate::other_vpns::Refused::TooWide => Self::OtherVpnTooWide,
        }
    }
}

#[derive(Clone, Debug)]
struct LinkIdentity {
    index: u32,
    name: String,
    alias: String,
    wireguard: bool,
    up: bool,
    /// Kernel byte counters (received, sent) of the tunnel's inner traffic.
    counters: Option<(u64, u64)>,
}

trait Backend {
    async fn find(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<LinkIdentity>, EngineError>;
    async fn create(&mut self, name: &str, alias: &str, mtu: u16) -> Result<(), EngineError>;
    async fn configure(
        &mut self,
        name: &str,
        payload: Zeroizing<String>,
    ) -> Result<(), EngineError>;
    async fn address(&mut self, index: u32, address: IpAddr, prefix: u8)
    -> Result<(), EngineError>;
    async fn activate(&mut self, index: u32) -> Result<(), EngineError>;
    async fn delete(&mut self, index: u32) -> Result<(), EngineError>;
    async fn stats(&mut self, name: &str, peers: &[String]) -> Result<DeviceStats, EngineError>;
    async fn routes_available(&mut self, table: u32, plan: &RoutePlan) -> Result<(), EngineError>;
    async fn apply_routes(
        &mut self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError>;
    async fn remove_rules(&mut self, table: u32) -> Result<(), EngineError>;
    /// Without an `index`, once the link is gone: what does not go with it.
    async fn verify_routes(
        &mut self,
        index: Option<u32>,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError>;
    /// With `alone`, no other link has one of them either.
    async fn verify_addresses(
        &mut self,
        index: u32,
        addresses: &[ipnet::IpNet],
        alone: bool,
    ) -> Result<(), EngineError>;
    async fn verify_routes_removed(&mut self, table: u32) -> Result<(), EngineError>;
    async fn guard_available(&mut self, id: Uuid) -> Result<(), EngineError>;
    async fn arm_guard(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError>;
    async fn permit_guard(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError>;
    async fn verify_guard(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError>;
    /// Makes `policy`'s blocking guard the one in place, whatever was: without a
    /// tunnel admitted, and holding any addresses it names to the tunnel's link.
    async fn block_guard(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError>;
    async fn release_guard(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError>;
    /// This computer's traffic outside the tunnel as the guard counts it;
    /// `None` when it has no counters or they could not be read. A failed
    /// read never fails the session: that sample just has no such figures.
    async fn direct_counters(
        &mut self,
        _id: Uuid,
    ) -> Option<mastervpn_core::connection::DirectSample> {
        None
    }
    async fn dns_available(&mut self) -> Result<(), EngineError>;
    async fn apply_dns(&mut self, index: u32, plan: &DnsPlan) -> Result<(), EngineError>;
    async fn verify_dns(&mut self, index: u32, plan: &DnsPlan) -> Result<(), EngineError>;
    /// Reverts the link's settings, as far as the resolver lets it. The link is
    /// deleted next, and they go with it.
    async fn clear_dns(&mut self, index: u32, plan: &DnsPlan);
    /// The session is reported connected: `verify_dns` read the settings back.
    /// From now on it waits for a resolver that restarts or does not answer.
    fn dns_settled(&mut self) {}
    /// Waits, for a bounded time, until the resolver knows the deleted link no
    /// more.
    async fn dns_removed(&mut self, index: u32);
    /// Domain rules: the session state the Linux backend's route and guard
    /// operations include. Test backends ignore it.
    fn set_domains(&mut self, _state: Option<std::sync::Arc<domains::DomainState>>) {}
    /// The other VPNs the next connection keeps reachable. Test backends
    /// ignore them.
    fn set_other_vpns(&mut self, _others: std::sync::Arc<OtherVpns>) {}
    /// The apps the next connection sets apart; `None` for none. Test
    /// backends ignore them.
    fn set_app_rules(&mut self, _rules: Option<AppRules>) {}
    /// Those apps, for the session's guard.
    fn app_rules(&self) -> Option<AppRules> {
        None
    }
    /// The tunnel's own addresses, before its routes: a tunnel-only app can
    /// use no other family.
    fn app_families(&mut self, _addresses: &[ipnet::IpNet]) {}
    /// Finds other VPN software and pins what the session's guard says about
    /// each; the same answer for every retry of a connection. Every engine
    /// calls it before it looks up the server's name, which other software
    /// that takes all traffic or all DNS would otherwise see.
    async fn pin_other_vpns(&mut self) -> Result<Vec<OtherVpn>, EngineError> {
        Ok(Vec::new())
    }
    /// The user the system's resolver runs as, for the session's guard.
    async fn resolver_user(&mut self) -> Result<Option<u32>, EngineError> {
        Ok(None)
    }
    /// Serves the domain-rule forwarder on the tunnel at `index`.
    async fn start_forwarder(
        &mut self,
        _id: Uuid,
        _policy: &GuardPolicy,
        _index: u32,
    ) -> Result<(), EngineError> {
        Ok(())
    }
    /// Returns once its address is free again.
    async fn stop_forwarder(&mut self) {}
    /// After the link's DNS points at the forwarder: refresh cached answers.
    fn prime_domains(&mut self) {}
    /// Measures latency through the tunnel at `index` until stopped.
    fn start_latency(&mut self, _policy: &GuardPolicy, _index: u32) {}
    fn stop_latency(&mut self) {}
    /// The latest probe result, once there is one.
    fn latency(&self) -> Option<mastervpn_core::connection::LatencySample> {
        None
    }
    /// OpenVPN: the negotiated tunnel addresses decide what can be carried.
    fn tunnel_addresses(&mut self, _addresses: &[ipnet::IpNet]) {}
    /// Domains an OpenVPN server names as its own, once negotiated.
    fn vpn_names(&mut self, _names: &[String]) {}
}

#[must_use = "Explicitly stop the device and verify cleanup before dropping it."]
struct Device<B: Backend> {
    backend: B,
    journal: Journal,
    id: Uuid,
    name: String,
    alias: String,
    index: Option<u32>,
    creation_attempted: bool,
    routing: bool,
    guard: Option<GuardPolicy>,
    guard_committed: bool,
    guard_armed: bool,
    retry_ready: bool,
    dns_uncertain: bool,
    prepared: Option<Prepared>,
    peers: Vec<String>,
    domains: Option<std::sync::Arc<domains::DomainState>>,
}

struct Prepared {
    payload: Zeroizing<String>,
    mtu: u16,
    addresses: Vec<ipnet::IpNet>,
    routes: Option<RoutePlan>,
}

impl<B: Backend> Device<B> {
    fn new(backend: B, journal: Journal) -> Self {
        let record = journal.record();
        let id = record.map_or_else(routing::session_id, |record| record.device_id);
        let interface_id = record.and_then(|record| record.interface_id).unwrap_or(id);
        let index = record.and_then(|record| record.interface_index.map(NonZeroU32::get));
        let creation_attempted = record.is_some();
        let routing = record.is_some_and(|record| record.routing.unwrap_or(false));
        let name = format!("mvpn{}", &interface_id.simple().to_string()[..11]);
        let guard = record
            .and_then(|record| record.guard.clone())
            .map(|guard| guard.on_wireguard_link(&name));
        let guard_committed = guard.is_some();
        Self {
            backend,
            journal,
            id,
            name,
            alias: format!("mastervpn:{interface_id}"),
            index,
            creation_attempted,
            routing,
            guard,
            guard_committed,
            guard_armed: false,
            retry_ready: false,
            dns_uncertain: false,
            prepared: None,
            peers: vec![],
            domains: None,
        }
    }

    /// Domain rules for the next connection; `None` for none.
    fn set_domains(&mut self, state: Option<std::sync::Arc<domains::DomainState>>) {
        self.backend.set_domains(state.clone());
        self.domains = state;
    }

    async fn start(
        &mut self,
        config: &WireGuardConfig,
        endpoints: &[SocketAddr],
        routes: Option<&RoutePlan>,
    ) -> Result<(), EngineError> {
        self.prepare(config, endpoints, routes, false).await?;
        let result = async {
            self.arm().await?;
            self.start_prepared().await
        }
        .await;
        if let Err(error) = result {
            if error == EngineError::DnsUncertain {
                return Err(error);
            }
            if self.reconcile(false).await.is_err() {
                return Err(EngineError::CleanupIncomplete);
            }
            return Err(error);
        }
        Ok(())
    }

    async fn prepare(
        &mut self,
        config: &WireGuardConfig,
        endpoints: &[SocketAddr],
        routes: Option<&RoutePlan>,
        retry: bool,
    ) -> Result<(), EngineError> {
        if (self.creation_attempted && !retry)
            || (retry && (!self.creation_attempted || !self.retry_ready))
            || self.dns_uncertain
        {
            return Err(EngineError::CleanupIncomplete);
        }
        if let Some(plan) = routes {
            // A plan compiled for another profile cannot broaden this peer set.
            RoutePlan::compile(
                config,
                RouteSelection::Include(plan.destinations().to_vec()),
            )
            .map_err(|_| EngineError::InvalidConfiguration)?;
        }
        let mtu = config.mtu().unwrap_or(1420);
        if mtu < 1280
            && config
                .addresses()
                .iter()
                .any(|address| address.addr().is_ipv6())
        {
            return Err(EngineError::InvalidConfiguration);
        }
        let table = routing::table_id(self.id);
        // A guarded retry keeps the session's forwarder address: the retained
        // guard and the journal name it.
        let listen = retry
            .then(|| self.guard.as_ref().and_then(GuardPolicy::domains))
            .flatten()
            .map(|domains| domains.listen())
            .unwrap_or_else(domains::forwarder_address);
        let guard = routes
            .map(|plan| {
                let dns = DnsPlan::compile(config, plan)
                    .map_err(|_| EngineError::InvalidConfiguration)?;
                let guard = GuardPolicy::compile(plan, endpoints)?
                    .with_dns(dns)?
                    .with_tunnel_addresses(config.addresses())?;
                match &self.domains {
                    Some(state) => guard
                        .with_domains(state.rules().clone(), listen)?
                        .with_split_dns(state.lookup().asks_direct()),
                    None => Ok(guard),
                }
            })
            .transpose()?;
        let payload = config
            .device_config(endpoints, routes.map(|_| table))
            .map_err(|_| EngineError::InvalidConfiguration)?;
        let interface_id = if retry { Uuid::new_v4() } else { self.id };
        let name = format!("mvpn{}", &interface_id.simple().to_string()[..11]);
        if self.backend.find(&name, None).await?.is_some() {
            return Err(EngineError::AlreadyExists);
        }
        if let Some(plan) = routes {
            self.backend.routes_available(table.get(), plan).await?;
        }
        let guard = match guard {
            Some(guard) => Some(
                guard
                    .with_other_vpns(self.backend.pin_other_vpns().await?)?
                    .with_app_rules(self.backend.app_rules())?
                    .with_resolver_user(self.backend.resolver_user().await?)?
                    // Until it is compared with the retained guard.
                    .on_wireguard_link(&self.name),
            ),
            None => None,
        };
        if retry && (guard.is_none() || guard != self.guard) {
            return Err(EngineError::InvalidConfiguration);
        }
        if let Some(guard) = &guard {
            self.backend.dns_available().await?;
            if retry {
                if self.owned().await?.is_some() {
                    return Err(EngineError::CleanupIncomplete);
                }
                self.backend.verify_guard(self.id, guard, None).await?;
            } else {
                self.backend.guard_available(self.id).await?;
            }
        }
        self.creation_attempted = true;
        self.retry_ready = false;
        self.guard_armed = retry;
        self.index = None;
        self.name = name;
        self.alias = format!("mastervpn:{interface_id}");
        self.routing = routes.is_some();
        self.guard = guard.map(|guard| guard.on_wireguard_link(&self.name));
        if retry {
            self.journal.prepare_retry(interface_id)?;
        } else if let Some(guard) = &self.guard {
            self.journal.prepare_guarded(self.id, guard.clone())?;
            self.guard_committed = true;
        } else {
            self.journal.prepare(self.id, self.routing)?;
        }
        self.peers = config
            .peers()
            .iter()
            .map(|peer| peer.public_key().to_owned())
            .collect();
        self.prepared = Some(Prepared {
            payload,
            mtu,
            addresses: config.addresses().to_vec(),
            routes: routes.cloned(),
        });
        Ok(())
    }

    async fn arm(&mut self) -> Result<(), EngineError> {
        if self.prepared.is_none() {
            return Err(EngineError::NotRunning);
        }
        if let Some(guard) = &self.guard {
            if self.guard_armed {
                // `prepare` checked the retained guard, which names the last link.
                self.backend.block_guard(self.id, guard, None).await?;
            } else {
                self.backend.arm_guard(self.id, guard).await?;
            }
        }
        self.guard_armed = true;
        Ok(())
    }

    async fn start_prepared(&mut self) -> Result<(), EngineError> {
        if !self.guard_armed {
            return Err(EngineError::FirewallVerification);
        }
        if let Some(guard) = &self.guard {
            self.backend.verify_guard(self.id, guard, None).await?;
        }
        let Prepared {
            payload,
            mtu,
            addresses,
            routes,
        } = self.prepared.take().ok_or(EngineError::NotRunning)?;
        let table = routing::table_id(self.id);
        let result = async {
            self.backend.create(&self.name, &self.alias, mtu).await?;
            let identity = self.owned().await?.ok_or(EngineError::NotRunning)?;
            self.index = Some(identity.index);
            self.journal.record_index(identity.index)?;
            self.backend.configure(&self.name, payload).await?;
            self.backend.app_families(&addresses);
            // Every later mutation addresses the checked kernel index, not an
            // interface name that another network manager could have replaced.
            for address in addresses {
                self.owned().await?.ok_or(EngineError::NotRunning)?;
                self.backend
                    .address(identity.index, address.addr(), address.prefix_len())
                    .await?;
            }
            self.owned().await?.ok_or(EngineError::NotRunning)?;
            // The forwarder must be listening before resolved is pointed at it.
            if let Some(guard) = self
                .guard
                .as_ref()
                .filter(|guard| guard.domains().is_some())
            {
                self.backend
                    .start_forwarder(self.id, guard, identity.index)
                    .await?;
            }
            if let Some(dns) = self.guard.as_ref().and_then(GuardPolicy::link_dns) {
                self.backend.apply_dns(identity.index, &dns).await?;
                self.owned().await?.ok_or(EngineError::NotRunning)?;
            }
            self.backend.activate(identity.index).await?;
            self.owned().await?.ok_or(EngineError::NotRunning)?;
            if let Some(plan) = &routes {
                self.backend
                    .apply_routes(identity.index, table.get(), plan)
                    .await?;
                self.owned().await?.ok_or(EngineError::NotRunning)?;
            }
            if let Some(guard) = &self.guard {
                self.backend
                    .permit_guard(self.id, guard, identity.index)
                    .await?;
                self.backend.start_latency(guard, identity.index);
            }
            self.backend.prime_domains();
            Ok(())
        }
        .await;
        if result == Err(EngineError::DnsUncertain) {
            self.dns_uncertain = true;
        }
        result
    }

    async fn owned(&mut self) -> Result<Option<LinkIdentity>, EngineError> {
        let identity = self.backend.find(&self.name, self.index).await?;
        if let Some(identity) = &identity
            && (!identity.wireguard
                || identity.name != self.name
                || identity.alias != self.alias
                || self.index.is_some_and(|index| index != identity.index))
        {
            return Err(EngineError::OwnershipChanged);
        }
        Ok(identity)
    }

    async fn stop(&mut self) -> Result<(), EngineError> {
        self.reconcile(true).await
    }

    async fn reconcile(&mut self, release_protection: bool) -> Result<(), EngineError> {
        // The caller must finish/join the setup operation before entering here.
        self.prepared = None;
        self.retry_ready = false;
        if self.dns_uncertain && !release_protection {
            return Err(EngineError::DnsUncertain);
        }
        // No more answers are placed once cleanup starts.
        self.backend.stop_forwarder().await;
        self.backend.stop_latency();
        if !self.creation_attempted {
            return Ok(());
        }
        if let Some(guard) = &self.guard
            && self.guard_committed
        {
            self.backend.block_guard(self.id, guard, self.index).await?;
        }
        let identity = self.owned().await?;
        if let Some(identity) = &identity
            && let Some(dns) = self.guard.as_ref().and_then(GuardPolicy::link_dns)
        {
            self.backend.clear_dns(identity.index, &dns).await;
        }
        if self.routing {
            self.backend
                .remove_rules(routing::table_id(self.id).get())
                .await?;
        }
        if let Some(identity) = identity {
            self.index = Some(identity.index);
            let result = self.backend.delete(identity.index).await;
            // A missing ACK can still follow a successful delete; inspect before
            // deciding whether cleanup actually failed. Never flush global state.
            if self.owned().await?.is_some() {
                return Err(result.err().unwrap_or(EngineError::CleanupIncomplete));
            }
        }
        if self.routing {
            self.backend
                .verify_routes_removed(routing::table_id(self.id).get())
                .await?;
        }
        if self.guard.as_ref().and_then(GuardPolicy::dns).is_some()
            && let Some(index) = self.index
        {
            self.backend.dns_removed(index).await;
        }
        if let Some(guard) = &self.guard
            && self.guard_committed
        {
            if !release_protection {
                self.guard_armed = true;
                self.retry_ready = true;
                return Ok(());
            }
            self.backend.release_guard(self.id, guard).await?;
        }
        self.journal.clear()?;
        self.index = None;
        self.creation_attempted = false;
        self.routing = false;
        self.guard = None;
        self.guard_committed = false;
        self.guard_armed = false;
        self.dns_uncertain = false;
        self.peers.clear();
        // Never reuse a recovered device's name: a helper orphaned by a hard
        // process crash must not be able to address the next connection.
        self.id = routing::session_id();
        self.name = format!("mvpn{}", &self.id.simple().to_string()[..11]);
        self.alias = format!("mastervpn:{}", self.id);
        Ok(())
    }

    /// The owned link's byte counters, from one netlink request: cheap
    /// enough for every second, and it also proves the link is still ours and up.
    async fn counters(&mut self) -> Result<(u64, u64), EngineError> {
        let identity = self.owned().await?.ok_or(EngineError::NotRunning)?;
        if !identity.up {
            return Err(EngineError::NotRunning);
        }
        identity.counters.ok_or(EngineError::InvalidStatistics)
    }

    async fn statistics(&mut self) -> Result<DeviceStats, EngineError> {
        self.owned().await?.ok_or(EngineError::NotRunning)?;
        if let Some(guard) = &self.guard {
            self.backend
                .verify_guard(self.id, guard, self.index)
                .await?;
        }
        if let Some(dns) = self.guard.as_ref().and_then(GuardPolicy::link_dns)
            && let Some(index) = self.index
        {
            self.backend.verify_dns(index, &dns).await?;
        }
        self.backend.stats(&self.name, &self.peers).await
    }

    /// A link deleted while it is being checked takes its routes and DNS with
    /// it; report that as tunnel loss, which the guarded retry handles, rather
    /// than as a policy fault that ends the session. A changed guard stays one:
    /// its own check allows for the link.
    async fn verify(
        &mut self,
        config: &WireGuardConfig,
        routes: &RoutePlan,
    ) -> Result<DeviceStats, EngineError> {
        let result = self.verify_policy(config, routes).await;
        if matches!(&result, Err(error) if !guard_failed(error)
            && !matches!(error, EngineError::NotRunning | EngineError::Cancelled))
            && !matches!(self.owned().await, Ok(Some(identity)) if identity.up)
        {
            return Err(EngineError::NotRunning);
        }
        result
    }

    async fn verify_policy(
        &mut self,
        config: &WireGuardConfig,
        routes: &RoutePlan,
    ) -> Result<DeviceStats, EngineError> {
        let identity = self.owned().await?.ok_or(EngineError::NotRunning)?;
        if !identity.up {
            return Err(EngineError::NotRunning);
        }
        self.backend
            .verify_addresses(identity.index, config.addresses(), routes.admits_incoming())
            .await?;
        self.backend
            .verify_routes(
                Some(identity.index),
                routing::table_id(self.id).get(),
                routes,
            )
            .await?;
        self.statistics().await
    }
}

#[cfg(test)]
mod tests;
