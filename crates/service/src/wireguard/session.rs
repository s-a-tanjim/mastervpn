use super::{
    Backend, Device, EngineError,
    backend::LinuxBackend,
    domains::{DomainState, LookupPolicy},
    journal::{Journal, SessionOwner},
    lab,
};
use crate::{
    executor::{Depth, Executor, Platform},
    other_vpns::OtherVpns,
};
use mastervpn_core::{
    app_rules::AppRules,
    config::{MAX_PROFILE_BYTES, parse_profile},
    connection::{
        Action, ConnectionManager, CounterSample, Effect, Event, ProfileRef, Verification,
        model::{ConnectionPhase, FailureCode, ProtectionMode, ProtectionState, SessionRouting},
    },
    domain::{Carriable, DomainRules},
    policy::{RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use mastervpn_ipc::DomainSelection;
use std::{
    error::Error,
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};
use zeroize::Zeroizing;

pub(crate) struct Configuration {
    wireguard: WireGuardConfig,
    routes: RoutePlan,
    endpoints: OnceLock<Vec<SocketAddr>>,
    domains: Option<Arc<DomainState>>,
    /// Networks left off the tunnel (local network access).
    local: Vec<ipnet::IpNet>,
    /// Other VPN software to keep reachable.
    other_vpns: Arc<OtherVpns>,
    /// The user's apps set apart.
    app_rules: Option<AppRules>,
}

impl Configuration {
    pub(crate) fn parse(
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
    ) -> Result<Self, Box<dyn Error>> {
        Self::parse_excluding(source, allow_bootstrap_dns, destinations, &[], None)
    }

    /// `local` lists networks to leave off the tunnel (local network access).
    pub(crate) fn parse_excluding(
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
        local: &[ipnet::IpNet],
        domains: Option<DomainSelection>,
    ) -> Result<Self, Box<dyn Error>> {
        let profile = parse_profile(source)?;
        let selection = RouteSelection::from_request(
            destinations.as_deref(),
            DomainSelection::has_tunnel_names(domains.as_ref()),
        )?;
        // Resolvers are routed after local networks are left out, so a host
        // route keeps a resolver inside the local network on the tunnel.
        let (routes, _) = RoutePlan::compile(&profile.wireguard, selection)?
            .excluding(local)?
            .with_profile_resolvers(&profile.wireguard)?;
        let domains = domains
            .map(|selection| -> Result<_, Box<dyn Error>> {
                let rules =
                    DomainRules::compile(&selection.tunnel, &selection.direct, &selection.fixed)?
                        .with_fixed(local);
                // Peers authorize what the tunnel can carry, separately from routes.
                let authorized = profile
                    .wireguard
                    .peers()
                    .iter()
                    .flat_map(|peer| peer.allowed_ips().iter().copied())
                    .collect();
                let carriable = Carriable::new(profile.wireguard.addresses(), Some(authorized));
                Ok(DomainState::new(rules, routes.clone(), Some(carriable)))
            })
            .transpose()?;
        let endpoints = profile
            .wireguard
            .peers()
            .iter()
            .map(|peer| {
                peer.endpoint()
                    .socket_addr()
                    .ok_or(EngineError::InvalidConfiguration)
            })
            .collect::<Result<Vec<_>, _>>();
        let pinned = OnceLock::new();
        match endpoints {
            Ok(endpoints) => {
                let _ = pinned.set(endpoints);
            }
            Err(error) if !allow_bootstrap_dns => return Err(error.into()),
            Err(_) => {}
        }
        Ok(Self {
            wireguard: profile.wireguard,
            routes,
            endpoints: pinned,
            domains,
            local: local.to_vec(),
            other_vpns: Default::default(),
            app_rules: None,
        })
    }

    /// How this connection looks up names; absent, every lookup uses the
    /// tunnel. Split DNS runs the forwarder even without domain rules, so it
    /// can send each lookup to its exit's DNS servers.
    pub(crate) fn with_dns_choice(
        mut self,
        choice: Option<mastervpn_core::model::DnsChoice>,
    ) -> Result<Self, Box<dyn Error>> {
        let Some(choice) = choice else {
            if let Some(state) = &self.domains {
                state.set_profile_names(self.wireguard.dns_search_domains().to_vec());
            }
            return Ok(self);
        };
        if !choice.servers.is_empty() {
            // Replacement servers are an OpenVPN option; WireGuard profiles name their own.
            return Err(EngineError::InvalidConfiguration.into());
        }
        let lookup = LookupPolicy::from_choice(&choice)?;
        if self.domains.is_none() && !lookup.needs_forwarder() {
            return Ok(self);
        }
        let (rules, carriable) = match &self.domains {
            Some(state) => (state.rules().clone(), state.carriable()),
            None => (
                DomainRules::none(&self.local),
                Carriable::new(self.wireguard.addresses(), Some(self.authorized())),
            ),
        };
        self.routes = lookup.routes.route(
            self.routes,
            rules.fixed(),
            &self.local,
            self.wireguard.dns_servers(),
            |address| carriable.carries(address),
        )?;
        let state = DomainState::with_lookup(rules, self.routes.clone(), Some(carriable), lookup);
        state.set_profile_names(self.wireguard.dns_search_domains().to_vec());
        self.domains = Some(state);
        Ok(self)
    }

    /// Whether the other end of the tunnel may connect to this computer.
    pub(crate) fn with_incoming(mut self, allowed: bool) -> Self {
        self.routes = self.routes.admitting_incoming(allowed);
        self
    }

    pub(crate) fn with_app_rules(mut self, rules: Option<AppRules>) -> Self {
        self.app_rules = rules;
        self
    }

    /// Other VPN software to keep reachable, after the DNS choice: its names
    /// go to its own DNS servers, so the forwarder runs for it alone too.
    pub(crate) fn with_other_vpns(mut self, allowed: Vec<String>) -> Result<Self, Box<dyn Error>> {
        self.other_vpns = OtherVpns::new(allowed).ok_or(EngineError::InvalidConfiguration)?;
        if self.domains.is_none() && !self.other_vpns.allowed().is_empty() {
            let state = DomainState::new(
                DomainRules::none(&self.local),
                self.routes.clone(),
                Some(Carriable::new(
                    self.wireguard.addresses(),
                    Some(self.authorized()),
                )),
            );
            state.set_profile_names(self.wireguard.dns_search_domains().to_vec());
            self.domains = Some(state);
        }
        if let Some(state) = &self.domains {
            state.set_other_vpns(self.other_vpns.clone());
        }
        Ok(self)
    }

    /// Everything the peers accept, which bounds what the tunnel can carry.
    fn authorized(&self) -> Vec<ipnet::IpNet> {
        self.wireguard
            .peers()
            .iter()
            .flat_map(|peer| peer.allowed_ips().iter().copied())
            .collect()
    }

    async fn endpoints(
        &self,
        clean: bool,
        cancelled: &watch::Receiver<bool>,
    ) -> Result<&[SocketAddr], EngineError> {
        if self.endpoints.get().is_none() {
            // Never resolve through or weaken a retained policy. A new session
            // needs explicit cleanup and fresh approval before another lookup.
            if !clean {
                return Err(EngineError::ProtectionRetained);
            }
            let resolver = super::bootstrap::SystemLookup::connect()
                .await
                .map_err(|_| EngineError::EndpointResolution)?;
            let resolved = super::bootstrap::resolve(&self.wireguard, &resolver, cancelled)
                .await
                .map_err(|error| {
                    if error == EngineError::Cancelled {
                        error
                    } else {
                        EngineError::EndpointResolution
                    }
                })?;
            self.endpoints
                .set(resolved)
                .map_err(|_| EngineError::InvalidConfiguration)?;
        }
        Ok(self.endpoints.get().unwrap())
    }
}

struct LinuxPlatform {
    device: Device<LinuxBackend>,
    owner: u32,
    emit_ready: bool,
    liveness: super::stats::Liveness,
    /// Handshake details from the last full check, shown between full checks.
    handshake: Option<mastervpn_core::connection::HandshakeSample>,
}

impl LinuxPlatform {
    /// What the UI shows: the link's own counters, plus the handshake and
    /// latency from the last full check.
    async fn sample(&mut self) -> Result<CounterSample, EngineError> {
        let (received_bytes, sent_bytes) = self.device.counters().await?;
        // Read right after the link's counters, so both describe one moment.
        let direct = match self.device.guard {
            Some(_) => self.device.backend.direct_counters(self.device.id).await,
            None => None,
        };
        Ok(CounterSample {
            received_bytes,
            sent_bytes,
            handshake: self.handshake,
            latency: self.device.backend.latency(),
            direct,
        })
    }

    /// One full check. A failure is read once more after a short pause, so a
    /// transient fault (an interrupted netlink dump, a slow helper) does not
    /// tear the tunnel down; a real fault fails both reads. The guard stays in
    /// place throughout, so the retry cannot leak.
    async fn verify(
        &mut self,
        config: &Configuration,
        cancel: &watch::Receiver<bool>,
    ) -> Result<super::stats::DeviceStats, EngineError> {
        match self.device.verify(&config.wireguard, &config.routes).await {
            Err(error) if error != EngineError::Cancelled => {
                tokio::select! {
                    _ = super::backend::cancelled(cancel.clone()) => return Err(EngineError::Cancelled),
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
                self.device.verify(&config.wireguard, &config.routes).await
            }
            result => result,
        }
    }
}

impl Platform for LinuxPlatform {
    type Configuration = Configuration;

    fn routing(config: &Configuration) -> Option<SessionRouting> {
        Some(SessionRouting {
            other_vpns: config.other_vpns.summary(),
            ..DomainState::session_routing(
                &config.routes,
                config.domains.as_deref(),
                config.wireguard.dns_servers(),
            )
        })
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        self.device.backend.set_cancellation(cancel.clone());
        let action = &effect.action;
        let result = async {
            if let Action::CancelAndReconcile { release_protection } = action {
                self.device.reconcile(*release_protection).await?;
                return Ok(Event::Reconciled { resources_removed: true,
                    protection: if self.device.retry_ready { ProtectionState::Blocking } else { ProtectionState::Off } });
            }
            let config = config.ok_or(EngineError::InvalidConfiguration)?;
            match action {
                Action::Prepare { profile } => {
                    self.device.backend.enable_configuration()?;
                    self.device.backend.set_other_vpns(config.other_vpns.clone());
                    self.device.backend.set_app_rules(config.app_rules.clone());
                    self.device.backend.pin_other_vpns().await?;
                    let endpoints = config.endpoints(self.device.journal.record().is_none() && !self.device.retry_ready && self.device.guard.is_none(), &cancel).await?;
                    self.device.journal.session(SessionOwner::new(self.owner, effect.attempt.session_id(), profile)?)?;
                    self.device.set_domains(config.domains.clone());
                    self.device.prepare(&config.wireguard, endpoints, Some(&config.routes), self.device.retry_ready).await?;
                    Ok(Event::Prepared)
                }
                Action::ArmProtection => { self.device.arm().await?; Ok(Event::ProtectionArmed) }
                Action::StartTunnel => {
                    self.device.start_prepared().await?;
                    if self.emit_ready { lab::emit_ready(&self.device, &config.routes)?; }
                    Ok(Event::TunnelStarted)
                }
                Action::VerifyPolicy => {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
                    loop {
                        let established = match self.device.verify(&config.wireguard, &config.routes).await {
                            Ok(stats) => stats.established().then(|| stats.sample().handshake),
                            Err(EngineError::AddressNotReady) => None,
                            Err(error) => return Err(error),
                        };
                        if let Some(handshake) = established {
                            self.liveness = Default::default();
                            self.handshake = handshake;
                            let statistics = self.sample().await?;
                            self.device.backend.dns_settled();
                            return Ok(Event::Verified(Verification {
                                tunnel_established: true, routes_verified: true, dns_verified: true,
                                ipv6_verified: true, protection: ProtectionState::Enforcing,
                                statistics: Some(statistics),
                                interface_luid: None,
                            }));
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Ok(Event::Failed(FailureCode::PeerUnreachable));
                        }
                        tokio::select! {
                            _ = super::backend::cancelled(cancel.clone()) => return Err(EngineError::Cancelled),
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
                Action::CancelAndReconcile { .. } => unreachable!(),
                Action::WaitRetry { .. } | Action::WaitAuthentication { .. } | Action::AnswerAuthentication { .. } => unreachable!("the executor owns timers and response dispatch"),
            }
        }.await;
        result.unwrap_or_else(|error| {
            Event::Failed(if matches!(action, Action::CancelAndReconcile { .. }) {
                cleanup_failure(error)
            } else {
                failure(error)
            })
        })
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        self.device.backend.set_cancellation(cancel.clone());
        if connected {
            let config = config.ok_or(FailureCode::CleanupIncomplete)?;
            if depth == Depth::Full {
                let stats = self.verify(config, &cancel).await.map_err(failure)?;
                if !stats.established() {
                    return Err(FailureCode::PeerUnreachable);
                }
                let probe_failing = self
                    .device
                    .backend
                    .latency()
                    .is_some_and(|latency| latency.round_trip.is_none());
                if self
                    .liveness
                    .unreachable(std::time::Instant::now(), &stats, probe_failing)
                {
                    return Err(FailureCode::PeerUnreachable);
                }
                self.handshake = stats.sample().handshake;
            }
            self.sample().await.map(Some).map_err(failure)
        } else {
            let guard = self
                .device
                .guard
                .as_ref()
                .ok_or(FailureCode::ProtectionLost)?;
            self.device
                .backend
                .verify_guard(self.device.id, guard, None)
                .await
                .map(|()| None)
                .map_err(|_| FailureCode::ProtectionLost)
        }
    }
}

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
    let journal = Journal::open(deployment.wireguard_journal())?;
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
    super::app_rules::resume(journal.record().and_then(|record| record.guard.as_ref()));
    let (_sender, cancelled) = watch::channel(false);
    let platform = LinuxPlatform {
        device: Device::new(LinuxBackend::for_recovery(cancelled)?, journal),
        owner,
        emit_ready: false,
        liveness: Default::default(),
        handshake: None,
    };
    let (handle, executor) = Executor::with_manager(owner, platform, manager)
        .map_err(|_| EngineError::SessionOwnership)?;
    Ok((handle, tokio::spawn(executor.run_with_network_changes())))
}

/// The status only says that cleanup is incomplete.
pub(super) fn cleanup_failure(error: EngineError) -> FailureCode {
    crate::log_error!("engine", "Cleanup is incomplete: {error}");
    FailureCode::CleanupIncomplete
}

pub(super) fn failure(error: EngineError) -> FailureCode {
    // The code alone loses the cause; the message holds no secrets.
    crate::log_warn!("engine", "{error}");
    match error {
        EngineError::EndpointResolution => FailureCode::EndpointResolutionFailed,
        EngineError::OpenVpnFailure(cause) | EngineError::RemoteFailure(cause) => cause,
        // The connection ended; the executor's retry policy decides what next.
        EngineError::OpenVpnTunnelClosed => FailureCode::Transport,
        EngineError::TailscaleExitNode => FailureCode::TailscaleExitNode,
        EngineError::TailscaleDns => FailureCode::TailscaleDns,
        EngineError::OtherDns => FailureCode::OtherDns,
        EngineError::OtherVpnChanged => FailureCode::OtherVpnChanged,
        EngineError::OtherVpnTooWide => FailureCode::OtherVpnTooWide,
        EngineError::Netlink
        | EngineError::NotRunning
        | EngineError::HelperFailed
        | EngineError::Timeout
        | EngineError::Cancelled => FailureCode::Transport,
        EngineError::FirewallHelperUnavailable
        | EngineError::FirewallConflict
        | EngineError::FirewallVerification => FailureCode::ProtectionLost,
        EngineError::HelperUnavailable
        | EngineError::FirewallUnsupported
        | EngineError::InvalidConfiguration => FailureCode::UnsupportedConfiguration,
        EngineError::CleanupIncomplete
        | EngineError::JournalIo
        | EngineError::JournalInvalid
        | EngineError::JournalInUse
        | EngineError::JournalScopeMismatch
        | EngineError::DnsUncertain
        | EngineError::ProtectionRetained => FailureCode::CleanupIncomplete,
        EngineError::SessionOwnership | EngineError::IsolationRequired => {
            FailureCode::CleanupIncomplete
        }
        _ => FailureCode::PolicyVerificationFailed,
    }
}

/// Runs the actual lifecycle executor, still restricted to the disposable VM lab.
pub async fn run_session_lab(owner: u32) -> Result<(), Box<dyn Error>> {
    lab::require_isolation()?;
    if owner == 0 || owner == u32::MAX {
        return Err("Choose an ordinary test UID.".into());
    }
    let journal = Journal::open(Path::new(lab::JOURNAL))?;
    if journal.record().is_some() {
        return Err(EngineError::ProtectionRetained.into());
    }
    let mut source = Zeroizing::new(String::with_capacity(MAX_PROFILE_BYTES + 1));
    std::io::stdin()
        .lock()
        .take((MAX_PROFILE_BYTES + 1) as u64)
        .read_to_string(&mut source)?;
    let config = Configuration::parse(source, false, None)?;
    let (_cancel, cancelled) = watch::channel(false);
    let platform = LinuxPlatform {
        device: Device::new(LinuxBackend::new(cancelled)?, journal),
        owner,
        emit_ready: true,
        liveness: Default::default(),
        handshake: None,
    };
    let (handle, executor) = Executor::new(owner, platform)?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let worker = tokio::spawn(executor.run_with_network_changes());
    let result = async {
        let profile = ProfileRef::new(&uuid::Uuid::new_v4().to_string(), 1)?;
        handle.connect(owner, profile, ProtectionMode::WhileActive, config).await?;
        let mut snapshots = handle.snapshots.clone();
        let deadline = tokio::time::sleep(Duration::from_secs(60));
        tokio::pin!(deadline);
        let mut stopping = false;
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            lab::emit(serde_json::json!({ "event": "connection", "snapshot": snapshot }))?;
            if stopping && snapshot.phase == ConnectionPhase::Disconnected { break; }
            if snapshot.phase == ConnectionPhase::Failed {
                return Err(if snapshot.cleanup_required || snapshot.protection != ProtectionState::Off {
                    "The session failed. Inspect its snapshot and use explicit lab recovery."
                } else {
                    "The session failed with no owned network resources remaining. Inspect its snapshot and correct the prerequisites or profile before retrying."
                }.into());
            }
            tokio::select! {
                result = snapshots.changed() => { result.map_err(|_| "The session executor stopped unexpectedly.")?; }
                _ = async { tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {}, _ = &mut deadline => {} } }, if !stopping => {
                    let session = snapshot.session.ok_or("The session identity is missing.")?;
                    handle.disconnect(owner, session.id).await?;
                    stopping = true;
                }
            }
        }
        lab::emit(serde_json::json!({ "event": "stopped" }))?;
        Ok::<(), Box<dyn Error>>(())
    }.await;
    drop(handle);
    worker
        .await
        .map_err(|_| "The session executor failed; journaled recovery is required.")?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_selection_preserves_peers_and_requires_dns_and_authorized_families() {
        let source = include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", "192.0.2.2");
        let selected = vec!["10.8.0.0/24".into(), "fd00::/64".into()];
        let config =
            Configuration::parse(source.clone().into(), false, Some(selected.clone())).unwrap();
        assert_eq!(
            config.wireguard.peers()[0]
                .allowed_ips()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["0.0.0.0/0", "::/0"]
        );
        assert_eq!(
            config
                .routes
                .destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            selected
        );
        assert_eq!(
            LinuxPlatform::routing(&config).unwrap().mode,
            mastervpn_core::model::RoutingMode::Split
        );
        for values in [
            vec![],
            vec!["bad-cidr".into()],
            vec!["10.8.0.0/24".into(); 257],
        ] {
            assert!(Configuration::parse(source.clone().into(), false, Some(values)).is_err());
        }
        // The profile's resolver gets a host route when the selection leaves it out.
        let outside = Configuration::parse(
            source.clone().into(),
            false,
            Some(vec!["10.9.0.0/24".into()]),
        )
        .unwrap();
        assert_eq!(
            outside
                .routes
                .destinations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.8.0.1/32", "10.9.0.0/24"]
        );
        // A map that sends only names through the tunnel routes the resolver alone.
        let names = DomainSelection {
            tunnel: vec!["example.com".into()],
            ..DomainSelection::default()
        };
        let names_only = Configuration::parse_excluding(
            source.clone().into(),
            false,
            Some(Vec::new()),
            &[],
            Some(names),
        )
        .unwrap();
        assert_eq!(
            names_only.routes.destinations(),
            &["10.8.0.1/32".parse::<ipnet::IpNet>().unwrap()]
        );
        let direct_names = DomainSelection {
            direct: vec!["example.com".into()],
            ..DomainSelection::default()
        };
        assert!(
            Configuration::parse_excluding(
                source.clone().into(),
                false,
                Some(Vec::new()),
                &[],
                Some(direct_names),
            )
            .is_err()
        );
        let limited = source.replace("0.0.0.0/0, ::/0", "10.8.0.0/24, fd00::/64");
        assert!(
            Configuration::parse(limited.into(), false, Some(vec!["0.0.0.0/0".into()])).is_err()
        );
        // Without an IPv6 address the IPv6 part is blocked, not tunneled.
        let ipv4 = source.replace(", fd00::2/128", "");
        let narrowed = Configuration::parse(
            ipv4.clone().into(),
            false,
            Some(vec!["10.8.0.0/24".into(), "fd00::/64".into()]),
        )
        .unwrap();
        assert_eq!(
            narrowed.routes.destinations(),
            &["10.8.0.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
        assert_eq!(
            narrowed.routes.blocked(),
            &["fd00::/64".parse::<ipnet::IpNet>().unwrap()]
        );
        assert!(Configuration::parse(ipv4.into(), false, Some(vec!["fd00::/64".into()])).is_err());
    }

    #[tokio::test]
    async fn hostname_lookup_requires_approval_and_a_clean_session() {
        let source = include_str!("../../../../tests/fixtures/wireguard-test.conf");
        assert!(Configuration::parse(source.to_owned().into(), false, None).is_err());
        let config = Configuration::parse(source.to_owned().into(), true, None).unwrap();
        let (_sender, cancel) = watch::channel(false);
        assert!(matches!(
            config.endpoints(false, &cancel).await,
            Err(EngineError::ProtectionRetained)
        ));
        assert!(config.endpoints.get().is_none());
    }

    #[tokio::test]
    async fn retries_use_pinned_addresses_without_requiring_new_lookup_permission() {
        let source = include_str!("../../../../tests/fixtures/wireguard-test.conf");
        let (_sender, cancel) = watch::channel(false);
        let numeric = Configuration::parse(
            source.replace("vpn.example.com", "192.0.2.2").into(),
            false,
            None,
        )
        .unwrap();
        let expected = numeric.endpoints(false, &cancel).await.unwrap().to_vec();
        let resolved = Configuration::parse(source.to_owned().into(), true, None).unwrap();
        // The resolver has completed once; retained protection prevents any subsequent lookup.
        resolved.endpoints.set(expected.clone()).unwrap();
        assert_eq!(resolved.endpoints(false, &cancel).await.unwrap(), expected);
        assert_eq!(
            resolved.wireguard.peers()[0].endpoint().host(),
            "vpn.example.com"
        );
    }

    #[test]
    fn the_dns_choice_runs_the_forwarder_only_when_lookups_need_it() {
        let source = include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", "192.0.2.2")
            .replace("DNS = 10.8.0.1\n", "DNS = 10.8.0.1, corp.example\n");
        let parse = || {
            Configuration::parse(
                source.clone().into(),
                false,
                Some(vec!["10.8.0.0/24".into()]),
            )
            .unwrap()
        };
        let choice = |split, block_app_dns| mastervpn_core::model::DnsChoice {
            split,
            block_app_dns,
            ..Default::default()
        };
        // Every lookup through the tunnel needs no forwarder.
        assert!(parse().with_dns_choice(None).unwrap().domains.is_none());
        assert!(
            parse()
                .with_dns_choice(Some(choice(false, false)))
                .unwrap()
                .domains
                .is_none()
        );
        for (split, block) in [(true, false), (false, true)] {
            let config = parse().with_dns_choice(Some(choice(split, block))).unwrap();
            let state = config.domains.as_ref().unwrap();
            assert!(state.rules().is_empty());
            assert_eq!(state.lookup().split, split);
            assert_eq!(state.dns_summary().vpn_names, ["corp.example"]);
        }
        // WireGuard profiles name their own servers.
        let mut replaced = choice(true, false);
        replaced.servers = vec!["192.0.2.53".into()];
        assert!(parse().with_dns_choice(Some(replaced)).is_err());
    }

    #[test]
    fn added_resolvers_are_routed_or_guarded_and_must_suit_the_tunnel() {
        use crate::names::state::resolver_choice;
        use mastervpn_core::domain::DomainExit::{Direct, Tunnel};
        let parse = |address: &str, exit, fixed: &[&str]| {
            Configuration::parse_excluding(
                include_str!("../../../../tests/fixtures/wireguard-test.conf")
                    .replace("vpn.example.com", "192.0.2.2")
                    .replace("0.0.0.0/0, ::/0", "0.0.0.0/0")
                    .into(),
                false,
                Some(vec!["10.8.0.0/24".into()]),
                &[],
                (!fixed.is_empty()).then(|| DomainSelection {
                    fixed: fixed.iter().map(|value| value.to_string()).collect(),
                    ..Default::default()
                }),
            )
            .unwrap()
            .with_dns_choice(Some(resolver_choice(address, exit)))
        };
        // Through the tunnel: a host route from the start, so the guard
        // protects it too.
        let config = parse("192.0.2.53", Tunnel, &[]).unwrap();
        let host: ipnet::IpNet = "192.0.2.53/32".parse().unwrap();
        assert!(config.routes.destinations().contains(&host));
        let state = config.domains.as_ref().unwrap();
        assert!(!state.lookup().asks_direct());
        // Around it: no route, and the guard has the forwarder's pass.
        let config = parse("192.0.2.53", Direct, &[]).unwrap();
        assert!(!config.routes.destinations().contains(&host));
        assert!(config.domains.as_ref().unwrap().lookup().asks_direct());
        // Not carried, in a network wired to the tunnel, or the VPN's own.
        for (address, exit, fixed) in [
            ("2001:db8::53", Tunnel, &[][..]),
            ("10.8.0.53", Direct, &["10.8.0.0/24"][..]),
            ("10.8.0.1", Direct, &[][..]),
        ] {
            assert!(parse(address, exit, fixed).is_err(), "{address}");
        }
    }
}
