//! WireGuard session adapter for Windows.
//!
//! [`WindowsTunnel`] implements the executor's `Platform` trait, so the shared
//! connection state machine in `mastervpn_core::connection` drives it the same
//! way it drives `LinuxPlatform` (`crates/service/src/wireguard/session.rs`).
//!
//! Sequence per attempt, as on Linux:
//!
//! 1. `Prepare`: pin other VPN software ([`super::other_vpns`]), refuse if
//!    filters from an earlier session remain (`cleanupIncomplete`), look up
//!    hostname endpoints through the system resolver when the user approved it
//!    (no guard exists yet, exactly as on Linux), journal the session, load the
//!    signed `wireguard.dll`.
//! 2. `ArmProtection`: install the WFP guard **before** any adapter exists.
//! 3. `StartTunnel`: create the adapter, set keys/peers, addresses, metric,
//!    routes and DNS, bring it up, then permit its LUID in the guard.
//! 4. `VerifyPolicy`: wait for a handshake and check routes, that Windows
//!    follows them, and the guard.
//! 5. `CancelAndReconcile`: withdraw the tunnel permit, close the adapter
//!    (Windows removes its addresses and routes), and release the guard only
//!    when the state machine asks (explicit Disconnect).
//!
//! With name rules, split DNS or blocking app DNS the forwarder
//! ([`crate::names::forwarder`], host [`super::names`]) is the only published
//! DNS server and relays to the profile's servers through the tunnel; it is
//! started before DNS is published and stopped before the adapter closes.
//! WireGuard profiles name their own DNS servers, so replacements are refused.
//!
//! The Win32 calls are short and synchronous; they run on the executor task.
//! A WFP transaction can wait up to five seconds for another holder.

use super::{
    names::{self, WinHost},
    net, other_vpns,
    ras::PublishedDns,
    route_check,
    store::{Journal, Record},
    wfp::{self, Endpoint, Guard, Others, Persistence, Policy, Scope},
    wireguard_nt::{self, Adapter, Library},
};
use crate::{
    executor::Depth,
    interface_end,
    latency::Probe,
    liveness::{Counters, Liveness},
    logging::step_failed,
    names::{forwarder::Forwarder, state::DomainState},
    other_vpns::{Pace, Yield},
};
use ipnet::IpNet;
use mastervpn_core::connection::{
    Action, CounterSample, Effect, Event, HandshakeSample, ProfileRef, Verification,
    model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use windows_sys::{
    Win32::Networking::WinSock::{AF_INET, AF_INET6},
    core::GUID,
};

/// Fixed adapter identity so a guarded retry reuses the same interface GUID.
pub(super) const ADAPTER_GUID: GUID = GUID::from_u128(0x07a7f650_7053_4106_a947_f39c4b1c94f2);
const ADAPTER_NAME: &str = "MasterVPN";

/// The session input shared with the macOS controller.
pub type Configuration = crate::session_config::Session;

impl Configuration {
    fn policy(&self, others: Others) -> Policy {
        Policy {
            scope: if self.routes.is_full_tunnel() {
                Scope::Full
            } else {
                Scope::Protected(
                    self.routes
                        .destinations()
                        .iter()
                        .chain(self.routes.blocked())
                        .copied()
                        .collect(),
                )
            },
            endpoints: self
                .endpoints()
                .map(|endpoints| endpoints.iter().copied().map(Endpoint::wireguard).collect())
                .unwrap_or_default(),
            local: self.local.clone(),
            others,
            incoming: self.routes.admits_incoming(),
        }
    }

    /// What the tunnel's routes leave to other VPNs.
    fn yielded(&self) -> Yield {
        Yield::to(&self.other_vpns, &self.dns, self.domains.as_deref())
    }

    /// What is published as the tunnel's DNS: the forwarder, else the
    /// profile's servers.
    fn published(&self) -> Vec<IpAddr> {
        if self.domains.is_some() {
            vec![IpAddr::V4(names::LISTEN)]
        } else {
            self.dns.clone()
        }
    }

    /// WireGuardNT wants raw keys.
    fn interface(&self) -> Result<wireguard_nt::Interface, FailureCode> {
        let endpoints = self.endpoints()?;
        let keys = self.keys()?;
        let peers = self
            .wireguard
            .peers()
            .iter()
            .zip(endpoints)
            .zip(keys.preshared)
            .map(|((peer, endpoint), preshared_key)| {
                Ok(wireguard_nt::Peer {
                    public_key: *crate::session_config::key(peer.public_key())?,
                    preshared_key,
                    endpoint: *endpoint,
                    persistent_keepalive: peer.persistent_keepalive(),
                    allowed_ips: peer.allowed_ips().to_vec(),
                })
            })
            .collect::<Result<Vec<_>, FailureCode>>()?;
        Ok(wireguard_nt::Interface {
            private_key: keys.private,
            listen_port: self.wireguard.listen_port(),
            peers,
        })
    }
}

pub struct WindowsTunnel {
    persistence: Persistence,
    library: Option<Arc<Library>>,
    adapter: Option<Adapter>,
    /// The routes made on `adapter`.
    routes: Vec<IpNet>,
    guard: Option<Guard>,
    /// The DNS servers set on the tunnel's interface, until they are gone.
    dns: Option<PublishedDns>,
    journal: Journal,
    /// Handshake details from the last full check, shown between full checks.
    handshake: Option<HandshakeSample>,
    liveness: Liveness,
    /// Measures latency to the profile's DNS servers while the adapter is up.
    latency: Option<Probe>,
    /// The DNS forwarder, with name rules, split DNS or blocking app DNS.
    forwarder: Option<Forwarder<WinHost>>,
    /// Flushing the system's cache and looking up ruled names at connect.
    priming: Option<JoinHandle<()>>,
    /// Where learned direct routes are recorded.
    directory: PathBuf,
}

impl WindowsTunnel {
    /// `directory` is the service's data directory.
    pub fn new(directory: &Path) -> Self {
        Self {
            // Mirrors the Linux guard surviving a controller crash. See wfp.rs.
            persistence: Persistence::UntilReboot,
            library: None,
            adapter: None,
            routes: Vec::new(),
            guard: None,
            dns: None,
            journal: Journal::in_directory(directory),
            handshake: None,
            liveness: Liveness::default(),
            latency: None,
            forwarder: None,
            priming: None,
            directory: directory.to_owned(),
        }
    }

    /// Stops the forwarder (its upstream sockets use the adapter) and the
    /// lookups at connect.
    async fn stop_names(&mut self) {
        if let Some(priming) = self.priming.take() {
            priming.abort();
        }
        if let Some(forwarder) = self.forwarder.take() {
            forwarder.stop().await;
        }
    }

    fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
        config: &Configuration,
    ) -> Result<(), FailureCode> {
        if self.guard.is_none()
            && wfp::retained().map_err(step_failed(
                "Looking for an earlier session's guard",
                FailureCode::EngineFailed,
            ))?
        {
            // An earlier session's guard is still installed: an explicit
            // Disconnect (or "Restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        let record = Record::new(session, profile).map_err(|_| FailureCode::CleanupIncomplete)?;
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
        if self.library.is_none() {
            let library = Library::load_beside_executable().map_err(|error| {
                crate::log_error!("engine", "WireGuardNT could not be loaded: {error}");
                FailureCode::EngineFailed
            })?;
            self.library = Some(library);
        }
        let _ = config;
        Ok(())
    }

    /// Looks hostnames up before any guard exists, as Linux does, and only when
    /// the user approved it for this session.
    async fn resolve(
        &self,
        config: &Configuration,
        cancel: &watch::Receiver<bool>,
    ) -> Result<(), FailureCode> {
        if config.endpoints.get().is_some() {
            return Ok(());
        }
        if self.guard.is_some() {
            // Never resolve through, or weaken, a retained policy.
            return Err(FailureCode::CleanupIncomplete);
        }
        let resolved = crate::bootstrap::resolve(&config.wireguard, cancel).await?;
        config
            .endpoints
            .set(resolved)
            .map_err(|_| FailureCode::EndpointResolutionFailed)
    }

    fn arm(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let policy = config.policy(other_vpns::guarded(&config.other_vpns)?);
            super::lockdown::arm_session(&policy, self.persistence, &mut self.guard)
                .map_err(wfp::not_armed)?;
        }
        Ok(Event::ProtectionArmed)
    }

    async fn start(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            return Err(FailureCode::ProtectionLost);
        }
        let library = self.library.clone().ok_or(FailureCode::EngineFailed)?;
        // A retained adapter from a failed attempt is replaced, never reused.
        let ended = interface_end::end(self).await;
        wfp::begin_attempt(ended, || self.guard.as_ref().is_some_and(Guard::verify))?;
        self.liveness = Liveness::default();
        self.handshake = None;
        let adapter = Adapter::create(library, ADAPTER_NAME, &ADAPTER_GUID).map_err(
            step_failed("Creating the tunnel adapter", FailureCode::EngineFailed),
        )?;
        adapter
            .configure(&config.interface()?)
            .map_err(step_failed(
                "Configuring WireGuard on the tunnel adapter",
                FailureCode::EngineFailed,
            ))?;
        let luid = adapter.luid();
        let addresses: Vec<IpAddr> = config
            .wireguard
            .addresses()
            .iter()
            .map(|address| address.addr())
            .collect();
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .protect_tunnel(luid, &addresses)
            .map_err(step_failed(
                "Protecting the tunnel's addresses",
                FailureCode::ProtectionLost,
            ))?;
        net::refuse_autoconfiguration(luid).map_err(step_failed(
            "Turning router discovery off on the tunnel adapter",
            FailureCode::PolicyVerificationFailed,
        ))?;
        for address in config.wireguard.addresses() {
            net::add_address(luid, *address).map_err(step_failed(
                "Setting the tunnel's addresses",
                FailureCode::PolicyVerificationFailed,
            ))?;
        }
        let metric_failed = step_failed(
            "Setting the tunnel's interface metric",
            FailureCode::PolicyVerificationFailed,
        );
        net::set_interface_metric(luid, AF_INET, 0).map_err(&metric_failed)?;
        if config
            .wireguard
            .addresses()
            .iter()
            .any(|a| a.addr().is_ipv6())
        {
            net::set_interface_metric(luid, AF_INET6, 0).map_err(&metric_failed)?;
        }
        let yielded = config.yielded();
        self.routes =
            net::add_routes(luid, &yielded.destinations(&config.routes)).map_err(step_failed(
                "Adding the tunnel's routes",
                FailureCode::PolicyVerificationFailed,
            ))?;
        if let Some(state) = &config.domains {
            let logged = |error: std::io::Error| {
                crate::log_error!("tunnel", "The DNS forwarder could not start: {error}");
                FailureCode::PolicyVerificationFailed
            };
            let addresses = config.wireguard.addresses();
            let host = WinHost::new(
                luid,
                net::index_of(luid).map_err(logged)?,
                (
                    addresses.iter().any(|a| a.addr().is_ipv4()),
                    addresses.iter().any(|a| a.addr().is_ipv6()),
                ),
                names::application_id().map_err(logged)?,
                self.persistence,
                &self.directory,
            )
            .map_err(logged)?;
            self.forwarder = Some(
                names::start_forwarder(state, &config.dns, host)
                    .await
                    .map_err(logged)?,
            );
        }
        let dns =
            self.dns.insert(
                PublishedDns::set(luid, &config.published()).map_err(step_failed(
                    "Setting the tunnel's DNS servers",
                    FailureCode::PolicyVerificationFailed,
                ))?,
            );
        adapter.set_up(true).map_err(step_failed(
            "Bringing the tunnel adapter up",
            FailureCode::EngineFailed,
        ))?;
        dns.confirm().await.map_err(step_failed(
            "Confirming the tunnel's DNS servers",
            FailureCode::PolicyVerificationFailed,
        ))?;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit_tunnel(luid, &yielded.dns_only())
            .map_err(step_failed(
                "Permitting the tunnel in the guard",
                FailureCode::ProtectionLost,
            ))?;
        self.adapter = Some(adapter);
        self.latency = net::index_of(luid)
            .ok()
            .and_then(|index| Probe::start(index, &config.dns));
        if let Some(state) = &config.domains {
            self.priming = Some(names::prime(state.clone()));
        }
        Ok(Event::TunnelStarted)
    }

    async fn verify(&mut self, config: &Configuration, mut cancel: watch::Receiver<bool>) -> Event {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let mut looks = Pace::start();
        loop {
            if looks.due()
                && let Err(code) = other_vpns::recheck(&config.other_vpns, self.guard.as_mut())
            {
                return Event::Failed(code);
            }
            match self.check(config) {
                Ok(Some(statistics)) => {
                    if let Some(state) = &config.domains
                        && let Err(code) = names::check(state, self.forwarder.as_ref()).await
                    {
                        return Event::Failed(code);
                    }
                    if let Err(code) = self.check_others(config) {
                        return Event::Failed(code);
                    }
                    if let Err(code) = self.routes_followed(config).await {
                        return Event::Failed(code);
                    }
                    self.liveness = Liveness::default();
                    self.handshake = statistics.handshake;
                    return Event::Verified(Verification {
                        tunnel_established: true,
                        routes_verified: true,
                        // Read back when it was set; off-tunnel DNS is
                        // blocked by the guard.
                        dns_verified: true,
                        ipv6_verified: true,
                        protection: ProtectionState::Enforcing,
                        statistics: Some(statistics),
                        interface_luid: self
                            .adapter
                            .as_ref()
                            .map(|adapter| net::luid_value(adapter.luid())),
                    });
                }
                Ok(None) => {}
                Err(code) => return Event::Failed(code),
            }
            if tokio::time::Instant::now() >= deadline {
                return Event::Failed(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Event::Failed(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    fn guard_intact(&self) -> bool {
        wfp::intact(self.guard.as_ref())
    }

    fn check_others(&mut self, config: &Configuration) -> Result<(), FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        other_vpns::check(
            &config.other_vpns,
            adapter.luid(),
            self.guard.as_mut(),
            config.domains.as_deref(),
        )
    }

    /// The routes made for the session are still on its adapter.
    fn check_routes(&self, adapter: &Adapter) -> Result<(), FailureCode> {
        let present = net::routes_on(adapter.luid()).map_err(step_failed(
            "Reading the tunnel's routes",
            FailureCode::PolicyVerificationFailed,
        ))?;
        if self.routes.iter().all(|route| present.contains(route)) {
            Ok(())
        } else {
            Err(FailureCode::PolicyVerificationFailed)
        }
    }

    /// The adapter leads only where the session has it lead, and Windows
    /// follows it there.
    async fn routes_followed(&self, config: &Configuration) -> Result<(), FailureCode> {
        let luid = self
            .adapter
            .as_ref()
            .ok_or(FailureCode::EngineFailed)?
            .luid();
        let addresses = config.wireguard.addresses();
        route_check::only_ours(luid, addresses, &self.routes, config.domains.as_deref()).await?;
        route_check::followed(luid, &self.routes).await
    }

    /// `Ok(None)` until the first handshake.
    fn check(&self, config: &Configuration) -> Result<Option<CounterSample>, FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        self.check_routes(adapter)?;
        let sample = self.sample(config)?;
        Ok(sample
            .handshake
            .is_some_and(|h| h.handshaken_peers > 0)
            .then_some(sample))
    }

    fn sample(&self, config: &Configuration) -> Result<CounterSample, FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        let peers = adapter.statistics().map_err(step_failed(
            "Reading WireGuard's statistics",
            FailureCode::EngineFailed,
        ))?;
        let handshaken = peers.iter().filter(|p| p.last_handshake.is_some()).count();
        Ok(CounterSample {
            received_bytes: peers.iter().map(|p| p.rx_bytes).sum(),
            sent_bytes: peers.iter().map(|p| p.tx_bytes).sum(),
            handshake: Some(HandshakeSample {
                handshaken_peers: handshaken as u32,
                peer_count: config.wireguard.peers().len() as u32,
                latest_unix_seconds: peers.iter().filter_map(|p| p.last_handshake).max(),
            }),
            latency: self.latency.as_ref().and_then(Probe::latest),
            direct: None,
        })
    }

    /// Remove owned tunnel resources; keep the guard unless told to release.
    async fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        interface_end::end(self).await?;
        if let Some(dns) = &self.dns {
            dns.confirm_gone()?;
            self.dns = None;
        }
        // Learned direct routes are on the physical interface.
        names::remove_owned(&self.directory)?;
        self.handshake = None;
        if release_protection {
            // Without a guard object (a restarted service), only filters remain.
            super::lockdown::release_session(self.guard.take())?;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        // Without a guard object, filters may still be retained from an earlier run.
        if self.guard.is_some() || wfp::retained().unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
        self.forget_session()?;
        Ok(ProtectionState::Off)
    }

    /// No filters and no adapter remain: nothing is left to recover or to block
    /// an upgrade.
    fn forget_session(&self) -> std::io::Result<()> {
        self.journal.clear()?;
        super::store::set_session_flag(false)
    }
}

impl interface_end::Engine for WindowsTunnel {
    fn withdraw_permits(&mut self) -> std::io::Result<()> {
        self.guard.as_mut().map_or(Ok(()), Guard::revoke_tunnel)
    }

    async fn remove_interface(&mut self) -> std::io::Result<()> {
        self.stop_names().await;
        self.latency = None;
        // Closing the adapter removes its addresses, routes and DNS settings.
        self.adapter = None;
        Ok(())
    }
}

impl crate::executor::Platform for WindowsTunnel {
    type Configuration = Configuration;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        wfp::withdraw_permits(self.guard.as_mut()).await
    }

    fn routing(config: &Configuration) -> Option<SessionRouting> {
        if let Some(state) = &config.domains {
            return Some(SessionRouting {
                other_vpns: config.other_vpns.summary(),
                ..DomainState::session_routing(&config.routes, Some(state), &config.dns)
            });
        }
        let mut routing = config.routes.summary();
        routing.dns = Some(SessionDns {
            tunnel: config
                .dns
                .iter()
                .map(|address| ResolverActivity {
                    address: address.to_string(),
                    ..Default::default()
                })
                .collect(),
            vpn_names: config.wireguard.dns_search_domains().to_vec(),
            ..Default::default()
        });
        routing.other_vpns = config.other_vpns.summary();
        Some(routing)
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(error) => {
                    crate::log_error!("tunnel", "Cleaning up the session failed: {error}");
                    Event::Failed(FailureCode::CleanupIncomplete)
                }
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { profile } => {
                async {
                    // Before any lookup: beside a conflict nothing is asked.
                    let link = self.adapter.as_ref().map(Adapter::luid);
                    other_vpns::pin_found(&config.other_vpns, link, self.guard.as_mut())?;
                    self.resolve(config, &cancel).await?;
                    self.prepare(effect.attempt.session_id(), profile, config)?;
                    Ok(Event::Prepared)
                }
                .await
            }
            Action::ArmProtection => self.arm(config),
            Action::StartTunnel => self.start(config).await,
            Action::VerifyPolicy => return self.verify(config, cancel).await,
            // The executor owns timers and response dispatch; WireGuard has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && !wfp::retained().unwrap_or(true)
        {
            // Failed before anything was installed: leave no trace of the session.
            let _ = self.forget_session();
        }
        result.unwrap_or_else(Event::Failed)
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Configuration>,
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
        let mut sample = self.sample(config)?;
        if depth == Depth::Counters {
            sample.handshake = self.handshake;
            return Ok(Some(sample));
        }
        // First: a conflict explains whatever else it breaks.
        self.check_others(config)?;
        self.check_routes(self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?)?;
        self.routes_followed(config).await?;
        if let Some(state) = &config.domains {
            names::check(state, self.forwarder.as_ref()).await?;
        }
        let handshake = sample.handshake.ok_or(FailureCode::PeerUnreachable)?;
        if handshake.handshaken_peers == 0
            || self.liveness.unreachable(
                Instant::now(),
                Counters {
                    received_bytes: sample.received_bytes,
                    sent_bytes: sample.sent_bytes,
                    latest_handshake: handshake.latest_unix_seconds,
                },
                false,
            )
        {
            return Err(FailureCode::PeerUnreachable);
        }
        self.handshake = sample.handshake;
        Ok(Some(sample))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn source(endpoint: &str) -> Zeroizing<String> {
        include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", endpoint)
            .into()
    }

    #[test]
    fn selected_destinations_become_protected_and_full_tunnel_is_detected() {
        let full =
            Configuration::parse_excluding(source("192.0.2.2"), false, None, &[], None, None)
                .unwrap();
        assert!(
            matches!(full.policy(Others::default()).scope, Scope::Full)
                == full.routes.is_full_tunnel()
        );
        let split = Configuration::parse_excluding(
            source("192.0.2.2"),
            false,
            Some(vec!["10.8.0.0/24".into()]),
            &[],
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            split.policy(Others::default()).scope,
            Scope::Protected(_)
        ));
        assert_eq!(split.policy(Others::default()).endpoints.len(), 1);
    }
}
