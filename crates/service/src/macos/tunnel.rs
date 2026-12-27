//! WireGuard session adapter for macOS. UNVERIFIED on a real Mac: see the
//! module root.
//!
//! [`MacTunnel`] implements the executor's `Platform` trait, so the shared
//! connection state machine drives it as it drives the Linux and Windows
//! adapters. The tunnel is `gotatun`, a userspace WireGuard, on a `utun`
//! device the controller creates itself.
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: pin other VPN software ([`super::other_vpns`]), refuse if a
//!    guard from an earlier session remains (`cleanupIncomplete`), look up
//!    hostname endpoints when the user approved it (no guard exists yet),
//!    journal the session.
//! 2. `ArmProtection`: load the pf anchor **before** any tunnel exists.
//! 3. `StartTunnel`: route the endpoints through the current default route,
//!    create the utun and start WireGuard, set addresses, MTU and routes,
//!    start the DNS forwarder when the session needs it, publish DNS, then
//!    permit the interface in the guard.
//! 4. `VerifyPolicy`: wait for a handshake, then check routes, DNS and guard.
//! 5. `CancelAndReconcile`: stop WireGuard (the kernel removes the utun and
//!    its routes), remove the endpoint routes and our DNS entry, withdraw the
//!    tunnel permit, and release the guard only when the state machine asks.
//!
//! With name rules, split DNS or blocking app DNS the forwarder
//! ([`crate::names::forwarder`]) is the only published DNS server and relays
//! to the profile's. Replacement DNS servers are refused: WireGuard profiles
//! name their own.
use super::{
    commands::is_utun,
    guard::{self, Guard, GuardError, Names, Policy, Scope, Tunnel},
    names::{self, MacHost},
    net, other_vpns,
    steps::Steps,
};
use crate::names::{darwin::LISTEN, forwarder::Forwarder, state::DomainState};
use crate::{
    executor::Depth,
    liveness::{Counters, Liveness},
    logging::step_failed,
    other_vpns::{OtherVpn, Pace, Yield},
    session_config::{Session, key},
    session_journal::{Journal, Record},
};
use gotatun::{
    device::{DefaultDeviceTransports, Device, Peer},
    noise::PresharedKey,
    tun::tun_async_device::TunDevice,
    x25519::{PublicKey, StaticSecret},
};
use mastervpn_core::connection::{
    Action, CounterSample, Effect, Event, HandshakeSample, ProfileRef, Verification,
    model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
};
use std::{
    net::IpAddr,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, task::JoinHandle};

/// The session input shared with the Windows controller.
pub type Configuration = Session;

/// 1500 less the WireGuard header and IPv6 outer header.
const DEFAULT_MTU: u16 = 1420;
const HANDSHAKE_WAIT: Duration = Duration::from_secs(45);
/// How often the first handshake is looked for.
const HANDSHAKE_POLL: Duration = Duration::from_millis(500);

impl Configuration {
    fn policy(&self, others: Vec<OtherVpn>) -> Policy {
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
            endpoints: self.endpoints().map(<[_]>::to_vec).unwrap_or_default(),
            tcp_endpoints: Vec::new(),
            esp: Vec::new(),
            gre: Vec::new(),
            local: self.local.clone(),
            block_dns: !self.dns.is_empty(),
            names: self.domains.as_ref().map(|state| Names {
                split: state.lookup().asks_direct(),
            }),
            others,
            dns_only: Vec::new(),
        }
    }

    /// What the tunnel's routes leave to other VPNs.
    fn yielded(&self) -> Yield {
        Yield::to(&self.other_vpns, &self.dns, self.domains.as_deref())
    }

    /// The domains other VPNs claim, sent to the forwarder.
    fn claims(&self) -> Vec<String> {
        self.domains
            .as_ref()
            .map(|state| state.other_vpn_domains())
            .unwrap_or_default()
    }

    /// What is published as the tunnel's DNS: the forwarder, else the
    /// profile's servers.
    fn published(&self) -> Vec<IpAddr> {
        if self.domains.is_some() {
            vec![IpAddr::V4(LISTEN)]
        } else {
            self.dns.clone()
        }
    }

    fn peers(&self) -> Result<Vec<Peer>, FailureCode> {
        let keys = self.keys()?;
        self.wireguard
            .peers()
            .iter()
            .zip(self.endpoints()?)
            .zip(keys.preshared)
            .map(|((peer, endpoint), preshared)| {
                let mut built =
                    Peer::new(PublicKey::from(*key(peer.public_key())?)).with_endpoint(*endpoint);
                for network in peer.allowed_ips() {
                    built = built.with_allowed_ip(
                        ipnetwork::IpNetwork::new(network.addr(), network.prefix_len())
                            .map_err(|_| FailureCode::UnsupportedConfiguration)?,
                    );
                }
                if let Some(preshared) = preshared {
                    built = built.with_preshared_key(PresharedKey::copy_from(&preshared));
                }
                built.keepalive = peer.persistent_keepalive();
                Ok(built)
            })
            .collect()
    }
}

struct Running {
    device: Device<DefaultDeviceTransports>,
    interface: String,
    forwarder: Option<Forwarder<MacHost>>,
    /// Ruled names looked up once the tunnel is permitted.
    priming: Option<JoinHandle<()>>,
}

pub struct MacTunnel {
    directory: PathBuf,
    journal: Option<Journal>,
    running: Option<Running>,
    guard: Option<Guard>,
    /// Hosts routed around the tunnel, so they can be removed again.
    endpoint_routes: Vec<IpAddr>,
    /// Handshake details from the last full check, shown between full checks.
    handshake: Option<HandshakeSample>,
    liveness: Liveness,
}

impl MacTunnel {
    /// `journal` is absent only in tests that have no data directory.
    pub fn new(directory: PathBuf, journal: Option<Journal>) -> Self {
        Self {
            directory,
            journal,
            running: None,
            guard: None,
            endpoint_routes: Vec::new(),
            handshake: None,
            liveness: Liveness::default(),
        }
    }

    async fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
    ) -> Result<Event, FailureCode> {
        if self.guard.is_none()
            && guard::retained()
                .await
                .map_err(|_| FailureCode::EngineFailed)?
        {
            // An earlier session's guard is still loaded: an explicit
            // Disconnect (or "restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if let Some(journal) = &self.journal {
            let record =
                Record::new(session, profile).map_err(|_| FailureCode::CleanupIncomplete)?;
            journal
                .write(&record)
                .map_err(|_| FailureCode::CleanupIncomplete)?;
        }
        Ok(Event::Prepared)
    }

    /// Looks hostnames up before any guard exists, and only when the user
    /// approved it for this session.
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

    async fn arm(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let policy = config.policy(other_vpns::guarded(&config.other_vpns)?);
            let guard =
                Guard::arm(&policy, &self.directory)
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

    async fn start(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        let Some(guard) = self.guard.as_mut() else {
            return Err(FailureCode::ProtectionLost);
        };
        // A retained tunnel from a failed attempt is replaced, never reused,
        // and its number may go to another program.
        guard
            .revoke_tunnel()
            .await
            .map_err(|_| FailureCode::ProtectionLost)?;
        self.stop_tunnel().await;
        // Someone else may have changed it since it was armed.
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        self.liveness = Liveness::default();
        self.handshake = None;
        let failed = |error: std::io::Error| {
            crate::log_error!("tunnel", "Setting up the tunnel failed: {error}");
            FailureCode::PolicyVerificationFailed
        };

        // The endpoints must keep using the physical route once ours exist.
        for endpoint in config.endpoints()? {
            let ip = endpoint.ip();
            if !net::needs_endpoint_route(ip) || self.endpoint_routes.contains(&ip) {
                continue;
            }
            let via = net::physical_default(ip.is_ipv6())
                .await
                .map_err(|_| FailureCode::PeerUnreachable)?
                .ok_or(FailureCode::PeerUnreachable)?;
            net::add_endpoint_route(&self.directory, ip, &via)
                .await
                .map_err(failed)?;
            // Listed only once it exists, so a retry tries a failed one again.
            self.endpoint_routes.push(ip);
        }

        let keys = config.keys()?;
        let not_created = step_failed("Creating the tunnel interface", FailureCode::EngineFailed);
        let tun = TunDevice::from_name("utun").map_err(&not_created)?;
        let interface = tun.name().map_err(&not_created)?;
        if !is_utun(&interface) {
            return Err(FailureCode::EngineFailed);
        }
        let mut builder = gotatun::device::build()
            .with_default_udp()
            .with_ip(tun)
            .with_private_key(StaticSecret::from(*keys.private))
            .with_peers(config.peers()?);
        if let Some(port) = config.wireguard.listen_port() {
            builder = builder.with_listen_port(port);
        }
        let device = builder
            .build()
            .await
            .map_err(|error| match error {
                // Its own text has the profile's port.
                gotatun::device::Error::Bind(error, _) => error.to_string(),
                error => error.to_string(),
            })
            .map_err(step_failed(
                "Starting WireGuard on the tunnel interface",
                FailureCode::EngineFailed,
            ))?;
        // Recorded at once, so a failure below still tears the tunnel down.
        let running = self.running.insert(Running {
            device,
            interface: interface.clone(),
            forwarder: None,
            priming: None,
        });

        net::configure_interface(
            &interface,
            config.wireguard.addresses(),
            config.wireguard.mtu().unwrap_or(DEFAULT_MTU),
        )
        .await
        .map_err(failed)?;
        let yielded = config.yielded();
        for destination in yielded.destinations(&config.routes) {
            net::add_route(&interface, destination)
                .await
                .map_err(failed)?;
        }
        if let Some(state) = &config.domains {
            let host = MacHost::new(Some(&interface), Some(&interface), &self.directory)
                .map_err(failed)?;
            running.forwarder = Some(
                names::start_forwarder(state, &config.dns, host)
                    .await
                    .map_err(failed)?,
            );
        }
        net::set_dns(
            &config.published(),
            config.wireguard.dns_search_domains(),
            &config.claims(),
            std::slice::from_ref(&interface),
        )
        .map_err(failed)?;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit(
                vec![Tunnel {
                    interface: interface.clone(),
                    addresses: config
                        .wireguard
                        .addresses()
                        .iter()
                        .map(|address| address.addr())
                        .collect(),
                }],
                yielded.dns_only(),
            )
            .await
            .map_err(|error| {
                crate::log_error!("guard", "The guard could not permit the tunnel: {error}");
                FailureCode::ProtectionLost
            })?;
        if let (Some(state), Some(running)) = (&config.domains, self.running.as_mut()) {
            running.priming = Some(names::prime(state.clone()));
        }
        Ok(Event::TunnelStarted)
    }

    async fn verify(&mut self, config: &Configuration, mut cancel: watch::Receiver<bool>) -> Event {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_WAIT;
        let mut looks = Pace::start();
        let sample = loop {
            if looks.due()
                && let Err(code) =
                    other_vpns::recheck(&config.other_vpns, self.guard.as_mut()).await
            {
                return Event::Failed(code);
            }
            match self.sample(config).await {
                Ok(sample) if sample.handshake.is_some_and(|h| h.handshaken_peers > 0) => {
                    break sample;
                }
                Ok(_) => {}
                Err(code) => return Event::Failed(code),
            }
            if tokio::time::Instant::now() >= deadline {
                return Event::Failed(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Event::Failed(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(HANDSHAKE_POLL) => {}
            }
        };
        if let Err(code) = self.check_others(config).await {
            return Event::Failed(code);
        }
        if let Err(code) = self.check(config).await {
            return Event::Failed(code);
        }
        self.liveness = Liveness::default();
        self.handshake = sample.handshake;
        Event::Verified(Verification {
            tunnel_established: true,
            routes_verified: true,
            // The entry is published and the guard blocks every other
            // resolver; whether macOS prefers it is qualified separately.
            dns_verified: true,
            ipv6_verified: true,
            protection: ProtectionState::Enforcing,
            statistics: Some(sample),
            interface_luid: None,
        })
    }

    async fn guard_intact(&self) -> bool {
        guard::intact(self.guard.as_ref()).await
    }

    /// Guard, routes and DNS, as asked of the live session.
    async fn check(&self, config: &Configuration) -> Result<(), FailureCode> {
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        let routed = net::routes_on(
            &running.interface,
            &config.yielded().destinations(&config.routes),
        )
        .await
        .map_err(|error| {
            crate::log_error!("tunnel", "Reading routes failed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        if !routed {
            crate::log_error!(
                "tunnel",
                "Traffic is not routed through {}.",
                running.interface
            );
            return Err(FailureCode::PolicyVerificationFailed);
        }
        if let Some(state) = &config.domains {
            names::check(state, running.forwarder.as_ref()).await?;
        }
        if !config.dns.is_empty() {
            let published = net::dns_published(&config.published(), &config.claims())
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            if !published {
                crate::log_error!("tunnel", "The published DNS differs from the session's.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
        }
        Ok(())
    }

    async fn check_others(&mut self, config: &Configuration) -> Result<(), FailureCode> {
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let links = [running.interface.clone()];
        other_vpns::check(&config.other_vpns, &links, self.guard.as_mut()).await
    }

    async fn sample(&self, config: &Configuration) -> Result<CounterSample, FailureCode> {
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let peers = running
            .device
            .read(async |device| device.peers().await)
            .await;
        let now = SystemTime::now();
        let latest = peers
            .iter()
            .filter_map(|p| p.stats.last_handshake)
            .filter_map(|elapsed| now.checked_sub(elapsed))
            .filter_map(|at| at.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .max();
        Ok(CounterSample {
            received_bytes: peers.iter().map(|p| p.stats.rx_bytes as u64).sum(),
            sent_bytes: peers.iter().map(|p| p.stats.tx_bytes as u64).sum(),
            handshake: Some(HandshakeSample {
                handshaken_peers: peers
                    .iter()
                    .filter(|p| p.stats.last_handshake.is_some())
                    .count() as u32,
                peer_count: config.wireguard.peers().len() as u32,
                latest_unix_seconds: latest,
            }),
            latency: None,
            direct: None,
        })
    }

    /// A network change can take the endpoint's host route away with its
    /// interface, or leave it pointing at the old gateway. WireGuard would then
    /// send into its own tunnel, so each endpoint is pointed at the current
    /// physical default route again. With no default route there is nothing
    /// to point at; the liveness check reports the peer unreachable.
    async fn keep_endpoint_routes(&self) -> Result<(), FailureCode> {
        let failed = |error: std::io::Error| {
            crate::log_error!("tunnel", "Repairing an endpoint route failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        for &endpoint in &self.endpoint_routes {
            // No default route, or only another tunnel's: nothing physical to
            // point at, and the liveness check reports the peer unreachable.
            let Some(physical) = net::physical_default(endpoint.is_ipv6())
                .await
                .map_err(failed)?
            else {
                continue;
            };
            if net::route_to(endpoint).await.map_err(failed)?.as_ref() != Some(&physical) {
                crate::log_info!(
                    "tunnel",
                    "The network changed; routing {endpoint} through {} again.",
                    physical.interface
                );
                net::add_endpoint_route(&self.directory, endpoint, &physical)
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(())
    }

    /// Stops WireGuard. The kernel then removes the utun and every route on it.
    async fn stop_tunnel(&mut self) {
        if let Some(running) = self.running.take() {
            if let Some(priming) = running.priming {
                priming.abort();
            }
            // The forwarder goes first: its upstream sockets use the utun.
            if let Some(forwarder) = running.forwarder {
                forwarder.stop().await;
            }
            running.device.stop().await;
        }
    }

    /// Remove owned tunnel resources; keep the guard unless told to release.
    async fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // Before anything that can fail, and before the utun closes.
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel().await?;
        }
        self.stop_tunnel().await;
        self.handshake = None;
        // Includes routes a killed controller recorded before this one started.
        self.endpoint_routes.clear();
        let mut steps = Steps::default();
        let routes = net::delete_recorded_endpoint_routes(&self.directory).await;
        steps.note("server routes", routes);
        steps.note("DNS entry", net::remove_dns());
        let names = names::remove_owned(&self.directory).await;
        steps.note("name rules", names);
        // The guard outlives whatever is left.
        steps.finish()?;
        if release_protection {
            // A restarted controller has no guard object, only rules.
            super::lockdown::release_session(self.guard.take(), &self.directory).await?;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        // Without a guard object, rules may still be retained from an earlier run.
        if self.guard.is_some() || guard::retained().await.unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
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

impl crate::executor::Platform for MacTunnel {
    type Configuration = Configuration;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        guard::withdraw_permits(self.guard.as_mut(), &self.directory).await
    }

    fn routing(config: &Configuration) -> Option<SessionRouting> {
        if let Some(state) = &config.domains {
            return Some(SessionRouting {
                other_vpns: config.other_vpns.summary(),
                ..DomainState::session_routing(&config.routes, Some(state), &config.dns)
            });
        }
        let mut routing = config.routes.summary();
        routing.other_vpns = config.other_vpns.summary();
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
                    other_vpns::pin_found(&config.other_vpns, self.guard.as_mut()).await?;
                    self.resolve(config, &cancel).await?;
                    self.prepare(effect.attempt.session_id(), profile).await
                }
                .await
            }
            Action::ArmProtection => self.arm(config).await,
            Action::StartTunnel => self.start(config).await,
            Action::VerifyPolicy => return self.verify(config, cancel).await,
            // The executor owns timers and response dispatch; WireGuard has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && !guard::retained().await.unwrap_or(true)
        {
            // Failed before anything was loaded: leave no trace of the session.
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
        if (depth == Depth::Full || !connected) && !self.guard_intact().await {
            return Err(FailureCode::ProtectionLost);
        }
        if !connected {
            if let Some(config) = config {
                other_vpns::recheck(&config.other_vpns, self.guard.as_mut()).await?;
            }
            return Ok(None);
        }
        let config = config.ok_or(FailureCode::CleanupIncomplete)?;
        let mut sample = self.sample(config).await?;
        if depth == Depth::Counters {
            sample.handshake = self.handshake;
            return Ok(Some(sample));
        }
        // First: a conflict explains whatever else it breaks, and the server
        // must not be routed through another VPN.
        self.check_others(config).await?;
        self.keep_endpoint_routes().await?;
        self.check(config).await?;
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
        assert_eq!(
            full.policy(Vec::new()).scope == Scope::Full,
            full.routes.is_full_tunnel()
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
            split.policy(Vec::new()).scope,
            Scope::Protected(_)
        ));
        assert_eq!(split.policy(Vec::new()).endpoints.len(), 1);
    }

    #[test]
    fn peers_carry_endpoint_allowed_ips_and_keepalive() {
        let config =
            Configuration::parse_excluding(source("192.0.2.2"), false, None, &[], None, None)
                .unwrap();
        let peers = config.peers().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoint, Some("192.0.2.2:51820".parse().unwrap()));
        assert!(!peers[0].allowed_ips.is_empty());
    }
}
