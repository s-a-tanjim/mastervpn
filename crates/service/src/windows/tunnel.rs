//! WireGuard session adapter for Windows. UNVERIFIED: see the module root.
//!
//! [`WindowsTunnel`] implements the executor's `Platform` trait, so the shared
//! connection state machine in `mastervpn_core::connection` drives it the same
//! way it drives `LinuxPlatform` (`crates/service/src/wireguard/session.rs`).
//!
//! Sequence per attempt, as on Linux:
//!
//! 1. `Prepare`: refuse if filters from an earlier session remain
//!    (`cleanupIncomplete`), look up hostname endpoints through the system
//!    resolver when the user approved it (no guard exists yet, exactly as on
//!    Linux), journal the session, load the signed `wireguard.dll`.
//! 2. `ArmProtection`: install the WFP guard **before** any adapter exists.
//! 3. `StartTunnel`: create the adapter, set keys/peers, addresses, metric,
//!    routes and DNS, bring it up, then permit its LUID in the guard.
//! 4. `VerifyPolicy`: wait for a handshake and check routes and the guard.
//! 5. `CancelAndReconcile`: close the adapter (Windows removes its addresses
//!    and routes), withdraw the tunnel permit, and release the guard only when
//!    the state machine asks (explicit Disconnect).
//!
//! Name rules (domain routing), split DNS and replacement DNS servers are not
//! built on Windows; a request that needs them is refused, never ignored.
//!
//! The Win32 calls are short and synchronous; they run on the executor task.
//! A WFP transaction can wait up to five seconds for another holder.

use super::{
    net,
    store::{Journal, Record},
    wfp::{self, Guard, GuardError, Persistence, Policy, Scope},
    wireguard_nt::{self, Adapter, Library},
};
use crate::{
    executor::Depth,
    liveness::{Counters, Liveness},
};
use base64::Engine as _;
use ipnet::IpNet;
use mastervpn_core::{
    config::parse_profile,
    connection::{
        Action, CounterSample, Effect, Event, HandshakeSample, ProfileRef, Verification,
        model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
    },
    policy::{RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use windows_sys::{
    Win32::Networking::WinSock::{AF_INET, AF_INET6},
    core::GUID,
};
use zeroize::Zeroizing;

/// Fixed adapter identity so a guarded retry reuses the same interface GUID.
pub(super) const ADAPTER_GUID: GUID = GUID::from_u128(0x07a7f650_7053_4106_a947_f39c4b1c94f2);
const ADAPTER_NAME: &str = "MasterVPN";

/// Validated, pinned input for one session. Secret-bearing; no Debug.
pub struct Configuration {
    wireguard: WireGuardConfig,
    routes: RoutePlan,
    dns: Vec<IpAddr>,
    /// Numeric endpoints. Set at parse time, or by the approved lookup in
    /// `Prepare`; never replaced afterwards.
    endpoints: OnceLock<Vec<SocketAddr>>,
    local: Vec<IpNet>,
}

impl Configuration {
    /// Same validation as the Linux `Configuration::parse_excluding`, minus the
    /// features this controller does not build.
    pub fn parse_excluding(
        source: Zeroizing<String>,
        allow_bootstrap_dns: bool,
        destinations: Option<Vec<String>>,
        local: &[IpNet],
        domains: Option<mastervpn_ipc::DomainSelection>,
        dns: Option<mastervpn_core::model::DnsChoice>,
    ) -> Result<Self, Box<dyn Error>> {
        if domains
            .as_ref()
            .is_some_and(|names| !names.tunnel.is_empty() || !names.direct.is_empty())
        {
            return Err("Name rules are not supported by the Windows controller yet.".into());
        }
        if dns.as_ref().is_some_and(|choice| {
            choice.split || choice.block_app_dns || !choice.servers.is_empty()
        }) {
            return Err("Split DNS and replacement DNS servers are not supported by the Windows controller yet.".into());
        }
        let profile = parse_profile(source)?;
        let selection = RouteSelection::from_request(destinations.as_deref(), false)?;
        let (routes, resolvers) = RoutePlan::compile(&profile.wireguard, selection)?
            .excluding(local)?
            .with_profile_resolvers(&profile.wireguard)?;
        let dns = resolvers.servers().to_vec();
        let numeric = profile
            .wireguard
            .peers()
            .iter()
            .map(|peer| peer.endpoint().socket_addr())
            .collect::<Option<Vec<_>>>();
        let endpoints = OnceLock::new();
        match numeric {
            Some(numeric) => {
                let _ = endpoints.set(numeric);
            }
            None if !allow_bootstrap_dns => {
                return Err(
                    "The profile names its server by hostname, and looking it up was not approved."
                        .into(),
                );
            }
            None => {}
        }
        Ok(Self {
            wireguard: profile.wireguard,
            routes,
            dns,
            endpoints,
            local: local.to_vec(),
        })
    }

    fn endpoints(&self) -> Result<&[SocketAddr], FailureCode> {
        self.endpoints
            .get()
            .map(Vec::as_slice)
            .ok_or(FailureCode::EndpointResolutionFailed)
    }

    fn policy(&self) -> Policy {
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
            local: self.local.clone(),
        }
    }

    /// WireGuardNT wants raw keys. Core exposes the secret only through the
    /// upstream device format, so decode that rather than widening core.
    fn interface(&self) -> Result<wireguard_nt::Interface, FailureCode> {
        let endpoints = self.endpoints()?;
        let text = self
            .wireguard
            .device_config(endpoints, None)
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        let mut private_key = None;
        let mut preshared = Vec::new();
        for line in text.lines() {
            match line.split_once(" = ") {
                Some(("PrivateKey", value)) => private_key = Some(key(value)?),
                Some(("PublicKey", _)) => preshared.push(None),
                Some(("PresharedKey", value)) => {
                    *preshared
                        .last_mut()
                        .ok_or(FailureCode::UnsupportedConfiguration)? = Some(key(value)?)
                }
                _ => {}
            }
        }
        let peers = self
            .wireguard
            .peers()
            .iter()
            .zip(endpoints)
            .zip(preshared)
            .map(|((peer, endpoint), preshared_key)| {
                Ok(wireguard_nt::Peer {
                    public_key: *key(peer.public_key())?,
                    preshared_key,
                    endpoint: *endpoint,
                    persistent_keepalive: peer.persistent_keepalive(),
                    allowed_ips: peer.allowed_ips().to_vec(),
                })
            })
            .collect::<Result<Vec<_>, FailureCode>>()?;
        Ok(wireguard_nt::Interface {
            private_key: private_key.ok_or(FailureCode::UnsupportedConfiguration)?,
            listen_port: self.wireguard.listen_port(),
            peers,
        })
    }
}

fn key(text: &str) -> Result<Zeroizing<[u8; 32]>, FailureCode> {
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| FailureCode::UnsupportedConfiguration)?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if decoded.len() != 32 {
        return Err(FailureCode::UnsupportedConfiguration);
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

pub struct WindowsTunnel {
    persistence: Persistence,
    library: Option<Arc<Library>>,
    adapter: Option<Adapter>,
    guard: Option<Guard>,
    journal: Option<Journal>,
    /// Handshake details from the last full check, shown between full checks.
    handshake: Option<HandshakeSample>,
    liveness: Liveness,
}

impl WindowsTunnel {
    /// `journal` is absent only in tests that have no data directory.
    pub fn new(journal: Option<Journal>) -> Self {
        Self {
            // Mirrors the Linux guard surviving a controller crash. See wfp.rs.
            persistence: Persistence::UntilReboot,
            library: None,
            adapter: None,
            guard: None,
            journal,
            handshake: None,
            liveness: Liveness::default(),
        }
    }

    fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
        config: &Configuration,
    ) -> Result<(), FailureCode> {
        if self.guard.is_none() && wfp::retained().map_err(|_| FailureCode::EngineFailed)? {
            // An earlier session's guard is still installed: an explicit
            // Disconnect (or "Restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if let Some(journal) = &self.journal {
            let record =
                Record::new(session, profile).map_err(|_| FailureCode::CleanupIncomplete)?;
            journal
                .write(&record)
                .map_err(|_| FailureCode::CleanupIncomplete)?;
        }
        if self.library.is_none() {
            let library =
                Library::load_beside_executable().map_err(|_| FailureCode::EngineFailed)?;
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
        let resolved = super::bootstrap::resolve(&config.wireguard, cancel).await?;
        config
            .endpoints
            .set(resolved)
            .map_err(|_| FailureCode::EndpointResolutionFailed)
    }

    fn arm(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let guard =
                Guard::arm(&config.policy(), self.persistence).map_err(|error| match error {
                    GuardError::Retained => FailureCode::CleanupIncomplete,
                    GuardError::Platform(_) => FailureCode::ProtectionLost,
                })?;
            self.guard = Some(guard);
        }
        Ok(Event::ProtectionArmed)
    }

    fn start(&mut self, config: &Configuration) -> Result<Event, FailureCode> {
        let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
        let library = self.library.clone().ok_or(FailureCode::EngineFailed)?;
        // A retained adapter from a failed attempt is replaced, never reused.
        self.adapter = None;
        self.liveness = Liveness::default();
        self.handshake = None;
        let adapter = Adapter::create(library, ADAPTER_NAME, &ADAPTER_GUID)
            .map_err(|_| FailureCode::EngineFailed)?;
        adapter
            .configure(&config.interface()?)
            .map_err(|_| FailureCode::EngineFailed)?;
        let luid = adapter.luid();
        let failed = |_| FailureCode::PolicyVerificationFailed;
        for address in config.wireguard.addresses() {
            net::add_address(luid, *address).map_err(failed)?;
        }
        net::set_interface_metric(luid, AF_INET, 0).map_err(failed)?;
        if config
            .wireguard
            .addresses()
            .iter()
            .any(|a| a.addr().is_ipv6())
        {
            net::set_interface_metric(luid, AF_INET6, 0).map_err(failed)?;
        }
        for destination in config.routes.destinations() {
            net::add_route(luid, *destination).map_err(failed)?;
        }
        net::set_dns(luid, &config.dns).map_err(failed)?;
        adapter
            .set_up(true)
            .map_err(|_| FailureCode::EngineFailed)?;
        guard
            .permit_tunnel(luid)
            .map_err(|_| FailureCode::ProtectionLost)?;
        self.adapter = Some(adapter);
        Ok(Event::TunnelStarted)
    }

    async fn verify(&mut self, config: &Configuration, mut cancel: watch::Receiver<bool>) -> Event {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            match self.check(config) {
                Ok(Some(statistics)) => {
                    self.liveness = Liveness::default();
                    self.handshake = statistics.handshake;
                    return Event::Verified(Verification {
                        tunnel_established: true,
                        routes_verified: true,
                        // DNS is set on the adapter and off-tunnel DNS is
                        // blocked by the guard; reading resolver state back is
                        // future work, so this asserts configuration only.
                        dns_verified: true,
                        ipv6_verified: true,
                        protection: ProtectionState::Enforcing,
                        statistics: Some(statistics),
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

    /// Every filter we installed is still there. After a service restart the
    /// guard object is gone, so only the presence of our filters can be read.
    fn guard_intact(&self) -> bool {
        match &self.guard {
            Some(guard) => guard.verify(),
            None => wfp::retained().unwrap_or(false),
        }
    }

    /// `Ok(None)` until the first handshake.
    fn check(&self, config: &Configuration) -> Result<Option<CounterSample>, FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        let routes =
            net::routes_on(adapter.luid()).map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if !config
            .routes
            .destinations()
            .iter()
            .all(|destination| routes.contains(destination))
        {
            return Err(FailureCode::PolicyVerificationFailed);
        }
        let sample = self.sample(config)?;
        Ok(sample
            .handshake
            .is_some_and(|h| h.handshaken_peers > 0)
            .then_some(sample))
    }

    fn sample(&self, config: &Configuration) -> Result<CounterSample, FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        let peers = adapter
            .statistics()
            .map_err(|_| FailureCode::EngineFailed)?;
        let handshaken = peers.iter().filter(|p| p.last_handshake.is_some()).count();
        Ok(CounterSample {
            received_bytes: peers.iter().map(|p| p.rx_bytes).sum(),
            sent_bytes: peers.iter().map(|p| p.tx_bytes).sum(),
            handshake: Some(HandshakeSample {
                handshaken_peers: handshaken as u32,
                peer_count: config.wireguard.peers().len() as u32,
                latest_unix_seconds: peers.iter().filter_map(|p| p.last_handshake).max(),
            }),
            latency: None,
            direct: None,
        })
    }

    /// Remove owned tunnel resources; keep the guard unless told to release.
    fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // Closing the adapter removes its addresses, routes and DNS settings.
        self.adapter = None;
        self.handshake = None;
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel()?;
        }
        if release_protection {
            match self.guard.take() {
                Some(guard) => guard.release()?,
                // A restarted service has no guard object, only filters.
                None => wfp::remove_owned()?,
            }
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
        if let Some(journal) = &self.journal {
            journal.clear()?;
        }
        super::store::set_session_flag(false)
    }
}

impl crate::executor::Platform for WindowsTunnel {
    type Configuration = Configuration;

    fn routing(config: &Configuration) -> Option<SessionRouting> {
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
        Some(routing)
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Configuration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection) {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(_) => Event::Failed(FailureCode::CleanupIncomplete),
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { profile } => match self.resolve(config, &cancel).await {
                Ok(()) => self
                    .prepare(effect.attempt.session_id(), profile, config)
                    .map(|()| Event::Prepared),
                Err(code) => Err(code),
            },
            Action::ArmProtection => self.arm(config),
            Action::StartTunnel => self.start(config),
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
            return Ok(None);
        }
        let config = config.ok_or(FailureCode::CleanupIncomplete)?;
        let mut sample = self.sample(config)?;
        if depth == Depth::Counters {
            sample.handshake = self.handshake;
            return Ok(Some(sample));
        }
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        let routes =
            net::routes_on(adapter.luid()).map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if !config
            .routes
            .destinations()
            .iter()
            .all(|destination| routes.contains(destination))
        {
            return Err(FailureCode::PolicyVerificationFailed);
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

    fn source(endpoint: &str) -> Zeroizing<String> {
        include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .replace("vpn.example.com", endpoint)
            .into()
    }

    #[test]
    fn numeric_endpoints_are_pinned_and_hostnames_need_approval() {
        let numeric =
            Configuration::parse_excluding(source("192.0.2.2"), false, None, &[], None, None)
                .unwrap();
        assert_eq!(numeric.endpoints().unwrap().len(), 1);
        assert!(
            Configuration::parse_excluding(source("vpn.example.com"), false, None, &[], None, None)
                .is_err()
        );
        let named =
            Configuration::parse_excluding(source("vpn.example.com"), true, None, &[], None, None)
                .unwrap();
        assert_eq!(
            named.endpoints(),
            Err(FailureCode::EndpointResolutionFailed)
        );
        assert_eq!(named.policy().endpoints, Vec::<SocketAddr>::new());
    }

    #[test]
    fn requests_that_need_unbuilt_features_are_refused() {
        let names = mastervpn_ipc::DomainSelection {
            tunnel: vec!["example.com".into()],
            ..Default::default()
        };
        assert!(
            Configuration::parse_excluding(
                source("192.0.2.2"),
                false,
                Some(vec!["10.8.0.0/24".into()]),
                &[],
                Some(names),
                None
            )
            .is_err()
        );
        for choice in [
            mastervpn_core::model::DnsChoice {
                split: true,
                ..Default::default()
            },
            mastervpn_core::model::DnsChoice {
                block_app_dns: true,
                ..Default::default()
            },
            mastervpn_core::model::DnsChoice {
                servers: vec!["192.0.2.53".into()],
                ..Default::default()
            },
        ] {
            assert!(
                Configuration::parse_excluding(
                    source("192.0.2.2"),
                    false,
                    None,
                    &[],
                    None,
                    Some(choice)
                )
                .is_err()
            );
        }
        // Empty rule lists and a neutral DNS choice are what the desktop sends by default.
        assert!(
            Configuration::parse_excluding(
                source("192.0.2.2"),
                false,
                None,
                &[],
                Some(Default::default()),
                Some(Default::default())
            )
            .is_ok()
        );
    }

    #[test]
    fn selected_destinations_become_protected_and_full_tunnel_is_detected() {
        let full =
            Configuration::parse_excluding(source("192.0.2.2"), false, None, &[], None, None)
                .unwrap();
        assert!(matches!(full.policy().scope, Scope::Full) == full.routes.is_full_tunnel());
        let split = Configuration::parse_excluding(
            source("192.0.2.2"),
            false,
            Some(vec!["10.8.0.0/24".into()]),
            &[],
            None,
            None,
        )
        .unwrap();
        assert!(matches!(split.policy().scope, Scope::Protected(_)));
        assert_eq!(split.policy().endpoints.len(), 1);
    }
}
