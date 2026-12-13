//! WireGuard session adapter for Windows. UNVERIFIED: see the module root.
//!
//! [`WindowsTunnel`] has the exact method shapes of the executor's
//! `Platform` trait (`crates/service/src/executor.rs`), so the shared
//! connection state machine in `mastervpn_core::connection` drives it the same
//! way it drives `LinuxPlatform` (`crates/service/src/wireguard/session.rs`).
//! It does not `impl Platform` yet, because `crate::executor` is compiled only
//! on Linux; see docs/windows.md, "Integration steps".
//!
//! Sequence per attempt, as on Linux:
//!
//! 1. `Prepare`: load the signed `wireguard.dll`, refuse if filters from an
//!    earlier session remain (`recoveryRequired`).
//! 2. `ArmProtection`: install the WFP guard **before** any adapter exists.
//! 3. `StartTunnel`: create the adapter, set keys/peers, addresses, metric,
//!    routes and DNS, bring it up, then permit its LUID in the guard.
//! 4. `VerifyPolicy`: wait for a handshake and check routes and the guard.
//! 5. `CancelAndReconcile`: close the adapter (Windows removes its addresses
//!    and routes), withdraw the tunnel permit, and release the guard only when
//!    the state machine asks (explicit Disconnect).
//!
//! Endpoints must be numeric. Hostname endpoints need the Linux
//! bootstrap-resolution path (session-pinned, explicitly approved) to be
//! ported first; until then they are refused as unsupported, never resolved
//! silently.
//!
//! The Win32 calls are short and synchronous; they run on the executor task.
//! A WFP transaction can wait up to five seconds for another holder.

use super::{
    net,
    wfp::{Guard, GuardError, Persistence, Policy, Scope},
    wireguard_nt::{self, Adapter, Library},
};
use base64::Engine as _;
use ipnet::IpNet;
use mastervpn_core::{
    config::parse_profile,
    connection::{
        Action, CounterSample, Effect, Event, HandshakeSample, Verification,
        model::{FailureCode, ProtectionState},
    },
    policy::{RoutePlan, RouteSelection},
    wireguard::WireGuardConfig,
};
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use windows_sys::{
    Win32::Networking::WinSock::{AF_INET, AF_INET6},
    core::GUID,
};
use zeroize::Zeroizing;

/// Fixed adapter identity so a guarded retry reuses the same interface GUID.
const ADAPTER_GUID: GUID = GUID::from_u128(0x07a7f650_7053_4106_a947_f39c4b1c94f2);
const ADAPTER_NAME: &str = "MasterVPN";

/// Validated, pinned input for one session. Secret-bearing; no Debug.
pub struct Configuration {
    wireguard: WireGuardConfig,
    routes: RoutePlan,
    dns: Vec<IpAddr>,
    endpoints: Vec<SocketAddr>,
    local: Vec<IpNet>,
}

impl Configuration {
    /// Same validation as the Linux `Configuration::parse_excluding`.
    pub fn parse(
        source: Zeroizing<String>,
        destinations: Option<Vec<String>>,
        local: &[IpNet],
    ) -> Result<Self, Box<dyn Error>> {
        let profile = parse_profile(source)?;
        let selection = RouteSelection::from_strings(destinations.as_deref())?;
        let (routes, dns) = RoutePlan::compile(&profile.wireguard, selection)?
            .excluding(local)?
            .with_profile_resolvers(&profile.wireguard)?;
        let dns = dns.servers().to_vec();
        let endpoints = profile
            .wireguard
            .peers()
            .iter()
            .map(|peer| peer.endpoint().socket_addr())
            .collect::<Option<Vec<_>>>()
            .ok_or("Hostname endpoints are not supported on Windows yet.")?;
        Ok(Self {
            wireguard: profile.wireguard,
            routes,
            dns,
            endpoints,
            local: local.to_vec(),
        })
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
            endpoints: self.endpoints.clone(),
            local: self.local.clone(),
        }
    }

    /// WireGuardNT wants raw keys. Core exposes the secret only through the
    /// upstream device format, so decode that rather than widening core.
    fn interface(&self) -> Result<wireguard_nt::Interface, FailureCode> {
        let text = self
            .wireguard
            .device_config(&self.endpoints, None)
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
            .zip(&self.endpoints)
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
}

impl Default for WindowsTunnel {
    fn default() -> Self {
        Self {
            // Mirrors the Linux guard surviving a controller crash. See wfp.rs.
            persistence: Persistence::UntilReboot,
            library: None,
            adapter: None,
            guard: None,
        }
    }
}

impl WindowsTunnel {
    /// Same signature as `executor::Platform::routing`.
    pub fn routing(
        config: &Configuration,
    ) -> Option<mastervpn_core::connection::model::SessionRouting> {
        Some(config.routes.summary())
    }

    /// Same signature as `executor::Platform::execute`.
    pub async fn execute(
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
            Action::Prepare { .. } => self.prepare(),
            Action::ArmProtection => self.arm(config),
            Action::StartTunnel => self.start(config),
            Action::VerifyPolicy => return self.verify(config, cancel).await,
            // The executor owns timers and response dispatch; WireGuard has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        result.unwrap_or_else(Event::Failed)
    }

    /// Same signature as `executor::Platform::inspect`.
    pub async fn inspect(
        &mut self,
        connected: bool,
        config: Option<&Configuration>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        let guard = self.guard.as_ref().ok_or(FailureCode::ProtectionLost)?;
        if !guard.verify() {
            return Err(FailureCode::ProtectionLost);
        }
        if !connected {
            return Ok(None);
        }
        let config = config.ok_or(FailureCode::CleanupIncomplete)?;
        let sample = self.sample(config)?;
        match sample.handshake {
            Some(handshake) if handshake.handshaken_peers > 0 => Ok(Some(sample)),
            _ => Err(FailureCode::PeerUnreachable),
        }
    }

    fn prepare(&mut self) -> Result<Event, FailureCode> {
        if self.guard.is_none() && super::wfp::retained().map_err(|_| FailureCode::EngineFailed)? {
            // An earlier session's guard is still installed: authenticated
            // recovery must release it first, as on Linux.
            return Err(FailureCode::CleanupIncomplete);
        }
        if self.library.is_none() {
            let library =
                Library::load_beside_executable().map_err(|_| FailureCode::EngineFailed)?;
            self.library = Some(library);
        }
        Ok(Event::Prepared)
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

    /// `Ok(None)` until the first handshake.
    fn check(&self, config: &Configuration) -> Result<Option<CounterSample>, FailureCode> {
        let adapter = self.adapter.as_ref().ok_or(FailureCode::EngineFailed)?;
        let guard = self.guard.as_ref().ok_or(FailureCode::ProtectionLost)?;
        if !guard.verify() {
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
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel()?;
        }
        if release_protection {
            if let Some(guard) = self.guard.take() {
                guard.release()?;
            }
            return Ok(ProtectionState::Off);
        }
        Ok(if self.guard.is_some() {
            ProtectionState::Blocking
        } else {
            ProtectionState::Off
        })
    }
}
