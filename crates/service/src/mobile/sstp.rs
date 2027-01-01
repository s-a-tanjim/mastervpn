//! SSTP session adapter for phones, driven by the shared connection state
//! machine through the executor's `Platform` trait.
//!
//! Establishing the VPN is the guard, but the server assigns the address only
//! once it is reached. So each session establishes twice:
//!
//! 1. `Prepare`: refuse without the user's permission for a VPN and what the
//!    system could not apply, look up the server's name when the user approved
//!    it (no VPN exists yet).
//! 2. `ArmProtection`: establish a [`placeholder`] with the plan's routes. It
//!    blocks: nobody reads its TUN.
//! 3. `StartTunnel`: once the device has a network, run the client on a socket
//!    that the system keeps out of the VPN. Its tunnel is one end of a
//!    [`pump`](super::pump) that does not run yet.
//! 4. `VerifyPolicy`: when PPP is up, establish with the negotiated address,
//!    DNS servers and MTU. Only when the system reports these in force does the
//!    pump start, and for a session with names their resolver ([`names`]).
//! 5. `CancelAndReconcile`: stop the client and the pump. The VPN stays, and
//!    blocks, unless the state machine releases it. The next attempt keeps the
//!    settings that are in force and replaces them only if the server
//!    negotiates others.
use super::{
    TunnelHost, TunnelSettings,
    host::{Underlying, ask, blocked, underlying},
    names::{self, PhoneNames},
    pump::{self, Filter, Pump},
    vpn::{Vpn, own_addresses, placeholder},
};
use crate::{
    executor::Depth,
    names::state::DomainState,
    remote_access::{Request, dns_servers},
    sstp::{Client, Device, Framing, Settings, socket},
};
use pyxis_core::{
    connection::{
        Action, CounterSample, Effect, Event, RetryPolicy, Verification,
        model::{FailureCode, ProtectionState, SessionRouting},
    },
    domain::Carriable,
    policy::RoutePlan,
    remote_access::{RemoteProtocol, ipv4_server},
};
use pyxis_sstp::Link;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    os::fd::{AsRawFd, OwnedFd},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

/// How long the call may take to come up.
const NEGOTIATION: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(100);

struct Running {
    client: Client,
    /// The pump's end, until packets may pass.
    link: Option<OwnedFd>,
    pump: Option<Pump>,
    names: Option<PhoneNames>,
    /// The device's addresses when the client connected. The connection does
    /// not outlive them.
    from: Vec<Ipv4Addr>,
}

pub(super) struct PhoneSstp {
    vpn: Vpn,
    running: Option<Running>,
    network: watch::Receiver<()>,
}

impl PhoneSstp {
    pub(super) fn new(
        host: Arc<dyn TunnelHost>,
        network: watch::Receiver<()>,
        ended: watch::Sender<Option<Uuid>>,
    ) -> Self {
        Self {
            vpn: Vpn::new(host, ended),
            running: None,
            network,
        }
    }

    async fn prepare(
        &mut self,
        config: &Request,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        if config.protocol() != RemoteProtocol::Sstp {
            return Err(FailureCode::UnsupportedConfiguration);
        }
        self.vpn.require_permission().await?;
        config
            .profile
            .validate_at(SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        let mut settings = first_settings(config)?;
        settings.mtu = config.profile.mtu().unwrap_or(settings.mtu);
        self.vpn.require_applicable(settings).await?;
        if config.names.is_some() {
            names::await_usable(&self.vpn, &mut self.network, cancel).await?;
        }
        if config.server.get().is_none() {
            if self.vpn.is_up() {
                // Never resolve through, or around, an established VPN.
                return Err(FailureCode::CleanupIncomplete);
            }
            if !config.allow_bootstrap_dns {
                return Err(FailureCode::EndpointResolutionFailed);
            }
            let host = config.profile.server().host();
            let address =
                crate::bootstrap::resolve_host(&host, |answer| answer.is_ipv4(), cancel).await?;
            let _ = config.server.set(address);
        }
        self.vpn
            .require_reachable(config.server.get().copied())
            .await?;
        Ok(Event::Prepared)
    }

    async fn arm(&mut self, session: Uuid, config: &Request) -> Result<Event, FailureCode> {
        self.vpn.arm(session, first_settings(config)?).await?;
        Ok(Event::ProtectionArmed)
    }

    async fn start(
        &mut self,
        config: &Arc<Request>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        // A failed attempt's client is replaced, never reused.
        self.stop_engine().await;
        let server = config.server.get().copied().and_then(ipv4_server);
        let server = server.ok_or(FailureCode::UnsupportedConfiguration)?;
        let network = &mut self.network;
        let underlying = self.vpn.wait_for_network(network, cancel).await?;
        let request = config.clone();
        let settings = ask(self.vpn.host(), move |host| {
            Settings::new(&request, || host.system_trust())
        })
        .await?
        .map_err(|error| {
            crate::log_error!(
                "engine",
                "The system's authorities cannot be read: {error}."
            );
            FailureCode::EngineFailed
        })?
        .ok_or(FailureCode::UnsupportedConfiguration)?;
        let failed = |error: io::Error| {
            crate::log_error!("engine", "SSTP could not start: {error}.");
            FailureCode::EngineFailed
        };
        let socket = socket().map_err(failed)?;
        let (socket, protected) = ask(self.vpn.host(), move |host| {
            let protected = host.protect(socket.as_raw_fd());
            (socket, protected)
        })
        .await?;
        if !protected {
            crate::log_error!(
                "engine",
                "The system did not keep the connection out of the tunnel."
            );
            return Err(FailureCode::EngineFailed);
        }
        let (link, engine) = pump::link().map_err(failed)?;
        let device = Device {
            descriptor: engine,
            framing: Framing::Bare,
        };
        let client = Client::start(settings, server, socket, device).map_err(failed)?;
        self.running = Some(Running {
            client,
            link: Some(link),
            pump: None,
            names: None,
            from: ipv4_addresses(&underlying),
        });
        Ok(Event::TunnelStarted)
    }

    async fn verify(
        &mut self,
        config: &Request,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let link = self.negotiated(cancel).await?;
        let (settings, dns) = negotiated_settings(config, &link)?;
        self.vpn.require_applicable(settings.clone()).await?;
        if let Some(state) = &config.names {
            state.replace_carriable(Carriable::new(&settings.addresses, None));
        }
        // The TUN is free: no pump runs before this succeeded.
        self.vpn.replace(settings).await?;
        let running = self.running.as_mut().ok_or(FailureCode::EngineFailed)?;
        let (tun, settings) = self.vpn.current()?;
        let filter = Filter {
            carried: settings.routes.clone(),
            own: own_addresses(settings),
        };
        let end = running.link.take().ok_or(FailureCode::EngineFailed)?;
        let path = match &config.names {
            Some(state) => {
                let (host, network) = (self.vpn.host(), &self.network);
                let started = PhoneNames::start(state, host, tun, settings, &dns, network);
                let (names, path) = started.await?;
                running.names = Some(names);
                Some(path)
            }
            None => None,
        };
        let pump = Pump::start(tun.clone(), end, false, filter, path).map_err(|error| {
            crate::log_error!("engine", "Packets cannot be moved: {error}.");
            FailureCode::EngineFailed
        })?;
        running.pump = Some(pump);
        Ok(Event::Verified(Verification {
            tunnel_established: true,
            // The system took routes, DNS and both address families in one
            // declaration and reports it in force; the pump drops what the
            // session blocks. A resolver of ours was started above.
            routes_verified: true,
            dns_verified: true,
            ipv6_verified: true,
            protection: ProtectionState::Enforcing,
            statistics: Some(sample(&running.client)),
            interface_luid: None,
        }))
    }

    /// Waits for PPP while the placeholder, or an earlier attempt's settings,
    /// stay in force.
    async fn negotiated(&self, mut cancel: watch::Receiver<bool>) -> Result<Link, FailureCode> {
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        let deadline = Instant::now() + NEGOTIATION;
        loop {
            if let Some(link) = running.client.poll()? {
                return Ok(link);
            }
            self.vpn.require_in_force().await?;
            if Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(POLL) => {}
            }
        }
    }

    /// The TCP connection ends with the address it was made from: another
    /// attempt at once, instead of after the server was silent for long.
    /// Without any network there is nothing to try yet.
    async fn follow_network(&mut self) -> Result<(), FailureCode> {
        if !self.network.has_changed().unwrap_or(false) {
            return Ok(());
        }
        self.network.mark_unchanged();
        let underlying = underlying(self.vpn.host()).await?;
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        if underlying.online && ipv4_addresses(&underlying) != running.from {
            crate::log_info!(
                "engine",
                "The device has another network: connecting again."
            );
            return Err(FailureCode::Transport);
        }
        Ok(())
    }

    /// Ends the call, then the pump, which lets the TUN go.
    async fn stop_engine(&mut self) {
        let Some(mut running) = self.running.take() else {
            return;
        };
        if let Err(error) = running.client.stop().await {
            crate::log_error!("engine", "Stopping SSTP failed: {error}.");
        }
        if let Some(pump) = running.pump {
            pump.stop().await;
        }
        if let Some(names) = running.names {
            names.stop().await;
        }
    }
}

/// The selection as an IPv4-only tunnel carries it.
fn carried(config: &Request) -> Result<RoutePlan, FailureCode> {
    let routes = config.routes.clone().carried_by(true, false);
    routes.map_err(|_| FailureCode::UnsupportedConfiguration)
}

fn first_settings(config: &Request) -> Result<TunnelSettings, FailureCode> {
    let routes = carried(config)?;
    let apps = config.packages.clone();
    let blocked = blocked(&routes, apps.as_ref(), &config.local);
    let routes = match &config.names {
        Some(state) => names::held_routes(routes.destinations(), state),
        None => routes.destinations().to_vec(),
    };
    Ok(placeholder(&routes, blocked, apps))
}

/// With the VPN's own DNS servers, which the system is not told of where names
/// have their own resolver.
fn negotiated_settings(
    config: &Request,
    link: &Link,
) -> Result<(TunnelSettings, Vec<IpAddr>), FailureCode> {
    let assigned: Vec<IpAddr> = link.dns.iter().copied().map(IpAddr::V4).collect();
    let dns_servers =
        dns_servers(config.requested_dns(), &assigned, true, false).inspect_err(|_| {
            crate::log_error!(
                "engine",
                "The server assigned no DNS server the tunnel carries."
            );
        })?;
    let routes = carried(config)?
        .with_resolvers(&dns_servers)
        .map_err(|_| FailureCode::UnsupportedConfiguration)?;
    let settings = TunnelSettings {
        addresses: vec![IpAddr::V4(link.address).into()],
        routes: routes.destinations().to_vec(),
        blocked: blocked(&routes, config.packages.as_ref(), &config.local),
        dns_servers: dns_servers.clone(),
        search_domains: Vec::new(),
        mtu: config
            .profile
            .mtu()
            .map_or(link.mtu, |mtu| mtu.min(link.mtu)),
        apps: config.packages.clone(),
    };
    let Some(state) = &config.names else {
        return Ok((settings, dns_servers));
    };
    names::require_apart(&settings, &dns_servers)?;
    Ok((names::with_resolver(settings, state), dns_servers))
}

fn ipv4_addresses(underlying: &Underlying) -> Vec<Ipv4Addr> {
    underlying
        .addresses
        .iter()
        .filter_map(|network| ipv4_server(network.addr()))
        .collect()
}

fn sample(client: &Client) -> CounterSample {
    let (received_bytes, sent_bytes) = client.counters();
    CounterSample {
        received_bytes,
        sent_bytes,
        handshake: None,
        latency: None,
        direct: None,
    }
}

impl crate::executor::Platform for PhoneSstp {
    /// Shared with the thread that asks the system for its authorities.
    type Configuration = Arc<Request>;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    fn routing(config: &Arc<Request>) -> Option<SessionRouting> {
        Some(DomainState::session_routing(
            &config.routes,
            config.names.as_deref(),
            config.requested_dns(),
        ))
    }

    fn retry_policy(config: &Arc<Request>) -> RetryPolicy {
        config.retry_policy()
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Arc<Request>>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            self.stop_engine().await;
            return match self.vpn.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(code) => Event::Failed(code),
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { .. } => self.prepare(config, &cancel).await,
            Action::ArmProtection => self.arm(effect.attempt.session_id(), config).await,
            Action::StartTunnel => self.start(config, cancel).await,
            Action::VerifyPolicy => self.verify(config, cancel).await,
            // The executor owns timers; SSTP has no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        match result {
            Ok(event) => event,
            Err(code) if effect.action == Action::ArmProtection && !self.vpn.is_up() => {
                Event::NotArmed(code)
            }
            Err(code) => Event::Failed(code),
        }
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        _config: Option<&Arc<Request>>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        if depth == Depth::Full || !connected {
            self.vpn.require_in_force().await?;
        }
        if !connected {
            return Ok(None);
        }
        if depth == Depth::Full {
            self.follow_network().await?;
            let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
            if let Some(names) = &running.names {
                names.check().await?;
            }
        }
        let running = self.running.as_ref().ok_or(FailureCode::EngineFailed)?;
        // The client says why the link is gone.
        running.client.poll()?.ok_or(FailureCode::Transport)?;
        Ok(Some(sample(&running.client)))
    }
}

#[cfg(test)]
mod tests;
