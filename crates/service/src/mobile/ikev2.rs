//! IKEv2 sessions that the phone's own system runs ([`SystemIkev2`]).
//!
//! Nothing here blocks or carries a packet, so a session never has protection:
//! until the system is connected, and after it gave up, traffic leaves around
//! the tunnel. What is reported is what the system says, and `Connected` only
//! while its VPN network shows the session's own routes and a DNS server
//! inside them ([`check`]).
//!
//! 1. `Prepare`: refuse without the user's permission for a VPN, look up the
//!    server's name when the user approved it.
//! 2. `StartTunnel`: give the system the profile, with the sign-in, and start
//!    it.
//! 3. `VerifyPolicy`: wait for the system. It comes again when a connection is
//!    interrupted, as the system connects anew by itself.
//! 4. `CancelAndReconcile`: stop the session and delete the profile, always
//!    both.
use super::{
    HostFailure, TunnelHost,
    host::{ask, underlying},
    system_ikev2::{
        Ikev2Settings, SystemIkev2, SystemSession, SystemVpn, SystemVpnEvent, SystemVpnState,
        VpnNetwork,
    },
};
use crate::remote_access::Request;
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        ConnectionManager, Event, ProfileRef, Verification,
        model::{FailureCode, ProtectionState},
    },
    policy::RoutePlan,
};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

/// How long the first connection may take.
const NEGOTIATION: Duration = Duration::from_secs(45);
/// How long the system may take to tell all of a change: the network after the
/// state, or the reason for a failure.
const SETTLING: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(250);

pub(super) struct PhoneIkev2 {
    host: Arc<dyn TunnelHost>,
    /// The session that the system ended; the controller disconnects it.
    ended: watch::Sender<Option<Uuid>>,
    /// What may be with the system, until it is known to be gone.
    session: Option<SystemSession>,
    /// The system has begun with this attempt.
    begun: bool,
    /// This attempt was connected once: from then on only the system decides
    /// how long it tries.
    connected: bool,
}

/// What the system's word means for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// Connected as the session asks for.
    Carried,
    /// The system tries to connect. What it last failed with, if anything.
    Trying(Option<FailureCode>),
    /// Not as it should be, and how, though the system may not have told all of
    /// it yet.
    Unsettled(FailureCode, &'static str),
    Failed(FailureCode),
    /// Nobody runs it any more, and not by a failure.
    Ended,
}

impl PhoneIkev2 {
    /// `left` is the session that an earlier process left with the system.
    pub(super) fn new(
        host: Arc<dyn TunnelHost>,
        ended: watch::Sender<Option<Uuid>>,
        left: Option<SystemSession>,
    ) -> Self {
        Self {
            host,
            ended,
            session: left,
            begun: false,
            connected: false,
        }
    }

    /// Whether a session of these is under way, or left to clean up.
    pub(super) fn holds_session(&self) -> bool {
        self.session.is_some()
    }

    pub(super) async fn prepare(
        &mut self,
        session: SystemSession,
        config: &Request,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        self.session = Some(session);
        self.begun = false;
        self.connected = false;
        let (permitted, own) = ask(&self.host, |host| (host.permitted(), host.applied())).await?;
        if !permitted {
            return Err(refused(HostFailure::NotPermitted));
        }
        if own.is_some() {
            return Err(FailureCode::CleanupIncomplete);
        }
        config
            .profile
            .validate_at(SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        if config.server.get().is_none() {
            if !config.allow_bootstrap_dns {
                return Err(FailureCode::EndpointResolutionFailed);
            }
            let host = config.profile.server().host();
            let address = crate::bootstrap::resolve_host(&host, |_| true, cancel).await?;
            let _ = config.server.set(address);
        }
        Ok(Event::Prepared)
    }

    pub(super) async fn start(&mut self, config: &Request) -> Result<Event, FailureCode> {
        let server = config.server.get().ok_or(FailureCode::EngineFailed)?;
        let ipv4 = server.is_ipv4();
        let own = underlying(&self.host).await?.addresses;
        let mut own = own.iter().map(IpNet::addr);
        let settings = Ikev2Settings::new(config, own.find(|own| own.is_ipv4() == ipv4))?;
        let session = self.session.clone().ok_or(FailureCode::EngineFailed)?;
        ask_client(&self.host, move |client| client.start(&session, &settings))
            .await?
            .map_err(refused)?;
        Ok(Event::TunnelStarted)
    }

    /// Waits until the system is connected as the session asks for, whether for
    /// the first time or again.
    pub(super) async fn verify(
        &mut self,
        config: &Request,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let limit = Instant::now() + NEGOTIATION;
        let mut last = None;
        let mut unsettled: Option<Instant> = None;
        loop {
            match self.standing(config).await? {
                Standing::Carried => {
                    self.connected = true;
                    return Ok(Event::Verified(Verification {
                        tunnel_established: true,
                        routes_verified: true,
                        dns_verified: true,
                        ipv6_verified: true,
                        protection: ProtectionState::Off,
                        statistics: None,
                        interface_luid: None,
                    }));
                }
                Standing::Trying(cause) => {
                    unsettled = None;
                    last = cause.or(last);
                }
                Standing::Unsettled(code, how) => {
                    let since = *unsettled.get_or_insert_with(Instant::now);
                    if since.elapsed() >= SETTLING {
                        crate::log_warn!("tunnel", "The system's IKEv2 session: {how}.");
                        return Err(code);
                    }
                }
                Standing::Failed(code) => return Err(code),
                Standing::Ended => return Err(FailureCode::ProtectionLost),
            }
            if !self.connected && Instant::now() >= limit {
                return Err(last.unwrap_or(FailureCode::PeerUnreachable));
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(POLL) => {}
            }
        }
    }

    /// Anything but the connection that was verified is an interruption first:
    /// [`verify`](Self::verify) then finds out whether it comes back.
    pub(super) async fn observe(&mut self, config: &Request) -> Event {
        match self.standing(config).await {
            Ok(Standing::Carried) => Event::StatisticsUnavailable,
            Ok(Standing::Trying(cause)) => {
                Event::Interrupted(cause.unwrap_or(FailureCode::Transport))
            }
            Ok(Standing::Unsettled(code, _)) => Event::Interrupted(code),
            Ok(Standing::Ended) => Event::Failed(FailureCode::ProtectionLost),
            Ok(Standing::Failed(code)) | Err(code) => Event::Failed(code),
        }
    }

    /// Stops the session, deletes the profile, and makes sure that the system
    /// agrees.
    pub(super) async fn stop(&mut self) -> Result<(), FailureCode> {
        let stopped = ask_client(&self.host, |client| client.stop()).await?;
        if let Err(error) = stopped {
            crate::log_error!(
                "tunnel",
                "The system did not end the IKEv2 session: {error}."
            );
            return Err(FailureCode::CleanupIncomplete);
        }
        let left = state(&self.host).await?;
        if !is_gone(&left) {
            crate::log_error!("tunnel", "The system still reports the IKEv2 session.");
            return Err(FailureCode::CleanupIncomplete);
        }
        self.session = None;
        // The app may leave the foreground.
        ask(&self.host, |host| host.release()).await
    }

    async fn standing(&mut self, config: &Request) -> Result<Standing, FailureCode> {
        let now = state(&self.host).await?;
        self.begun |= now.state != SystemVpnState::Disconnected;
        let standing = standing(&now, self.begun, &config.routes);
        match standing {
            Standing::Ended => {
                crate::log_warn!("tunnel", "The system ended the VPN.");
                let session = self.session.as_ref();
                self.ended.send_replace(session.map(|session| session.id));
            }
            Standing::Failed(_) => {
                crate::log_warn!(
                    "tunnel",
                    "The system's IKEv2 client gave up: {}.",
                    told(&now)
                );
            }
            _ => {}
        }
        Ok(standing)
    }
}

/// The session that an earlier process of the app left with the system: shown
/// as failed, its tunnel untouched, until the user disconnects it. One that
/// the system no longer runs, or that is not known by name, is only tidied up;
/// if that fails, what is left is shown the same way, so that nothing connects
/// beside it.
pub(super) fn recover(
    client: &dyn SystemIkev2,
    owner: u32,
) -> Option<(SystemSession, ConnectionManager)> {
    let known = match client.left_behind() {
        Ok(None) => return None,
        Ok(Some(session)) => shown(&session, owner).map(|manager| (session, manager)),
        Err(error) => {
            crate::log_error!(
                "tunnel",
                "The record of an earlier IKEv2 session is not readable: {error}."
            );
            None
        }
    };
    if known.is_some() && !client.state().is_ok_and(|state| is_gone(&state)) {
        crate::log_warn!("tunnel", "The system still runs an earlier IKEv2 session.");
        return known;
    }
    let error = client.stop().err()?;
    crate::log_error!(
        "tunnel",
        "An earlier IKEv2 profile was not deleted: {error}."
    );
    known.or_else(|| {
        let unnamed = SystemSession {
            id: Uuid::new_v4(),
            profile_id: Uuid::new_v4().to_string(),
            profile_revision: 1,
        };
        let manager = shown(&unnamed, owner)?;
        Some((unnamed, manager))
    })
}

fn shown(session: &SystemSession, owner: u32) -> Option<ConnectionManager> {
    let profile = ProfileRef::new(&session.profile_id, session.profile_revision).ok()?;
    ConnectionManager::recover_unprotected(owner, session.id, profile).ok()
}

fn is_gone(state: &SystemVpn) -> bool {
    state.state == SystemVpnState::Disconnected && state.network.is_none()
}

async fn ask_client<T: Send + 'static>(
    host: &Arc<dyn TunnelHost>,
    question: impl FnOnce(&dyn SystemIkev2) -> T + Send + 'static,
) -> Result<T, FailureCode> {
    ask(host, move |host| host.system_ikev2().ok().map(question))
        .await?
        .ok_or(FailureCode::UnsupportedConfiguration)
}

async fn state(host: &Arc<dyn TunnelHost>) -> Result<SystemVpn, FailureCode> {
    ask_client(host, |client| client.state())
        .await?
        .map_err(|error| {
            crate::log_error!("tunnel", "The IKEv2 session's state is not known: {error}.");
            FailureCode::EngineFailed
        })
}

fn refused(error: HostFailure) -> FailureCode {
    crate::log_error!("tunnel", "The IKEv2 session could not be started: {error}.");
    match error {
        HostFailure::AlwaysOn => FailureCode::AlwaysOnVpn,
        HostFailure::AddedAuthorities => FailureCode::ServerAuthorityNeeded,
        // Nothing was protected that could be lost.
        HostFailure::NotPermitted => FailureCode::UnsupportedConfiguration,
        HostFailure::AppsMissing | HostFailure::System(_) => FailureCode::EngineFailed,
    }
}

/// For the log: codes and counts, never an address.
fn told(state: &SystemVpn) -> String {
    match state.event {
        Some(SystemVpnEvent::Ike { code, .. }) => format!("IKE error {code}"),
        Some(SystemVpnEvent::Network { code, .. }) => format!("network error {code}"),
        Some(SystemVpnEvent::Deactivated) | None => "no reason given".into(),
    }
}

fn standing(now: &SystemVpn, begun: bool, routes: &RoutePlan) -> Standing {
    if now.always_on {
        return Standing::Failed(FailureCode::AlwaysOnVpn);
    }
    if now.event == Some(SystemVpnEvent::Deactivated) {
        return Standing::Ended;
    }
    let cause = now.event.map(failure);
    let gave_up = matches!(
        now.event,
        Some(
            SystemVpnEvent::Ike {
                recoverable: false,
                ..
            } | SystemVpnEvent::Network {
                recoverable: false,
                ..
            }
        )
    );
    match now.state {
        SystemVpnState::Disconnected | SystemVpnState::Failed if gave_up => {
            Standing::Failed(cause.unwrap_or(FailureCode::EngineFailed))
        }
        SystemVpnState::Disconnected if begun => Standing::Ended,
        SystemVpnState::Disconnected => {
            Standing::Unsettled(FailureCode::EngineFailed, "it has not begun")
        }
        SystemVpnState::Connecting => Standing::Trying(cause),
        // The event with the reason comes apart from the state, and an earlier
        // one that did not end the session is not it.
        SystemVpnState::Failed => {
            Standing::Unsettled(FailureCode::EngineFailed, "it failed for no known reason")
        }
        SystemVpnState::Connected => match &now.network {
            None => Standing::Unsettled(FailureCode::EngineFailed, "it has no network"),
            // Android can go on saying "connected" when it lost the server, and
            // makes every route of the session unreachable.
            Some(network) if holds_back(network, routes) => Standing::Trying(cause),
            Some(network) => match check(network, routes) {
                Ok(()) => Standing::Carried,
                Err((code, how)) => Standing::Unsettled(code, how),
            },
        },
    }
}

fn failure(event: SystemVpnEvent) -> FailureCode {
    match event {
        // AUTHENTICATION_FAILED: the server refused the sign-in, or Android
        // the server's certificate.
        SystemVpnEvent::Ike { code: 24, .. } => FailureCode::AuthenticationRejected,
        // No proposal chosen, no valid key exchange, no additional SAs, no
        // address, a failed configuration, selectors not acceptable.
        SystemVpnEvent::Ike {
            code: 14 | 17 | 34 | 36 | 37 | 38,
            ..
        } => FailureCode::UnsupportedConfiguration,
        SystemVpnEvent::Ike { .. } => FailureCode::EngineFailed,
        SystemVpnEvent::Network { code: 0, .. } => FailureCode::EndpointResolutionFailed,
        SystemVpnEvent::Network { code: 1, .. } => FailureCode::PeerUnreachable,
        SystemVpnEvent::Network { .. } => FailureCode::Transport,
        SystemVpnEvent::Deactivated => FailureCode::ProtectionLost,
    }
}

/// What becomes of a packet on the VPN network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Carried,
    Unreachable,
    /// No route of the VPN's has it: it leaves around the tunnel.
    Outside,
}

/// By the most specific route, as the system decides.
fn fate(network: &VpnNetwork, address: IpAddr) -> Fate {
    let routes = network.routes.iter();
    let matching = routes.filter(|route| route.network.contains(&address));
    match matching.max_by_key(|route| (route.network.prefix_len(), !route.carried)) {
        Some(route) if route.carried => Fate::Carried,
        Some(_) => Fate::Unreachable,
        None => Fate::Outside,
    }
}

fn networks(network: &VpnNetwork, carried: bool) -> Vec<IpNet> {
    let routes = network.routes.iter();
    let chosen: Vec<IpNet> = routes
        .filter(|route| route.carried == carried)
        .map(|route| route.network)
        .collect();
    IpNet::aggregate(&chosen)
}

fn covers(all: &[IpNet], one: &IpNet) -> bool {
    all.iter().any(|network| network.contains(one))
}

/// Whether the system carries nothing, and lets nothing of the session leave.
fn holds_back(network: &VpnNetwork, routes: &RoutePlan) -> bool {
    let unreachable = networks(network, false);
    networks(network, true).is_empty()
        && routes
            .destinations()
            .iter()
            .all(|one| covers(&unreachable, one))
}

/// Whether the VPN network is what the session asked for. The server chooses
/// the addresses and DNS servers and may narrow the selection.
fn check(network: &VpnNetwork, routes: &RoutePlan) -> Result<(), (FailureCode, &'static str)> {
    let refused = |how| (FailureCode::PolicyVerificationFailed, how);
    let assigned = |ipv4: bool| {
        let mut addresses = network.addresses.iter();
        addresses.any(|address| address.addr().is_ipv4() == ipv4)
    };
    let plan = routes
        .clone()
        .carried_by(assigned(true), assigned(false))
        .map_err(|_| refused("no address for the selection"))?;
    let carried = networks(network, true);
    let unreachable = networks(network, false);
    let selected = plan.destinations();
    if !selected.iter().all(|one| covers(&carried, one)) {
        return Err(refused("a selected network is not carried"));
    }
    // The aggregate hides an unreachable route inside a carried one.
    let holes = network.routes.iter().filter(|route| !route.carried);
    let mut holes = holes.map(|route| route.network);
    if holes.any(|hole| selected.iter().any(|one| one.contains(&hole))) {
        return Err(refused("a part of a selected network is not carried"));
    }
    let own = |route: &IpNet| {
        let host = route.prefix_len() == route.max_prefix_len();
        let mut addresses = network.addresses.iter();
        host && addresses.any(|address| address.addr() == route.addr())
    };
    let mut routes = network.routes.iter().filter(|route| route.carried);
    if !routes.all(|route| covers(selected, &route.network) || own(&route.network)) {
        return Err(refused("a network that was not selected is carried"));
    }
    // Of a family that the server gave no address for, or that the selection
    // leaves out as a whole.
    if !plan.blocked().iter().all(|one| covers(&unreachable, one)) {
        return Err(refused("a blocked network can be reached"));
    }
    if network.dns_servers.is_empty() {
        return Err((FailureCode::DnsMissing, "the server assigned no DNS server"));
    }
    let fates: Vec<Fate> = network
        .dns_servers
        .iter()
        .map(|server| fate(network, *server))
        .collect();
    if !fates.contains(&Fate::Carried) || fates.contains(&Fate::Outside) {
        return Err(refused("a DNS server is outside the tunnel"));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;
