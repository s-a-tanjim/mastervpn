//! The session's VPN as the system keeps it: which settings are in force and
//! the TUN they came with. Every engine's platform goes through here, so what
//! it reports as protected is always what the system says.
use super::{
    HostFailure, TunnelHost, TunnelSettings,
    host::{IPV6_MINIMUM_MTU, Underlying, ask, underlying},
    tun::OpenTun,
};
use ipnet::IpNet;
use pyxis_core::{
    app_rules::PackageRules,
    connection::model::{FailureCode, ProtectionState},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

/// The device's address while the server has assigned none: IPv4's dummy
/// address (RFC 7600), and one of a network that is only this app's.
/// `TunnelPlan.swift` has the same two.
const PLACEHOLDER_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 8);
const PLACEHOLDER_IPV6: Ipv6Addr = Ipv6Addr::new(0xfdb3, 0x5c1e, 0x9a47, 0, 0, 0, 0, 1);

pub(super) fn placeholder_address(ipv4: bool) -> IpAddr {
    if ipv4 {
        PLACEHOLDER_IPV4.into()
    } else {
        PLACEHOLDER_IPV6.into()
    }
}

/// The addresses that the server knows the device by. Nothing in the tunnel
/// reaches a placeholder, or comes from one.
pub(super) fn own_addresses(settings: &TunnelSettings) -> Vec<IpAddr> {
    let addresses = settings.addresses.iter().map(IpNet::addr);
    addresses
        .filter(|address| *address != placeholder_address(address.is_ipv4()))
        .collect()
}

/// How often the VPN is checked while the device has no network.
const OFFLINE_POLL: Duration = Duration::from_secs(1);

/// Settings that hold the session's networks before the engine knows its
/// address: they block. The DNS server is the device's own placeholder
/// address, where nobody answers: without any, lookups would go to the network
/// under the VPN.
pub(super) fn placeholder(
    routes: &[IpNet],
    blocked: Vec<IpNet>,
    apps: Option<PackageRules>,
) -> TunnelSettings {
    let addresses: Vec<IpAddr> = [true, false]
        .map(placeholder_address)
        .into_iter()
        .filter(|address: &IpAddr| {
            routes
                .iter()
                .any(|route| route.addr().is_ipv4() == address.is_ipv4())
        })
        .collect();
    TunnelSettings {
        addresses: addresses.iter().copied().map(IpNet::from).collect(),
        routes: routes.to_vec(),
        blocked,
        dns_servers: addresses,
        search_domains: Vec::new(),
        mtu: IPV6_MINIMUM_MTU,
        apps,
    }
}

/// The established TUN and what it was established with.
struct Armed {
    session: Uuid,
    settings: TunnelSettings,
    tun: Arc<OpenTun>,
}

/// What the system says of the session's VPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VpnState {
    InForce,
    /// Other settings are in force, or the TUN no longer works.
    Changed,
    /// There is no VPN.
    Ended,
}

pub(super) struct Vpn {
    host: Arc<dyn TunnelHost>,
    armed: Option<Armed>,
    /// The session whose VPN the system ended; the controller disconnects it.
    ended: watch::Sender<Option<Uuid>>,
}

impl Vpn {
    pub(super) fn new(host: Arc<dyn TunnelHost>, ended: watch::Sender<Option<Uuid>>) -> Self {
        Self {
            host,
            armed: None,
            ended,
        }
    }

    pub(super) fn host(&self) -> &Arc<dyn TunnelHost> {
        &self.host
    }

    /// Refuses a session whose server the system keeps this app from. Only
    /// before the VPN is up: a later attempt may be on another network, and
    /// nobody's network ends a session for good.
    pub(super) async fn require_reachable(
        &self,
        servers: impl IntoIterator<Item = IpAddr>,
    ) -> Result<(), FailureCode> {
        if self.is_up() {
            return Ok(());
        }
        let underlying = underlying(&self.host).await?;
        if !underlying.local_network_denied {
            return Ok(());
        }
        let local = underlying.local_networks();
        let is_local = |server: IpAddr| local.iter().any(|network| network.contains(&server));
        if servers.into_iter().any(is_local) {
            crate::log_error!(
                "host",
                "The server is in the device's own network, which the system keeps this app from."
            );
            return Err(FailureCode::LocalNetworkDenied);
        }
        Ok(())
    }

    pub(super) fn is_up(&self) -> bool {
        self.armed.is_some()
    }

    /// The TUN, and what it was established with.
    pub(super) fn current(&self) -> Result<(&Arc<OpenTun>, &TunnelSettings), FailureCode> {
        let armed = self.armed.as_ref().ok_or(FailureCode::ProtectionLost)?;
        Ok((&armed.tun, &armed.settings))
    }

    /// Refuses without the user's permission for a VPN.
    pub(super) async fn require_permission(&self) -> Result<(), FailureCode> {
        if !self.is_up() && !ask(&self.host, |host| host.permitted()).await? {
            crate::log_error!("tunnel", "{}.", HostFailure::NotPermitted);
            return Err(FailureCode::ProtectionLost);
        }
        Ok(())
    }

    /// Refuses settings the host would refuse, while the reason can be told.
    pub(super) async fn require_applicable(
        &self,
        settings: TunnelSettings,
    ) -> Result<(), FailureCode> {
        if settings.mtu < IPV6_MINIMUM_MTU
            && ask(&self.host, move |host| host.configures_ipv6(&settings)).await?
        {
            crate::log_error!(
                "tunnel",
                "This session needs IPv6 on the tunnel, and so an MTU of at least {IPV6_MINIMUM_MTU}."
            );
            return Err(FailureCode::UnsupportedConfiguration);
        }
        Ok(())
    }

    /// Brings the VPN up for `session`. One that is up already, of an earlier
    /// attempt, is kept as it is.
    pub(super) async fn arm(
        &mut self,
        session: Uuid,
        settings: TunnelSettings,
    ) -> Result<(), FailureCode> {
        if !self.is_up() {
            self.establish(session, settings).await?;
        }
        self.require_in_force().await
    }

    /// Puts other settings in force in place of those that are, unless they
    /// are the same. Nobody may use the TUN: this can replace it.
    ///
    /// After a failure the record is still what the system reports: the
    /// earlier settings, or no VPN.
    pub(super) async fn replace(&mut self, settings: TunnelSettings) -> Result<(), FailureCode> {
        let armed = self.armed.as_ref().ok_or(FailureCode::ProtectionLost)?;
        if armed.settings != settings {
            if Arc::strong_count(&armed.tun) > 1 {
                crate::log_error!("tunnel", "The TUN is still in use.");
                return Err(FailureCode::EngineFailed);
            }
            let session = armed.session;
            if let Err(code) = self.establish(session, settings).await {
                if ask(&self.host, |host| host.applied()).await?.is_none() {
                    // It went with the attempt to replace it. This is not the
                    // system ending the VPN, which would end the session
                    // without a reason.
                    self.armed = None;
                }
                return Err(code);
            }
        }
        self.require_in_force().await
    }

    async fn establish(
        &mut self,
        session: Uuid,
        settings: TunnelSettings,
    ) -> Result<(), FailureCode> {
        let wanted = settings.clone();
        let (tun, left_out) = ask(&self.host, move |host| {
            (host.establish(&wanted), host.apps_left_out())
        })
        .await?;
        let tun = tun.map_err(refused)?;
        if left_out > 0 {
            crate::log_warn!(
                "tunnel",
                "{left_out} of the chosen apps are not installed, or the system does not show them: the rule does not reach them."
            );
        }
        // Only now, so there is no moment without one. It goes before the new
        // one is opened: iOS can lend the same descriptor again.
        self.armed = None;
        let tun = OpenTun::new(tun)
            .map_err(|error| HostFailure::System(error.to_string()))
            .map_err(refused)?;
        self.armed = Some(Armed {
            session,
            settings,
            tun: Arc::new(tun),
        });
        Ok(())
    }

    /// Asks the system, and tells the controller when the VPN is gone: the
    /// user turned it off or another app took over, so the session is over.
    async fn state(&self) -> Result<VpnState, FailureCode> {
        let applied = ask(&self.host, |host| host.applied()).await?;
        let Some(armed) = &self.armed else {
            return Ok(match applied {
                Some(_) => VpnState::Changed,
                None => VpnState::Ended,
            });
        };
        Ok(match applied {
            Some(settings) if settings == armed.settings && !armed.tun.ended() => VpnState::InForce,
            Some(_) => VpnState::Changed,
            None => {
                crate::log_warn!("tunnel", "The system ended the VPN.");
                self.ended.send_replace(Some(armed.session));
                VpnState::Ended
            }
        })
    }

    pub(super) async fn require_in_force(&self) -> Result<(), FailureCode> {
        match self.state().await? {
            VpnState::InForce => Ok(()),
            VpnState::Changed | VpnState::Ended => Err(FailureCode::ProtectionLost),
        }
    }

    /// Waits behind the VPN while the device has no network, so that being
    /// offline uses up no attempts. `changes` tells of other networks.
    pub(super) async fn wait_for_network(
        &self,
        changes: &mut watch::Receiver<()>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Underlying, FailureCode> {
        self.wait_until(changes, cancel, |underlying| Ok(underlying.online))
            .await
    }

    /// Waits behind the VPN for a network that is `ready`.
    pub(super) async fn wait_until(
        &self,
        changes: &mut watch::Receiver<()>,
        mut cancel: watch::Receiver<bool>,
        ready: impl Fn(&Underlying) -> Result<bool, FailureCode>,
    ) -> Result<Underlying, FailureCode> {
        loop {
            changes.mark_unchanged();
            let underlying = underlying(&self.host).await?;
            if ready(&underlying)? {
                return Ok(underlying);
            }
            self.require_in_force().await?;
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(OFFLINE_POLL) => {}
                Ok(()) = changes.changed() => {}
            }
        }
    }

    /// After an attempt, whose engine no longer uses the TUN: the VPN stays,
    /// unless told to release it or the system already ended it.
    pub(super) async fn reconcile(
        &mut self,
        release_protection: bool,
    ) -> Result<ProtectionState, FailureCode> {
        if !release_protection && self.is_up() {
            match self.state().await? {
                VpnState::InForce => return Ok(ProtectionState::Blocking),
                VpnState::Changed => return Ok(ProtectionState::Degraded),
                VpnState::Ended => {}
            }
        }
        self.release().await?;
        Ok(ProtectionState::Off)
    }

    /// Ends the VPN, and makes sure that the system agrees.
    async fn release(&mut self) -> Result<(), FailureCode> {
        if let Some(armed) = self.armed.take()
            && let Err(tun) = OpenTun::close(armed.tun).await
        {
            crate::log_error!("tunnel", "The TUN is still in use.");
            self.armed = Some(Armed { tun, ..armed });
            return Err(FailureCode::CleanupIncomplete);
        }
        ask(&self.host, |host| host.release()).await?;
        if ask(&self.host, |host| host.applied()).await?.is_some() {
            crate::log_error!("tunnel", "The system still reports the VPN in force.");
            return Err(FailureCode::CleanupIncomplete);
        }
        Ok(())
    }
}

fn refused(error: HostFailure) -> FailureCode {
    crate::log_error!("tunnel", "The VPN could not be established: {error}.");
    match error {
        HostFailure::AppsMissing => FailureCode::AppsMissing,
        HostFailure::NotPermitted
        | HostFailure::AlwaysOn
        | HostFailure::AddedAuthorities
        | HostFailure::System(_) => FailureCode::ProtectionLost,
    }
}

#[cfg(test)]
mod tests;
