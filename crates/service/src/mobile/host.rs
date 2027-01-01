//! What the phone's system does for the controller.
use super::{names::with_resolver, system_ikev2::SystemIkev2};
use crate::{session_config::Session, userspace_wireguard::DEFAULT_MTU};
use ipnet::IpNet;
use pyxis_core::{
    app_rules::{AppMode, PackageRules},
    connection::model::FailureCode,
    model::UnavailableReason,
    policy::{RoutePlan, everything_but},
    remote_access::Platform,
};
use pyxis_sstp::tls::Trust;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::net::SocketAddr;
use std::{
    net::IpAddr,
    os::fd::{OwnedFd, RawFd},
    sync::Arc,
};

/// IPv6 does not work on an interface with a smaller MTU (RFC 8200, section 5).
pub(super) const IPV6_MINIMUM_MTU: u16 = 1280;

/// The system's VPN API, implemented by the app: over JNI on `VpnService`
/// (Android), over C callbacks on `NEPacketTunnelProvider` (iOS).
///
/// Calls may block; the controller makes them on threads kept for that, one
/// at a time but for [`protect`](Self::protect) and
/// [`underlying`](Self::underlying).
pub trait TunnelHost: Send + Sync + 'static {
    /// Whether the user lets this app run a VPN now. It only looks: asking the
    /// user is the app's, before it sends Connect.
    fn permitted(&self) -> bool;

    /// Whether the system can leave chosen apps out of the VPN, or the VPN to
    /// them alone ([`TunnelSettings::apps`]). iOS can only on managed devices.
    fn sets_apps_apart(&self) -> bool;

    /// This app, as the system names it among those that can be set apart. It is
    /// no choice for a user: its own traffic is the session's.
    fn own_package(&self) -> Option<String> {
        None
    }

    /// How many of the chosen apps the VPN in force was made without, because
    /// the system does not find them.
    fn apps_left_out(&self) -> usize {
        0
    }

    /// Whether the TUN gets IPv6 for these settings, which takes an MTU of
    /// [`IPV6_MINIMUM_MTU`]. Android refuses a family it carries nothing of by
    /// itself; iOS needs an address of it also to block it.
    fn configures_ipv6(&self, settings: &TunnelSettings) -> bool;

    /// Brings the TUN up with exactly these settings, replacing one that is
    /// up. On an error nothing of these settings is in force, or
    /// [`applied`](Self::applied) still tells of them.
    fn establish(&self, settings: &TunnelSettings) -> Result<Tun, HostFailure>;

    /// Keeps a socket's traffic out of the tunnel, before anything is sent on
    /// it. `false` when the system refused. iOS keeps the sockets of a tunnel
    /// extension out by itself, so there it is always `true`.
    fn protect(&self, socket: RawFd) -> bool;

    /// The settings in force now, as the system or its last notice says, equal
    /// to what [`establish`](Self::establish) was given. `None` before that,
    /// after [`release`](Self::release), and once the system ended the VPN (the
    /// user turned it off, or another app's VPN took over).
    fn applied(&self) -> Option<TunnelSettings>;

    /// The networks under the tunnel, or that the system does not tell of them.
    fn underlying(&self) -> Result<Underlying, HostFailure>;

    /// Ties a protected socket to the network with this
    /// [`handle`](Underlying::handle): it uses that one or none.
    fn bind(&self, _socket: RawFd, _network: i64) -> bool {
        false
    }

    /// Where a DNS server outside the tunnel really is, in a test: that may
    /// not listen on port 53.
    #[cfg(test)]
    fn whereabouts(&self, server: SocketAddr) -> SocketAddr {
        server
    }

    /// Whom the system trusts to vouch for a server's certificate. Asked for a
    /// profile that names no authority of its own.
    fn system_trust(&self) -> Result<Trust, HostFailure>;

    /// The session is over and an owned TUN is closed. When this returns, no
    /// route or DNS server of the tunnel is in force, and the app may leave
    /// the foreground. Also called when no TUN was ever established.
    fn release(&self);

    /// The system, by whose rules a profile is refused.
    fn profile_platform(&self) -> Platform;

    /// The system's own IKEv2 client, or why there is none.
    fn system_ikev2(&self) -> Result<&dyn SystemIkev2, UnavailableReason> {
        Err(UnavailableReason::NotOnThisDevice)
    }
}

/// One tunnel as the system is told of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelSettings {
    pub addresses: Vec<IpNet>,
    /// The networks the tunnel carries.
    pub routes: Vec<IpNet>,
    /// Networks that must enter the TUN too, where the controller drops their
    /// packets: outside it they would leave around the tunnel. They may belong
    /// to a family the tunnel has no address of. A route inside one of them is
    /// still carried.
    pub blocked: Vec<IpNet>,
    pub dns_servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    pub mtu: u16,
    /// The apps that alone get all this, or that get none of it. Without any
    /// it is for the whole phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps: Option<PackageRules>,
}

impl TunnelSettings {
    /// Whether the tunnel carries some of IPv6.
    pub fn carries_ipv6(&self) -> bool {
        let networks = self.addresses.iter().chain(&self.routes);
        networks.map(IpNet::addr).any(|address| address.is_ipv6())
            || self.dns_servers.iter().any(IpAddr::is_ipv6)
    }

    /// Whether the tunnel keeps some of IPv6 from leaving around it.
    pub fn blocks_ipv6(&self) -> bool {
        self.blocked.iter().any(|network| network.addr().is_ipv6())
    }

    pub(super) fn of(session: &Session) -> Self {
        let settings = Self {
            addresses: session.wireguard.addresses().to_vec(),
            routes: session.routes.destinations().to_vec(),
            blocked: blocked(&session.routes, session.packages.as_ref(), &session.local),
            dns_servers: session.dns.clone(),
            search_domains: session.wireguard.dns_search_domains().to_vec(),
            mtu: session.wireguard.mtu().unwrap_or(DEFAULT_MTU),
            apps: session.packages.clone(),
        };
        match &session.domains {
            Some(state) => with_resolver(settings, state),
            None => settings,
        }
    }
}

/// The networks that `routes` keeps from leaving around the tunnel, for these
/// apps.
pub(super) fn blocked(
    routes: &RoutePlan,
    apps: Option<&PackageRules>,
    local: &[IpNet],
) -> Vec<IpNet> {
    match apps {
        // Such an app uses the tunnel and nothing else, so what the session
        // does not carry is not left to it either.
        Some(apps) if apps.mode == AppMode::TunnelOnly => everything_but(local)
            .into_iter()
            .filter(|network| {
                let mut carried = routes.destinations().iter();
                !carried.any(|route| route.contains(network))
            })
            .collect(),
        _ => routes.blocked().to_vec(),
    }
}

/// An established TUN.
#[derive(Debug)]
pub struct Tun {
    pub descriptor: TunDescriptor,
    /// Whether each packet has the 4-byte address family of a `utun` before it
    /// (iOS).
    pub family_header: bool,
}

#[derive(Debug)]
pub enum TunDescriptor {
    /// Android: closing it ends the VPN, which the controller does.
    Owned(OwnedFd),
    /// iOS: the system closes it. It must stay open until
    /// [`TunnelHost::release`] is called.
    Borrowed(RawFd),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HostFailure {
    #[error("the system does not let this app run a VPN")]
    NotPermitted,
    /// Of the apps that alone would use the VPN. The system would take an
    /// empty list for every app.
    #[error("none of the chosen apps is installed")]
    AppsMissing,
    /// Android's always-on VPN is set to this app.
    #[error("the system keeps its always-on VPN on for this app")]
    AlwaysOn,
    /// The profile names no authority for the server's certificate, and the
    /// system would take the word of one that somebody added to this device.
    #[error("authorities that were added to this device could vouch for the server")]
    AddedAuthorities,
    /// The system's own words, for the log.
    #[error("{0}")]
    System(String),
}

/// The device's networks, without the tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Underlying {
    /// The device's own address on each network, with that network's prefix
    /// length.
    pub addresses: Vec<IpNet>,
    /// Whether any network is up.
    pub online: bool,
    /// The DNS servers and search domains of the network that apps use without
    /// the VPN. iOS tells of none.
    pub dns_servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    /// That network's interface, for link-local servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The system's name for that network, where it lets a socket be tied to
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<i64>,
    /// Android sends every lookup to a provider that the user named, encrypted,
    /// and so past any resolver of the VPN's. On whatever network.
    pub private_dns: bool,
    /// Android keeps this app from every host in the device's own networks,
    /// until the user allows it.
    pub local_network_denied: bool,
}

impl Underlying {
    /// The private networks the device is attached to.
    pub(super) fn local_networks(&self) -> Vec<IpNet> {
        let own = self.addresses.iter();
        let own: Vec<_> = own.map(|net| (net.addr(), net.prefix_len())).collect();
        pyxis_core::policy::local_networks(&own)
    }
}

/// Asks the host off the threads that carry packets. A host that panics gave
/// no answer.
pub(super) async fn ask<T: Send + 'static>(
    host: &Arc<dyn TunnelHost>,
    question: impl FnOnce(&dyn TunnelHost) -> T + Send + 'static,
) -> Result<T, FailureCode> {
    let host = host.clone();
    tokio::task::spawn_blocking(move || question(host.as_ref()))
        .await
        .map_err(|_| {
            crate::log_error!("host", "A call to the system's VPN interface failed.");
            FailureCode::EngineFailed
        })
}

/// The device's networks. One that is not told of is as good as none for an
/// engine, which waits for another.
pub(super) async fn underlying(host: &Arc<dyn TunnelHost>) -> Result<Underlying, FailureCode> {
    let told = ask(host, |host| host.underlying()).await?;
    Ok(told.unwrap_or_else(|error| {
        crate::log_warn!("host", "The networks are not known: {error}.");
        Underlying::default()
    }))
}
