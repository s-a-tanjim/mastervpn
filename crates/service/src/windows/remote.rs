//! IKEv2, L2TP, PPTP and SSTP through Windows' own client, the Remote Access
//! Service; AnyConnect, GlobalProtect and Fortinet through the OpenConnect
//! helper ([`super::openconnect`]).
//!
//! [`WindowsRemote`] implements the executor's `Platform` trait like
//! [`super::openvpn::WindowsOpenVpn`], with RAS ([`super::ras`]) in place of
//! an engine DLL. RAS creates and removes its own PPP or IKEv2 interface;
//! this module adds the routes, DNS and guard permit on it through the same
//! [`super::net`] and [`super::wfp`] code as the other engines. The decisions
//! that need no Windows call are in `crate::remote_access_windows`. The
//! OpenConnect helper takes RAS's place in the same sequence, with a Wintun
//! adapter of ours: what differs is in [`super::openconnect`].
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: refuse filters from an earlier session; pin other VPN
//!    software ([`super::other_vpns`]); look the server's name
//!    up once, when the user approved it, before any guard exists; work out
//!    what Windows dials; journal the session, with any hosts pin.
//! 2. `ArmProtection`: the WFP guard, with permits for the server's
//!    transports (UDP 500 and 4500, L2TP's UDP 1701, PPTP's TCP 1723 and
//!    GRE, SSTP's one TCP port). Those sockets belong to Windows services and
//!    drivers, so the permits name no program, except SSTP's: its service
//!    runs in `svchost.exe`.
//! 3. `StartTunnel`: hang up and delete anything left from an earlier
//!    attempt, pin an IKEv2 or SSTP server name in the hosts file, write the
//!    private phonebook (and L2TP's pre-shared key), and start `RasDialW`.
//! 4. `VerifyPolicy`: poll the dial. Once connected, see that an L2TP session
//!    runs inside IPsec ([`super::ipsec`]), read the negotiated
//!    addresses, find the connection's interface, choose DNS (the profile's
//!    servers, else the server's; none reachable fails as `dnsMissing`),
//!    route the user's selection over it with the server's address and this
//!    computer's own carved out, permit the interface in the guard, and check.
//! 5. `CancelAndReconcile`: withdraw the tunnel permit, hang up, wait for RAS
//!    to release the connection, delete the phonebook and its key, remove the
//!    hosts pin, and release the guard only on an explicit Disconnect.
//!
//! A connection found at service start (`RasEnumConnectionsW`, by this
//! service's phonebook) is recovered like retained filters: Disconnect hangs
//! it up and removes the same pieces.
use super::{
    ipsec,
    names::{self, WinHost},
    net,
    openconnect::{self, Assigned, Connection},
    other_vpns,
    ras::{self, PublishedDns},
    route_check,
    sign_in::{self, Window},
    store::{Journal, Record},
    wfp::{self, Endpoint, Guard, Others, Persistence, Policy, Scope, Transport},
    wintun,
};
use crate::{
    executor::Depth,
    held_sign_in::{Attempt, Held},
    interface_end,
    latency::Probe,
    logging::step_failed,
    names::{forwarder::Forwarder, state::DomainState},
    openconnect_session::{check_sign_in, sign_in_request},
    other_vpns::{Pace, Yield},
    remote_access_windows::{self as plan, Carrier, DialTarget, Total},
    session_age::{RENEWAL, SessionAge},
    session_config::FEATURES,
    sign_in::SignIn,
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        Action, CounterSample, Effect, Event, ProfileRef, RetryPolicy, Verification,
        model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
    },
    domain::Carriable,
    remote_access::RemoteProtocol,
};
use mastervpn_ipc::ControllerFeature;
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_HANDLE,
    NetworkManagement::{
        Ndis::NET_LUID_LH,
        Rras::{RASCS_Connected, RASCS_Disconnected, RASCS_PAUSED},
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

pub type RemoteAccessConfiguration = crate::remote_access::Request;

/// How long an attempt may take; the wait for a user who signs in on the
/// server's page has its own limit.
const ATTEMPT: Duration = Duration::from_secs(45);
/// How long RAS gets to release a connection after `RasHangUpW`.
const HANG_UP_WAIT: Duration = Duration::from_secs(5);

/// The guard for one session: as for OpenVPN, with the server's transports
/// permitted for `owner`.
fn policy(
    config: &RemoteAccessConfiguration,
    server: IpAddr,
    owner: &SocketOwner,
    others: Others,
) -> Policy {
    Policy {
        scope: if config.routes.is_full_tunnel() {
            Scope::Full
        } else {
            Scope::Protected(
                config
                    .routes
                    .destinations()
                    .iter()
                    .chain(config.routes.blocked())
                    .copied()
                    .collect(),
            )
        },
        endpoints: plan::server_transports(&config.profile)
            .into_iter()
            .map(|carrier| {
                let (port, transport) = match carrier {
                    Carrier::Udp(port) => (port, Transport::Udp),
                    Carrier::Tcp(port) => (port, Transport::Tcp),
                    Carrier::Ip(protocol) => (0, Transport::Ip(protocol)),
                };
                Endpoint {
                    address: SocketAddr::new(server, port),
                    transport,
                    application: owner.application.clone(),
                    account: owner.account.clone(),
                }
            })
            .collect(),
        local: config.local.clone(),
        others,
        incoming: config.routes.admits_incoming(),
    }
}

/// Whose sockets reach the server, as [`Endpoint`] takes it; nothing means any.
#[derive(Debug, Default, PartialEq, Eq)]
struct SocketOwner {
    application: Option<Vec<u8>>,
    account: Option<Vec<u8>>,
}

/// SSTP's service runs in `svchost.exe`, and the OpenConnect helper is a
/// program with an account of its own. The other protocols' sockets belong to
/// drivers as well.
fn socket_owner(protocol: RemoteProtocol) -> std::io::Result<SocketOwner> {
    if protocol.is_openconnect() {
        return Ok(SocketOwner {
            application: Some(wfp::application_id(&openconnect::program()?)?),
            account: Some(wfp::standing::account(plan::openconnect::ACCOUNT_SID)?),
        });
    }
    let application = if protocol == RemoteProtocol::Sstp {
        Some(wfp::application_id(
            &ras::system_directory()?.join("svchost.exe"),
        )?)
    } else {
        None
    };
    Ok(SocketOwner {
        application,
        account: None,
    })
}

/// The connected interface and what was routed over it.
struct Link {
    /// Ruled names looked up once the link is permitted.
    priming: Option<JoinHandle<()>>,
    luid: NET_LUID_LH,
    addresses: Vec<IpNet>,
    routes: Vec<IpNet>,
    /// Measures latency to the tunnel's DNS servers.
    latency: Option<Probe>,
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(priming) = self.priming.take() {
            priming.abort();
        }
    }
}

pub struct WindowsRemote {
    dial: Option<ras::Dial>,
    /// Since the dial.
    age: SessionAge,
    /// Relays through the link.
    forwarder: Option<Forwarder<WinHost>>,
    // Before the connection whose adapter it uses.
    link: Option<Link>,
    /// The attempt of a protocol the OpenConnect helper connects.
    connection: Option<Connection>,
    /// Its web sign-in, whose browser returns to the helper on loopback, which
    /// the guard always permits.
    held: Held,
    /// Lets the sign-in's sites out; never beside a tunnel.
    window: Option<Window>,
    /// Loaded by the first such session.
    wintun: Option<Arc<wintun::Library>>,
    guard: Option<Guard>,
    /// The DNS servers set on the tunnel's interface, until they are gone.
    dns: Option<PublishedDns>,
    /// The server's address, kept for every retry of the session.
    server: Option<IpAddr>,
    target: Option<DialTarget>,
    /// The protocol being dialled: RAS error codes are read by it.
    protocol: Option<RemoteProtocol>,
    phonebook: PathBuf,
    journal: Journal,
    persistence: Persistence,
    received: Total,
    sent: Total,
    /// Name rules and how names are looked up, for this session.
    domains: Option<Arc<DomainState>>,
    /// Where learned direct routes are recorded.
    directory: PathBuf,
    /// Whether the hosts file may hold our line: an earlier run's too.
    pin_left: bool,
}

impl WindowsRemote {
    /// `directory` is the service's data directory.
    pub fn new(directory: &Path) -> Self {
        Self {
            dial: None,
            age: SessionAge::start(),
            forwarder: None,
            link: None,
            connection: None,
            held: Held::default(),
            window: None,
            wintun: None,
            guard: None,
            dns: None,
            server: None,
            target: None,
            protocol: None,
            phonebook: ras::phonebook(directory),
            journal: Journal::in_directory(directory),
            // As for the other engines: protection outlives a crash.
            persistence: Persistence::UntilReboot,
            received: Total::default(),
            sent: Total::default(),
            domains: None,
            directory: directory.to_owned(),
            pin_left: true,
        }
    }

    /// The server's address: the profile's, or one approved lookup while
    /// nothing is installed. Only IKEv2 takes IPv6 answers.
    async fn server(
        &self,
        config: &RemoteAccessConfiguration,
        clean: bool,
        cancel: &watch::Receiver<bool>,
    ) -> Result<IpAddr, FailureCode> {
        if let Some(address) = config.server.get() {
            return Ok(*address);
        }
        if !clean {
            // Never look a name up through, or around, a retained guard.
            return Err(FailureCode::CleanupIncomplete);
        }
        if !config.allow_bootstrap_dns {
            return Err(FailureCode::EndpointResolutionFailed);
        }
        let ikev2 = config.protocol() == RemoteProtocol::Ikev2;
        let address = crate::bootstrap::resolve_host(
            &config.profile.server().host(),
            |address| ikev2 || address.is_ipv4(),
            cancel,
        )
        .await?;
        let _ = config.server.set(address);
        config
            .server
            .get()
            .copied()
            .ok_or(FailureCode::EndpointResolutionFailed)
    }

    async fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
        config: &RemoteAccessConfiguration,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let clean = self.guard.is_none()
            && self.dial.is_none()
            && self.link.is_none()
            && self.connection.is_none();
        if clean
            && wfp::retained().map_err(step_failed(
                "Looking for an earlier session's guard",
                FailureCode::EngineFailed,
            ))?
        {
            // An earlier session's guard is still installed: an explicit
            // Disconnect (or "Restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        if config.protocol().is_openconnect() {
            self.prepare_helper(config)?;
        }
        if config.protocol() == RemoteProtocol::L2tp
            && ipsec::l2tp_unprotected().map_err(step_failed(
                "Reading whether Windows protects L2TP with IPsec",
                FailureCode::EngineFailed,
            ))?
        {
            crate::log_error!(
                "engine",
                "Windows is set to run L2TP without IPsec (ProhibitIpSec)."
            );
            return Err(FailureCode::UnsupportedConfiguration);
        }
        let link = self.link.as_ref().map(|link| link.luid);
        other_vpns::pin_found(&config.other_vpns, link, self.guard.as_mut())?;
        if clean {
            // One that stayed would answer the lookup below.
            self.clear_pin().await.map_err(|error| {
                crate::log_error!(
                    "engine",
                    "The hosts file may hold an earlier session's line: {error}"
                );
                FailureCode::CleanupIncomplete
            })?;
        }
        let server = self.server(config, clean, cancel).await?;
        if self.server.is_some_and(|pinned| pinned != server) {
            return Err(FailureCode::CleanupIncomplete);
        }
        let target = if config.protocol().is_openconnect() {
            None
        } else {
            Some(
                plan::dial_target(&config.profile, server).map_err(|reason| {
                    crate::log_warn!("engine", "{reason}");
                    FailureCode::UnsupportedConfiguration
                })?,
            )
        };
        self.server = Some(server);
        let record = Record::for_protocol(session, profile, config.protocol().model())
            .map_err(|_| FailureCode::CleanupIncomplete)?
            .with_hosts_pin(
                target
                    .as_ref()
                    .and_then(|target| target.hosts_pin.as_ref())
                    .map(|(_, name)| name.clone()),
            );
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
        self.target = target;
        Ok(Event::Prepared)
    }

    /// What a session of the OpenConnect helper needs, before anything of it
    /// exists.
    fn prepare_helper(&mut self, config: &RemoteAccessConfiguration) -> Result<(), FailureCode> {
        check_sign_in(
            &config.profile,
            FEATURES.contains(&ControllerFeature::WebSignIn),
        )?;
        openconnect::check_installed().map_err(|unfit| {
            crate::log_error!("engine", "{unfit}");
            FailureCode::UnsupportedConfiguration
        })?;
        if self.wintun.is_none() {
            let library = wintun::Library::load_beside_executable().map_err(|error| {
                crate::log_error!("engine", "Wintun could not be loaded: {error}");
                FailureCode::UnsupportedConfiguration
            })?;
            self.wintun = Some(library);
        }
        Ok(())
    }

    fn arm(&mut self, config: &RemoteAccessConfiguration) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let server = self.server.ok_or(FailureCode::CleanupIncomplete)?;
            let owner = socket_owner(config.protocol()).map_err(|error| {
                crate::log_error!("engine", "Naming the VPN client's program failed: {error}");
                FailureCode::EngineFailed
            })?;
            super::lockdown::arm_session(
                &policy(
                    config,
                    server,
                    &owner,
                    other_vpns::guarded(&config.other_vpns)?,
                ),
                self.persistence,
                &mut self.guard,
            )
            .map_err(wfp::not_armed)?;
            // A fresh session: what the link carries is known once it is up.
            self.domains = config.domains.clone().map(|rules| {
                let state = DomainState::with_lookup(
                    rules,
                    config.routes.clone(),
                    None,
                    config.lookup.clone(),
                );
                state.set_other_vpns(config.other_vpns.clone());
                state
            });
        }
        Ok(Event::ProtectionArmed)
    }

    async fn start(
        &mut self,
        config: &RemoteAccessConfiguration,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        // Every attempt dials from a fresh phonebook.
        let ended = interface_end::end(self).await;
        wfp::begin_attempt(ended, || self.guard.as_ref().is_some_and(Guard::verify))?;
        if config.protocol().is_openconnect() {
            let server = self.server.ok_or(FailureCode::EngineFailed)?;
            self.connection = Some(Connection::start(config, server, cancel).await?);
            return Ok(Event::TunnelStarted);
        }
        let target = self.target.as_ref().ok_or(FailureCode::EngineFailed)?;
        if let Some((address, name)) = &target.hosts_pin {
            let (address, name) = (*address, name.clone());
            self.pin_left = true;
            off_thread(move || ras::pin_hosts(address, name))
                .await
                .map_err(step_failed(
                    "Pinning the server in the hosts file",
                    FailureCode::EngineFailed,
                ))?;
        }
        let protocol = config.protocol();
        self.protocol = Some(protocol);
        let entry = plan::entry_plan(protocol, &target.phone)
            .ok_or(FailureCode::UnsupportedConfiguration)?;
        ras::write_entry(&self.phonebook, &entry).map_err(step_failed(
            "Writing the phonebook",
            FailureCode::EngineFailed,
        ))?;
        if let Some(psk) = config.profile.l2tp_psk() {
            ras::set_psk(&self.phonebook, psk).map_err(step_failed(
                "Storing the pre-shared key",
                FailureCode::EngineFailed,
            ))?;
        }
        let dial = ras::Dial::start(&self.phonebook, &config.username, &config.password).map_err(
            |code| {
                crate::log_error!(
                    "engine",
                    "RAS refused to dial: error {}.",
                    plan::code_text(code)
                );
                plan::failure(code, Some(protocol))
            },
        )?;
        self.dial = Some(dial);
        self.age = SessionAge::start();
        self.received = Total::default();
        self.sent = Total::default();
        Ok(Event::TunnelStarted)
    }

    fn guard_intact(&self) -> bool {
        wfp::intact(self.guard.as_ref())
    }

    /// One poll of the dial or the helper: `Ok(true)` once connected. Errors
    /// are the failure to report.
    fn progress(&self) -> Result<bool, FailureCode> {
        if let Some(connection) = &self.connection {
            return connection.progress();
        }
        let dial = self.dial.as_ref().ok_or(FailureCode::EngineFailed)?;
        let failed = |code: u32| {
            crate::log_error!("engine", "RAS reported error {}.", plan::code_text(code));
            plan::failure(code, self.protocol)
        };
        let status = match dial.status() {
            Ok(status) => status,
            Err(ERROR_INVALID_HANDLE) if dial.registering() => return Ok(false),
            Err(code) => {
                return Err(match dial.reported_error() {
                    Some(error) => failed(error),
                    None => {
                        crate::log_error!("engine", "The connection ended (status {code}).");
                        FailureCode::Transport
                    }
                });
            }
        };
        if status.error != 0 {
            return Err(failed(status.error));
        }
        if let Some(error) = dial.reported_error() {
            return Err(failed(error));
        }
        match status.state {
            // Windows' SSTP never renews the keys of its TLS connection.
            state
                if state == RASCS_Connected
                    && self.protocol == Some(RemoteProtocol::Sstp)
                    && self.age.expired() =>
            {
                crate::log_error!("engine", "SSTP: {RENEWAL}.");
                Err(FailureCode::Transport)
            }
            state if state == RASCS_Connected => Ok(true),
            state if state == RASCS_Disconnected => Err(FailureCode::Transport),
            state if state as u32 & RASCS_PAUSED != 0 => {
                crate::log_error!("engine", "The dial stopped for input (state {state}).");
                Err(plan::paused_failure(state))
            }
            _ => Ok(false),
        }
    }

    /// RAS reports an L2TP connection alike with and without IPsec, so the
    /// association to the server is looked for before anything uses the link.
    fn check_ipsec(&self) -> Result<(), FailureCode> {
        if self.protocol != Some(RemoteProtocol::L2tp) || self.dial.is_none() {
            return Ok(());
        }
        let Some(IpAddr::V4(server)) = self.server else {
            return Err(FailureCode::EngineFailed);
        };
        let protected = ipsec::protects(server).map_err(step_failed(
            "Reading the IPsec associations",
            FailureCode::PolicyVerificationFailed,
        ))?;
        if !protected {
            crate::log_error!(
                "engine",
                "L2TP connected, but no IPsec association encrypts it."
            );
            return Err(FailureCode::PolicyVerificationFailed);
        }
        Ok(())
    }

    /// The interface RAS connected and what the server assigned to it.
    fn dialled_interface(
        &self,
        config: &RemoteAccessConfiguration,
    ) -> Result<Assigned, FailureCode> {
        let dial = self.dial.as_ref().ok_or(FailureCode::EngineFailed)?;
        let projected = dial.addresses().map_err(|error| {
            crate::log_error!("engine", "Reading the negotiated addresses failed: {error}");
            FailureCode::EngineFailed
        })?;
        let adapters = ras::adapters().map_err(step_failed(
            "Reading the network interfaces",
            FailureCode::PolicyVerificationFailed,
        ))?;
        let guid = dial.entry_guid(&self.phonebook).map_err(|error| {
            crate::log_error!("engine", "Identifying the connection failed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        let views: Vec<_> = adapters
            .iter()
            .map(|adapter| (adapter.guid.as_str(), &adapter.view))
            .collect();
        let adapter = plan::pick_adapter(&views, &guid, &projected)
            .map(|index| &adapters[index])
            .inspect_err(|_| {
                crate::log_error!(
                    "engine",
                    "The connection's network interface was not found."
                );
            })?;
        let luid = adapter.luid();
        if let Some(mtu) = config.profile.mtu() {
            for (carried, family) in [
                (projected.iter().any(IpAddr::is_ipv4), AF_INET),
                (
                    config.protocol().carries_ipv6() && projected.iter().any(IpAddr::is_ipv6),
                    AF_INET6,
                ),
            ] {
                if carried {
                    net::set_mtu(luid, family, u32::from(mtu)).map_err(|error| {
                        crate::log_error!("engine", "Setting the connection's MTU failed: {error}");
                        FailureCode::PolicyVerificationFailed
                    })?;
                }
            }
        }
        Ok(Assigned {
            luid,
            index: adapter.index,
            addresses: projected,
            dns: adapter.dns.clone(),
            domains: Some(adapter.suffix.to_ascii_lowercase())
                .filter(|suffix| !suffix.is_empty())
                .into_iter()
                .collect(),
        })
    }

    /// Windows addressed the interface itself, so this is as early as the
    /// guard can protect it. What it or the server set besides goes.
    fn protect_dialled(&mut self, assigned: &Assigned) -> Result<(), FailureCode> {
        let Assigned {
            luid, addresses, ..
        } = assigned;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .protect_tunnel(*luid, addresses)
            .map_err(step_failed(
                "Protecting the tunnel's addresses",
                FailureCode::ProtectionLost,
            ))?;
        if let Err(error) = net::refuse_autoconfiguration(*luid) {
            // The guard drops the advertisements, and the check finds what one
            // changed.
            crate::log_warn!(
                "engine",
                "Router discovery stays on for the connection: {error}"
            );
        }
        let own: Vec<IpNet> = addresses.iter().copied().map(IpNet::from).collect();
        net::keep_only(*luid, &own).map_err(step_failed(
            "Taking foreign addresses and routes off the connection",
            FailureCode::PolicyVerificationFailed,
        ))
    }

    /// Routes, DNS and the guard permit on the connected interface.
    async fn configure(&mut self, config: &RemoteAccessConfiguration) -> Result<(), FailureCode> {
        if self.link.is_some() {
            return Ok(());
        }
        let server = self.server.ok_or(FailureCode::EngineFailed)?;
        let assigned = match &mut self.connection {
            Some(connection) => {
                let library = self.wintun.clone().ok_or(FailureCode::EngineFailed)?;
                let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
                connection.open_adapter(config, library, guard)?
            }
            None => {
                let assigned = self.dialled_interface(config)?;
                self.protect_dialled(&assigned)?;
                assigned
            }
        };
        let Assigned { luid, index, .. } = assigned;
        let addresses: Vec<IpNet> = assigned
            .addresses
            .iter()
            .copied()
            .map(IpNet::from)
            .collect();
        let ipv4 = assigned.addresses.iter().any(IpAddr::is_ipv4);
        let ipv6 =
            config.protocol().carries_ipv6() && assigned.addresses.iter().any(IpAddr::is_ipv6);
        let replacement = config.requested_dns();
        let servers =
            plan::dns_servers(replacement, &assigned.dns, ipv4, ipv6).ok_or_else(|| {
                crate::log_error!(
                    "engine",
                    "The server assigned no DNS server the tunnel carries."
                );
                FailureCode::DnsMissing
            })?;
        let routes = config
            .routes
            .clone()
            .carried_by(ipv4, ipv6)
            .and_then(|routes| routes.with_resolvers(&servers))
            .map_err(|error| {
                crate::log_error!("engine", "The negotiated tunnel was refused: {error}");
                FailureCode::PolicyVerificationFailed
            })?;
        let yielded = Yield::to(&config.other_vpns, &servers, self.domains.as_deref());
        let routes = plan::without_host(&yielded.destinations(&routes), server);
        if servers.contains(&server) {
            crate::log_warn!(
                "engine",
                "A DNS server is the VPN server's own address, which stays outside the tunnel."
            );
        }
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Configuring the connection failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        let routes = net::add_routes(luid, &routes).map_err(failed)?;
        if let Some(state) = &self.domains {
            let logged = |error: std::io::Error| {
                crate::log_error!("engine", "The DNS forwarder could not start: {error}");
                FailureCode::PolicyVerificationFailed
            };
            state.set_carriable(Carriable::new(&addresses, None));
            if !assigned.domains.is_empty() {
                state.set_vpn_names(assigned.domains);
            }
            let host = WinHost::new(
                luid,
                index,
                (ipv4, ipv6),
                names::application_id().map_err(logged)?,
                self.persistence,
                &self.directory,
            )
            .map_err(logged)?;
            self.forwarder = Some(
                names::start_forwarder(state, &servers, host)
                    .await
                    .map_err(logged)?,
            );
            self.dns = Some(PublishedDns::set(luid, &[IpAddr::V4(names::LISTEN)]).map_err(failed)?);
        } else if !replacement.is_empty() || self.connection.is_some() {
            // RAS sets the servers of its own connection itself.
            self.dns = Some(PublishedDns::set(luid, &servers).map_err(failed)?);
        }
        if let Some(dns) = &self.dns {
            dns.confirm().await.map_err(failed)?;
        }
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit_tunnel(luid, &yielded.dns_only())
            .map_err(step_failed(
                "Permitting the tunnel in the guard",
                FailureCode::ProtectionLost,
            ))?;
        let priming = self.domains.clone().map(names::prime);
        self.link = Some(Link {
            latency: Probe::start(index, &servers),
            priming,
            luid,
            addresses,
            routes,
        });
        // Last: packets pass only once the guard permits the adapter.
        self.connection.as_mut().map_or(Ok(()), Connection::carry)
    }

    /// The forwarder runs and learned addresses are where their rules say.
    async fn check_names(&self) -> Result<(), FailureCode> {
        let Some(state) = &self.domains else {
            return Ok(());
        };
        names::check(state, self.forwarder.as_ref()).await
    }

    fn check_others(&mut self, config: &RemoteAccessConfiguration) -> Result<(), FailureCode> {
        let link = self.link.as_ref().ok_or(FailureCode::EngineFailed)?;
        other_vpns::check(
            &config.other_vpns,
            link.luid,
            self.guard.as_mut(),
            self.domains.as_deref(),
        )
    }

    /// The guard, and the routes on the connection's interface, which Windows
    /// follows.
    async fn verify_host(&mut self) -> Result<(), FailureCode> {
        if !self.guard_intact() {
            return Err(FailureCode::ProtectionLost);
        }
        let link = self.link.as_ref().ok_or(FailureCode::EngineFailed)?;
        let present = net::routes_on(link.luid).map_err(|error| {
            crate::log_warn!("engine", "Reading the connection's routes failed: {error}");
            FailureCode::PolicyVerificationFailed
        })?;
        let missing = link
            .routes
            .iter()
            .filter(|route| !present.contains(route))
            .count();
        if missing != 0 {
            crate::log_warn!(
                "engine",
                "{missing} of the connection's {} routes are missing.",
                link.routes.len()
            );
            return Err(FailureCode::PolicyVerificationFailed);
        }
        // The physical network changed under the helper: connect afresh.
        if let Some(connection) = &self.connection
            && !connection.network_kept()
        {
            return Err(FailureCode::Transport);
        }
        let names = self.domains.as_deref();
        route_check::only_ours(link.luid, &link.addresses, &link.routes, names).await?;
        route_check::followed(link.luid, &link.routes).await
    }

    /// The host check of a connected session. Windows takes a connection's
    /// interface and routes away a moment before RAS reports the connection
    /// as ended (seen with IKEv2 behind NAT when the server went silent). The
    /// route check then fails first, but the ended connection is the cause,
    /// and unlike a changed route table it is retried. So a failed route
    /// check waits briefly for RAS's own answer; otherwise it stands. A guard
    /// that fails its check is reported at once.
    ///
    /// The session ends either way, so the permits on the interface go first.
    async fn verify_connected(
        &mut self,
        cancel: &watch::Receiver<bool>,
    ) -> Result<(), FailureCode> {
        const GRACE: Duration = Duration::from_secs(6);
        let Err(error) = self.verify_host().await else {
            return Ok(());
        };
        if error != FailureCode::PolicyVerificationFailed {
            return Err(error);
        }
        let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
        guard.revoke_tunnel().map_err(|error| {
            crate::log_error!(
                "guard",
                "The tunnel's permits could not be withdrawn: {error}"
            );
            FailureCode::ProtectionLost
        })?;
        let deadline = tokio::time::Instant::now() + GRACE;
        while tokio::time::Instant::now() < deadline && !*cancel.borrow() {
            if !self.progress()? {
                return Err(FailureCode::Transport);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(error)
    }

    fn sample(&mut self) -> Result<CounterSample, FailureCode> {
        let (received_bytes, sent_bytes) = match &self.connection {
            Some(connection) => connection.traffic(),
            None => {
                let dial = self.dial.as_ref().ok_or(FailureCode::EngineFailed)?;
                let (received, sent) = dial.statistics().map_err(|_| FailureCode::EngineFailed)?;
                (self.received.advance(received), self.sent.advance(sent))
            }
        };
        Ok(CounterSample {
            received_bytes,
            sent_bytes,
            handshake: None,
            latency: self
                .link
                .as_ref()
                .and_then(|link| link.latency.as_ref())
                .and_then(Probe::latest),
            direct: None,
        })
    }

    async fn verify(
        &mut self,
        config: &RemoteAccessConfiguration,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let mut deadline = tokio::time::Instant::now() + ATTEMPT;
        let mut looks = Pace::start();
        loop {
            if looks.due() {
                other_vpns::recheck(&config.other_vpns, self.guard.as_mut())?;
            }
            if self.progress()? {
                self.attempt(config).leave().await?;
                self.check_ipsec()?;
                self.configure(config).await?;
                // First: a conflict explains whatever else it breaks.
                self.check_others(config)?;
                self.verify_host().await?;
                self.check_names().await?;
                return Ok(Event::Verified(Verification {
                    tunnel_established: true,
                    routes_verified: true,
                    // Read back when it was set; off-tunnel DNS is blocked by
                    // the guard.
                    dns_verified: true,
                    ipv6_verified: true,
                    protection: ProtectionState::Enforcing,
                    statistics: self.sample().ok(),
                    interface_luid: self.link.as_ref().map(|link| net::luid_value(link.luid)),
                }));
            }
            if let Some(page) = self.connection.as_ref().and_then(Connection::page) {
                self.attempt(config).wait(sign_in_request(page)).await?;
            }
            if config.sign_in.as_ref().is_some_and(|it| it.waiting()) {
                // It has its own limit; what follows starts anew.
                deadline = tokio::time::Instant::now() + ATTEMPT;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(FailureCode::PeerUnreachable);
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    /// What a failed attempt of the helper's means, and the end of its browser
    /// sign-in, however it went.
    async fn conclude(
        &mut self,
        config: &RemoteAccessConfiguration,
        result: Result<Event, FailureCode>,
    ) -> Result<Event, FailureCode> {
        let Some(connection) = &self.connection else {
            return result;
        };
        let result = result.map_err(|code| connection.settled(code));
        self.attempt(config).end(result).await
    }

    /// The current attempt, as its web sign-in sees it.
    fn attempt<'a>(
        &'a mut self,
        config: &'a RemoteAccessConfiguration,
    ) -> Attempt<'a, sign_in::Gate<'a>> {
        Attempt {
            sign_in: config.sign_in.as_deref(),
            held: &mut self.held,
            gate: sign_in::Gate {
                window: &mut self.window,
                guard: self.guard.as_mut(),
                others: &config.other_vpns,
            },
        }
    }

    /// Remove owned connection resources; keep the guard unless told to release.
    async fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // Before the guard its filters are beside.
        let closed = sign_in::close_window(&mut self.window).await;
        interface_end::end(self).await?;
        closed?;
        if let Some(dns) = &self.dns {
            dns.confirm_gone()?;
            self.dns = None;
        }
        // Learned direct routes are on the physical interface.
        names::remove_owned(&self.directory)?;
        if release_protection {
            // Without a guard object (a restarted service), only filters remain.
            super::lockdown::release_session(self.guard.take())?;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        if self.guard.is_some() || wfp::retained().unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
        self.forget_session()?;
        Ok(ProtectionState::Off)
    }

    /// Removes the hosts line that this session or an earlier run may have
    /// left. Without one, nobody can hold a session up by holding the file.
    async fn clear_pin(&mut self) -> std::io::Result<()> {
        if self.pin_left {
            off_thread(ras::unpin_hosts).await?;
            self.pin_left = false;
        }
        Ok(())
    }

    fn forget_session(&mut self) -> std::io::Result<()> {
        self.domains = None;
        self.server = None;
        self.target = None;
        self.journal.clear()?;
        super::store::set_session_flag(false)
    }
}

impl interface_end::Engine for WindowsRemote {
    fn withdraw_permits(&mut self) -> std::io::Result<()> {
        match self.guard.as_mut() {
            Some(guard) => guard.revoke_tunnel(),
            // Windows' own connection outlived an earlier run. The start took
            // its permit away; this tries again should that have failed.
            None if dialled(&self.directory) => wfp::revoke_left(),
            None => Ok(()),
        }
    }

    /// Ends the helper and removes its adapter; hangs up this session's
    /// connection and any other from the private phonebook, waits until RAS has released them, then deletes the
    /// phonebook, its pre-shared key and the hosts pin.
    async fn remove_interface(&mut self) -> std::io::Result<()> {
        if let Some(forwarder) = self.forwarder.take() {
            forwarder.stop().await;
        }
        self.link = None;
        // Kept after an error, so that cleanup tries again.
        if let Some(connection) = &mut self.connection {
            connection.close().await?;
            self.connection = None;
        }
        let mut handles: Vec<_> = self
            .dial
            .take()
            .map(|dial| dial.handle())
            .into_iter()
            .collect();
        match ras::owned_connections(&self.phonebook) {
            Ok(found) => handles.extend(found),
            // Without the connection manager there is no connection to end.
            Err(error) => crate::log_warn!("engine", "Listing RAS connections failed: {error}"),
        }
        for handle in &handles {
            ras::hang_up(*handle);
        }
        let deadline = tokio::time::Instant::now() + HANG_UP_WAIT;
        while !handles.iter().all(|handle| ras::gone(*handle)) {
            if tokio::time::Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "RAS did not release the connection",
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ras::delete_phonebook(&self.phonebook)?;
        self.clear_pin().await
    }
}

impl crate::executor::Platform for WindowsRemote {
    type Configuration = RemoteAccessConfiguration;

    fn cleanup_restores_guard(&self) -> bool {
        false
    }

    async fn withdraw_every_permit(&mut self) -> std::io::Result<()> {
        wfp::withdraw_permits(self.guard.as_mut()).await
    }

    fn routing(config: &RemoteAccessConfiguration) -> Option<SessionRouting> {
        let mut routing = config.routes.summary();
        routing.other_vpns = config.other_vpns.summary();
        // Requested servers are known before the link is up; assigned ones
        // are not.
        if !config.requested_dns().is_empty() {
            routing.dns = Some(SessionDns {
                tunnel: config
                    .requested_dns()
                    .iter()
                    .map(|address| ResolverActivity {
                        address: address.to_string(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            });
        }
        Some(routing)
    }

    fn retry_policy(config: &RemoteAccessConfiguration) -> RetryPolicy {
        config.retry_policy()
    }

    fn sign_in(config: &RemoteAccessConfiguration) -> Option<&SignIn> {
        config.sign_in.as_deref()
    }

    fn reconnecting(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(Connection::reconnecting)
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&RemoteAccessConfiguration>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(error) => {
                    crate::log_error!("engine", "Cleaning up the session failed: {error}");
                    Event::Failed(FailureCode::CleanupIncomplete)
                }
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { profile } => {
                match config.profile.validate_at(std::time::SystemTime::now()) {
                    Err(_) => Err(FailureCode::CertificateRejected),
                    Ok(()) => {
                        self.prepare(effect.attempt.session_id(), profile, config, &cancel)
                            .await
                    }
                }
            }
            Action::ArmProtection => self.arm(config),
            Action::StartTunnel => self.start(config, cancel).await,
            Action::VerifyPolicy => {
                let result = self.verify(config, cancel).await;
                self.conclude(config, result).await
            }
            // The executor owns timers and response dispatch.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && self.dial.is_none()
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
        config: Option<&RemoteAccessConfiguration>,
        cancel: watch::Receiver<bool>,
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
        if !self.progress()? || self.link.is_none() {
            return Err(FailureCode::Transport);
        }
        if depth == Depth::Full {
            // First: a conflict explains whatever else it breaks.
            self.check_others(config.ok_or(FailureCode::CleanupIncomplete)?)?;
            self.verify_connected(&cancel).await?;
            self.check_names().await?;
        }
        self.sample().map(Some)
    }
}

/// Runs what may wait on another program, while the service's other work goes
/// on.
async fn off_thread(
    work: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(std::io::Error::other)?
}

/// Whether a connection from the service's phonebook is up, as after a
/// crash: the service then recovers it as it does retained filters.
pub fn dialled(directory: &Path) -> bool {
    ras::owned_connections(&ras::phonebook(directory)).is_ok_and(|found| !found.is_empty())
}

/// Hangs up the service's connections and removes the phonebook, its key
/// and the hosts pin. For startup without a session; blocks for at most a few
/// seconds.
pub fn remove_leftovers(directory: &Path) -> std::io::Result<()> {
    hang_up(directory)?;
    ras::delete_phonebook(&ras::phonebook(directory))?;
    ras::unpin_hosts()
}

/// Hangs up the service's connections, found by the phonebook's path, without
/// reading it.
pub fn hang_up(directory: &Path) -> std::io::Result<()> {
    let handles = ras::owned_connections(&ras::phonebook(directory)).unwrap_or_default();
    for handle in &handles {
        ras::hang_up(*handle);
    }
    let started = std::time::Instant::now();
    while !handles.iter().all(|handle| ras::gone(*handle)) {
        if started.elapsed() >= HANG_UP_WAIT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "RAS did not release the connection",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::remote_access::Platform;
    use mastervpn_ipc::RemoteAccessInput;
    use zeroize::Zeroizing;

    fn config(protocol: &str, destinations: &[&str]) -> RemoteAccessConfiguration {
        let mut document = serde_json::json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": protocol,
            "server": "192.0.2.1",
        });
        match protocol {
            "IKEv2" => document["ikev2"] = serde_json::json!({ "auth": "eapMschapv2" }),
            "L2TP" => document["l2tp"] = serde_json::json!({ "psk": "shared" }),
            "Fortinet" => {
                document["openconnect"] = serde_json::json!({ "port": 8443, "signIn": "password" });
            }
            _ => {}
        }
        let input = RemoteAccessInput {
            source: Zeroizing::new(document.to_string()),
            allow_bootstrap_dns: false,
            // PPTP is always legacy: the stored record carries the consent.
            allow_legacy_crypto: protocol == "PPTP",
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: destinations.iter().map(|d| (*d).to_owned()).collect(),
            domains: None,
            dns: None,
            username: Zeroizing::new("alice".into()),
            password: Zeroizing::new("secret".into()),
            code: Zeroizing::default(),
        };
        RemoteAccessConfiguration::parse(input, &[], Platform::Windows).unwrap()
    }

    #[test]
    fn the_guard_admits_the_servers_transports_for_any_program() {
        let server: IpAddr = "192.0.2.1".parse().unwrap();
        let pptp = policy(
            &config("PPTP", &["0.0.0.0/0", "::/0"]),
            server,
            &SocketOwner::default(),
            Others::default(),
        );
        assert_eq!(pptp.scope, Scope::Full);
        assert_eq!(
            pptp.endpoints,
            vec![
                Endpoint {
                    address: "192.0.2.1:1723".parse().unwrap(),
                    transport: Transport::Tcp,
                    application: None,
                    account: None,
                },
                Endpoint {
                    address: "192.0.2.1:0".parse().unwrap(),
                    transport: Transport::Ip(47),
                    application: None,
                    account: None,
                },
            ]
        );
        let l2tp = policy(
            &config("L2TP", &["10.8.0.0/24", "2001:db8::/32"]),
            server,
            &SocketOwner::default(),
            Others::default(),
        );
        assert!(matches!(l2tp.scope, Scope::Protected(ref protected)
            if protected.contains(&"2001:db8::/32".parse().unwrap())));
        assert_eq!(l2tp.endpoints.len(), 4);
        assert!(l2tp.endpoints.iter().all(|endpoint| {
            endpoint.application.is_none()
                && matches!(endpoint.transport, Transport::Udp | Transport::Ip(50))
        }));
    }

    #[test]
    fn the_helpers_permit_names_its_program_account_and_one_port() {
        let owner = SocketOwner {
            application: Some(vec![1, 2]),
            account: Some(wfp::standing::account(plan::openconnect::ACCOUNT_SID).unwrap()),
        };
        let config = config("Fortinet", &["0.0.0.0/0"]);
        let server: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            policy(&config, server, &owner, Others::default()).endpoints,
            vec![Endpoint {
                address: "192.0.2.1:8443".parse().unwrap(),
                transport: Transport::Tcp,
                application: owner.application.clone(),
                account: owner.account.clone(),
            }]
        );
    }

    #[test]
    fn the_sstp_permit_names_the_service_host() {
        let server: IpAddr = "192.0.2.1".parse().unwrap();
        let svchost = socket_owner(RemoteProtocol::Sstp).unwrap();
        assert!(svchost.application.is_some() && svchost.account.is_none());
        assert_eq!(
            socket_owner(RemoteProtocol::L2tp).unwrap(),
            SocketOwner::default()
        );
        let sstp = policy(
            &config("SSTP", &["0.0.0.0/0"]),
            server,
            &svchost,
            Others::default(),
        );
        assert_eq!(
            sstp.endpoints,
            vec![Endpoint {
                address: "192.0.2.1:443".parse().unwrap(),
                transport: Transport::Tcp,
                application: svchost.application,
                account: None,
            }]
        );
    }
}
