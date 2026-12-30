//! The controller as a phone app holds it: its engines on the system's VPN
//! API, one at a time, asked by function calls.
use super::{
    TunnelHost, features,
    host::{ask, underlying},
    ikev2::{self, PhoneIkev2},
    names::unsupported,
    openvpn::PhoneOpenVpn,
    openvpn_library,
    remote::{PhoneRemote, protection_mode},
    sstp::PhoneSstp,
    system_ikev2,
    tunnel::PhoneTunnel,
};
use crate::{
    Account, Availability, Controller, Engine, Networks, RemoteProtocols,
    changes::NetworkCounter,
    command_name, control_error,
    executor::Executor,
    openvpn_engine::Library,
    openvpn_session_config::OpenVpnSession,
    remote_access,
    session_config::{Session, refuse_unsupported},
};
use ipnet::IpNet;
use mastervpn_core::{
    app_rules::PackageRules,
    connection::{
        ConnectionManager, ProfileRef,
        model::{ConnectionSnapshot, ProtectionMode},
    },
    logs::LogBuffer,
    model::{Protocol, UnavailableProtocol, UnavailableReason},
    remote_access::RemoteProtocol,
};
use mastervpn_ipc::{
    AppMode, AppRulesStatus, Command, ControllerFeature, ControllerStatus, ErrorCode, OpenVpnInput,
    PROTOCOL_VERSION, RemoteAccessInput, Reply, Request, Response, SignInUrl,
};
use std::{error::Error, sync::Arc};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

type PhoneNetworks = Networks<Session, OpenVpnSession, Arc<remote_access::Request>>;

/// The OpenVPN engine, or why there is none.
type OpenVpnEngine = Result<Arc<Library>, UnavailableReason>;

/// What Status says of an OpenVPN that cannot run.
fn no_openvpn(reason: UnavailableReason) -> UnavailableProtocol {
    UnavailableProtocol {
        protocol: Protocol::OpenVPN,
        reason,
    }
}

/// The remote-access protocols that a phone runs, with why its system has no
/// IKEv2. None of the reasons there are fits the others; the app shows a
/// protocol in neither list as unavailable.
fn remote_protocols(no_ikev2: Option<UnavailableReason>) -> Availability {
    let mut protocols = Availability {
        available: vec![Protocol::SSTP],
        unavailable: Vec::new(),
    };
    match no_ikev2 {
        None => protocols.available.push(Protocol::IKEv2),
        Some(reason) => protocols.unavailable.push(UnavailableProtocol {
            protocol: Protocol::IKEv2,
            reason,
        }),
    }
    protocols
}

pub(crate) struct Phone {
    /// The app's own user, whose sessions these are.
    owner: u32,
    host: Arc<dyn TunnelHost>,
    networks: Arc<PhoneNetworks>,
    network_changes: watch::Sender<()>,
    vpn_changes: watch::Sender<()>,
    /// Disconnects a session whose VPN the system ended.
    ending: JoinHandle<()>,
}

impl Drop for Phone {
    fn drop(&mut self) {
        // It holds the engine, which stops once nobody does.
        self.ending.abort();
    }
}

impl Phone {
    fn start(
        host: Arc<dyn TunnelHost>,
        owner: u32,
        openvpn: OpenVpnEngine,
    ) -> Result<Self, &'static str> {
        let network_changes = watch::Sender::new(());
        let vpn_changes = watch::Sender::new(());
        let (ended, sessions) = watch::channel(None);
        let refused = |_| "The app must run as an ordinary user.";
        let wireguard = PhoneTunnel::new(host.clone(), network_changes.subscribe(), ended.clone());
        let (wireguard, tunnel) =
            Executor::with_manager(owner, wireguard, ConnectionManager::default())
                .map_err(refused)?;
        let (openvpn, unavailable) = match openvpn {
            Ok(library) => {
                let platform = PhoneOpenVpn::new(
                    library,
                    host.clone(),
                    network_changes.subscribe(),
                    ended.clone(),
                );
                let (handle, connection) =
                    Executor::with_manager(owner, platform, ConnectionManager::default())
                        .map_err(refused)?;
                tokio::spawn(
                    connection
                        .run_with_notices(network_changes.subscribe(), vpn_changes.subscribe()),
                );
                (Some(handle), Vec::new())
            }
            Err(reason) => (None, vec![no_openvpn(reason)]),
        };
        let (recovered, no_ikev2) = match host.system_ikev2() {
            Ok(client) => (ikev2::recover(client, owner), None),
            Err(reason) => (None, Some(reason)),
        };
        let (left, manager) = recovered.unzip();
        let remote = PhoneRemote::new(
            PhoneSstp::new(host.clone(), network_changes.subscribe(), ended.clone()),
            PhoneIkev2::new(host.clone(), ended, left),
        );
        let (remote, call) =
            Executor::with_manager(owner, remote, manager.unwrap_or_default()).map_err(refused)?;
        tokio::spawn(tunnel.run_with_notices(network_changes.subscribe(), vpn_changes.subscribe()));
        tokio::spawn(call.run_with_notices(network_changes.subscribe(), vpn_changes.subscribe()));
        let networks = Arc::new(PhoneNetworks {
            wireguard: Some(wireguard),
            openvpn,
            unavailable,
            remote: Some(remote),
            remote_protocols: RemoteProtocols::Fixed(remote_protocols(no_ikev2)),
            changes: Some(NetworkCounter::of(network_changes.subscribe())),
            ..Default::default()
        });
        Ok(Self {
            owner,
            host,
            ending: tokio::spawn(disconnect_ended(networks.clone(), owner, sessions)),
            networks,
            network_changes,
            vpn_changes,
        })
    }

    #[cfg(test)]
    pub(super) fn snapshots(&self) -> watch::Receiver<ConnectionSnapshot> {
        self.networks.wireguard.as_ref().unwrap().snapshots.clone()
    }

    /// Connects as the command does, but for the checks of its input, which
    /// refuse a server on this computer.
    #[cfg(test)]
    pub(super) async fn connect_remote(
        &self,
        profile: ProfileRef,
        request: remote_access::Request,
    ) -> ConnectionSnapshot {
        let _exclusive = self
            .networks
            .begin_connect(Engine::RemoteAccess)
            .await
            .unwrap();
        self.networks
            .remote
            .as_ref()
            .unwrap()
            .connect(
                self.owner,
                profile,
                protection_mode(request.protocol()),
                Arc::new(request),
            )
            .await
            .unwrap()
    }

    /// The networks the device is attached to, for local network access.
    async fn local_networks(&self) -> Result<Vec<IpNet>, ErrorCode> {
        let underlying = underlying(&self.host)
            .await
            .map_err(|_| ErrorCode::NetworkingUnavailable)?;
        let addresses: Vec<_> = underlying
            .addresses
            .iter()
            .map(|network| (network.addr(), network.prefix_len()))
            .collect();
        Ok(mastervpn_core::policy::local_networks(&addresses))
    }

    /// The apps a request sets apart. Android either gives the whole VPN to the
    /// chosen apps or to all others, so destinations for everything else cannot
    /// come with apps that alone use it. This app is no choice: apps that alone
    /// use the VPN could be none at all then.
    async fn apps(
        &self,
        mode: Option<AppMode>,
        packages: Vec<String>,
        has_destinations: bool,
    ) -> Result<Option<PackageRules>, ErrorCode> {
        let Some(mode) = mode else {
            return if packages.is_empty() {
                Ok(None)
            } else {
                Err(ErrorCode::AppRulesUnavailable)
            };
        };
        if !self.host.sets_apps_apart() || (mode == AppMode::TunnelOnly && has_destinations) {
            return Err(ErrorCode::AppRulesUnavailable);
        }
        let own = ask(&self.host, |host| host.own_package())
            .await
            .map_err(|_| ErrorCode::NetworkingUnavailable)?;
        if own.is_some_and(|own| packages.contains(&own)) {
            return Err(ErrorCode::AppRulesUnavailable);
        }
        PackageRules::new(mode, packages)
            .map(Some)
            .ok_or(ErrorCode::AppRulesUnavailable)
    }

    /// A remote-access request, checked as on a desktop. The server proposes no
    /// routes, so there are always destinations; apps that alone use the VPN
    /// take all that it can carry.
    async fn remote_request(
        &self,
        mut input: RemoteAccessInput,
    ) -> Result<remote_access::Request, ErrorCode> {
        let chosen = input.destinations != ["0.0.0.0/0"];
        let packages = self
            .apps(input.app_rules, std::mem::take(&mut input.apps), chosen)
            .await?;
        let local = if input.allow_lan {
            self.local_networks().await?
        } else {
            Vec::new()
        };
        let refused = |error: String| {
            crate::log_warn!("request", "Refused the remote-access profile: {error}");
            ErrorCode::InvalidProfile
        };
        refuse_unsupported(
            features(self.host.as_ref()),
            input.domains.as_ref(),
            input.dns.as_ref(),
            &input.other_vpns,
            false,
            input.allow_incoming,
        )
        .map_err(|error| refused(error.to_string()))?;
        // The system's own client takes no app rules and no resolver of ours.
        let beyond_ikev2 = refuse_unsupported(
            &[],
            input.domains.as_ref(),
            input.dns.as_ref(),
            &input.other_vpns,
            false,
            input.allow_incoming,
        )
        .map_err(|error| error.to_string());
        let request = remote_access::Request::parse(input, &local, self.host.profile_platform())
            .map_err(|error| refused(error.to_string()))?;
        if request.protocol() == RemoteProtocol::Ikev2 {
            if packages.is_some() {
                return Err(ErrorCode::AppRulesUnavailable);
            }
            beyond_ikev2.map_err(refused)?;
            if let Some(reason) = system_ikev2::unsupported(&request) {
                return Err(refused(reason.into()));
            }
        }
        if let Some(state) = &request.names {
            let known = request.requested_dns();
            if let Some(reason) = unsupported(state, packages.as_ref(), &local, known) {
                return Err(refused(reason.into()));
            }
        }
        Ok(remote_access::Request {
            packages,
            ..request
        })
    }

    /// An OpenVPN request, checked as on a desktop. The user's destinations are
    /// the only routes, so there are always some; apps that alone use the VPN
    /// take all that it can carry.
    async fn openvpn_session(&self, mut input: OpenVpnInput) -> Result<OpenVpnSession, ErrorCode> {
        let everything = |network: &String| network == "0.0.0.0/0" || network == "::/0";
        let chosen = !input.destinations.iter().all(everything);
        let packages = self
            .apps(input.app_rules, std::mem::take(&mut input.apps), chosen)
            .await?;
        let local = if input.allow_lan {
            self.local_networks().await?
        } else {
            Vec::new()
        };
        let refused = |error: Box<dyn Error>| {
            crate::log_warn!("request", "Refused the OpenVPN profile: {error}");
            ErrorCode::InvalidProfile
        };
        let features = features(self.host.as_ref());
        let session = OpenVpnSession::parse_supported(features, input, &local)
            .map_err(refused)?
            .with_packages(packages);
        if let Some(state) = &session.domains
            && let Some(reason) = unsupported(state, session.packages.as_ref(), &local, &[])
        {
            return Err(refused(reason.into()));
        }
        Ok(session)
    }

    /// The app rules in force, by the host's word.
    async fn app_rules(&self) -> Option<AppRulesStatus> {
        if !self.host.sets_apps_apart() {
            return None;
        }
        let settings = ask(&self.host, |host| host.applied()).await.ok()??;
        settings.apps.map(|apps| AppRulesStatus {
            mode: apps.mode,
            attached: true,
        })
    }

    async fn status(&self, connection: ConnectionSnapshot) -> ControllerStatus {
        let changes = self.networks.changes.as_ref();
        ControllerStatus {
            app_rules: self.app_rules().await,
            ..status(
                self.networks.protocols(),
                features(self.host.as_ref()),
                connection,
                changes.map_or(0, NetworkCounter::value),
            )
        }
    }
}

/// The apps a request sets apart, for the log: how many, not which.
fn described(apps: Option<&PackageRules>) -> String {
    match apps {
        None => "every app".into(),
        Some(PackageRules { mode, packages }) => match mode {
            AppMode::Direct => format!("all but {} apps", packages.len()),
            AppMode::TunnelOnly => format!("only {} apps", packages.len()),
        },
    }
}

fn status(
    protocols: Availability,
    features: &[ControllerFeature],
    connection: ConnectionSnapshot,
    network_changes: u32,
) -> ControllerStatus {
    ControllerStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        tunnel_available: !protocols.available.is_empty(),
        supported_protocols: protocols.available,
        unavailable_protocols: protocols.unavailable,
        supported_features: features.to_vec(),
        checks: Vec::new(),
        connection,
        lockdown: None,
        app_rules: None,
        network_changes,
    }
}

/// What the controller of iOS, which sets no apps apart, reports before its
/// first session.
pub fn idle_status() -> ControllerStatus {
    idle_with(ConnectionSnapshot::default())
}

/// What the app shows of `connection` without a controller.
pub(super) fn idle_with(connection: ConnectionSnapshot) -> ControllerStatus {
    let mut protocols = Availability {
        available: vec![Protocol::WireGuard],
        unavailable: Vec::new(),
    };
    match openvpn_library::linked() {
        Ok(_) => protocols.available.push(Protocol::OpenVPN),
        Err(reason) => protocols.unavailable.push(no_openvpn(reason)),
    }
    let remote = remote_protocols(Some(UnavailableReason::NotOnThisDevice));
    protocols.available.extend(remote.available);
    protocols.unavailable.extend(remote.unavailable);
    status(protocols, &[], connection, 0)
}

/// What a controller without a session answers, for an app whose controller
/// runs only during one (iOS). Nothing connects here.
pub fn answer_without_controller(command: &Command) -> Result<Reply, ErrorCode> {
    match command {
        // Also Disconnect: there is nothing left to end.
        Command::Status {} | Command::Disconnect { .. } => {
            Ok(Reply::Status(Box::new(idle_status())))
        }
        Command::Logs { .. } => Ok(Reply::Logs(LogBuffer::default().read(None))),
        Command::EnsureAppRules {} => Err(ErrorCode::AppRulesUnavailable),
        _ => Err(ErrorCode::NetworkingUnavailable),
    }
}

/// Every request is the app's own, so nobody else can fill the log with
/// failures and their lines need no limit, unlike on the desktop.
fn log_failure(name: &str, result: &Result<Reply, ErrorCode>) {
    if let Err(code) = result
        && *code != ErrorCode::PermissionDenied
    {
        crate::log_warn!("request", "The {name} request failed: {code:?}.");
    }
}

async fn disconnect_ended(
    networks: Arc<PhoneNetworks>,
    owner: u32,
    mut sessions: watch::Receiver<Option<Uuid>>,
) {
    while sessions.changed().await.is_ok() {
        let session = *sessions.borrow_and_update();
        if let Some(session) = session {
            // Refused when the user already disconnected it.
            let _ = networks.disconnect(owner, session.to_string()).await;
        }
    }
}

impl Controller {
    /// The controller of a phone app: for WireGuard and SSTP, for OpenVPN where
    /// the app is linked with its engine, and for IKEv2 where the system has a
    /// client. The app keeps it for as long as its process runs, and must call
    /// this inside a Tokio runtime with I/O and time enabled.
    pub fn in_app(host: Arc<dyn TunnelHost>) -> Result<Self, &'static str> {
        // SAFETY: getuid has no arguments and cannot fail.
        Self::in_app_with(host, unsafe { libc::getuid() }, openvpn_library::linked())
    }

    pub(super) fn in_app_with(
        host: Arc<dyn TunnelHost>,
        owner: u32,
        openvpn: OpenVpnEngine,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            #[cfg(desktop)]
            access: crate::Access::App(owner),
            #[cfg(desktop)]
            refusals: Default::default(),
            #[cfg(desktop)]
            networks: Default::default(),
            phone: Some(Phone::start(host, owner, openvpn)?),
            last_connect: Default::default(),
        })
    }

    /// Answers the app this controller is part of. Whoever can call this is
    /// the app, so there is no caller to authorize; a controller made for a
    /// socket refuses.
    pub async fn handle_in_app(&self, command: Command) -> Result<Reply, ErrorCode> {
        let name = command_name(&command);
        let result = match &self.phone {
            Some(phone) => self.phone_command(phone, command).await,
            None => Err(ErrorCode::PermissionDenied),
        };
        log_failure(name, &result);
        result
    }

    /// Answers a request from the app in another process (iOS, where the system
    /// lets no other program reach the tunnel's), in the envelope that a
    /// desktop's socket carries.
    pub async fn answer_in_app(&self, request: Request) -> Response {
        let result = if request.protocol_version == PROTOCOL_VERSION {
            self.handle_in_app(request.command).await
        } else {
            crate::log_warn!(
                "request",
                "Refused a request from the app: protocol version {}, this controller speaks {}.",
                request.protocol_version,
                PROTOCOL_VERSION
            );
            Err(ErrorCode::UnsupportedVersion)
        };
        Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result,
        }
    }

    /// The system ended the VPN, or may have: the session is checked at once,
    /// and ends if the host says that no VPN is in force.
    pub fn vpn_revoked(&self) {
        if let Some(phone) = &self.phone {
            phone.vpn_changes.send_replace(());
        }
    }

    /// The device moved to another network, or lost or found one.
    pub fn network_changed(&self) {
        if let Some(phone) = &self.phone {
            phone.network_changes.send_replace(());
        }
    }

    /// Calls `listener` whenever a session begins, ends or comes to another
    /// phase. Must be called inside the runtime of [`Self::in_app`].
    pub fn on_session_change(&self, listener: impl Fn() + Send + Sync + 'static) {
        let Some(phone) = &self.phone else {
            return;
        };
        let state = |snapshot: &ConnectionSnapshot| {
            let session = snapshot.session.as_ref();
            (session.map(|session| session.id.clone()), snapshot.phase)
        };
        let listener = Arc::new(listener);
        for (_, snapshots) in phone.networks.snapshots() {
            let (mut snapshots, listener) = (snapshots.clone(), listener.clone());
            let mut last = state(&snapshots.borrow_and_update());
            tokio::spawn(async move {
                while snapshots.changed().await.is_ok() {
                    let now = state(&snapshots.borrow_and_update());
                    if now != last {
                        last = now;
                        listener();
                    }
                }
            });
        }
    }

    async fn phone_command(&self, phone: &Phone, command: Command) -> Result<Reply, ErrorCode> {
        let networks = &phone.networks;
        let snapshot = match command {
            Command::Status {} => networks.current()?,
            Command::Connect {
                profile_id,
                profile_revision,
                source,
                allow_bootstrap_dns,
                destinations,
                allow_lan,
                allow_incoming,
                other_vpns,
                app_rules,
                apps,
                domains,
                dns,
            } => {
                let handle = networks
                    .wireguard
                    .as_ref()
                    .ok_or(ErrorCode::NetworkingUnavailable)?;
                self.throttle()?;
                let profile = ProfileRef::new(&profile_id, profile_revision)
                    .map_err(|_| ErrorCode::InvalidProfile)?;
                let apps = phone.apps(app_rules, apps, destinations.is_some()).await?;
                let local = if allow_lan {
                    phone.local_networks().await?
                } else {
                    Vec::new()
                };
                crate::log_info!(
                    "request",
                    "Connect WireGuard profile {profile_id} revision {profile_revision}: {}, local networks {}, {}.",
                    destinations
                        .as_ref()
                        .map_or("profile routes".into(), |d| format!(
                            "{} destinations",
                            d.len()
                        )),
                    if allow_lan { "direct" } else { "tunneled" },
                    described(apps.as_ref()),
                );
                let refused = |error: Box<dyn Error>| {
                    crate::log_warn!("request", "Refused the WireGuard profile: {error}");
                    ErrorCode::InvalidProfile
                };
                let features = features(phone.host.as_ref());
                refuse_unsupported(features, None, None, &other_vpns, false, allow_incoming)
                    .map_err(refused)?;
                let config = Session::parse_supported(
                    features,
                    source,
                    allow_bootstrap_dns,
                    destinations,
                    &local,
                    domains,
                    dns,
                )
                .map_err(refused)?
                .with_packages(apps);
                if let Some(state) = &config.domains {
                    let addresses = config.wireguard.addresses().iter().map(IpNet::addr);
                    let known: Vec<_> = addresses.chain(config.dns.iter().copied()).collect();
                    let apps = config.packages.as_ref();
                    if let Some(reason) = unsupported(state, apps, &local, &known) {
                        return Err(refused(reason.into()));
                    }
                }
                let _exclusive = networks.begin_connect(Engine::WireGuard).await?;
                handle
                    .connect(phone.owner, profile, ProtectionMode::WhileActive, config)
                    .await
                    .map_err(control_error)?
            }
            Command::ConnectOpenVpn {
                profile_id,
                profile_revision,
                configuration,
            } => {
                let handle = networks
                    .openvpn
                    .as_ref()
                    .ok_or(ErrorCode::NetworkingUnavailable)?;
                self.throttle()?;
                let profile = ProfileRef::new(&profile_id, profile_revision)
                    .map_err(|_| ErrorCode::InvalidProfile)?;
                let config = phone.openvpn_session(configuration).await?;
                crate::log_info!(
                    "request",
                    "Connect OpenVPN profile {profile_id} revision {profile_revision}: {} destinations, local networks {}, {}.",
                    config.routes.destinations().len(),
                    if config.local.is_empty() {
                        "tunneled"
                    } else {
                        "direct"
                    },
                    described(config.packages.as_ref()),
                );
                let _exclusive = networks.begin_connect(Engine::OpenVpn).await?;
                handle
                    .connect(phone.owner, profile, ProtectionMode::WhileActive, config)
                    .await
                    .map_err(control_error)?
            }
            Command::ConnectRemoteAccess {
                profile_id,
                profile_revision,
                configuration,
            } => {
                let handle = networks
                    .remote
                    .as_ref()
                    .ok_or(ErrorCode::NetworkingUnavailable)?;
                self.throttle()?;
                let profile = ProfileRef::new(&profile_id, profile_revision)
                    .map_err(|_| ErrorCode::InvalidProfile)?;
                let request = phone.remote_request(configuration).await?;
                let protocol = request.protocol();
                if !networks.protocols().available.contains(&protocol.model()) {
                    crate::log_warn!(
                        "request",
                        "Refused {}: this controller cannot run it.",
                        protocol.label()
                    );
                    return Err(ErrorCode::NetworkingUnavailable);
                }
                crate::log_info!(
                    "request",
                    "Connect {} profile {profile_id} revision {profile_revision}: {} destinations, local networks {}, {}.",
                    protocol.label(),
                    request.routes.destinations().len(),
                    if request.local.is_empty() {
                        "tunneled"
                    } else {
                        "direct"
                    },
                    described(request.packages.as_ref()),
                );
                let _exclusive = networks.begin_connect(Engine::RemoteAccess).await?;
                handle
                    .connect(
                        phone.owner,
                        profile,
                        protection_mode(protocol),
                        Arc::new(request),
                    )
                    .await
                    .map_err(control_error)?
            }
            Command::Disconnect { session_id } => {
                crate::log_info!("request", "Disconnect session {session_id}.");
                networks
                    .disconnect(phone.owner, session_id)
                    .await
                    .map_err(control_error)?
            }
            Command::Authentication { session_id } => {
                let prompt = networks.authentication(phone.owner, session_id).await?;
                return Ok(Reply::Authentication(prompt));
            }
            Command::AnswerAuthentication {
                session_id,
                challenge_id,
                response,
            } => networks
                .openvpn
                .as_ref()
                .ok_or(ErrorCode::NetworkingUnavailable)?
                .answer_authentication(phone.owner, session_id, challenge_id, response)
                .await
                .map_err(control_error)?,
            Command::OpenSignIn {
                session_id,
                host,
                approve,
            } => {
                let caller = Account::Uid(phone.owner);
                let page = networks
                    .open_sign_in(phone.owner, caller, session_id, host, approve)
                    .await
                    .map_err(control_error)?;
                return Ok(Reply::SignIn(SignInUrl {
                    url: page.url().to_owned().into(),
                }));
            }
            Command::Logs { after } => return Ok(Reply::Logs(crate::logging::read(after))),
            Command::EnsureAppRules {} => return Err(ErrorCode::AppRulesUnavailable),
            // Lockdown is the system's setting, and an app cannot edit the
            // device's connections.
            Command::SetLockdown { .. }
            | Command::PauseLockdown { .. }
            | Command::HostNetwork { .. } => return Err(ErrorCode::NetworkingUnavailable),
        };
        Ok(Reply::Status(Box::new(phone.status(snapshot).await)))
    }
}
