//! The controller as a phone app holds it: one engine on the system's VPN API,
//! asked by function calls.
use super::{FEATURES, TunnelHost, host::ask, tunnel::PhoneTunnel};
use crate::{
    Account, Availability, Controller, Engine, Networks,
    changes::NetworkCounter,
    command_name, control_error,
    executor::Executor,
    session_config::{Session, refuse_unsupported},
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        ConnectionManager, ProfileRef,
        model::{ConnectionSnapshot, ProtectionMode},
    },
    logs::LogBuffer,
    model::Protocol,
};
use mastervpn_ipc::{
    Command, ControllerStatus, ErrorCode, PROTOCOL_VERSION, Reply, Request, Response, SignInUrl,
};
use std::{error::Error, sync::Arc};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

/// The configuration of an engine this controller does not have.
pub(crate) enum NoEngine {}

type PhoneNetworks = Networks<Session, NoEngine, NoEngine>;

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
    fn start(host: Arc<dyn TunnelHost>, owner: u32) -> Result<Self, &'static str> {
        let network_changes = watch::Sender::new(());
        let vpn_changes = watch::Sender::new(());
        let (ended, sessions) = watch::channel(None);
        let tunnel = PhoneTunnel::new(host.clone(), network_changes.subscribe(), ended);
        let (handle, executor) =
            Executor::with_manager(owner, tunnel, ConnectionManager::default())
                .map_err(|_| "The app must run as an ordinary user.")?;
        tokio::spawn(
            executor.run_with_notices(network_changes.subscribe(), vpn_changes.subscribe()),
        );
        let networks = Arc::new(PhoneNetworks {
            wireguard: Some(handle),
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

    /// The networks the device is attached to, for local network access.
    async fn local_networks(&self) -> Result<Vec<IpNet>, ErrorCode> {
        let underlying = ask(&self.host, |host| host.underlying())
            .await
            .map_err(|_| ErrorCode::NetworkingUnavailable)?;
        let addresses: Vec<_> = underlying
            .addresses
            .iter()
            .map(|network| (network.addr(), network.prefix_len()))
            .collect();
        Ok(mastervpn_core::policy::local_networks(&addresses))
    }

    fn status(&self, connection: ConnectionSnapshot) -> ControllerStatus {
        let changes = self.networks.changes.as_ref();
        status(
            self.networks.protocols(),
            connection,
            changes.map_or(0, NetworkCounter::value),
        )
    }
}

fn status(
    protocols: Availability,
    connection: ConnectionSnapshot,
    network_changes: u32,
) -> ControllerStatus {
    ControllerStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        tunnel_available: !protocols.available.is_empty(),
        supported_protocols: protocols.available,
        // None of the reasons there are fits; the app shows a protocol in
        // neither list as unavailable.
        unavailable_protocols: protocols.unavailable,
        supported_features: FEATURES.to_vec(),
        checks: Vec::new(),
        connection,
        lockdown: None,
        app_rules: None,
        network_changes,
    }
}

/// What a phone's controller reports before its first session.
pub fn idle_status() -> ControllerStatus {
    idle_with(ConnectionSnapshot::default())
}

/// What the app shows of `connection` without a controller.
pub(super) fn idle_with(connection: ConnectionSnapshot) -> ControllerStatus {
    let protocols = Availability {
        available: vec![Protocol::WireGuard],
        unavailable: Vec::new(),
    };
    status(protocols, connection, 0)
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
    /// The controller of a phone app, WireGuard only. The app keeps it for as
    /// long as its process runs, and must call this inside a Tokio runtime with
    /// I/O and time enabled.
    pub fn in_app(host: Arc<dyn TunnelHost>) -> Result<Self, &'static str> {
        // SAFETY: getuid has no arguments and cannot fail.
        Self::in_app_of(host, unsafe { libc::getuid() })
    }

    pub(super) fn in_app_of(host: Arc<dyn TunnelHost>, owner: u32) -> Result<Self, &'static str> {
        Ok(Self {
            #[cfg(desktop)]
            access: crate::Access::App(owner),
            #[cfg(desktop)]
            refusals: Default::default(),
            #[cfg(desktop)]
            networks: Default::default(),
            phone: Some(Phone::start(host, owner)?),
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
                other_vpns,
                app_rules,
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
                if app_rules.is_some() {
                    return Err(ErrorCode::AppRulesUnavailable);
                }
                let local = if allow_lan {
                    phone.local_networks().await?
                } else {
                    Vec::new()
                };
                crate::log_info!(
                    "request",
                    "Connect WireGuard profile {profile_id} revision {profile_revision}: {}, local networks {}.",
                    destinations
                        .as_ref()
                        .map_or("profile routes".into(), |d| format!(
                            "{} destinations",
                            d.len()
                        )),
                    if allow_lan { "direct" } else { "tunneled" },
                );
                let refused = |error: Box<dyn Error>| {
                    crate::log_warn!("request", "Refused the WireGuard profile: {error}");
                    ErrorCode::InvalidProfile
                };
                refuse_unsupported(FEATURES, None, None, &other_vpns, false).map_err(refused)?;
                let config = Session::parse_supported(
                    FEATURES,
                    source,
                    allow_bootstrap_dns,
                    destinations,
                    &local,
                    domains,
                    dns,
                )
                .map_err(refused)?;
                let _exclusive = networks.begin_connect(Engine::WireGuard).await?;
                handle
                    .connect(phone.owner, profile, ProtectionMode::WhileActive, config)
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
            // No engine asks for a sign-in, lockdown is the system's setting,
            // and an app cannot edit the device's connections.
            Command::ConnectOpenVpn { .. }
            | Command::ConnectRemoteAccess { .. }
            | Command::Authentication { .. }
            | Command::AnswerAuthentication { .. }
            | Command::SetLockdown { .. }
            | Command::PauseLockdown { .. }
            | Command::HostNetwork { .. } => return Err(ErrorCode::NetworkingUnavailable),
        };
        Ok(Reply::Status(Box::new(phone.status(snapshot))))
    }
}
