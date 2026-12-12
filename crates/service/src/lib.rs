use mastervpn_core::connection::model::ConnectionSnapshot;
use mastervpn_core::readiness::host_checks;
use mastervpn_ipc::{
    Command, ControllerStatus, ErrorCode, PROTOCOL_VERSION, Reply, Request, Response,
};

#[cfg(target_os = "linux")]
mod clock;
#[cfg(target_os = "linux")]
mod executor;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
mod network_changes;
#[cfg(target_os = "linux")]
pub mod wireguard;
#[cfg(target_os = "linux")]
pub use wireguard::openvpn;
/// Windows service. UNVERIFIED: never compiled or run; see docs/windows.md.
#[cfg(windows)]
pub mod windows;

/// Identity from the transport's peer credentials, never from a request field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    /// Absent when the transport cannot name the process; shared access then
    /// refuses every command that changes networking.
    pub pid: Option<u32>,
}

/// Decides whether a peer may change networking. Status needs no decision.
pub type Authorize = fn(Peer) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// Sessions under shared access belong to this principal rather than to the
/// requesting user, so any authorized user can disconnect them, as with
/// NetworkManager's system connections, and a restarted controller recovers
/// them whoever connected. It is not a real account: 0xFFFFFFFE is (uid_t)-2.
pub const SHARED_OWNER: u32 = u32::MAX - 1;

#[derive(Clone, Copy)]
enum Access {
    /// One ordinary OS user, chosen by an administrator (lab and headless use).
    User(u32),
    /// Any local user may read status; each change is authorized per request.
    Shared(Authorize),
}

pub struct Controller {
    access: Access,
    #[cfg(target_os = "linux")]
    networks: Networks,
    #[cfg(target_os = "linux")]
    last_connect: std::sync::Mutex<Option<std::time::Instant>>,
}

/// The engines one controller offers. At most one of them holds a session that
/// owns host networking; the other must be idle before it may connect.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Networks {
    wireguard: Option<executor::Handle<wireguard::Configuration>>,
    openvpn: Option<executor::Handle<openvpn::Configuration>>,
    // Serializes the idle check of one engine with the other's connect acceptance.
    connect: tokio::sync::Mutex<()>,
    // Shown while both are idle, so the last outcome (such as a failure) stays visible.
    last: std::sync::Mutex<Option<mastervpn_core::model::Protocol>>,
}

#[cfg(target_os = "linux")]
fn engaged(snapshot: &ConnectionSnapshot) -> bool {
    use mastervpn_core::connection::model::{ConnectionPhase, ProtectionState};
    snapshot.cleanup_required
        || snapshot.protection != ProtectionState::Off
        || !matches!(
            snapshot.phase,
            ConnectionPhase::Disconnected | ConnectionPhase::Failed
        )
}

#[cfg(target_os = "linux")]
impl Networks {
    fn snapshots(
        &self,
    ) -> impl Iterator<
        Item = (
            mastervpn_core::model::Protocol,
            &tokio::sync::watch::Receiver<ConnectionSnapshot>,
        ),
    > {
        use mastervpn_core::model::Protocol;
        let wireguard = self
            .wireguard
            .as_ref()
            .map(|handle| (Protocol::WireGuard, &handle.snapshots));
        let openvpn = self
            .openvpn
            .as_ref()
            .map(|handle| (Protocol::OpenVPN, &handle.snapshots));
        wireguard.into_iter().chain(openvpn)
    }

    fn protocols(&self) -> Vec<mastervpn_core::model::Protocol> {
        self.snapshots().map(|(protocol, _)| protocol).collect()
    }

    fn current(&self) -> Result<ConnectionSnapshot, ErrorCode> {
        let mut chosen = None;
        for (protocol, snapshots) in self.snapshots() {
            // A closed sender means the executor stopped: never report it as idle.
            snapshots
                .has_changed()
                .map_err(|_| ErrorCode::NetworkingUnavailable)?;
            let snapshot = snapshots.borrow().clone();
            if engaged(&snapshot) {
                return Ok(snapshot);
            }
            let last = self
                .last
                .lock()
                .map_err(|_| ErrorCode::NetworkingUnavailable)?
                .clone();
            if chosen.is_none() || last == Some(protocol) {
                chosen = Some(snapshot);
            }
        }
        chosen.ok_or(ErrorCode::NetworkingUnavailable)
    }

    /// Hold the returned guard until the chosen engine has accepted or refused.
    async fn begin_connect(
        &self,
        protocol: mastervpn_core::model::Protocol,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, ErrorCode> {
        let guard = self.connect.lock().await;
        for (other, snapshots) in self.snapshots() {
            if other != protocol && engaged(&snapshots.borrow()) {
                return Err(ErrorCode::Busy);
            }
        }
        *self
            .last
            .lock()
            .map_err(|_| ErrorCode::NetworkingUnavailable)? = Some(protocol);
        Ok(guard)
    }

    async fn disconnect(
        &self,
        owner: u32,
        session: String,
    ) -> Result<ConnectionSnapshot, executor::Error> {
        let owns = |snapshots: &tokio::sync::watch::Receiver<ConnectionSnapshot>| {
            snapshots
                .borrow()
                .session
                .as_ref()
                .is_some_and(|identity| identity.id == session)
        };
        match (&self.wireguard, &self.openvpn) {
            (_, Some(handle)) if owns(&handle.snapshots) => handle.disconnect(owner, session).await,
            (Some(handle), _) => handle.disconnect(owner, session).await,
            (None, Some(handle)) => handle.disconnect(owner, session).await,
            (None, None) => Err(executor::Error::Unavailable),
        }
    }
}

impl Controller {
    pub fn new(allowed_uid: u32) -> Result<Self, &'static str> {
        if allowed_uid == 0 || allowed_uid >= SHARED_OWNER {
            return Err("Configure the numeric UID of the ordinary desktop user, not root.");
        }
        Ok(Self::with_access(Access::User(allowed_uid)))
    }

    /// Shared access: see [`SHARED_OWNER`]. Executors must use that owner.
    pub fn shared(authorize: Authorize) -> Self {
        Self::with_access(Access::Shared(authorize))
    }

    /// The owner that executors serving this controller must be created with.
    pub fn executor_owner(&self) -> u32 {
        match self.access {
            Access::User(uid) => uid,
            Access::Shared(_) => SHARED_OWNER,
        }
    }

    fn with_access(access: Access) -> Self {
        Self {
            access,
            #[cfg(target_os = "linux")]
            networks: Networks::default(),
            #[cfg(target_os = "linux")]
            last_connect: std::sync::Mutex::new(None),
        }
    }

    /// Whether a peer may hold a connection to the controller at all.
    pub fn permits(&self, peer_uid: u32) -> bool {
        match self.access {
            Access::User(uid) => peer_uid == uid,
            Access::Shared(_) => true,
        }
    }

    pub async fn handle(&self, peer_uid: u32, request: Request) -> Response {
        self.handle_peer(
            Peer {
                uid: peer_uid,
                pid: None,
            },
            request,
        )
        .await
    }

    pub async fn handle_peer(&self, peer: Peer, request: Request) -> Response {
        let result = if !self.permits(peer.uid) {
            Err(ErrorCode::PermissionDenied)
        } else if request.protocol_version != PROTOCOL_VERSION {
            Err(ErrorCode::UnsupportedVersion)
        } else {
            match self.access {
                Access::User(uid) => self.command(uid, request.command).await,
                Access::Shared(authorize) => {
                    if matches!(request.command, Command::Status {}) {
                        self.command(SHARED_OWNER, request.command).await
                    } else if authorize(peer).await {
                        eprintln!("Networking command authorized for UID {}.", peer.uid);
                        self.command(SHARED_OWNER, request.command).await
                    } else {
                        eprintln!("Networking command refused for UID {}.", peer.uid);
                        Err(ErrorCode::PermissionDenied)
                    }
                }
            }
        };
        Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result,
        }
    }

    async fn command(&self, peer_uid: u32, command: Command) -> Result<Reply, ErrorCode> {
        #[cfg(target_os = "linux")]
        if self.networks.wireguard.is_some() || self.networks.openvpn.is_some() {
            use mastervpn_core::{
                connection::{ProfileRef, model::ProtectionMode},
                model::Protocol,
            };
            let networks = &self.networks;
            let snapshot = match command {
                Command::Status {} => networks.current()?,
                Command::Connect {
                    profile_id,
                    profile_revision,
                    source,
                    allow_bootstrap_dns,
                    destinations,
                    allow_lan,
                    domains,
                    dns,
                } => {
                    let Some(handle) = &networks.wireguard else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let local = if allow_lan {
                        local_networks()
                    } else {
                        Vec::new()
                    };
                    let config = wireguard::Configuration::parse_excluding(
                        source,
                        allow_bootstrap_dns,
                        destinations,
                        &local,
                        domains,
                    )
                    .and_then(|config| config.with_dns_choice(dns))
                    .map_err(|_| ErrorCode::InvalidProfile)?;
                    let _exclusive = networks.begin_connect(Protocol::WireGuard).await?;
                    handle
                        .connect(peer_uid, profile, ProtectionMode::WhileActive, config)
                        .await
                        .map_err(control_error)?
                }
                Command::ConnectOpenVpn {
                    profile_id,
                    profile_revision,
                    configuration,
                } => {
                    let Some(handle) = &networks.openvpn else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let local = if configuration.allow_lan {
                        local_networks()
                    } else {
                        Vec::new()
                    };
                    let config = openvpn::Configuration::parse_excluding(configuration, &local)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let _exclusive = networks.begin_connect(Protocol::OpenVPN).await?;
                    handle
                        .connect(peer_uid, profile, ProtectionMode::WhileActive, config)
                        .await
                        .map_err(control_error)?
                }
                Command::Disconnect { session_id } => networks
                    .disconnect(peer_uid, session_id)
                    .await
                    .map_err(control_error)?,
                Command::Authentication { session_id } => {
                    let Some(handle) = &networks.openvpn else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    let offer = handle
                        .authentication(peer_uid, session_id.clone())
                        .await
                        .map_err(control_error)?;
                    return Ok(Reply::Authentication(
                        mastervpn_core::model::AuthenticationPrompt {
                            session_id,
                            challenge_id: offer.id.to_string(),
                            prompt: offer.challenge.prompt().to_owned().into(),
                            echo: offer.challenge.echo(),
                            response_required: offer.challenge.response_required(),
                            expires_in_millis: offer
                                .expires_in
                                .as_millis()
                                .max(1)
                                .try_into()
                                .map_err(|_| ErrorCode::NetworkingUnavailable)?,
                        },
                    ));
                }
                Command::AnswerAuthentication {
                    session_id,
                    challenge_id,
                    response,
                } => {
                    let Some(handle) = &networks.openvpn else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    handle
                        .answer_authentication(peer_uid, session_id, challenge_id, response)
                        .await
                        .map_err(control_error)?
                }
            };
            return Ok(Reply::Status(Box::new(status(
                snapshot,
                networks.protocols(),
            ))));
        }
        let _ = peer_uid;
        match command {
            Command::Status {} => Ok(Reply::Status(Box::new(status(
                ConnectionSnapshot::default(),
                Vec::new(),
            )))),
            _ => Err(ErrorCode::NetworkingUnavailable),
        }
    }

    #[cfg(target_os = "linux")]
    fn throttle(&self) -> Result<(), ErrorCode> {
        // Bound parsing independently of the socket's byte/time limits.
        let mut last = self
            .last_connect
            .lock()
            .map_err(|_| ErrorCode::NetworkingUnavailable)?;
        if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_millis(500)) {
            return Err(ErrorCode::RateLimited);
        }
        *last = Some(std::time::Instant::now());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn request_limit(&self) -> usize {
        if self.networks.wireguard.is_some() || self.networks.openvpn.is_some() {
            mastervpn_ipc::frame::MAX_MESSAGE_BYTES
        } else {
            mastervpn_ipc::frame::MAX_STATUS_BYTES
        }
    }
}

fn status(
    connection: ConnectionSnapshot,
    protocols: Vec<mastervpn_core::model::Protocol>,
) -> ControllerStatus {
    ControllerStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        tunnel_available: !protocols.is_empty(),
        supported_protocols: protocols,
        checks: host_checks(),
        connection,
    }
}

#[cfg(target_os = "linux")]
fn local_networks() -> Vec<ipnet::IpNet> {
    mastervpn_core::policy::local_networks(&linux::interface_addresses())
}

#[cfg(target_os = "linux")]
fn control_error(error: executor::Error) -> ErrorCode {
    use mastervpn_core::connection::ControlError;
    match error {
        executor::Error::Unavailable => ErrorCode::NetworkingUnavailable,
        executor::Error::Control(error) => match error {
            ControlError::PermissionDenied => ErrorCode::PermissionDenied,
            ControlError::Busy => ErrorCode::Busy,
            ControlError::StaleSession => ErrorCode::StaleSession,
            ControlError::StaleChallenge => ErrorCode::StaleChallenge,
            ControlError::ChallengeExpired => ErrorCode::ChallengeExpired,
            ControlError::RecoveryRequired => ErrorCode::RecoveryRequired,
            ControlError::InvalidProfile => ErrorCode::InvalidProfile,
            ControlError::InvalidResponse => ErrorCode::InvalidAuthenticationResponse,
        },
    }
}

#[cfg(all(test, target_os = "linux"))]
mod controller_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn denies_other_users_before_inspecting_requests() {
        let controller = Controller::new(1000).unwrap();
        for uid in [0, 1001, u32::MAX] {
            assert!(!controller.permits(uid));
            let mut request = Request::status(4);
            request.protocol_version += 1;
            let response = controller.handle(uid, request).await;
            assert!(matches!(response.result, Err(ErrorCode::PermissionDenied)));
            assert_eq!(response.request_id, 4);
        }
        assert!(Controller::new(0).is_err());
        assert!(Controller::new(u32::MAX).is_err());
    }

    #[tokio::test]
    async fn authorized_status_never_claims_tunnel_support() {
        let controller = Controller::new(1000).unwrap();
        let status = controller
            .handle(1000, Request::status(7))
            .await
            .result
            .unwrap()
            .into_status()
            .unwrap();
        assert!(!status.tunnel_available);
        assert!(!status.checks.is_empty());
        let mut request = Request::status(8);
        request.protocol_version += 1;
        assert!(matches!(
            controller.handle(1000, request).await.result,
            Err(ErrorCode::UnsupportedVersion)
        ));
        for command in [
            Command::Connect {
                dns: None,
                profile_id: "invalid".into(),
                profile_revision: 0,
                source: zeroize::Zeroizing::new("secret".into()),
                allow_bootstrap_dns: false,
                destinations: None,
                allow_lan: false,
                domains: None,
            },
            Command::Disconnect {
                session_id: "any".into(),
            },
            Command::Authentication {
                session_id: "any".into(),
            },
            Command::AnswerAuthentication {
                session_id: "any".into(),
                challenge_id: "any".into(),
                response: "secret".to_owned().into(),
            },
        ] {
            assert!(matches!(
                controller
                    .handle(
                        1000,
                        Request {
                            protocol_version: PROTOCOL_VERSION,
                            request_id: 9,
                            command
                        }
                    )
                    .await
                    .result,
                Err(ErrorCode::NetworkingUnavailable)
            ));
        }
    }
}
