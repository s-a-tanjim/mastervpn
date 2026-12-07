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

/// An administrator explicitly selects one ordinary OS user. Identity must come
/// from the transport's peer credentials, never a request field.
pub struct Controller {
    allowed_uid: u32,
    #[cfg(target_os = "linux")]
    network: Option<Network>,
    #[cfg(target_os = "linux")]
    last_connect: std::sync::Mutex<Option<std::time::Instant>>,
}

#[cfg(target_os = "linux")]
enum Network {
    WireGuard(executor::Handle<wireguard::Configuration>),
    OpenVpn(executor::Handle<openvpn::Configuration>),
}

#[cfg(target_os = "linux")]
impl Network {
    fn snapshots(&self) -> &tokio::sync::watch::Receiver<ConnectionSnapshot> {
        match self {
            Self::WireGuard(handle) => &handle.snapshots,
            Self::OpenVpn(handle) => &handle.snapshots,
        }
    }
    fn protocol(&self) -> mastervpn_core::model::Protocol {
        match self {
            Self::WireGuard(_) => mastervpn_core::model::Protocol::WireGuard,
            Self::OpenVpn(_) => mastervpn_core::model::Protocol::OpenVPN,
        }
    }
    async fn disconnect(
        &self,
        owner: u32,
        session: String,
    ) -> Result<ConnectionSnapshot, executor::Error> {
        match self {
            Self::WireGuard(handle) => handle.disconnect(owner, session).await,
            Self::OpenVpn(handle) => handle.disconnect(owner, session).await,
        }
    }
}

impl Controller {
    pub fn new(allowed_uid: u32) -> Result<Self, &'static str> {
        if allowed_uid == 0 || allowed_uid == u32::MAX {
            return Err("Configure the numeric UID of the ordinary desktop user, not root.");
        }
        Ok(Self {
            allowed_uid,
            #[cfg(target_os = "linux")]
            network: None,
            #[cfg(target_os = "linux")]
            last_connect: std::sync::Mutex::new(None),
        })
    }

    pub fn permits(&self, peer_uid: u32) -> bool {
        peer_uid == self.allowed_uid
    }

    pub async fn handle(&self, peer_uid: u32, request: Request) -> Response {
        let result = if !self.permits(peer_uid) {
            Err(ErrorCode::PermissionDenied)
        } else if request.protocol_version != PROTOCOL_VERSION {
            Err(ErrorCode::UnsupportedVersion)
        } else {
            self.command(peer_uid, request.command).await
        };
        Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result,
        }
    }

    async fn command(&self, peer_uid: u32, command: Command) -> Result<Reply, ErrorCode> {
        #[cfg(target_os = "linux")]
        if let Some(network) = &self.network {
            use mastervpn_core::connection::{ProfileRef, model::ProtectionMode};
            let snapshot = match command {
                Command::Status {} => {
                    network
                        .snapshots()
                        .has_changed()
                        .map_err(|_| ErrorCode::NetworkingUnavailable)?;
                    network.snapshots().borrow().clone()
                }
                Command::Connect {
                    profile_id,
                    profile_revision,
                    source,
                    allow_bootstrap_dns,
                    destinations,
                } => {
                    let Network::WireGuard(handle) = network else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let config =
                        wireguard::Configuration::parse(source, allow_bootstrap_dns, destinations)
                            .map_err(|_| ErrorCode::InvalidProfile)?;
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
                    let Network::OpenVpn(handle) = network else {
                        return Err(ErrorCode::NetworkingUnavailable);
                    };
                    self.throttle()?;
                    let profile = ProfileRef::new(&profile_id, profile_revision)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    let config = openvpn::Configuration::parse(configuration)
                        .map_err(|_| ErrorCode::InvalidProfile)?;
                    handle
                        .connect(peer_uid, profile, ProtectionMode::WhileActive, config)
                        .await
                        .map_err(control_error)?
                }
                Command::Disconnect { session_id } => network
                    .disconnect(peer_uid, session_id)
                    .await
                    .map_err(control_error)?,
                Command::Authentication { session_id } => {
                    let Network::OpenVpn(handle) = network else {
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
                    let Network::OpenVpn(handle) = network else {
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
                Some(network.protocol()),
            ))));
        }
        let _ = peer_uid;
        match command {
            Command::Status {} => Ok(Reply::Status(Box::new(status(
                ConnectionSnapshot::default(),
                None,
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
        if self.network.is_some() {
            mastervpn_ipc::frame::MAX_MESSAGE_BYTES
        } else {
            mastervpn_ipc::frame::MAX_STATUS_BYTES
        }
    }
}

fn status(
    connection: ConnectionSnapshot,
    protocol: Option<mastervpn_core::model::Protocol>,
) -> ControllerStatus {
    ControllerStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        tunnel_available: protocol.is_some(),
        supported_protocols: protocol.into_iter().collect(),
        checks: host_checks(),
        connection,
    }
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
                profile_id: "invalid".into(),
                profile_revision: 0,
                source: zeroize::Zeroizing::new("secret".into()),
                allow_bootstrap_dns: false,
                destinations: None,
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
