use crate::{Command, ControllerStatus, Reply};
#[cfg(any(target_os = "linux", test))]
use crate::{ErrorCode, PROTOCOL_VERSION, Response};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(
        "The VPN controller is not running. Install and start the Linux controller on the test machine."
    )]
    NotRunning,
    #[error(
        "You don't have permission to change VPN connections. Users signed in at this computer can connect; otherwise ask an administrator to allow your account."
    )]
    PermissionDenied,
    #[error("The controller did not respond in time.")]
    Timeout,
    #[error("The controller is not running as root. The connection was rejected.")]
    UntrustedController,
    #[error("Desktop and controller protocol versions differ. Install matching versions.")]
    IncompatibleVersion,
    #[error(
        "The controller connection was rejected or interrupted. Check that the app and controller versions match and that your account may use MasterVPN."
    )]
    InvalidResponse,
    #[error("The native controller for this operating system is not implemented yet.")]
    UnsupportedPlatform,
    #[error("Networking commands are unavailable in this controller.")]
    NetworkingUnavailable,
    #[error("The profile or connection identity is invalid or unsupported.")]
    InvalidProfile,
    #[error("Disconnect the current session before changing profile or policy.")]
    Busy,
    #[error("The session changed. Refresh controller status.")]
    StaleSession,
    #[error("The authentication prompt changed. Refresh the current prompt.")]
    StaleChallenge,
    #[error("The authentication prompt expired. Disconnect before connecting again.")]
    ChallengeExpired,
    #[error("The authentication response is missing or exceeds its allowed format or length.")]
    InvalidAuthenticationResponse,
    #[error("Restore the saved session before connecting.")]
    RecoveryRequired,
    #[error("Too many connection requests. Wait briefly before retrying.")]
    RateLimited,
}

#[cfg(any(target_os = "linux", test))]
fn validate_response(response: Response, request_id: u64) -> Result<Reply, ClientError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(ClientError::IncompatibleVersion);
    }
    if response.request_id != request_id {
        return Err(ClientError::InvalidResponse);
    }
    response.result.map_err(|error| match error {
        ErrorCode::PermissionDenied => ClientError::PermissionDenied,
        ErrorCode::UnsupportedVersion => ClientError::IncompatibleVersion,
        ErrorCode::NetworkingUnavailable => ClientError::NetworkingUnavailable,
        ErrorCode::InvalidProfile => ClientError::InvalidProfile,
        ErrorCode::Busy => ClientError::Busy,
        ErrorCode::StaleSession => ClientError::StaleSession,
        ErrorCode::StaleChallenge => ClientError::StaleChallenge,
        ErrorCode::ChallengeExpired => ClientError::ChallengeExpired,
        ErrorCode::InvalidAuthenticationResponse => ClientError::InvalidAuthenticationResponse,
        ErrorCode::RecoveryRequired => ClientError::RecoveryRequired,
        ErrorCode::RateLimited => ClientError::RateLimited,
    })
}

pub async fn status() -> Result<ControllerStatus, ClientError> {
    request(Command::Status {}).await
}

pub async fn request(command: Command) -> Result<ControllerStatus, ClientError> {
    // Reject an accidental private query through the status/diagnostics interface.
    if matches!(
        command,
        Command::Authentication { .. } | Command::Logs { .. }
    ) {
        return Err(ClientError::InvalidResponse);
    }
    exchange(command)
        .await?
        .into_status()
        .ok_or(ClientError::InvalidResponse)
}

pub async fn authentication(
    session_id: String,
) -> Result<mastervpn_core::model::AuthenticationPrompt, ClientError> {
    let reply = exchange(Command::Authentication {
        session_id: session_id.clone(),
    })
    .await?;
    validate_authentication(reply, &session_id)
}

/// The controller's log records after `after`.
pub async fn logs(after: Option<u64>) -> Result<mastervpn_core::logs::LogBatch, ClientError> {
    match exchange(Command::Logs { after }).await? {
        Reply::Logs(batch) => Ok(batch),
        _ => Err(ClientError::InvalidResponse),
    }
}

fn validate_authentication(
    reply: Reply,
    session_id: &str,
) -> Result<mastervpn_core::model::AuthenticationPrompt, ClientError> {
    match reply {
        Reply::Authentication(prompt) => {
            prompt
                .validate_for(session_id)
                .map_err(|_| ClientError::InvalidResponse)?;
            Ok(prompt)
        }
        Reply::Status(_) | Reply::Logs(_) => Err(ClientError::InvalidResponse),
    }
}

async fn exchange(command: Command) -> Result<Reply, ClientError> {
    #[cfg(target_os = "linux")]
    {
        use crate::{Request, SOCKET_PATH, frame};
        use tokio::net::UnixStream;
        let limit = if matches!(command, Command::Logs { .. }) {
            frame::MAX_LOG_BYTES
        } else {
            frame::MAX_STATUS_BYTES
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut stream =
                UnixStream::connect(SOCKET_PATH)
                    .await
                    .map_err(|err| match err.kind() {
                        std::io::ErrorKind::PermissionDenied => ClientError::PermissionDenied,
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                            ClientError::NotRunning
                        }
                        _ => ClientError::InvalidResponse,
                    })?;
            if stream
                .peer_cred()
                .map_err(|_| ClientError::InvalidResponse)?
                .uid()
                != 0
            {
                return Err(ClientError::UntrustedController);
            }
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: 1,
                command,
            };
            frame::write(&mut stream, &request)
                .await
                .map_err(|_| ClientError::InvalidResponse)?;
            let response = frame::read_bounded(&mut stream, limit)
                .await
                .map_err(|_| ClientError::InvalidResponse)?;
            validate_response(response, request.request_id)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        Err(ClientError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> mastervpn_core::model::AuthenticationPrompt {
        mastervpn_core::model::AuthenticationPrompt {
            session_id: "5be67ac8-94ea-4adf-ade0-86165d7a0c2e".into(),
            challenge_id: "b770e411-ef81-4768-9108-c76a1a16232c".into(),
            prompt: "Private server prompt · 確認".to_owned().into(),
            echo: false,
            response_required: true,
            expires_in_millis: 120_000,
        }
    }

    #[test]
    fn authentication_requires_matching_reply_kind_identity_and_bounded_display_metadata() {
        let session = prompt().session_id;
        let accepted = validate_authentication(Reply::Authentication(prompt()), &session).unwrap();
        assert_eq!(accepted.expires_in_millis, 120_000);
        assert!(Reply::Authentication(prompt()).into_status().is_none());
        for change in [
            |p: &mut mastervpn_core::model::AuthenticationPrompt| {
                p.session_id = p.challenge_id.clone()
            },
            |p: &mut mastervpn_core::model::AuthenticationPrompt| {
                p.challenge_id = "malformed".into()
            },
            |p: &mut mastervpn_core::model::AuthenticationPrompt| {
                p.challenge_id = "00000000-0000-0000-0000-000000000000".into()
            },
            |p: &mut mastervpn_core::model::AuthenticationPrompt| p.prompt.clear(),
            |p: &mut mastervpn_core::model::AuthenticationPrompt| {
                p.prompt = "x".repeat(1025).into()
            },
            |p: &mut mastervpn_core::model::AuthenticationPrompt| p.prompt.push('\u{202e}'),
            |p: &mut mastervpn_core::model::AuthenticationPrompt| p.expires_in_millis = 0,
            |p: &mut mastervpn_core::model::AuthenticationPrompt| p.expires_in_millis = 120_001,
        ] {
            let mut value = prompt();
            change(&mut value);
            assert!(matches!(
                validate_authentication(Reply::Authentication(value), &session),
                Err(ClientError::InvalidResponse)
            ));
        }
        for code in [
            ErrorCode::StaleChallenge,
            ErrorCode::ChallengeExpired,
            ErrorCode::InvalidAuthenticationResponse,
        ] {
            let result = validate_response(
                Response {
                    protocol_version: PROTOCOL_VERSION,
                    request_id: 8,
                    result: Err(code),
                },
                8,
            );
            assert!(matches!(
                result,
                Err(ClientError::StaleChallenge
                    | ClientError::ChallengeExpired
                    | ClientError::InvalidAuthenticationResponse)
            ));
        }
    }

    #[test]
    fn rejects_mismatched_versions_and_responses_before_using_data() {
        for (version, id) in [(PROTOCOL_VERSION + 1, 1), (PROTOCOL_VERSION, 2)] {
            let response = Response {
                protocol_version: version,
                request_id: id,
                result: Ok(crate::Reply::Status(Box::new(ControllerStatus {
                    version: "test".into(),
                    tunnel_available: true,
                    supported_protocols: vec![mastervpn_core::model::Protocol::WireGuard],
                    checks: vec![],
                    connection: Default::default(),
                }))),
            };
            assert!(validate_response(response, 1).is_err());
        }
        let response = Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: 1,
            result: Err(ErrorCode::PermissionDenied),
        };
        assert!(matches!(
            validate_response(response, 1),
            Err(ClientError::PermissionDenied)
        ));
    }
}
