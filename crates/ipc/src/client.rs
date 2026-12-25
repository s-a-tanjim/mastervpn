use crate::{
    Command, ControllerStatus, ErrorCode, HostNetworkRequest, PROTOCOL_VERSION, Reply, Response,
};
use mastervpn_core::host_edit::{HostConnectionChange, HostEditPreview, HostEditState};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(
        "The VPN controller is not running. Start the MasterVPN service, or reinstall the app."
    )]
    NotRunning,
    #[cfg_attr(
        any(target_os = "android", target_os = "ios"),
        error(
            "MasterVPN is not allowed to set up a VPN on this device. Connect again to allow it."
        )
    )]
    #[cfg_attr(
        not(any(target_os = "android", target_os = "ios")),
        error(
            "You don't have permission to change VPN connections. Users signed in at this computer can connect; otherwise ask an administrator to allow your account."
        )
    )]
    PermissionDenied,
    #[error("The controller did not respond in time.")]
    Timeout,
    #[error("The controller is not the installed MasterVPN service. The connection was rejected.")]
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
    #[error("Approve the sign-in page's site first.")]
    SignInNotApproved,
    #[error("Restore the saved session before connecting.")]
    RecoveryRequired,
    #[error("Too many connection requests. Wait briefly before retrying.")]
    RateLimited,
    #[error("Only an administrator at this computer can edit its connections.")]
    AdministratorRequired,
    #[error("Editing is locked.")]
    Locked,
    #[error("The connection changed. Review again.")]
    StaleReview,
    #[error("The network change is invalid.")]
    InvalidHostChange,
    #[error("Keep or revert the last network change first.")]
    HostChangePending,
    #[error("The network change failed.")]
    HostChangeFailed,
    #[error("Apps cannot have their own exit on this system.")]
    AppRulesUnavailable,
    #[error("Your systemd user session is missing. Sign out and in again.")]
    AppSliceMissing,
    #[error("Another user's connection sets apps apart.")]
    AppRulesOtherUser,
}

/// Reads the controller's answer to request `request_id`: one frame of at most
/// `limit` bytes, in this protocol version.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub async fn read_reply(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: usize,
    request_id: u64,
) -> Result<Reply, ClientError> {
    let response = crate::frame::read_bounded(stream, limit)
        .await
        .map_err(|_| ClientError::InvalidResponse)?;
    validate_response(response, request_id)
}

/// As [`read_reply`], for a reply that came as one message without a length.
pub fn decode_reply(body: &[u8], limit: usize, request_id: u64) -> Result<Reply, ClientError> {
    if body.len() > limit {
        return Err(ClientError::InvalidResponse);
    }
    let response = crate::frame::decode(body).map_err(|_| ClientError::InvalidResponse)?;
    validate_response(response, request_id)
}

fn validate_response(response: Response, request_id: u64) -> Result<Reply, ClientError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(ClientError::IncompatibleVersion);
    }
    if response.request_id != request_id {
        return Err(ClientError::InvalidResponse);
    }
    response.result.map_err(ClientError::from)
}

impl From<ErrorCode> for ClientError {
    fn from(error: ErrorCode) -> Self {
        match error {
            ErrorCode::PermissionDenied => ClientError::PermissionDenied,
            ErrorCode::UnsupportedVersion => ClientError::IncompatibleVersion,
            ErrorCode::NetworkingUnavailable => ClientError::NetworkingUnavailable,
            ErrorCode::InvalidProfile => ClientError::InvalidProfile,
            ErrorCode::Busy => ClientError::Busy,
            ErrorCode::StaleSession => ClientError::StaleSession,
            ErrorCode::StaleChallenge => ClientError::StaleChallenge,
            ErrorCode::ChallengeExpired => ClientError::ChallengeExpired,
            ErrorCode::InvalidAuthenticationResponse => ClientError::InvalidAuthenticationResponse,
            ErrorCode::SignInNotApproved => ClientError::SignInNotApproved,
            ErrorCode::RecoveryRequired => ClientError::RecoveryRequired,
            ErrorCode::RateLimited => ClientError::RateLimited,
            ErrorCode::AdministratorRequired => ClientError::AdministratorRequired,
            ErrorCode::Locked => ClientError::Locked,
            ErrorCode::StaleReview => ClientError::StaleReview,
            ErrorCode::InvalidHostChange => ClientError::InvalidHostChange,
            ErrorCode::HostChangePending => ClientError::HostChangePending,
            ErrorCode::HostChangeFailed => ClientError::HostChangeFailed,
            ErrorCode::AppRulesUnavailable => ClientError::AppRulesUnavailable,
            ErrorCode::AppSliceMissing => ClientError::AppSliceMissing,
            ErrorCode::AppRulesOtherUser => ClientError::AppRulesOtherUser,
        }
    }
}

pub async fn status() -> Result<ControllerStatus, ClientError> {
    request(Command::Status {}).await
}

pub async fn request(command: Command) -> Result<ControllerStatus, ClientError> {
    // Reject an accidental private query through the status/diagnostics interface.
    if matches!(
        command,
        Command::Authentication { .. }
            | Command::OpenSignIn { .. }
            | Command::Logs { .. }
            | Command::HostNetwork { .. }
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

/// The address of the sign-in page on `host`, once the controller has let its
/// sites through.
pub async fn open_sign_in(
    session_id: String,
    host: String,
    approve: bool,
) -> Result<zeroize::Zeroizing<String>, ClientError> {
    let command = Command::OpenSignIn {
        session_id,
        host,
        approve,
    };
    match exchange(command).await? {
        Reply::SignIn(page) => Ok(page.url),
        _ => Err(ClientError::InvalidResponse),
    }
}

/// The controller's log records after `after`.
pub async fn logs(after: Option<u64>) -> Result<mastervpn_core::logs::LogBatch, ClientError> {
    match exchange(Command::Logs { after }).await? {
        Reply::Logs(batch) => Ok(batch),
        _ => Err(ClientError::InvalidResponse),
    }
}

/// Every host-network request but a preview.
pub async fn host_network(request: HostNetworkRequest) -> Result<HostEditState, ClientError> {
    match exchange(Command::HostNetwork { request }).await? {
        Reply::HostNetwork(state) => Ok(*state),
        _ => Err(ClientError::InvalidResponse),
    }
}

pub async fn preview_host_network(
    connections: Vec<HostConnectionChange>,
) -> Result<HostEditPreview, ClientError> {
    let request = HostNetworkRequest::Preview { connections };
    match exchange(Command::HostNetwork { request }).await? {
        Reply::HostPreview(preview) => Ok(*preview),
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
        _ => Err(ClientError::InvalidResponse),
    }
}

/// How long to wait for the reply. NetworkManager answers before a change of
/// this computer's connections is, and a sign-in page is let through the guard
/// first, so those outlast the controller's own limit for a request.
///
/// On iOS Connect starts the process the controller runs in, looks up the
/// server and has iOS apply the settings, and a tunnel that leaves Disconnect
/// unanswered is stopped by iOS. The plugin that does so
/// (`TunnelSession.swift`) gives up before this does.
pub(crate) fn deadline(command: &Command) -> Duration {
    match command {
        Command::Connect { .. } if cfg!(target_os = "ios") => Duration::from_secs(45),
        Command::Disconnect { .. } if cfg!(target_os = "ios") => Duration::from_secs(5),
        Command::HostNetwork { .. } | Command::OpenSignIn { .. } => Duration::from_secs(6),
        _ => Duration::from_secs(if cfg!(windows) { 3 } else { 2 }),
    }
}

async fn exchange(command: Command) -> Result<Reply, ClientError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use crate::{Request, SOCKET_PATH, frame};
        use tokio::net::UnixStream;
        let limit = if matches!(command, Command::Logs { .. }) {
            frame::MAX_LOG_BYTES
        } else {
            frame::MAX_REPLY_BYTES
        };
        tokio::time::timeout(deadline(&command), async {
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
            read_reply(&mut stream, limit, request.request_id).await
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }
    #[cfg(windows)]
    {
        windows::exchange(command).await
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        crate::in_process::exchange(command).await
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_os = "ios",
        windows
    )))]
    {
        let _ = command;
        Err(ClientError::UnsupportedPlatform)
    }
}

/// UNVERIFIED: never run on Windows; see docs/windows.md.
///
/// Opens the controller's named pipe at identification level (the server may
/// learn who we are but cannot act as us), then checks that the server end is
/// the process the Service Control Manager reports for the `MasterVPN` service
/// before sending anything, as the Linux client checks for a root peer.
#[cfg(windows)]
mod windows {
    use super::*;
    use crate::{PIPE_NAME, Request, SERVICE_NAME, frame};
    use std::{os::windows::io::AsRawHandle, ptr};
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows_sys::Win32::{
        Foundation::{ERROR_PIPE_BUSY, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_WRITE_DATA, OPEN_EXISTING,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        },
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
                SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
                SERVICE_STATUS_PROCESS,
            },
        },
    };

    /// The process ID of the running service, from the Service Control Manager.
    fn service_process() -> Option<u32> {
        let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
        // SAFETY: plain SCM calls; every opened handle is closed below.
        unsafe {
            let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return None;
            }
            let service = OpenServiceW(manager, name.as_ptr(), SERVICE_QUERY_STATUS);
            let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            let read = !service.is_null()
                && QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                ) != 0;
            if !service.is_null() {
                CloseServiceHandle(service);
            }
            CloseServiceHandle(manager);
            (read && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0)
                .then_some(status.dwProcessId)
        }
    }

    fn server_is_the_service(pipe: HANDLE) -> bool {
        let mut server = 0u32;
        // SAFETY: `pipe` is a live client handle and `server` a valid out-pointer.
        let known = unsafe { GetNamedPipeServerProcessId(pipe, &mut server) } != 0;
        known && service_process() == Some(server)
    }

    /// Opens the pipe asking only for the rights its DACL grants ordinary
    /// users: read, and write data. `GENERIC_WRITE` (what tokio's
    /// `ClientOptions` asks for) includes `FILE_APPEND_DATA`, which on a pipe is
    /// `FILE_CREATE_PIPE_INSTANCE`; the server withholds that so no other
    /// process can add instances, so such an open is always access denied.
    fn open_once() -> std::io::Result<NamedPipeClient> {
        let name: Vec<u16> = PIPE_NAME.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `name` is NUL-terminated; every other argument is a plain value.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | FILE_WRITE_DATA,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a freshly opened overlapped pipe handle that nothing else owns.
        unsafe { NamedPipeClient::from_raw_handle(handle) }
    }

    async fn open() -> Result<NamedPipeClient, ClientError> {
        // The server keeps several instances listening, but other clients can
        // take them all in the same moment. Polled, as `WaitNamedPipeW` blocks
        // its thread and reserves nothing.
        for _ in 0..20 {
            match open_once() {
                Ok(client) => return Ok(client),
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => {
                    return Err(match error.kind() {
                        std::io::ErrorKind::PermissionDenied => ClientError::PermissionDenied,
                        std::io::ErrorKind::NotFound => ClientError::NotRunning,
                        _ => ClientError::InvalidResponse,
                    });
                }
            }
        }
        Err(ClientError::Timeout)
    }

    pub(super) async fn exchange(command: Command) -> Result<Reply, ClientError> {
        let limit = if matches!(command, Command::Logs { .. }) {
            frame::MAX_LOG_BYTES
        } else {
            frame::MAX_REPLY_BYTES
        };
        tokio::time::timeout(deadline(&command), async {
            let mut pipe = open().await?;
            if !server_is_the_service(pipe.as_raw_handle()) {
                return Err(ClientError::UntrustedController);
            }
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: 1,
                command,
            };
            frame::write(&mut pipe, &request)
                .await
                .map_err(|_| ClientError::InvalidResponse)?;
            read_reply(&mut pipe, limit, request.request_id).await
        })
        .await
        .map_err(|_| ClientError::Timeout)?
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
    fn a_reply_without_a_length_is_checked_like_a_framed_one() {
        let body = |protocol_version, request_id| {
            crate::frame::encode_body(&Response {
                protocol_version,
                request_id,
                result: Err(ErrorCode::Busy),
            })
            .unwrap()
        };
        let good = body(PROTOCOL_VERSION, 1);
        assert!(matches!(
            decode_reply(&good, good.len(), 1),
            Err(ClientError::Busy)
        ));
        assert!(matches!(
            decode_reply(&good, good.len() - 1, 1),
            Err(ClientError::InvalidResponse)
        ));
        assert!(matches!(
            decode_reply(&body(PROTOCOL_VERSION, 2), 1024, 1),
            Err(ClientError::InvalidResponse)
        ));
        assert!(matches!(
            decode_reply(&body(PROTOCOL_VERSION + 1, 1), 1024, 1),
            Err(ClientError::IncompatibleVersion)
        ));
        assert!(matches!(
            decode_reply(b"{}", 1024, 1),
            Err(ClientError::InvalidResponse)
        ));
    }

    #[test]
    fn rejects_mismatched_versions_and_responses_before_using_data() {
        for (version, id) in [(PROTOCOL_VERSION + 1, 1), (PROTOCOL_VERSION, 2)] {
            let response = Response {
                protocol_version: version,
                request_id: id,
                result: Ok(crate::Reply::Status(Box::new(ControllerStatus {
                    network_changes: 0,
                    version: "test".into(),
                    tunnel_available: true,
                    supported_protocols: vec![mastervpn_core::model::Protocol::WireGuard],
                    unavailable_protocols: Vec::new(),
                    supported_features: Vec::new(),
                    checks: vec![],
                    connection: Default::default(),
                    lockdown: None,
                    app_rules: None,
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
