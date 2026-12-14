pub mod client;
pub mod frame;

use mastervpn_core::connection::model::ConnectionSnapshot;
pub use mastervpn_core::model::DnsChoice;
use mastervpn_core::model::ReadinessCheck;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: u16 = 21;
#[cfg(not(target_os = "macos"))]
pub const SOCKET_PATH: &str = "/run/mastervpn/control.sock";
/// macOS has no /run. The directory is root-owned, as on Linux.
#[cfg(target_os = "macos")]
pub const SOCKET_PATH: &str = "/var/run/mastervpn/control.sock";
/// The macOS LaunchDaemon label (`packaging/macos`).
pub const LAUNCHD_LABEL: &str = "com.mastervpn.controller";
/// The Windows controller's pipe and service name (`crates/service/src/windows`).
pub const PIPE_NAME: &str = r"\\.\pipe\mastervpn-control";
pub const SERVICE_NAME: &str = "MasterVPN";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub protocol_version: u16,
    pub request_id: u64,
    pub command: Command,
}

impl Request {
    pub fn status(request_id: u64) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            command: Command::Status {},
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Command {
    Status {},
    Connect {
        profile_id: String,
        profile_revision: u32,
        source: Zeroizing<String>,
        #[serde(default)]
        allow_bootstrap_dns: bool,
        #[serde(default)]
        destinations: Option<Vec<String>>,
        /// Leave the networks this computer is attached to off the tunnel.
        #[serde(default)]
        allow_lan: bool,
        /// Hostname rules, bound to this request's profile revision.
        #[serde(default)]
        domains: Option<DomainSelection>,
        #[serde(default)]
        dns: Option<DnsChoice>,
    },
    ConnectOpenVpn {
        profile_id: String,
        profile_revision: u32,
        configuration: OpenVpnInput,
    },
    Disconnect {
        session_id: String,
    },
    Authentication {
        session_id: String,
    },
    AnswerAuthentication {
        session_id: String,
        challenge_id: String,
        response: Zeroizing<String>,
    },
    /// The controller's log records after the cursor `after`, or from the
    /// oldest one kept. Authorized like a networking command: records may
    /// name servers and destinations.
    Logs {
        #[serde(default)]
        after: Option<u64>,
    },
}

/// Domain rules for one connection. The controller validates them again
/// (`mastervpn_core::domain::DomainRules::compile`) and enforces them with its
/// DNS forwarder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainSelection {
    /// Patterns such as `example.com` or `*.example.com` sent through the tunnel.
    pub tunnel: Vec<String>,
    /// Patterns sent direct.
    pub direct: Vec<String>,
    /// Networks wired by hand on either exit: DNS answers never move them.
    pub fixed: Vec<String>,
}

impl DomainSelection {
    /// Whether names use the tunnel, which lets a selection of networks be
    /// empty: the tunnel then carries its resolvers and those names' answers.
    pub fn has_tunnel_names(selection: Option<&Self>) -> bool {
        selection.is_some_and(|selection| !selection.tunnel.is_empty())
    }
}

/// Secret input only; never derive Debug or echo this in a response or log.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnInput {
    pub source: Zeroizing<String>,
    pub remote: u32,
    #[serde(default)]
    pub allow_bootstrap_dns: bool,
    /// The user's stored per-profile consent to AES-CBC/SHA1 data channels.
    #[serde(default)]
    pub allow_legacy_crypto: bool,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    pub destinations: Vec<String>,
    /// Hostname rules, bound to this request's profile revision.
    #[serde(default)]
    pub domains: Option<DomainSelection>,
    #[serde(default)]
    pub dns: Option<DnsChoice>,
    #[serde(default)]
    pub username: Zeroizing<String>,
    #[serde(default)]
    pub password: Zeroizing<String>,
    #[serde(default)]
    pub response: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Response {
    pub protocol_version: u16,
    pub request_id: u64,
    pub result: Result<Reply, ErrorCode>,
}

/// The authentication variant is private display data, never a status extension.
#[derive(Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum Reply {
    Status(Box<ControllerStatus>),
    Authentication(mastervpn_core::model::AuthenticationPrompt),
    Logs(mastervpn_core::logs::LogBatch),
}

impl Reply {
    pub fn into_status(self) -> Option<ControllerStatus> {
        match self {
            Self::Status(status) => Some(*status),
            Self::Authentication(_) | Self::Logs(_) => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerStatus {
    pub version: String,
    pub tunnel_available: bool,
    pub supported_protocols: Vec<mastervpn_core::model::Protocol>,
    pub checks: Vec<ReadinessCheck>,
    pub connection: ConnectionSnapshot,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    PermissionDenied,
    UnsupportedVersion,
    NetworkingUnavailable,
    InvalidProfile,
    Busy,
    StaleSession,
    StaleChallenge,
    ChallengeExpired,
    InvalidAuthenticationResponse,
    RecoveryRequired,
    RateLimited,
}
