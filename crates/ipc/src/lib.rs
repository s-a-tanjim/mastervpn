pub mod client;
pub mod crash;
pub mod frame;
#[cfg(any(target_os = "android", target_os = "ios", feature = "in-process", test))]
pub mod in_process;
#[cfg(windows)]
pub mod network_devices;
#[cfg(windows)]
pub mod ras_connections;

pub use mastervpn_core::app_rules::{AppMode, AppRulesStatus};
use mastervpn_core::connection::model::ConnectionSnapshot;
use mastervpn_core::host_edit::{HostConnectionChange, HostEditPreview, HostEditState};
pub use mastervpn_core::model::ControllerFeature;
pub use mastervpn_core::model::DnsChoice;
pub use mastervpn_core::model::LockdownStatus;
use mastervpn_core::model::{OpenVpnWebSignIn, ReadinessCheck};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: u16 = 43;
#[cfg(not(target_os = "macos"))]
pub const SOCKET_PATH: &str = "/run/mastervpn/control.sock";
/// macOS has no /run. The directory is root-owned, as on Linux.
#[cfg(target_os = "macos")]
pub const SOCKET_PATH: &str = "/var/run/mastervpn/control.sock";
/// The macOS LaunchDaemon label (`packaging/macos`).
pub const LAUNCHD_LABEL: &str = "com.mastervpn.controller";
/// The Windows controller's pipe and service name (`crates/service/src/windows`).
/// Only Administrators and LocalSystem can create a pipe under
/// `ProtectedPrefix\Administrators`, so no ordinary user can take the name.
pub const PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control";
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
        /// Let the other end of the tunnel connect to this computer's address
        /// on it. Never set from a profile's text.
        #[serde(default)]
        allow_incoming: bool,
        /// Interfaces of other VPN software to keep reachable.
        #[serde(default)]
        other_vpns: Vec<String>,
        /// Set the caller's apps apart (`mastervpn_core::app_rules`). Whose
        /// apps, and where they run, is the controller's to find out.
        #[serde(default)]
        app_rules: Option<AppMode>,
        /// The packages `app_rules` is about, for the controller inside the
        /// Android app. A desktop's refuses them: it takes no app from a
        /// caller.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        apps: Vec<String>,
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
    /// Every protocol but WireGuard and OpenVPN; the profile names it.
    ConnectRemoteAccess {
        profile_id: String,
        profile_revision: u32,
        configuration: RemoteAccessInput,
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
    /// The user asks to open the web sign-in page the server waits for, on the
    /// host Status names. Its sites become reachable outside the tunnel until
    /// the sign-in ends.
    OpenSignIn {
        session_id: String,
        host: String,
        /// The user approved this host, which the profile's sites do not cover.
        approve: bool,
    },
    /// Finds the caller's slice of apps again if it was made anew. The
    /// desktop asks before it starts an app there; the reply is a status
    /// whose app rules are attached, or an error.
    EnsureAppRules {},
    /// The controller's log records after the cursor `after`, or from the
    /// oldest one kept. Authorized like a networking command: records may
    /// name servers and destinations.
    Logs {
        #[serde(default)]
        after: Option<u64>,
    },
    /// Block all traffic outside a connected session, or stop blocking.
    /// Kept by the controller across restarts and reboots.
    SetLockdown {
        enabled: bool,
        /// Leave the networks this computer is attached to reachable.
        allow_lan: bool,
    },
    /// Let traffic through the standing guard for `seconds`, at most
    /// `MAX_LOCKDOWN_PAUSE_SECONDS`; 0 ends a pause. The controller ends
    /// it by itself.
    PauseLockdown {
        seconds: u32,
    },
    /// Edit this computer's own connections. Authorized apart from every
    /// other command: an administrator unlocks editing for one process.
    HostNetwork {
        request: HostNetworkRequest,
    },
}

/// Everything but `Unlock` and `Lock` needs the calling process to have
/// unlocked editing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum HostNetworkRequest {
    State {},
    /// The desktop asked for an administrator before; the controller never
    /// prompts.
    Unlock {},
    Lock {},
    /// What these settings would change. Its reply carries the review that
    /// `Apply` needs.
    Preview {
        connections: Vec<HostConnectionChange>,
    },
    /// Applies a reviewed change, which reverts by itself unless kept.
    Apply {
        review: String,
    },
    /// Keeps the applied change with this ID.
    Keep {
        change: String,
    },
    Revert {
        change: String,
    },
    /// Puts back the settings from before the first edit, as a change to keep.
    RestoreOriginal {},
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
    /// Index of the server; `None` where the profile asks for a random one.
    pub remote: Option<u32>,
    #[serde(default)]
    pub allow_bootstrap_dns: bool,
    /// The user's stored per-profile consent to AES-CBC/SHA1 data channels.
    #[serde(default)]
    pub allow_legacy_crypto: bool,
    /// The user's stored per-profile consent to Basic sign-in at its proxy.
    #[serde(default)]
    pub allow_proxy_basic: bool,
    /// The user's stored per-profile consent to sign in at a web page.
    #[serde(default)]
    pub web_sign_in: Option<OpenVpnWebSignIn>,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    /// As in `Connect`.
    #[serde(default)]
    pub allow_incoming: bool,
    /// Interfaces of other VPN software to keep reachable.
    #[serde(default)]
    pub other_vpns: Vec<String>,
    /// Set the caller's apps apart, as in `Connect`.
    #[serde(default)]
    pub app_rules: Option<AppMode>,
    /// As in `Connect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<String>,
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
    /// For the profile's HTTP proxy only.
    #[serde(default)]
    pub proxy_username: Zeroizing<String>,
    #[serde(default)]
    pub proxy_password: Zeroizing<String>,
}

/// Secret input only; never derive Debug or echo this in a response or log.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteAccessInput {
    /// The stored `mastervpn-remote-access` document.
    pub source: Zeroizing<String>,
    #[serde(default)]
    pub allow_bootstrap_dns: bool,
    /// The user's stored per-profile consent to legacy IPsec algorithms.
    #[serde(default)]
    pub allow_legacy_crypto: bool,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    /// As in `Connect`.
    #[serde(default)]
    pub allow_incoming: bool,
    /// Interfaces of other VPN software to keep reachable.
    #[serde(default)]
    pub other_vpns: Vec<String>,
    /// Set the caller's apps apart, as in `Connect`.
    #[serde(default)]
    pub app_rules: Option<AppMode>,
    /// As in `Connect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<String>,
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
    /// The one-time code; sent to the server at most once.
    #[serde(default)]
    pub code: Zeroizing<String>,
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
    /// The web sign-in page, which can carry a one-time code.
    SignIn(SignInUrl),
    Logs(mastervpn_core::logs::LogBatch),
    HostNetwork(Box<HostEditState>),
    HostPreview(Box<HostEditPreview>),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInUrl {
    pub url: Zeroizing<String>,
}

impl Reply {
    pub fn into_status(self) -> Option<ControllerStatus> {
        match self {
            Self::Status(status) => Some(*status),
            Self::Authentication(_)
            | Self::SignIn(_)
            | Self::Logs(_)
            | Self::HostNetwork(_)
            | Self::HostPreview(_) => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerStatus {
    pub version: String,
    pub tunnel_available: bool,
    pub supported_protocols: Vec<mastervpn_core::model::Protocol>,
    /// Why each protocol missing from `supported_protocols` is missing.
    #[serde(default)]
    pub unavailable_protocols: Vec<mastervpn_core::model::UnavailableProtocol>,
    /// What connections may ask for beyond routing; fixed per platform.
    pub supported_features: Vec<ControllerFeature>,
    pub checks: Vec<ReadinessCheck>,
    pub connection: ConnectionSnapshot,
    /// Present when `supported_features` lists lockdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownStatus>,
    /// Present while a session has app rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_rules: Option<AppRulesStatus>,
    /// Link, address and route changes seen since the controller started,
    /// a session's own included. Only a change of the number means anything:
    /// the desktop then reads again which network this computer is on.
    pub network_changes: u32,
}

/// The features a connect request needs: name rules only when it lists names,
/// incoming connections only when it lets them in, each DNS option only
/// when it is turned on, other VPNs only when it keeps
/// any reachable, web sign-in only when the profile allows it, and app rules
/// only when it sets apps apart.
pub fn required_features(
    domains: Option<&DomainSelection>,
    dns: Option<&DnsChoice>,
    other_vpns: &[String],
    web_sign_in: bool,
    app_rules: Option<AppMode>,
    allow_incoming: bool,
) -> Vec<ControllerFeature> {
    let mut needed = Vec::new();
    if web_sign_in {
        needed.push(ControllerFeature::WebSignIn);
    }
    if app_rules.is_some() {
        needed.push(ControllerFeature::AppRules);
    }
    if allow_incoming {
        needed.push(ControllerFeature::IncomingConnections);
    }
    if !other_vpns.is_empty() {
        needed.push(ControllerFeature::OtherVpns);
    }
    if domains.is_some_and(|names| !names.tunnel.is_empty() || !names.direct.is_empty()) {
        needed.push(ControllerFeature::NameRules);
    }
    if let Some(choice) = dns {
        if choice.split {
            needed.push(ControllerFeature::SplitDns);
        }
        if choice.block_app_dns {
            needed.push(ControllerFeature::BlockAppDns);
        }
        if !choice.servers.is_empty() {
            needed.push(ControllerFeature::DnsServers);
        }
        if !choice.resolvers.is_empty()
            || !choice.assignments.is_empty()
            || choice.fallback.is_some()
        {
            needed.push(ControllerFeature::DnsRoutes);
        }
    }
    needed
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
    /// The profile's sites do not cover the sign-in page's host, and the user
    /// has not approved it.
    SignInNotApproved,
    RecoveryRequired,
    RateLimited,
    /// Editing this computer's connections needs an administrator who sits
    /// at it.
    AdministratorRequired,
    /// This process has not unlocked editing, or its unlock ended.
    Locked,
    /// The reviewed settings changed since, or the review was used.
    StaleReview,
    InvalidHostChange,
    /// An applied change waits to be kept or reverted.
    HostChangePending,
    HostChangeFailed,
    /// This controller, or this system, cannot set apps apart.
    AppRulesUnavailable,
    /// The caller has no slice for the apps in question.
    AppSliceMissing,
    /// The session's app rules are another user's.
    AppRulesOtherUser,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_option_needs_its_own_feature_and_neutral_requests_need_none() {
        let names = DomainSelection {
            direct: vec!["example.com".into()],
            ..Default::default()
        };
        assert_eq!(
            required_features(Some(&names), None, &[], false, None, false),
            [ControllerFeature::NameRules]
        );
        let choice = |split, block_app_dns, servers: &[&str]| DnsChoice {
            split,
            block_app_dns,
            servers: servers.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        assert_eq!(
            required_features(
                None,
                Some(&choice(true, false, &[])),
                &[],
                false,
                None,
                false
            ),
            [ControllerFeature::SplitDns]
        );
        assert_eq!(
            required_features(
                None,
                Some(&choice(false, true, &[])),
                &[],
                false,
                None,
                false
            ),
            [ControllerFeature::BlockAppDns]
        );
        assert_eq!(
            required_features(
                None,
                Some(&choice(false, false, &["192.0.2.53"])),
                &[],
                false,
                None,
                false
            ),
            [ControllerFeature::DnsServers]
        );
        let resolver = mastervpn_core::model::DnsResolver {
            id: "office".into(),
            addresses: vec!["192.0.2.53".into()],
            exit: mastervpn_core::domain::DomainExit::Tunnel,
        };
        let assignment = mastervpn_core::model::DnsAssignment {
            resolver: "blocked".into(),
            patterns: vec!["example.com".into()],
        };
        for routes in [
            DnsChoice {
                resolvers: vec![resolver],
                ..Default::default()
            },
            DnsChoice {
                assignments: vec![assignment],
                ..Default::default()
            },
            DnsChoice {
                fallback: Some("tunnel".into()),
                ..Default::default()
            },
        ] {
            assert_eq!(
                required_features(None, Some(&routes), &[], false, None, false),
                [ControllerFeature::DnsRoutes]
            );
        }
        let fixed = DomainSelection {
            fixed: vec!["198.51.100.0/24".into()],
            ..Default::default()
        };
        assert!(
            required_features(
                Some(&fixed),
                Some(&choice(false, false, &[])),
                &[],
                false,
                None,
                false
            )
            .is_empty()
        );
        assert!(required_features(None, None, &[], false, None, false).is_empty());
        assert_eq!(
            required_features(None, None, &["wg0".into()], false, None, false),
            [ControllerFeature::OtherVpns]
        );
        assert_eq!(
            required_features(None, None, &[], true, None, false),
            [ControllerFeature::WebSignIn]
        );
        assert_eq!(
            required_features(None, None, &[], false, Some(AppMode::Direct), false),
            [ControllerFeature::AppRules]
        );
        assert_eq!(
            required_features(None, None, &[], false, None, true),
            [ControllerFeature::IncomingConnections]
        );
    }
}
