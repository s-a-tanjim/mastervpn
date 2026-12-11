use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionPhase {
    Disconnected,
    Preparing,
    Authenticating,
    AwaitingAuthentication,
    Connected,
    Reconnecting,
    Disconnecting,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionState {
    Off,
    Enforcing,
    Blocking,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionMode {
    Off,
    WhileActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum FailureCode {
    Transport,
    EndpointResolutionFailed,
    PeerUnreachable,
    AuthenticationRejected,
    AuthenticationExpired,
    CertificateRejected,
    UnsupportedConfiguration,
    EngineFailed,
    PolicyVerificationFailed,
    ProtectionLost,
    CleanupIncomplete,
    ControllerStopped,
}

impl FailureCode {
    pub(super) fn retryable(self) -> bool {
        matches!(self, Self::Transport | Self::PeerUnreachable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionIdentity {
    pub id: String,
    pub profile_id: String,
    pub profile_revision: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandshakeStatistics {
    pub handshaken_peers: u32,
    pub peer_count: u32,
    pub latest_unix_seconds: Option<String>,
}

/// Round trip of a probe sent through the tunnel to the session's DNS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LatencyStatistics {
    /// Absent when the latest probe got no reply.
    pub round_trip_micros: Option<u32>,
}

/// Counters and times are decimal strings so the desktop never rounds u64 values.
/// These are observations, not a claim that a peer is currently reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficStatistics {
    pub sequence: String,
    pub elapsed_millis: String,
    pub connected_millis: String,
    pub received_bytes: String,
    pub sent_bytes: String,
    pub download_bytes_per_second: Option<String>,
    pub upload_bytes_per_second: Option<String>,
    pub totals_complete: bool,
    pub current: bool,
    pub handshake: Option<HandshakeStatistics>,
    /// Present when the session has a tunnel DNS server and a probe finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub latency: Option<LatencyStatistics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionTransition {
    pub sequence: String,
    pub elapsed_millis: String,
    pub phase: ConnectionPhase,
    pub protection: ProtectionState,
    pub cleanup_required: bool,
    pub retry_count: u32,
    pub failure: Option<FailureCode>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionHistory {
    pub truncated: bool,
    pub events: Vec<ConnectionTransition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionRouting {
    /// The routing the user chose; with `local_networks_excluded`, minus the
    /// networks this computer was attached to when it connected.
    pub mode: crate::model::RoutingMode,
    pub destination_count: u32,
    #[serde(default)]
    pub local_networks_excluded: bool,
    /// Present when the session enforces domain rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub domains: Option<DomainActivity>,
}

/// What the controller's domain-rule forwarder has done this session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainActivity {
    pub patterns: u32,
    /// Addresses learned from answers and routed through the tunnel.
    pub tunnel_addresses: u32,
    /// Addresses learned from answers and sent direct.
    pub direct_addresses: u32,
    /// Answer records withheld because their address could not take the
    /// ruled exit (for example IPv6 when the tunnel has none).
    pub withheld: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionSnapshot {
    pub session: Option<SessionIdentity>,
    pub phase: ConnectionPhase,
    pub protection: ProtectionState,
    // Decimal strings preserve ordering without losing u64 precision in JavaScript.
    pub sequence: String,
    pub cleanup_required: bool,
    pub retry_count: u32,
    pub failure: Option<FailureCode>,
    pub statistics: Option<TrafficStatistics>,
    pub history: ConnectionHistory,
    pub routing: Option<SessionRouting>,
}

impl Default for ConnectionSnapshot {
    fn default() -> Self {
        Self {
            session: None,
            phase: ConnectionPhase::Disconnected,
            protection: ProtectionState::Off,
            sequence: "0".into(),
            cleanup_required: false,
            retry_count: 0,
            failure: None,
            statistics: None,
            history: ConnectionHistory::default(),
            routing: None,
        }
    }
}
