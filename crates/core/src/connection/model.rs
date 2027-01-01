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
    /// The server asked for a web sign-in, which the profile does not allow.
    SignInDisabled,
    /// The server asked for a web sign-in in a form that is not supported.
    SignInUnsupported,
    /// The server's sign-in page has an address that is never opened.
    SignInPageRefused,
    /// Nobody finished the web sign-in in time.
    SignInTimedOut,
    /// The server ended the attempt during the web sign-in.
    SignInRejected,
    CertificateRejected,
    /// Nothing answered at the profile's HTTP proxy.
    ProxyUnreachable,
    /// The proxy refused the sign-in, or offers no way in that the profile allows.
    ProxyAuthenticationRejected,
    /// The proxy will not connect to the VPN server, or its reply is no valid one.
    ProxyRefused,
    /// The server announced new settings, which take a new connection.
    ServerSettingsChanged,
    UnsupportedConfiguration,
    EngineFailed,
    PolicyVerificationFailed,
    /// The server assigned no DNS server the tunnel can reach; the profile
    /// needs DNS servers of its own.
    DnsMissing,
    /// A Tailscale exit node takes everything else.
    TailscaleExitNode,
    /// Tailscale's DNS server answers every name.
    TailscaleDns,
    /// Another interface's DNS servers answer every name.
    OtherDns,
    /// Another VPN that Pyxis cannot run beside carries the Internet.
    OtherVpnInternet,
    /// A VPN the request keeps reachable is not there, or not as a tunnel
    /// beside ours.
    OtherVpnChanged,
    /// A VPN the request keeps reachable takes too many networks, or too
    /// much of the Internet.
    OtherVpnTooWide,
    /// None of the apps that alone would use the VPN is installed.
    AppsMissing,
    /// Android keeps its always-on VPN on for this app, which cannot have an
    /// IKEv2 session of the system's beside it.
    AlwaysOnVpn,
    /// Android's Private DNS names a provider, which is asked past a session's
    /// resolver.
    PrivateDns,
    /// The profile names no authority for its server, and on this device others
    /// than the system's own could vouch for one.
    ServerAuthorityNeeded,
    /// The server is in the device's own network, which Android keeps the app
    /// from until the user allows it.
    LocalNetworkDenied,
    ProtectionLost,
    CleanupIncomplete,
    ControllerStopped,
}

impl FailureCode {
    pub(super) fn retryable(self) -> bool {
        matches!(
            self,
            Self::Transport
                | Self::PeerUnreachable
                | Self::ProxyUnreachable
                | Self::ServerSettingsChanged
        )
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

/// Round trip of a probe: through the tunnel to the session's DNS server, or
/// out of the Direct interface to its gateway.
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
    /// This computer's own traffic outside the tunnel, the VPN's transport
    /// excluded, counted by the session's firewall guard in the same sample
    /// as the tunnel counters. Absent until the guard's counters are read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub direct: Option<DirectTrafficStatistics>,
}

/// Traffic outside the tunnel, with the same rules as the tunnel's figures:
/// rates cover the same window as the tunnel's and are absent when the
/// tunnel's are, or when this sample has no reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectTrafficStatistics {
    pub received_bytes: String,
    pub sent_bytes: String,
    pub download_bytes_per_second: Option<String>,
    pub upload_bytes_per_second: Option<String>,
    pub totals_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionTransition {
    pub sequence: String,
    /// Since the controller started, on a clock that never steps: use it to
    /// order transitions and to measure between them.
    pub elapsed_millis: String,
    /// The system clock when the transition was recorded, in Unix
    /// milliseconds. For display only; the clock can be set or stepped.
    /// Absent when the clock reads earlier than 1970.
    pub unix_millis: Option<String>,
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
    /// The other end of the tunnel may connect to this computer.
    #[serde(default)]
    pub incoming_allowed: bool,
    /// Present when the session enforces domain rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub domains: Option<DomainActivity>,
    /// The session's DNS servers, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub dns: Option<SessionDns>,
    /// The other VPNs the session found when it connected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<SessionOtherVpn>>", optional)]
    pub other_vpns: Vec<SessionOtherVpn>,
}

/// Another VPN beside the session, as pinned when it connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionOtherVpn {
    pub interface: String,
    pub program: crate::other_vpn::OtherVpnProgram,
    /// Off: the session's guard drops everything that would leave through it.
    pub reachable: bool,
    /// Its interface, networks or rules are not the ones pinned; what is new
    /// stays blocked until the next connection.
    pub changed: bool,
    /// How many names its DNS answers, unless the map or the session holds
    /// them; while it is blocked they have no answer.
    pub name_count: u32,
    /// Those names, as far as they fit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub names: Vec<String>,
}

/// Where the session sends name lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionDns {
    /// The tunnel's DNS servers: the profile's, or those the server assigned.
    pub tunnel: Vec<ResolverActivity>,
    /// This computer's own DNS servers, for names whose traffic goes direct.
    /// Empty when `split` is off or none were found.
    pub direct: Vec<ResolverActivity>,
    /// Names whose traffic goes direct use `direct` (or the tunnel when it
    /// is empty).
    pub split: bool,
    /// Domains the VPN assigned; their names use the tunnel.
    pub vpn_names: Vec<String>,
    /// This computer's own search domains; their names go direct.
    pub network_names: Vec<String>,
    /// The resolvers the routing map added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<AddedResolverActivity>>", optional)]
    pub added: Vec<AddedResolverActivity>,
    /// Lookups answered "no such name" because the map or `block_app_dns`
    /// blocks them.
    #[serde(default)]
    pub blocked: u32,
}

/// What the forwarder asked one added resolver, over all its servers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddedResolverActivity {
    /// `DnsResolver::id`.
    pub id: String,
    pub answered: u32,
    pub failed: u32,
}

/// One DNS server and what the session's forwarder asked it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolverActivity {
    pub address: String,
    /// The network interface a direct server is reached through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interface: Option<String>,
    pub answered: u32,
    /// Queries it refused or left unanswered for the whole time it had. One
    /// given up because another server answered first is in neither count.
    pub failed: u32,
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
    /// Present while the server waits for the user's web sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub web_sign_in: Option<WebSignInStatus>,
    /// The LUID of the interface the session is connected over, in decimal, so
    /// that the desktop tells it from one a user dialled. Only while it is up,
    /// and only on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interface_luid: Option<String>,
}

/// A web sign-in the server waits for. Its address stays with the controller
/// until the user opens it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebSignInStatus {
    /// The page's host, in its ASCII form.
    pub host: String,
    pub remaining_seconds: u32,
    /// How many sites the profile lists.
    pub site_count: u32,
    /// The profile's sites do not cover the host; the user decides.
    pub needs_approval: bool,
    /// The user opened the page: the host and the sites are reachable outside
    /// the tunnel until the time is up.
    pub open: bool,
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
            web_sign_in: None,
            interface_luid: None,
        }
    }
}
