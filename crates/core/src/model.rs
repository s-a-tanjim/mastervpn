use crate::connection::model::{ConnectionSnapshot, LatencyStatistics};
use crate::remote_access::openconnect::OpenConnectSignIn;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub protocol: Protocol,
    pub addresses: Vec<String>,
    pub endpoints: Vec<String>,
    pub dns_servers: Vec<String>,
    pub routes: Vec<String>,
    pub peer_count: u32,
    pub routing: RoutingMode,
    pub warnings: Vec<String>,
    /// The user opted in to the legacy algorithms that this profile requires:
    /// OpenVPN's AES-CBC with HMAC, IPsec's 3DES and MODP-1024, PPTP's MPPE,
    /// or AnyConnect's DTLS. Absent in older records.
    #[serde(default)]
    pub legacy_crypto: bool,
    /// OpenVPN only: the HTTP proxy the connection goes through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub proxy: Option<ProxySummary>,
    /// OpenVPN only: each connection picks one of `endpoints` at random.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub random_server: bool,
    /// OpenVPN and AnyConnect: the user signs in at a web page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub web_sign_in: Option<OpenVpnWebSignIn>,
    /// IPsec: a pre-shared key proves the server, so whoever knows it can stand
    /// in for the server. Absent in older records.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub shared_key: bool,
}

/// The proxy looks the VPN server's name up; this computer never does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ProxySummary {
    /// `host:port`.
    pub endpoint: String,
    /// The user allowed Basic sign-in for this profile: it sends the proxy
    /// password unprotected.
    pub basic_auth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum Protocol {
    WireGuard,
    OpenVPN,
    IKEv2,
    L2TP,
    PPTP,
    SSTP,
    /// Cisco AnyConnect, and ocserv.
    AnyConnect,
    /// Palo Alto GlobalProtect.
    GlobalProtect,
    /// Fortinet SSL VPN.
    Fortinet,
}

impl Protocol {
    /// All but WireGuard and OpenVPN share one engine and one connect command.
    pub fn is_remote_access(&self) -> bool {
        !matches!(self, Self::WireGuard | Self::OpenVPN)
    }
}

/// Connection options a controller builds beyond plain routing. A controller
/// refuses a request that needs one it does not report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ControllerFeature {
    /// Name rules (`domains`) on the routing map.
    NameRules,
    /// `DnsChoice::split`.
    SplitDns,
    /// `DnsChoice::block_app_dns`.
    BlockAppDns,
    /// `DnsChoice::servers` (OpenVPN).
    DnsServers,
    /// Blocking traffic whenever no session is connected (`LockdownStatus`).
    Lockdown,
    /// Other VPN software kept reachable while connected (`other_vpns`).
    OtherVpns,
    /// `DnsChoice::resolvers`, `assignments` and `fallback`.
    DnsRoutes,
    /// Editing this computer's own connections (`host_edit`).
    HostNetwork,
    /// Signing in at the server's web page before an OpenVPN tunnel is up.
    WebSignIn,
    /// Apps with an exit of their own (`app_rules`).
    AppRules,
    /// Letting connections in that begin at the other end of the tunnel.
    IncomingConnections,
}

impl ControllerFeature {
    pub const ALL: &'static [Self] = &[
        Self::NameRules,
        Self::SplitDns,
        Self::BlockAppDns,
        Self::DnsServers,
        Self::Lockdown,
        Self::OtherVpns,
        Self::DnsRoutes,
        Self::HostNetwork,
        Self::WebSignIn,
        Self::AppRules,
        Self::IncomingConnections,
    ];
    /// The options a connect request can carry.
    pub const CONNECTION: &'static [Self] = &[
        Self::NameRules,
        Self::SplitDns,
        Self::BlockAppDns,
        Self::DnsServers,
        Self::OtherVpns,
        Self::DnsRoutes,
        Self::WebSignIn,
        Self::AppRules,
        Self::IncomingConnections,
    ];
}

/// The longest pause of lockdown one request may ask for, for signing in
/// to a network (hotel, train) whose sign-in page lies outside any VPN.
pub const MAX_LOCKDOWN_PAUSE_SECONDS: u32 = 300;

/// "Block traffic without VPN": the controller's standing guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockdownStatus {
    pub enabled: bool,
    /// The networks this computer is attached to stay reachable.
    pub allow_lan: bool,
    /// Seconds left of a pause; absent when not paused.
    pub paused_seconds: Option<u32>,
    /// The standing guard is as the setting says: in place while lockdown is
    /// on, gone while it is off. False while it could not be installed,
    /// checked or removed; traffic is then still blocked wherever a part of
    /// it is in place.
    pub enforced: bool,
    /// The saved setting is gone though nobody turned lockdown off: it was
    /// replaced or removed. Everything is blocked, local networks too, until
    /// lockdown is turned off or on anew. Windows only.
    #[serde(default)]
    pub setting_lost: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum RoutingMode {
    Full,
    Ipv4Only,
    Ipv6Only,
    Split,
    ServerAssigned,
    /// Most of the Internet uses the tunnel; selected destinations go direct.
    ExceptSelected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum StorageMode {
    Keychain,
    Session,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRecord {
    pub id: String,
    pub name: String,
    pub summary: ProfileSummary,
    pub storage: StorageMode,
    pub revision: u32,
}

/// A one-use desktop intent from a native menu; contains no configuration secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum TrayAction {
    Connect {
        profile_id: String,
        profile_revision: u32,
    },
    Disconnect {
        session_id: String,
    },
    Authentication {
        session_id: String,
    },
    /// Let traffic through lockdown for `seconds`; 0 blocks again.
    PauseLockdown {
        seconds: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireGuardSettings {
    pub addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    pub peers: Vec<PeerSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerSettings {
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnRemoteSettings {
    pub endpoint: String,
    pub transport: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnSettings {
    pub remotes: Vec<OpenVpnRemoteSettings>,
    pub advanced: OpenVpnAdvanced,
}

/// The OpenVPN options that change without a new import. `None` keeps the
/// engine's or the server's value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnAdvanced {
    /// Pick one server at random for each connection.
    pub remote_random: bool,
    /// Look the server up under a new random label before its name.
    pub random_hostname: bool,
    pub proxy: Option<OpenVpnProxySettings>,
    /// In order of preference; empty offers the engine's list.
    pub data_ciphers: Vec<String>,
    pub cipher: Option<String>,
    pub auth: Option<String>,
    pub tls_version_min: TlsVersion,
    pub server_name: Option<OpenVpnServerName>,
    pub tun_mtu: Option<u16>,
    pub mssfix: Option<OpenVpnMssfix>,
    /// 0 leaves key renewal to the server; the engine still renews after a week.
    pub renegotiate_seconds: Option<u32>,
    pub connect_timeout_seconds: Option<u32>,
    /// Reconnect after this long without a packet, whatever the server asks.
    pub silence_seconds: Option<u32>,
    pub push_peer_info: bool,
    /// Absent refuses a server that asks for web sign-in.
    pub web_sign_in: Option<OpenVpnWebSignIn>,
}

/// What signing in at a web page may use while the server holds the attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnWebSignIn {
    /// The provider's sites: `example.com` for that host alone, or
    /// `*.example.com` for the names under it.
    pub sites: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnProxySettings {
    pub endpoint: String,
    pub sign_in: ProxySignIn,
}

/// How the client may prove itself to an HTTP proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ProxySignIn {
    None,
    Digest,
    /// Digest when the proxy offers it, otherwise Basic.
    Basic,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum TlsVersion {
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    #[serde(rename = "1.3")]
    V1_3,
}

/// The name the server's certificate must carry (`verify-x509-name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnServerName {
    pub name: String,
    pub kind: ServerNameKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ServerNameKind {
    /// The whole subject.
    Subject,
    /// The common name.
    Name,
    /// The start of the common name.
    NamePrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnMssfix {
    pub size: u16,
    pub mode: MssfixMode,
}

/// What an `mssfix` size counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum MssfixMode {
    /// The packet without its IP and UDP or TCP headers.
    Payload,
    /// The whole packet.
    Mtu,
    /// The inner segment, unchanged.
    Fixed,
}

/// Remote-access settings that can change without a new profile.
/// Secrets and the sign-in method stay as imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteAccessSettings {
    /// Fixed: shown, never changed by an edit. Not `protocol`, which is
    /// `EditableSettings`' tag.
    pub remote_protocol: Protocol,
    pub server: String,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u16>,
    /// IKEv2: the identity the server must prove; absent uses the server name.
    pub remote_id: Option<String>,
    /// The TCP port of an SSTP, AnyConnect, GlobalProtect or Fortinet server.
    /// Absent for the others, whose ports are fixed.
    pub port: Option<u16>,
    /// SSTP: the SHA-256 fingerprint of the one certificate the server may
    /// present, in place of a trusted authority.
    pub certificate_sha256: Option<String>,
    /// AnyConnect, GlobalProtect and Fortinet.
    pub openconnect: Option<OpenConnectSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenConnectSettings {
    /// Fixed: shown, never changed by an edit.
    pub sign_in: OpenConnectSignIn,
    /// AnyConnect: the path of the server's address.
    pub path: Option<String>,
    /// AnyConnect: the choice in the server's list of groups.
    pub auth_group: Option<String>,
    /// The `pin-sha256:` of the one public key the server may prove, in place
    /// of a trusted authority.
    pub public_key_pin: Option<String>,
    /// Browser sign-in: as `OpenVpnWebSignIn::sites`.
    pub sign_in_sites: Vec<String>,
    /// AnyConnect: lets the tunnel use DTLS too, with a cipher the server
    /// chooses alone.
    pub dtls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "protocol")]
pub enum EditableSettings {
    WireGuard(WireGuardSettings),
    OpenVPN(OpenVpnSettings),
    RemoteAccess(RemoteAccessSettings),
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSettings {
    pub profile: ProfileRecord,
    pub settings: EditableSettings,
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ProfileEditPreview {
    pub token: String,
    pub summary: ProfileSummary,
    pub settings: EditableSettings,
}

/// The OpenVPN setting an edit was refused for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum SettingsField {
    /// By its position in `OpenVpnSettings::remotes`.
    Server(u32),
    Proxy,
    ServerName,
    DataCiphers,
    Cipher,
    Auth,
    TunMtu,
    Mssfix,
    RenegotiateSeconds,
    ConnectTimeoutSeconds,
    SilenceSeconds,
    WebSignIn,
}

/// Why an edit was refused; without a field, for the profile as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct EditRefusal {
    pub message: String,
    pub field: Option<SettingsField>,
}

impl From<String> for EditRefusal {
    fn from(message: String) -> Self {
        Self {
            message,
            field: None,
        }
    }
}
impl From<crate::config::ImportError> for EditRefusal {
    fn from(error: crate::config::ImportError) -> Self {
        Self {
            message: error.to_string(),
            field: error.field,
        }
    }
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct OpenVpnRemoteChoice {
    pub endpoint: String,
    pub transport: String,
    pub requires_bootstrap_dns: bool,
}

#[derive(Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardConnectionOptions {
    pub profile: ProfileRecord,
    pub requires_bootstrap_dns: bool,
}

/// Domain rules from a saved routing map: hostname patterns per exit and
/// every network the map wires by hand. Checked with
/// `domain::DomainRules::compile` before a connection request is sent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainRulesInput {
    pub tunnel: Vec<String>,
    pub direct: Vec<String>,
    pub fixed: Vec<String>,
}

/// How a connection looks up names (split DNS). Absent, every lookup uses
/// the tunnel's DNS servers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsChoice {
    /// Names whose traffic goes direct are looked up through this computer's
    /// own DNS servers instead of the tunnel's.
    pub split: bool,
    /// Answer "no such name" for well-known DNS-over-HTTPS hosts, so browsers
    /// fall back to system DNS and the routing map's names apply.
    pub block_app_dns: bool,
    /// OpenVPN only: DNS servers that replace the ones the server assigns.
    #[serde(default)]
    pub servers: Vec<String>,
    /// DNS servers the routing map adds.
    #[serde(default)]
    pub resolvers: Vec<DnsResolver>,
    /// Names whose lookups do not follow their traffic, once per resolver.
    #[serde(default)]
    pub assignments: Vec<DnsAssignment>,
    /// Who answers every other name, as `DnsAssignment::resolver`; absent,
    /// its traffic decides.
    #[serde(default)]
    pub fallback: Option<String>,
}

/// Plain DNS servers of the user's own, on port 53.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsResolver {
    pub id: String,
    /// IP addresses.
    pub addresses: Vec<String>,
    /// Asked through the tunnel, or around it.
    pub exit: crate::domain::DomainExit,
}

/// Names one resolver answers, wherever their traffic goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsAssignment {
    /// A `DnsResolver` id, or "tunnel" (the VPN's servers), "network" (this
    /// computer's own; needs `split`) or "blocked" (no such name).
    pub resolver: String,
    /// Patterns as in `DomainRulesInput`.
    pub patterns: Vec<String>,
}

#[derive(Clone, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireGuardConnectInput {
    pub expected_revision: u32,
    pub allow_bootstrap_dns: bool,
    pub destinations: Option<Vec<String>>,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    /// Let the other end of the tunnel connect to this computer.
    #[serde(default)]
    pub allow_incoming: bool,
    /// The interfaces of other VPN software to keep reachable.
    #[serde(default)]
    pub other_vpns: Vec<String>,
    /// The apps set apart: those in this mode's slice.
    #[serde(default)]
    pub app_rules: Option<crate::app_rules::AppMode>,
    /// The apps set apart, where the system goes by their packages (Android).
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub apps: Vec<String>,
    /// Only with `destinations` from the same routing map.
    #[serde(default)]
    pub domains: Option<DomainRulesInput>,
    #[serde(default)]
    pub dns: Option<DnsChoice>,
}

/// Profile-provided text. Display as untrusted plain text; never log or persist.
#[derive(Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct StaticChallengePrompt {
    #[ts(type = "string")]
    pub prompt: zeroize::Zeroizing<String>,
    pub echo: bool,
}

/// Private, explicitly requested server prompt. Never put in status or diagnostics.
#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticationPrompt {
    pub session_id: String,
    pub challenge_id: String,
    #[ts(type = "string")]
    pub prompt: zeroize::Zeroizing<String>,
    pub echo: bool,
    pub response_required: bool,
    pub expires_in_millis: u32,
}

/// Transient reply input; the service consumes this challenge ID at most once.
#[derive(Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticationResponse {
    pub session_id: String,
    pub challenge_id: String,
    #[ts(type = "string")]
    pub response: zeroize::Zeroizing<String>,
}

#[derive(Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct OpenVpnConnectionOptions {
    pub profile: ProfileRecord,
    pub remotes: Vec<OpenVpnRemoteChoice>,
    pub proxy: Option<OpenVpnProxyOptions>,
    pub requires_password: bool,
    pub static_challenge: Option<StaticChallengePrompt>,
    /// Username of the sign-in remembered in the keychain. The password stays there.
    pub saved_username: Option<String>,
}

/// The HTTP proxy a connection goes through.
#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct OpenVpnProxyOptions {
    pub endpoint: String,
    pub requires_bootstrap_dns: bool,
    pub requires_password: bool,
    /// As `OpenVpnConnectionOptions::saved_username`, for the proxy.
    pub saved_username: Option<String>,
}

/// Transient credential entry. Never log, serialize back to the UI, or persist.
#[derive(Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenVpnConnectInput {
    pub expected_revision: u32,
    /// `None` leaves the choice to the profile's random server option.
    pub remote: Option<u32>,
    #[serde(default)]
    pub allow_bootstrap_dns: bool,
    pub destinations: Vec<String>,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    /// Let the other end of the tunnel connect to this computer.
    #[serde(default)]
    pub allow_incoming: bool,
    /// The interfaces of other VPN software to keep reachable.
    #[serde(default)]
    pub other_vpns: Vec<String>,
    /// The apps set apart: those in this mode's slice.
    #[serde(default)]
    pub app_rules: Option<crate::app_rules::AppMode>,
    /// The apps set apart, where the system goes by their packages (Android).
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub domains: Option<DomainRulesInput>,
    #[serde(default)]
    pub dns: Option<DnsChoice>,
    #[serde(default)]
    #[ts(type = "string")]
    pub username: zeroize::Zeroizing<String>,
    #[serde(default)]
    #[ts(type = "string")]
    pub password: zeroize::Zeroizing<String>,
    #[serde(default)]
    #[ts(type = "string")]
    pub response: zeroize::Zeroizing<String>,
    /// For the profile's HTTP proxy only; never sent to the VPN server.
    #[serde(default)]
    #[ts(type = "string")]
    pub proxy_username: zeroize::Zeroizing<String>,
    #[serde(default)]
    #[ts(type = "string")]
    pub proxy_password: zeroize::Zeroizing<String>,
    /// Keep both sign-ins in the keychain, apart from each other; false
    /// forgets saved ones. An empty password uses the saved one.
    #[serde(default)]
    pub remember_credentials: bool,
}

#[derive(Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct RemoteAccessConnectionOptions {
    pub profile: ProfileRecord,
    pub requires_bootstrap_dns: bool,
    pub requires_password: bool,
    /// A one-time code is entered with the password.
    pub requires_code: bool,
    /// Username of the sign-in remembered in the keychain. The password stays there.
    pub saved_username: Option<String>,
    /// Why this computer cannot run the profile; absent when it can.
    pub unavailable: Option<String>,
}

/// Transient credential entry for remote access. Never log, serialize back to
/// the UI, or persist.
#[derive(Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteAccessConnectInput {
    pub expected_revision: u32,
    #[serde(default)]
    pub allow_bootstrap_dns: bool,
    pub destinations: Vec<String>,
    /// Leave the networks this computer is attached to off the tunnel.
    #[serde(default)]
    pub allow_lan: bool,
    /// Let the other end of the tunnel connect to this computer.
    #[serde(default)]
    pub allow_incoming: bool,
    /// The interfaces of other VPN software to keep reachable.
    #[serde(default)]
    pub other_vpns: Vec<String>,
    /// The apps set apart: those in this mode's slice.
    #[serde(default)]
    pub app_rules: Option<crate::app_rules::AppMode>,
    /// The apps set apart, where the system goes by their packages (Android).
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub domains: Option<DomainRulesInput>,
    #[serde(default)]
    pub dns: Option<DnsChoice>,
    #[serde(default)]
    #[ts(type = "string")]
    pub username: zeroize::Zeroizing<String>,
    #[serde(default)]
    #[ts(type = "string")]
    pub password: zeroize::Zeroizing<String>,
    /// The one-time code, which is never saved or sent twice.
    #[serde(default)]
    #[ts(type = "string")]
    pub code: zeroize::Zeroizing<String>,
    /// Keep the username and password in the keychain; false forgets a saved one.
    /// An empty password uses the saved one.
    #[serde(default)]
    pub remember_credentials: bool,
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub token: String,
    pub summary: ProfileSummary,
    /// OpenVPN: how the server's certificate is checked. Empty for WireGuard.
    #[serde(default)]
    pub server_checks: Vec<ServerCheck>,
    /// OpenVPN: options of the file that the profile leaves out.
    pub ignored: Vec<IgnoredOption>,
    /// OpenVPN: how the profile signs in to its HTTP proxy, if it has one.
    pub proxy_sign_in: Option<ProxySignIn>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct IgnoredOption {
    pub option: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ServerCheck {
    /// The directive as stored, e.g. `remote-cert-tls server`.
    pub option: String,
    /// Inserted by this import because the file had no server check.
    pub added: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum MaterialKind {
    Ca,
    ClientCertificate,
    PrivateKey,
    TlsAuth,
    TlsCrypt,
    TlsCryptV2,
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ImportStep {
    Ready {
        preview: Box<ImportPreview>,
    },
    NeedsMaterial {
        token: String,
        required: Vec<MaterialKind>,
    },
    /// The profile imports only with legacy data-channel algorithms. Nothing
    /// is kept; preview again with explicit consent to continue.
    NeedsLegacyCrypto {
        algorithms: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub platform: String,
    pub version: String,
    pub controller_available: bool,
    pub controller_reachable: bool,
    pub supported_protocols: Vec<Protocol>,
    /// Why each protocol the controller does not offer is missing.
    pub unavailable_protocols: Vec<UnavailableProtocol>,
    pub supported_features: Vec<ControllerFeature>,
    pub connection: Option<ConnectionSnapshot>,
    /// Absent when the controller is unreachable or does not build lockdown.
    pub lockdown: Option<LockdownStatus>,
    /// Present while a session has app rules.
    pub app_rules: Option<crate::app_rules::AppRulesStatus>,
    pub checks: Vec<ReadinessCheck>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum CheckState {
    Detected,
    Missing,
    Unverified,
    Denied,
    Blocked,
}

/// Which traffic an automatic connection protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AutoConnectTraffic {
    /// The saved routing map, as it is when connecting.
    Map,
    /// WireGuard: everything the peers allow.
    Profile,
    /// All IPv4 and IPv6 traffic.
    Full,
    /// All IPv4 traffic; IPv6 is blocked.
    Ipv4,
    /// The listed destinations.
    Selected,
}

/// The choices kept with the profile that connects automatically.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutoConnectInput {
    pub profile_id: String,
    pub traffic: AutoConnectTraffic,
    /// CIDRs, with `AutoConnectTraffic::Selected` only.
    pub destinations: Vec<String>,
    pub allow_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct AutoConnectSettings {
    pub profile_id: String,
    pub traffic: AutoConnectTraffic,
    pub destinations: Vec<String>,
    pub allow_lan: bool,
    /// The server names a connection looks up; empty for numeric servers.
    pub server_names: Vec<String>,
    /// The standing approval covers exactly `server_names`.
    pub lookup_approved: bool,
    pub stay_off_trusted: bool,
    /// Other VPNs the user has seen; any other stays blocked.
    pub known_vpns: Vec<KnownVpn>,
    /// Why the profile cannot connect automatically at the moment.
    pub block: Option<AutoConnectBlock>,
}

/// Why a profile cannot connect without the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AutoConnectBlock {
    /// Kept for this run of the app only.
    SessionOnly,
    PasswordNotSaved,
    /// The profile allows web sign-in, which takes the user each time.
    SignInNeeded,
    /// This computer cannot run the profile.
    Unsupported,
    /// The keychain did not return the profile or its sign-in.
    KeychainLocked,
    /// The keychain no longer holds the profile as it was saved.
    Damaged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct AutoConnectCandidate {
    pub profile_id: String,
    /// Absent when the profile can connect automatically.
    pub block: Option<AutoConnectBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct TrustedNetwork {
    pub id: u32,
    pub name: String,
}

/// Why nothing tells a network from an imitation of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum TrustBlock {
    /// The router's hardware address is not known.
    RouterUnknown,
    /// The address is one that redundant routers share by standard.
    SharedRouterAddress,
    /// Open, or without a password anyone would have to know: OWE, WEP.
    UnsecuredWifi,
    /// The system does not tell which Wi-Fi network it is or how it is secured.
    UnreadableWifi,
    /// Neither Ethernet nor Wi-Fi.
    UnknownLink,
}

/// What the desktop notifies a user of whose window is out of sight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AutoConnectNotice {
    /// The connection failed for good, and traffic is blocked.
    FailedBlocking,
    Failed,
    /// Something keeps auto-connect from trying at all.
    Stuck,
    /// Joining a trusted network ended the session.
    Trusted,
}

/// Other VPN software and whether an automatic connection leaves it reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KnownVpn {
    pub program: crate::other_vpn::OtherVpnProgram,
    pub interface: String,
    pub reachable: bool,
}

/// The network this computer is on, as far as automatic connections need it.
/// Identifiers and hardware addresses stay in the desktop's backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct NetworkState {
    /// Moves when this computer joins a different network than the last one.
    pub generation: u32,
    /// Absent without a network, or when none could be recognised.
    pub name: Option<String>,
    /// Why this network cannot be trusted; absent when it can.
    pub trust_block: Option<TrustBlock>,
    pub trusted: bool,
    pub trusted_networks: Vec<TrustedNetwork>,
}

/// The computer's ordinary connection, outside any VPN session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectNetwork {
    pub interface: String,
    /// This computer's IPv4 address on that interface.
    pub address: Option<String>,
    pub gateway: Option<String>,
}

/// This computer's own routing and DNS setup, as the desktop reads it without
/// privileges. A session's own entries are included, owned by `masterVpn`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostNetwork {
    /// Shortest prefix first; equal ones as the system lists them.
    pub routes: Vec<HostRoute>,
    /// Linux policy rules in the order they are tried. Empty where the system
    /// has one routing table and no rules.
    pub rules: Vec<HostRule>,
    pub resolvers: Vec<HostResolver>,
    /// Other VPN software with a tunnel here.
    pub vpns: Vec<HostVpn>,
    /// Why a controller that keeps other VPNs reachable would refuse to
    /// connect. On Linux only DNS that answers every name, which every
    /// controller refuses; an exit node shows in `vpns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub conflict: Option<crate::connection::model::FailureCode>,
    /// Something was left out: over a limit, or not readable.
    pub incomplete: bool,
}

/// Who put an entry on this computer, as far as the system tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostOwner {
    Kernel,
    Dhcp,
    /// Announced by the network's IPv6 router.
    Router,
    NetworkManager,
    /// Set by hand or by a script.
    Static,
    Tailscale,
    Twingate,
    Docker,
    Libvirt,
    MasterVpn,
    Unknown,
}

/// What happens to traffic that takes a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostRouteKind {
    Unicast,
    /// An address of this computer.
    Local,
    Blackhole,
    Unreachable,
    Prohibit,
    /// Leaves the table; the next rule decides.
    Throw,
}

/// How a route came about, as the system records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostRouteOrigin {
    Kernel,
    /// Added without naming an origin, as `ip route add` does.
    Boot,
    Static,
    Dhcp,
    RouterAdvertisement,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostRoute {
    /// A CIDR network; `0.0.0.0/0` or `::/0` for a default route.
    pub destination: String,
    pub kind: HostRouteKind,
    /// Absent for a network the interface is attached to.
    pub gateway: Option<String>,
    pub interface: Option<String>,
    /// The Linux routing table; 0 where there is only one.
    pub table: u32,
    /// The lowest wins among routes to the same network. On Windows the
    /// interface's metric is included.
    pub metric: u32,
    pub origin: HostRouteOrigin,
    pub owner: HostOwner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HostRuleAction {
    Lookup,
    Goto,
    Nop,
    Blackhole,
    Unreachable,
    Prohibit,
}

/// A Linux policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostRule {
    pub priority: u32,
    pub ipv6: bool,
    pub action: HostRuleAction,
    /// The table a lookup reads.
    pub table: Option<u32>,
    /// The priority a goto continues at.
    pub goto: Option<u32>,
    /// The rule takes the traffic its conditions do not describe.
    pub inverted: bool,
    pub mark: Option<HostMark>,
    pub destination: Option<String>,
    /// Another condition, such as a source address, an interface or a port,
    /// that an application's ordinary traffic does not meet.
    pub limited: bool,
    /// Routes with a prefix this long or shorter are passed over.
    pub suppress_prefix_length: Option<u32>,
    pub owner: HostOwner,
}

/// The firewall mark a rule asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostMark {
    pub value: u32,
    pub mask: u32,
}

/// Another program's tunnel and the networks it takes, read as the
/// controller reads them when it connects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostVpn {
    pub interface: String,
    pub program: crate::other_vpn::OtherVpnProgram,
    pub destinations: Vec<String>,
    /// It takes everything else too: a Tailscale exit node is on.
    pub everything: bool,
    /// Its networks are too many, or too much of the Internet, for the
    /// controller to keep it reachable.
    pub too_wide: bool,
}

/// DNS servers and the names they are asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostResolver {
    /// Absent for the servers of the whole computer.
    pub interface: Option<String>,
    pub servers: Vec<String>,
    pub domains: Vec<HostDomain>,
    pub owner: HostOwner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostDomain {
    /// `.` stands for every name.
    pub name: String,
    /// Only decides which servers are asked; never completes a short name.
    pub route_only: bool,
}

/// Live measurements of the Direct interface, taken by the desktop from local
/// kernel counters and a probe to the gateway. The counters cover everything
/// on the interface, a VPN's own encrypted packets included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectStatistics {
    pub interface: String,
    /// Bytes per second since the previous reading, as a decimal string.
    /// Absent on the first reading, after a gap or a counter reset.
    pub download_bytes_per_second: Option<String>,
    pub upload_bytes_per_second: Option<String>,
    /// Round trip of an ICMP echo to the gateway, sent out of this interface.
    /// Absent until a probe finishes, or when none can be sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub latency: Option<LatencyStatistics>,
}

/// A protocol this controller cannot run, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnavailableProtocol {
    pub protocol: Protocol,
    pub reason: UnavailableReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum UnavailableReason {
    /// Linux: distribution packages that provide the missing helpers, in
    /// install order.
    MissingPackages { packages: Vec<String> },
    /// Linux: a helper is installed but is not root-owned, or others may
    /// write to it.
    UntrustedHelper { path: String },
    /// Linux: a helper is installed but too old, or built without what the
    /// protocol needs.
    UnsuitableHelper { path: String },
    /// Linux: the service was started without capabilities that the protocol
    /// needs, by their names in capabilities(7).
    MissingCapabilities { capabilities: Vec<String> },
    /// The package or the phone app was built without this protocol.
    NotInBuild,
    /// The bundled engine is installed but did not load, or has another ABI
    /// version than the service.
    EngineNotLoaded,
    /// Android: the protocol runs in the system's own client, which older
    /// versions do not have.
    NeedsSystemVersion { version: u32 },
    /// The device's system has no client for this protocol, or none that
    /// MasterVPN uses.
    NotOnThisDevice,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadinessCheck {
    pub id: String,
    pub label: String,
    pub state: CheckState,
    pub detail: String,
}
