//! Decisions of the Windows IKEv2, L2TP, PPTP and SSTP engine
//! (`windows/remote.rs`) that need no Windows call: the phonebook entry, the
//! name Windows dials, the guard's server permits, DNS and routes once
//! connected, the hosts-file pin and the meaning of RAS error codes. Those of
//! AnyConnect, GlobalProtect and Fortinet alone are in [`openconnect`].
//!
//! Compiled on every platform so its tests run on Linux. `windows/ras.rs`
//! and `windows/remote.rs` check the constants below against `windows-sys` at
//! compile time.
#![cfg_attr(not(windows), allow(dead_code))]

use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::{RemoteAccessProfile, RemoteProtocol, Server},
};
use std::{net::IpAddr, time::Duration};

pub mod openconnect;

/// The one entry of the service's private phonebook.
pub const ENTRY: &str = "MasterVPN";
/// `RAS_MaxPhoneNumber`: the longest name or address an entry can dial.
pub const MAX_PHONE: usize = 128;
/// EAP method type of EAP-MSCHAPv2.
pub const EAP_MSCHAPV2: u32 = 26;
/// Interface metric RAS gives the link, below any automatic metric, so the
/// tunnel's routes win over equally long routes elsewhere.
pub const METRIC: u32 = 1;
/// The SID of Windows' own resolver (`NT SERVICE\Dnscache`), which a guard
/// keeps in the tunnel: `S-1-5-80` and the SHA-1 of the service's name.
pub const DNS_CLIENT_SID: &str = "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682";
/// Ends every line MasterVPN adds to the hosts file.
pub const HOSTS_MARKER: &str = "# MasterVPN session";

/// `ras.h` values used by [`entry_plan`].
pub mod flags {
    pub const RASEO_REMOTE_DEFAULT_GATEWAY: u32 = 0x10;
    pub const RASEO_REQUIRE_DATA_ENCRYPTION: u32 = 0x1000;
    pub const RASEO_REQUIRE_EAP: u32 = 0x2_0000;
    pub const RASEO_REQUIRE_MSCHAP2: u32 = 0x2000_0000;
    pub const RASEO2_DONT_NEGOTIATE_MULTILINK: u32 = 0x4;
    pub const RASEO2_DONT_USE_RAS_CREDENTIALS: u32 = 0x8;
    pub const RASEO2_USE_PRE_SHARED_KEY: u32 = 0x10;
    pub const RASEO2_DISABLE_NBT_OVER_IP: u32 = 0x40;
    pub const RASEO2_IPV6_REMOTE_DEFAULT_GATEWAY: u32 = 0x2000;
    pub const RASEO2_IPV4_EXPLICIT_METRIC: u32 = 0x1_0000;
    pub const RASEO2_IPV6_EXPLICIT_METRIC: u32 = 0x2_0000;
    pub const RASEO2_DISABLE_IKE_NAME_EKU_CHECK: u32 = 0x4_0000;
    pub const RASEO2_DISABLE_CLASS_BASED_STATIC_ROUTE: u32 = 0x8_0000;
    pub const RASEO2_DISABLE_MOBILITY: u32 = 0x20_0000;
    pub const VS_PPTP_ONLY: u32 = 1;
    pub const VS_L2TP_ONLY: u32 = 3;
    pub const VS_SSTP_ONLY: u32 = 5;
    pub const VS_IKEV2_ONLY: u32 = 7;
    pub const ET_REQUIRE_MAX: u32 = 2;
    pub const RASNP_IP: u32 = 0x4;
    pub const RASNP_IPV6: u32 = 0x8;
    /// `RASCS_RetryAuthentication` and `RASCS_PasswordExpired`.
    pub const RASCS_RETRY_AUTHENTICATION: i32 = 0x1001;
    pub const RASCS_PASSWORD_EXPIRED: i32 = 0x1003;
}

/// The `HRESULT`s SSTP's dial ends with where the other protocols have RAS
/// error codes: its TLS and HTTP come from Windows' web client.
pub mod hresult {
    pub const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
    pub const CERT_E_CN_NO_MATCH: u32 = 0x800B_010F;
    pub const CERT_E_EXPIRED: u32 = 0x800B_0101;
    pub const CERT_E_CHAINING: u32 = 0x800B_010A;
    pub const CERT_E_WRONG_USAGE: u32 = 0x800B_0110;
    pub const CERT_E_REVOKED: u32 = 0x800B_010C;
    pub const CRYPT_E_REVOKED: u32 = 0x8009_2010;
    pub const CRYPT_E_NO_REVOCATION_CHECK: u32 = 0x8009_2012;
    pub const CRYPT_E_REVOCATION_OFFLINE: u32 = 0x8009_2013;
    pub const SEC_E_UNTRUSTED_ROOT: u32 = 0x8009_0325;
    pub const SEC_E_WRONG_PRINCIPAL: u32 = 0x8009_0322;
    pub const SEC_E_CERT_EXPIRED: u32 = 0x8009_0328;
    pub const WININET_E_DECODING_FAILED: u32 = 0x8007_2F8F;
    pub const WININET_E_NAME_NOT_RESOLVED: u32 = 0x8007_2EE7;
    pub const WININET_E_TIMEOUT: u32 = 0x8007_2EE2;
    pub const WININET_E_CANNOT_CONNECT: u32 = 0x8007_2EFD;
    pub const WININET_E_CONNECTION_ABORTED: u32 = 0x8007_2EFE;
    pub const WININET_E_CONNECTION_RESET: u32 = 0x8007_2EFF;
    /// `HRESULT_FROM_WIN32(ERROR_CONNECTION_REFUSED)`.
    pub const CONNECTION_REFUSED: u32 = 0x8007_04C9;
}

/// The protocol-specific fields of the phonebook entry (`RASENTRYW`).
#[derive(Debug, PartialEq, Eq)]
pub struct EntryPlan {
    /// `szLocalPhoneNumber`.
    pub phone: String,
    /// `dwfOptions`.
    pub options: u32,
    /// `dwfOptions2`.
    pub options2: u32,
    /// `dwVpnStrategy`.
    pub strategy: u32,
    /// `dwEncryptionType`.
    pub encryption: u32,
    /// `dwCustomAuthKey`: the EAP type, or 0.
    pub eap_type: u32,
    /// `dwfNetProtocols`.
    pub protocols: u32,
    /// Part of the WAN Miniport's name that identifies its protocol.
    pub device_tag: &'static str,
}

/// The entry for `protocol`. Never routes everything by itself
/// (`RASEO_RemoteDefaultGateway`, `RASEO2_IPv6RemoteDefaultGateway`) and
/// never skips the IKEv2 server name check (`RASEO2_DisableIKENameEkuCheck`):
/// routes come from the user's selection, and the server is always checked.
pub fn entry_plan(protocol: RemoteProtocol, phone: &str) -> Option<EntryPlan> {
    use flags::*;
    let common = RASEO2_DONT_NEGOTIATE_MULTILINK
        | RASEO2_DISABLE_CLASS_BASED_STATIC_ROUTE
        | RASEO2_DISABLE_NBT_OVER_IP
        | RASEO2_DONT_USE_RAS_CREDENTIALS
        | RASEO2_IPV4_EXPLICIT_METRIC;
    let (options, options2, strategy, eap_type, protocols, device_tag) = match protocol {
        RemoteProtocol::Ikev2 => (
            RASEO_REQUIRE_EAP,
            common | RASEO2_DISABLE_MOBILITY | RASEO2_IPV6_EXPLICIT_METRIC,
            VS_IKEV2_ONLY,
            EAP_MSCHAPV2,
            RASNP_IP | RASNP_IPV6,
            "(IKEv2)",
        ),
        RemoteProtocol::L2tp => (
            RASEO_REQUIRE_MSCHAP2,
            common | RASEO2_USE_PRE_SHARED_KEY,
            VS_L2TP_ONLY,
            0,
            RASNP_IP,
            "(L2TP)",
        ),
        RemoteProtocol::Pptp => (
            RASEO_REQUIRE_MSCHAP2,
            common,
            VS_PPTP_ONLY,
            0,
            RASNP_IP,
            "(PPTP)",
        ),
        RemoteProtocol::Sstp => (
            RASEO_REQUIRE_MSCHAP2,
            common,
            VS_SSTP_ONLY,
            0,
            RASNP_IP,
            "(SSTP)",
        ),
        // Windows has no client for them: the helper connects.
        RemoteProtocol::AnyConnect | RemoteProtocol::GlobalProtect | RemoteProtocol::Fortinet => {
            return None;
        }
    };
    Some(EntryPlan {
        phone: phone.to_owned(),
        options: options | RASEO_REQUIRE_DATA_ENCRYPTION,
        options2,
        strategy,
        encryption: ET_REQUIRE_MAX,
        eap_type,
        protocols,
        device_tag,
    })
}

/// The WAN Miniport for the entry, from `RasEnumDevicesW`'s (type, name)
/// pairs. Names are localised; the protocol in parentheses is not. `None`
/// leaves the choice to RAS.
pub fn device_for(plan: &EntryPlan, devices: &[(String, String)]) -> Option<usize> {
    let tag = plan.device_tag.to_ascii_lowercase();
    let mut found = devices.iter().enumerate().filter(|(_, (kind, name))| {
        kind.eq_ignore_ascii_case("vpn") && name.to_ascii_lowercase().contains(&tag)
    });
    match (found.next(), found.next()) {
        (Some((index, _)), None) => Some(index),
        _ => None,
    }
}

/// What Windows dials, and the hosts-file line that makes a name reach the
/// pinned address without DNS.
#[derive(Debug, PartialEq, Eq)]
pub struct DialTarget {
    pub phone: String,
    pub hosts_pin: Option<(IpAddr, String)>,
}

/// Windows checks an IKEv2 server's certificate against the name or address
/// it dials, so IKEv2 dials the server's identity: the profile's server ID,
/// else the server as written. A name is pinned to the looked-up address in
/// the hosts file for the session, so it must be the profile's own server
/// name. SSTP's certificate is checked the same way, so it dials the server
/// as written, with its port. L2TP and PPTP dial the IPv4 address.
pub fn dial_target(
    profile: &RemoteAccessProfile,
    server: IpAddr,
) -> Result<DialTarget, &'static str> {
    if profile.protocol() != RemoteProtocol::Ikev2 {
        if !server.is_ipv4() {
            return Err("L2TP, PPTP and SSTP servers need an IPv4 address.");
        }
        if profile.protocol() == RemoteProtocol::Sstp {
            return sstp_target(profile, server);
        }
        return Ok(DialTarget {
            phone: server.to_string(),
            hosts_pin: None,
        });
    }
    let identity = profile.remote_identity();
    if let Ok(address) = identity.parse::<IpAddr>() {
        if address != server {
            return Err(
                "Windows checks an IKEv2 server against the address it dials, so the server ID must be the server's address.",
            );
        }
        return Ok(DialTarget {
            phone: server.to_string(),
            hosts_pin: None,
        });
    }
    let name = identity.trim_end_matches('.').to_ascii_lowercase();
    if !dns_name(&name) {
        return Err(
            "Windows checks an IKEv2 server against a DNS name of at most 128 characters, or an address.",
        );
    }
    if *profile.server() != Server::Name(name.clone()) {
        return Err(
            "Windows checks an IKEv2 server against the name it dials, so the server ID must be the server's name.",
        );
    }
    Ok(DialTarget {
        phone: name.clone(),
        hosts_pin: Some((server, name)),
    })
}

fn sstp_target(profile: &RemoteAccessProfile, server: IpAddr) -> Result<DialTarget, &'static str> {
    let phone = profile.host_and_port();
    if phone.len() > MAX_PHONE {
        return Err("Windows dials an SSTP server name of at most 128 characters.");
    }
    let hosts_pin = match profile.server() {
        Server::Name(name) => Some((server, name.clone())),
        Server::Address(address) if *address == server => None,
        Server::Address(_) => return Err("The server's address changed."),
    };
    Ok(DialTarget { phone, hosts_pin })
}

fn dns_name(name: &str) -> bool {
    name.len() <= MAX_PHONE
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A transport the guard lets reach the server outside the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Udp(u16),
    Tcp(u16),
    /// An IP protocol without ports (ESP is 50, GRE 47).
    Ip(u8),
}

/// IKE on UDP 500 and 4500, and ESP: in UDP 4500 behind NAT, its own IP
/// protocol otherwise. Windows sends an IKEv2 tunnel's packets to the server
/// as IP in IP (4 for an IPv4 packet, 41 for IPv6) before IPsec protects
/// them, and the guard sees that first. L2TP adds its UDP 1701, which IPsec
/// protects in transport mode; PPTP is TCP 1723 and GRE; SSTP and the helper's
/// protocols are one TCP connection.
pub fn server_transports(profile: &RemoteAccessProfile) -> Vec<Carrier> {
    match profile.protocol() {
        RemoteProtocol::Ikev2 => vec![
            Carrier::Udp(500),
            Carrier::Udp(4500),
            Carrier::Ip(ESP),
            Carrier::Ip(IPV4_IN_IP),
            Carrier::Ip(IPV6_IN_IP),
        ],
        RemoteProtocol::L2tp => vec![
            Carrier::Udp(500),
            Carrier::Udp(4500),
            Carrier::Ip(ESP),
            Carrier::Udp(1701),
        ],
        RemoteProtocol::Pptp => vec![Carrier::Tcp(1723), Carrier::Ip(GRE)],
        RemoteProtocol::Sstp
        | RemoteProtocol::AnyConnect
        | RemoteProtocol::GlobalProtect
        | RemoteProtocol::Fortinet => profile.tls_port().map(Carrier::Tcp).into_iter().collect(),
    }
}

/// IPsec's Encapsulating Security Payload.
const ESP: u8 = 50;
/// An IPv4 packet inside IP.
const IPV4_IN_IP: u8 = 4;
/// An IPv6 packet inside IP.
const IPV6_IN_IP: u8 = 41;
/// PPTP's data channel.
const GRE: u8 = 47;

/// The link's DNS servers: the requested ones ([`crate::remote_access::Request::requested_dns`])
/// when there are any, else those the server assigned, keeping only families the tunnel carries. `None` when
/// nothing reachable is left (`dnsMissing`).
pub fn dns_servers(
    replacement: &[IpAddr],
    assigned: &[IpAddr],
    ipv4: bool,
    ipv6: bool,
) -> Option<Vec<IpAddr>> {
    let chosen = if replacement.is_empty() {
        assigned
    } else {
        replacement
    };
    let mut servers = Vec::new();
    for server in chosen {
        if (if server.is_ipv4() { ipv4 } else { ipv6 }) && !servers.contains(server) {
            servers.push(*server);
        }
    }
    (!servers.is_empty()).then_some(servers)
}

/// `routes` with the server's own address carved out. RAS traffic to the
/// server then always takes the physical network, whatever the selection,
/// without MasterVPN editing routes outside the tunnel.
pub fn without_host(routes: &[IpNet], host: IpAddr) -> Vec<IpNet> {
    let full = IpNet::from(host).prefix_len();
    let mut kept = Vec::new();
    for prefix in routes {
        if !prefix.contains(&host) {
            kept.push(*prefix);
            continue;
        }
        let mut current = *prefix;
        while current.prefix_len() < full {
            let mut next = current;
            for half in current
                .subnets(current.prefix_len() + 1)
                .expect("a longer prefix of the same family")
            {
                if half.contains(&host) {
                    next = half;
                } else {
                    kept.push(half);
                }
            }
            current = next;
        }
    }
    kept
}

/// `routes` so that none gives the tunnel a host route for one of this
/// computer's `own` addresses. Windows adds one for the last address of every
/// IPv4 route, a /31 included, and where it wins, what a driver sends from
/// that address (ESP, GRE) never leaves. IPv6 has no broadcast address, so
/// only a route for exactly the address counts there: a wider one loses to
/// the address's own /128. Must be applied before any route exists: removing
/// one later does not bring the carrier back.
pub fn without_own_addresses(routes: &[IpNet], own: &[IpAddr]) -> Vec<IpNet> {
    let mut kept = Vec::new();
    for route in routes {
        let host = match route {
            IpNet::V4(route) => Some(IpAddr::V4(route.broadcast())),
            IpNet::V6(route) => {
                (route.prefix_len() == route.max_prefix_len()).then_some(IpAddr::V6(route.addr()))
            }
        };
        match host.filter(|host| own.contains(host)) {
            // The parts may end at another own address.
            Some(host) => kept.extend(without_own_addresses(&without_host(&[*route], host), own)),
            None => kept.push(*route),
        }
    }
    kept
}

/// One interface as `GetAdaptersAddresses` lists it.
#[derive(Debug, Clone)]
pub struct AdapterView {
    pub luid: u64,
    pub ppp: bool,
    pub up: bool,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

/// A connection RAS lists, whoever dialled it.
#[derive(Clone, Copy, Debug)]
pub struct Dialled<'a> {
    pub handle: usize,
    /// The path of the phonebook it was dialled from.
    pub phonebook: &'a str,
    /// The GUID of its entry there.
    pub guid: &'a str,
}

/// The GUID of the entry behind our own dial: the connection with the `handle`
/// RAS gave us, from our own `phonebook`, where only SYSTEM and administrators
/// write. An entry's name is any user's to choose, and so is its GUID: another
/// connection with ours is refused rather than told apart.
pub fn own_entry<'a>(
    connections: &[Dialled<'a>],
    handle: usize,
    phonebook: &str,
) -> Option<&'a str> {
    let ours = connections.iter().find(|one| {
        one.handle == handle && one.phonebook.to_lowercase() == phonebook.to_lowercase()
    })?;
    let namesakes = connections
        .iter()
        .filter(|one| one.guid.eq_ignore_ascii_case(ours.guid));
    (namesakes.count() == 1).then_some(ours.guid)
}

/// The connection's interface among `adapters`, each with its GUID: the PPP
/// interface with the `entry`'s GUID, up and holding every address RAS
/// projected. Without one the connection did not come up, whatever RAS says,
/// as for a second PPTP tunnel to one server. More than one match is refused
/// rather than guessed.
pub fn pick_adapter(
    adapters: &[(&str, &AdapterView)],
    entry: &str,
    projected: &[IpAddr],
) -> Result<usize, FailureCode> {
    if projected.is_empty() {
        return Err(FailureCode::EngineFailed);
    }
    let mut found = adapters.iter().enumerate().filter(|(_, (guid, adapter))| {
        guid.eq_ignore_ascii_case(entry)
            && adapter.ppp
            && adapter.up
            && projected
                .iter()
                .all(|address| adapter.addresses.contains(address))
    });
    match (found.next(), found.next()) {
        (Some((index, _)), None) => Ok(index),
        (None, _) => Err(FailureCode::EngineFailed),
        _ => Err(FailureCode::PolicyVerificationFailed),
    }
}

/// A 64-bit running total of a 32-bit counter that wraps
/// (`RasGetConnectionStatistics` reports bytes as `DWORD`).
#[derive(Debug, Default)]
pub struct Total {
    last: Option<u32>,
    total: u64,
}

impl Total {
    pub fn advance(&mut self, value: u32) -> u64 {
        let delta = match self.last {
            Some(last) => value.wrapping_sub(last),
            None => value,
        };
        self.last = Some(value);
        self.total += u64::from(delta);
        self.total
    }
}

/// What a RAS error code means for the connection. Only `transport` and
/// `peerUnreachable` are retried.
pub fn failure(code: u32, protocol: Option<RemoteProtocol>) -> FailureCode {
    use hresult::*;
    match code {
        // How IKEv2's EAP-MSCHAPv2 ends when the server fails the login
        // (seen on Windows 11). For L2TP and PPTP it stays RAS's own
        // internal error.
        645 if protocol == Some(RemoteProtocol::Ikev2) => FailureCode::AuthenticationRejected,
        // The username and password, or L2TP's pre-shared key, were refused.
        691 | 789 => FailureCode::AuthenticationRejected,
        // IKE credentials refused, or no certificate IKE accepts.
        13801 | 13806 => FailureCode::CertificateRejected,
        // SSTP: the certificate has no trusted root, another name, a date out
        // of range, or a revocation state that is bad or cannot be read.
        CERT_E_UNTRUSTEDROOT
        | CERT_E_CN_NO_MATCH
        | CERT_E_EXPIRED
        | CERT_E_CHAINING
        | CERT_E_WRONG_USAGE
        | CERT_E_REVOKED
        | CRYPT_E_REVOKED
        | CRYPT_E_NO_REVOCATION_CHECK
        | CRYPT_E_REVOCATION_OFFLINE
        | SEC_E_UNTRUSTED_ROOT
        | SEC_E_WRONG_PRINCIPAL
        | SEC_E_CERT_EXPIRED
        | WININET_E_DECODING_FAILED => FailureCode::CertificateRejected,
        WININET_E_TIMEOUT | WININET_E_CANNOT_CONNECT | CONNECTION_REFUSED => {
            FailureCode::PeerUnreachable
        }
        WININET_E_CONNECTION_ABORTED | WININET_E_CONNECTION_RESET => FailureCode::Transport,
        WININET_E_NAME_NOT_RESOLVED => FailureCode::EndpointResolutionFailed,
        // No answer from the server, or negotiation timed out.
        809 | 718 | 792 => FailureCode::PeerUnreachable,
        // The connection closed.
        619 | 628 | 629 => FailureCode::Transport,
        // No encryption, PPP option or IKE policy both sides accept.
        734 | 741 | 742 | 13868 => FailureCode::UnsupportedConfiguration,
        // The server could not be found under the name or address dialled.
        800 | 868 => FailureCode::EndpointResolutionFailed,
        _ => FailureCode::EngineFailed,
    }
}

/// A RAS error as Windows documents it: a decimal code, or an `HRESULT`.
pub fn code_text(code: u32) -> String {
    if code & 0x8000_0000 == 0 {
        code.to_string()
    } else {
        format!("0x{code:08X}")
    }
}

/// How long after an asynchronous `RasDialW` returns RAS may still answer
/// `ERROR_INVALID_HANDLE` for the new connection: it registers the handle a
/// moment after the dial starts (seen on Windows 11).
pub const REGISTRATION_GRACE: Duration = Duration::from_secs(3);

/// Whether `ERROR_INVALID_HANDLE` for a dial is still RAS registering it,
/// not the connection being gone: only within the grace, and never once the
/// dial's callback has recorded an error.
pub fn registering(since_dial: Duration, reported_error: Option<u32>) -> bool {
    since_dial < REGISTRATION_GRACE && reported_error.is_none()
}

/// A dial that paused for input the service cannot give.
pub fn paused_failure(state: i32) -> FailureCode {
    match state {
        flags::RASCS_RETRY_AUTHENTICATION | flags::RASCS_PASSWORD_EXPIRED => {
            FailureCode::AuthenticationRejected
        }
        _ => FailureCode::UnsupportedConfiguration,
    }
}

fn is_pin(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.ends_with(HOSTS_MARKER.as_bytes())
}

/// The hosts file without MasterVPN's lines; `None` when it has none. Every
/// other byte is kept.
pub fn hosts_without_pin(text: &[u8]) -> Option<Vec<u8>> {
    if !text.split_inclusive(|byte| *byte == b'\n').any(is_pin) {
        return None;
    }
    Some(
        text.split_inclusive(|byte| *byte == b'\n')
            .filter(|line| !is_pin(line))
            .flatten()
            .copied()
            .collect(),
    )
}

/// The hosts file with one MasterVPN line, `<address> <name> # MasterVPN
/// session`, replacing any earlier one. The file's own line ending is kept.
pub fn hosts_with_pin(text: &[u8], address: IpAddr, name: &str) -> Vec<u8> {
    let mut lines = hosts_without_pin(text).unwrap_or_else(|| text.to_vec());
    let ending: &[u8] = if lines.contains(&b'\n') && !lines.windows(2).any(|pair| pair == b"\r\n") {
        b"\n"
    } else {
        b"\r\n"
    };
    if !lines.is_empty() && !lines.ends_with(b"\n") {
        lines.extend_from_slice(ending);
    }
    lines.extend_from_slice(format!("{address} {name} {HOSTS_MARKER}").as_bytes());
    lines.extend_from_slice(ending);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_access::Request;
    use mastervpn_core::{model::DnsChoice, remote_access::Platform};
    use mastervpn_ipc::RemoteAccessInput;
    use serde_json::json;
    use zeroize::Zeroizing;

    fn profile(protocol: &str, server: &str, remote_id: Option<&str>) -> RemoteAccessProfile {
        let mut document = json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": protocol,
            "server": server,
        });
        match protocol {
            "IKEv2" => document["ikev2"] = json!({ "auth": "eapMschapv2", "remoteId": remote_id }),
            "L2TP" => document["l2tp"] = json!({ "psk": "shared" }),
            _ => {}
        }
        // PPTP is always legacy: its fixtures carry the user's consent.
        RemoteAccessProfile::parse_with(Zeroizing::new(document.to_string()), protocol == "PPTP")
            .unwrap()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn entries_require_encryption_and_never_take_the_default_route() {
        use flags::*;
        for protocol in [
            RemoteProtocol::Ikev2,
            RemoteProtocol::L2tp,
            RemoteProtocol::Pptp,
            RemoteProtocol::Sstp,
        ] {
            let plan = entry_plan(protocol, "192.0.2.1").unwrap();
            assert_eq!(plan.phone, "192.0.2.1");
            assert_ne!(plan.options & RASEO_REQUIRE_DATA_ENCRYPTION, 0);
            assert_eq!(plan.options & RASEO_REMOTE_DEFAULT_GATEWAY, 0);
            assert_eq!(plan.options2 & RASEO2_IPV6_REMOTE_DEFAULT_GATEWAY, 0);
            assert_eq!(plan.options2 & RASEO2_DISABLE_IKE_NAME_EKU_CHECK, 0);
            for flag in [
                RASEO2_DONT_NEGOTIATE_MULTILINK,
                RASEO2_DISABLE_CLASS_BASED_STATIC_ROUTE,
                RASEO2_DISABLE_NBT_OVER_IP,
                RASEO2_DONT_USE_RAS_CREDENTIALS,
            ] {
                assert_ne!(plan.options2 & flag, 0);
            }
            assert_eq!(plan.encryption, ET_REQUIRE_MAX);
        }
        let ikev2 = entry_plan(RemoteProtocol::Ikev2, "vpn.example.com").unwrap();
        assert_eq!(ikev2.strategy, VS_IKEV2_ONLY);
        assert_eq!(ikev2.options & RASEO_REQUIRE_EAP, RASEO_REQUIRE_EAP);
        assert_eq!(ikev2.eap_type, EAP_MSCHAPV2);
        assert_ne!(ikev2.options2 & RASEO2_DISABLE_MOBILITY, 0);
        assert_eq!(ikev2.protocols, RASNP_IP | RASNP_IPV6);
        let l2tp = entry_plan(RemoteProtocol::L2tp, "192.0.2.1").unwrap();
        assert_eq!(l2tp.strategy, VS_L2TP_ONLY);
        assert_ne!(l2tp.options & RASEO_REQUIRE_MSCHAP2, 0);
        assert_ne!(l2tp.options2 & RASEO2_USE_PRE_SHARED_KEY, 0);
        assert_eq!(l2tp.protocols, RASNP_IP);
        let pptp = entry_plan(RemoteProtocol::Pptp, "192.0.2.1").unwrap();
        assert_eq!(pptp.strategy, VS_PPTP_ONLY);
        assert_eq!(pptp.options2 & RASEO2_USE_PRE_SHARED_KEY, 0);
        assert_eq!(pptp.eap_type, 0);
        assert_eq!(pptp.protocols, RASNP_IP);
        let sstp = entry_plan(RemoteProtocol::Sstp, "vpn.example.com:8443").unwrap();
        assert_eq!(sstp.phone, "vpn.example.com:8443");
        // SSTP alone: never a strategy that may fall back to another protocol.
        assert_eq!(sstp.strategy, VS_SSTP_ONLY);
        assert_ne!(sstp.options & RASEO_REQUIRE_MSCHAP2, 0);
        assert_eq!(sstp.options2 & RASEO2_USE_PRE_SHARED_KEY, 0);
        assert_eq!(sstp.eap_type, 0);
        assert_eq!(sstp.protocols, RASNP_IP);
    }

    #[test]
    fn the_wan_miniport_is_found_by_its_protocol_tag() {
        let devices = [
            ("vpn".to_owned(), "WAN Miniport (SSTP)".to_owned()),
            ("VPN".to_owned(), "WAN-Miniport (IKEv2)".to_owned()),
            ("vpn".to_owned(), "WAN Miniport (L2TP)".to_owned()),
            ("modem".to_owned(), "Modem (PPTP)".to_owned()),
        ];
        let plan = |protocol| entry_plan(protocol, "192.0.2.1").unwrap();
        assert_eq!(device_for(&plan(RemoteProtocol::Ikev2), &devices), Some(1));
        assert_eq!(device_for(&plan(RemoteProtocol::L2tp), &devices), Some(2));
        assert_eq!(device_for(&plan(RemoteProtocol::Pptp), &devices), None);
        assert_eq!(device_for(&plan(RemoteProtocol::Sstp), &devices), Some(0));
        let twice = [devices[1].clone(), devices[1].clone()];
        assert_eq!(device_for(&plan(RemoteProtocol::Ikev2), &twice), None);
    }

    #[test]
    fn ikev2_dials_the_identity_its_certificate_must_carry() {
        let server = address("203.0.113.7");
        let named = dial_target(&profile("IKEv2", "vpn.example.com", None), server).unwrap();
        assert_eq!(named.phone, "vpn.example.com");
        assert_eq!(
            named.hosts_pin,
            Some((server, "vpn.example.com".to_owned()))
        );
        let numeric = dial_target(&profile("IKEv2", "203.0.113.7", None), server).unwrap();
        assert_eq!(numeric.phone, "203.0.113.7");
        assert_eq!(numeric.hosts_pin, None);
        let by_id = dial_target(
            &profile("IKEv2", "vpn.example.com", Some("VPN.example.com.")),
            server,
        )
        .unwrap();
        assert_eq!(by_id.phone, "vpn.example.com");
        assert_eq!(
            by_id.hosts_pin,
            Some((server, "vpn.example.com".to_owned()))
        );
        for remote_id in ["198.51.100.1", "CN=gateway", "user@example.com"] {
            assert!(
                dial_target(&profile("IKEv2", "203.0.113.7", Some(remote_id)), server).is_err(),
                "{remote_id}"
            );
        }
        // Only the profile's own server name is ever pinned.
        for (host, remote_id) in [
            ("vpn.example", "other.example"),
            ("203.0.113.7", "gateway.example.net"),
        ] {
            let document = json!({
                "format": "mastervpn-remote-access",
                "version": 1,
                "protocol": "IKEv2",
                "server": host,
                "ikev2": { "auth": "eapMschapv2", "remoteId": remote_id },
            });
            let parsed = RemoteAccessProfile::parse(Zeroizing::new(document.to_string())).unwrap();
            assert!(parsed.unsupported_on(Platform::Windows).is_some());
            assert!(dial_target(&parsed, server).is_err(), "{host} {remote_id}");
        }
        let long = format!("{}example.com", "a.".repeat(60));
        assert!(dial_target(&profile("IKEv2", &long, None), server).is_err());
    }

    #[test]
    fn ppp_protocols_dial_an_ipv4_address() {
        for protocol in ["L2TP", "PPTP"] {
            let target = dial_target(
                &profile(protocol, "vpn.example.com", None),
                address("192.0.2.9"),
            )
            .unwrap();
            assert_eq!(target.phone, "192.0.2.9");
            assert_eq!(target.hosts_pin, None);
            assert!(
                dial_target(
                    &profile(protocol, "vpn.example.com", None),
                    address("2001:db8::9")
                )
                .is_err()
            );
        }
    }

    fn sstp(server: &str, port: u16) -> RemoteAccessProfile {
        let document = json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": "SSTP",
            "server": server,
            "sstp": { "port": port },
        });
        RemoteAccessProfile::parse(Zeroizing::new(document.to_string())).unwrap()
    }

    #[test]
    fn sstp_dials_the_name_its_certificate_must_carry() {
        let server = address("203.0.113.7");
        for (port, phone) in [(443, "vpn.example.com"), (8443, "vpn.example.com:8443")] {
            let target = dial_target(&sstp("vpn.example.com", port), server).unwrap();
            assert_eq!(target.phone, phone);
            // The pin names the host alone: ports have no place in it.
            assert_eq!(
                target.hosts_pin,
                Some((server, "vpn.example.com".to_owned()))
            );
        }
        let numeric = dial_target(&sstp("203.0.113.7", 8443), server).unwrap();
        assert_eq!(numeric.phone, "203.0.113.7:8443");
        assert_eq!(numeric.hosts_pin, None);
        assert!(dial_target(&sstp("203.0.113.8", 443), server).is_err());
        assert!(dial_target(&sstp("vpn.example.com", 443), address("2001:db8::9")).is_err());
        // 125 characters fit alone, not with a port.
        let long = format!("{}example.com", "a.".repeat(57));
        assert_eq!(long.len(), 125);
        assert!(dial_target(&sstp(&long, 443), server).is_ok());
        assert!(dial_target(&sstp(&long, 8443), server).is_err());
        assert!(
            sstp(&long, 8443)
                .unsupported_on(Platform::Windows)
                .is_some()
        );
    }

    #[test]
    fn the_guard_admits_each_protocols_transports() {
        let of = |protocol| server_transports(&profile(protocol, "192.0.2.1", None));
        assert_eq!(
            of("IKEv2"),
            // The tunnel's packets reach the guard as IP in IP, to the server only.
            &[
                Carrier::Udp(500),
                Carrier::Udp(4500),
                Carrier::Ip(50),
                Carrier::Ip(4),
                Carrier::Ip(41)
            ]
        );
        // Without NAT, ESP is its own IP protocol: a server off the local
        // network gets no traffic without it.
        for carrier in [Carrier::Ip(50), Carrier::Udp(1701)] {
            assert!(of("L2TP").contains(&carrier));
        }
        assert_eq!(of("PPTP"), &[Carrier::Tcp(1723), Carrier::Ip(47)]);
        assert_eq!(of("SSTP"), &[Carrier::Tcp(443)]);
        assert_eq!(
            server_transports(&sstp("192.0.2.1", 8443)),
            &[Carrier::Tcp(8443)]
        );
        // No UDP, so no DTLS or ESP either.
        for protocol in ["AnyConnect", "GlobalProtect", "Fortinet"] {
            let document = json!({
                "format": "mastervpn-remote-access",
                "version": 1,
                "protocol": protocol,
                "server": "192.0.2.1",
                "openconnect": { "port": 8443, "signIn": "password" },
            });
            let profile = RemoteAccessProfile::parse(Zeroizing::new(document.to_string())).unwrap();
            assert_eq!(server_transports(&profile), &[Carrier::Tcp(8443)]);
        }
    }

    #[test]
    fn requested_dns_replaces_the_assigned_servers() {
        let source = json!({
            "format": "mastervpn-remote-access",
            "version": 1,
            "protocol": "PPTP",
            "server": "192.0.2.1",
        })
        .to_string();
        let input = |dns: Option<DnsChoice>| RemoteAccessInput {
            source: Zeroizing::new(source.clone()),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: true,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            domains: None,
            dns,
            username: Zeroizing::new("alice".into()),
            password: Zeroizing::new("secret".into()),
            code: Zeroizing::default(),
        };
        let parse = |dns| Request::parse(input(dns), &[], Platform::Windows).unwrap();
        assert!(parse(None).requested_dns().is_empty());
        let replaced = parse(Some(DnsChoice {
            servers: vec!["192.0.2.53".into()],
            ..Default::default()
        }));
        assert_eq!(replaced.requested_dns(), [address("192.0.2.53")]);
    }

    #[test]
    fn dns_prefers_the_profile_and_keeps_carried_families() {
        let assigned = [address("10.0.0.53"), address("2001:db8::53")];
        let profile = [address("192.0.2.53")];
        assert_eq!(
            dns_servers(&[], &assigned, true, false),
            Some(vec![address("10.0.0.53")])
        );
        assert_eq!(
            dns_servers(&profile, &assigned, true, true),
            Some(vec![address("192.0.2.53")])
        );
        assert_eq!(dns_servers(&[], &assigned[1..], true, false), None);
        assert_eq!(dns_servers(&[], &[], true, true), None);
    }

    #[test]
    fn the_server_is_carved_out_of_the_routes() {
        let server = address("203.0.113.7");
        let routes: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let kept = without_host(&routes, server);
        assert_eq!(kept.len(), 33);
        assert!(kept.contains(&"::/0".parse().unwrap()));
        assert!(!kept.iter().any(|prefix| prefix.contains(&server)));
        for other in ["203.0.113.6", "203.0.113.8", "0.0.0.1", "255.255.255.255"] {
            let other = address(other);
            assert_eq!(
                kept.iter().filter(|prefix| prefix.contains(&other)).count(),
                1
            );
        }
        let split: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(without_host(&split, server), split);
        let v6 = without_host(&routes, address("2001:db8::1"));
        assert_eq!(v6.len(), 1 + 128);
    }

    /// The host routes Windows makes of IPv4 `routes`, and theirs of IPv6.
    fn host_routes(routes: &[IpNet]) -> Vec<IpAddr> {
        routes
            .iter()
            .filter(|route| matches!(route, IpNet::V4(_)) || route.prefix_len() == 128)
            .map(IpNet::broadcast)
            .collect()
    }

    #[test]
    fn no_route_ends_at_an_address_of_this_computer() {
        let lan: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap()];
        let server = address("192.0.2.2");
        let carved = without_host(&lan, server);
        // The end of a /31, a /32 beside the server, the end of a wider block.
        for own in ["192.0.2.1", "192.0.2.3", "192.0.2.127"].map(address) {
            assert!(host_routes(&carved).contains(&own), "{own}");
            let kept = without_own_addresses(&carved, &[own]);
            assert!(!host_routes(&kept).contains(&own), "{own}");
            for last in 0..=255 {
                let other = IpAddr::from([192, 0, 2, last]);
                let covering = kept.iter().filter(|route| route.contains(&other)).count();
                assert_eq!(covering, usize::from(other != server && other != own));
            }
        }
        // Inside a block: its own host route wins over the block.
        assert_eq!(
            without_own_addresses(&carved, &[address("192.0.2.10")]),
            carved
        );
    }

    #[test]
    fn a_split_does_not_end_at_another_own_address() {
        let lan: Vec<IpNet> = vec!["192.0.2.0/25".parse().unwrap()];
        // Without .127, a part ends at .63; without that, one at .31.
        let own = ["192.0.2.31", "192.0.2.63", "192.0.2.127"].map(address);
        let kept = without_own_addresses(&lan, &own);
        assert!(!host_routes(&kept).iter().any(|host| own.contains(host)));
        assert_eq!(
            kept.iter()
                .map(|route| 1 << (32 - route.prefix_len()))
                .sum::<u32>(),
            128 - 3
        );
    }

    #[test]
    fn routes_that_end_elsewhere_stay_whole() {
        // The server is behind the gateway: the attached network is not split.
        let selected: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap(), "::/0".parse().unwrap()];
        let routes = without_host(&selected, address("198.51.100.7"));
        let own = ["192.0.2.1", "2001:db8::1"].map(address);
        assert_eq!(without_own_addresses(&routes, &own), selected);
    }

    #[test]
    fn an_own_ipv6_address_is_left_out_only_as_a_route_of_its_own() {
        let network: Vec<IpNet> = vec!["2001:db8::/64".parse().unwrap()];
        let carved = without_host(&network, address("2001:db8::2"));
        // Beside the server: a /128. At the end of a block: nothing special.
        let beside = address("2001:db8::3");
        let kept = without_own_addresses(&carved, &[beside, address("2001:db8::1")]);
        assert_eq!(kept.len(), carved.len() - 1);
        assert!(!kept.iter().any(|route| route.contains(&beside)));
        assert!(
            kept.iter()
                .any(|route| route.contains(&address("2001:db8::1")))
        );
    }

    #[test]
    fn the_adapter_must_be_ours_and_unique() {
        let ours = AdapterView {
            luid: 7,
            ppp: true,
            up: true,
            name: ENTRY.to_owned(),
            addresses: vec![address("10.77.0.2")],
        };
        let projected = [address("10.77.0.2")];
        const OURS: &str = "{0D1C2B3A-0000-4000-8000-00000000000A}";
        const THEIRS: &str = "{0D1C2B3A-0000-4000-8000-00000000000B}";
        const ABSENT: Result<usize, FailureCode> = Err(FailureCode::EngineFailed);
        let pick = |adapters: &[(&str, &AdapterView)]| pick_adapter(adapters, OURS, &projected);
        // Another user's, alike in name and address, neither hides ours nor
        // is taken for it.
        assert_eq!(pick(&[(THEIRS, &ours), (OURS, &ours)]), Ok(1));
        assert_eq!(pick(&[(THEIRS, &ours)]), ABSENT);
        // Windows may name ours otherwise.
        let renamed = AdapterView {
            name: "MasterVPN 2".to_owned(),
            ..ours.clone()
        };
        assert_eq!(pick(&[(&OURS.to_lowercase(), &renamed)]), Ok(0));
        assert_eq!(
            pick(&[(OURS, &ours), (OURS, &ours)]),
            Err(FailureCode::PolicyVerificationFailed)
        );
        assert_eq!(pick_adapter(&[(OURS, &ours)], OURS, &[]), ABSENT);
        let down = AdapterView {
            up: false,
            ..ours.clone()
        };
        assert_eq!(pick(&[(OURS, &down)]), ABSENT);
        assert_eq!(
            pick_adapter(&[(OURS, &ours)], OURS, &[address("10.77.0.3")]),
            ABSENT
        );
    }

    #[test]
    fn our_connection_is_told_by_its_handle_and_phonebook() {
        let phonebook = r"C:\ProgramData\MasterVPN\ras\session.pbk";
        let ours = Dialled {
            handle: 7,
            phonebook,
            guid: "{A}",
        };
        let theirs = Dialled {
            handle: 8,
            phonebook: r"C:\Users\alice\rasphone.pbk",
            guid: "{B}",
        };
        let own = |connections: &[Dialled<'static>]| own_entry(connections, 7, phonebook);
        assert_eq!(own(&[theirs, ours]), Some("{A}"));
        assert_eq!(own(&[theirs]), None);
        // The right handle on another phonebook, or the reverse, is not ours.
        assert_eq!(
            own(&[Dialled {
                handle: 7,
                ..theirs
            }]),
            None
        );
        assert_eq!(own(&[Dialled { handle: 8, ..ours }]), None);
        // Nor can the interface be told from one with a copied GUID.
        let copied = Dialled {
            guid: "{a}",
            ..theirs
        };
        assert_eq!(own(&[ours, copied]), None);
        let shouted = phonebook.to_uppercase();
        assert_eq!(own_entry(&[ours], 7, &shouted), Some("{A}"));
    }

    #[test]
    fn counters_survive_a_32_bit_wrap() {
        let mut total = Total::default();
        assert_eq!(total.advance(100), 100);
        assert_eq!(total.advance(u32::MAX), u64::from(u32::MAX));
        assert_eq!(total.advance(9), u64::from(u32::MAX) + 10);
    }

    #[test]
    fn ras_errors_map_to_failure_codes() {
        for (code, expected) in [
            (691, FailureCode::AuthenticationRejected),
            (789, FailureCode::AuthenticationRejected),
            (13801, FailureCode::CertificateRejected),
            (13806, FailureCode::CertificateRejected),
            (809, FailureCode::PeerUnreachable),
            (718, FailureCode::PeerUnreachable),
            (792, FailureCode::PeerUnreachable),
            (619, FailureCode::Transport),
            (628, FailureCode::Transport),
            (629, FailureCode::Transport),
            (734, FailureCode::UnsupportedConfiguration),
            (741, FailureCode::UnsupportedConfiguration),
            (742, FailureCode::UnsupportedConfiguration),
            (13868, FailureCode::UnsupportedConfiguration),
            (800, FailureCode::EndpointResolutionFailed),
            (868, FailureCode::EndpointResolutionFailed),
            (0x800B_0109, FailureCode::CertificateRejected),
            (0x800B_010F, FailureCode::CertificateRejected),
            (0x800B_0101, FailureCode::CertificateRejected),
            // A revocation state that cannot be read counts as bad.
            (0x8009_2013, FailureCode::CertificateRejected),
            (0x8009_2010, FailureCode::CertificateRejected),
            (0x8007_2EE2, FailureCode::PeerUnreachable),
            (0x8007_2EFD, FailureCode::PeerUnreachable),
            (0x8007_04C9, FailureCode::PeerUnreachable),
            (0x8007_2EFE, FailureCode::Transport),
            (0x8007_2EE7, FailureCode::EndpointResolutionFailed),
            (0x8000_4005, FailureCode::EngineFailed),
            (623, FailureCode::EngineFailed),
            (0, FailureCode::EngineFailed),
        ] {
            for protocol in [
                None,
                Some(RemoteProtocol::L2tp),
                Some(RemoteProtocol::Pptp),
                Some(RemoteProtocol::Sstp),
            ] {
                assert_eq!(failure(code, protocol), expected, "{code}");
            }
        }
        // 645 is a refused login only for IKEv2.
        assert_eq!(
            failure(645, Some(RemoteProtocol::Ikev2)),
            FailureCode::AuthenticationRejected
        );
        for protocol in [
            None,
            Some(RemoteProtocol::L2tp),
            Some(RemoteProtocol::Pptp),
            Some(RemoteProtocol::Sstp),
        ] {
            assert_eq!(failure(645, protocol), FailureCode::EngineFailed);
        }
        assert_eq!(
            failure(691, Some(RemoteProtocol::Ikev2)),
            FailureCode::AuthenticationRejected
        );
        assert_eq!(code_text(691), "691");
        assert_eq!(code_text(0x800B_010F), "0x800B010F");
        // RAS not knowing a new dial's handle is tolerated only briefly, and
        // never after the dial reported an error.
        assert!(registering(Duration::from_millis(50), None));
        assert!(!registering(Duration::from_millis(50), Some(691)));
        assert!(!registering(REGISTRATION_GRACE, None));
        assert_eq!(
            paused_failure(flags::RASCS_PASSWORD_EXPIRED),
            FailureCode::AuthenticationRejected
        );
        assert_eq!(
            paused_failure(0x1004),
            FailureCode::UnsupportedConfiguration
        );
    }

    #[test]
    fn the_hosts_pin_is_added_replaced_and_removed_alone() {
        let original = b"# Copyright\r\n127.0.0.1 localhost\r\n198.51.100.4 intranet";
        let pinned = hosts_with_pin(original, address("203.0.113.7"), "vpn.example.com");
        assert_eq!(
            pinned,
            b"# Copyright\r\n127.0.0.1 localhost\r\n198.51.100.4 intranet\r\n203.0.113.7 vpn.example.com # MasterVPN session\r\n"
        );
        let again = hosts_with_pin(&pinned, address("2001:db8::7"), "vpn.example.com");
        assert_eq!(
            again,
            b"# Copyright\r\n127.0.0.1 localhost\r\n198.51.100.4 intranet\r\n2001:db8::7 vpn.example.com # MasterVPN session\r\n"
        );
        assert_eq!(
            hosts_without_pin(&again).unwrap(),
            b"# Copyright\r\n127.0.0.1 localhost\r\n198.51.100.4 intranet\r\n"
        );
        assert_eq!(hosts_without_pin(original), None);
        let unix = hosts_with_pin(b"127.0.0.1 localhost\n", address("192.0.2.1"), "a.example");
        assert_eq!(
            unix,
            b"127.0.0.1 localhost\n192.0.2.1 a.example # MasterVPN session\n"
        );
        assert_eq!(
            hosts_with_pin(b"", address("192.0.2.1"), "a.example"),
            b"192.0.2.1 a.example # MasterVPN session\r\n"
        );
        // A user's line that merely mentions MasterVPN is not ours.
        let user = b"192.0.2.2 b.example # MasterVPN session notes\r\n";
        assert_eq!(hosts_without_pin(user), None);
    }
}
