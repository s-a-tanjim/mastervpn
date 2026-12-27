//! The macOS IKEv2 and L2TP engine's pure parts: the bundled charon's
//! configuration and VICI messages, the hook's report, the L2TP service's
//! SystemConfiguration dictionaries, failure mapping and the record of what
//! a session left behind. Compiled on every Unix host so its tests run
//! without a Mac; the engine itself is `macos::remote`.
//!
//! UNVERIFIED: none of this has met a Mac or a server. The dictionary keys
//! are those of Apple's `SCSchemaDefinitions.h`; the extended-status causes
//! are pppd's exit codes, as Apple's PPP controller reports them.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use crate::remote_access::Request;
use ipnet::IpNet;
use mastervpn_core::{
    connection::model::FailureCode,
    remote_access::{
        Ikev2Auth, RemoteAccessProfile, RemoteProtocol, ipv4_server, pem::KeyKind, vici::Message,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) mod openconnect;

/// The bundled charon (strongSwan, GPLv2, a separate program).
pub(crate) const CHARON: &str = "/Library/PrivilegedHelperTools/mastervpn-charon";
/// The updown hook that reports the virtual addresses and DNS servers.
pub(crate) const HOOK: &str = "/Library/PrivilegedHelperTools/mastervpn-remote-hook";
/// Session directories: `s<32 hex digits>`, mode 0700, root's.
pub(crate) const RUN_ROOT: &str = "/var/run/mastervpn/remote-access";
/// charon's pid file, fixed at build time (`--with-piddir`).
pub(crate) const PID_FILE: &str = "/var/run/mastervpn/charon.pid";
/// The system's trusted authorities, as a PEM bundle.
pub(crate) const SYSTEM_CAS: &str = "/etc/ssl/cert.pem";
/// The name of the connection, its CHILD_SA and the IKE SA in `list-sas`.
pub(crate) const CONNECTION: &str = "mvpn";
/// The L2TP service's name in System Settings. Services with this name are
/// ours, so recovery finds them even without a record.
pub(crate) const L2TP_SERVICE_NAME: &str = "MasterVPN L2TP";

/// Plugins charon loads; `!` marks required ones. Each is one that
/// `packaging/macos/build-strongswan.sh` builds; `openssl` has the ciphers,
/// hashes and groups. `resolve` and `osx-attr` are never loaded: DNS is the
/// controller's.
const PLUGINS: &str = "random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints \
    pubkey md4 des kdf kernel-libipsec! kernel-pfroute! socket-default! vici! updown! \
    eap-identity eap-mschapv2";

/// What a request needs that this controller does not build. Refused, never
/// ignored.
pub(crate) fn unsupported(request: &Request) -> Option<&'static str> {
    // charon proposes only the selected networks (and DNS servers), so an
    // IKEv2 tunnel can carry no other learned address.
    if request.protocol() == RemoteProtocol::Ikev2 && request.routes.destinations().is_empty() {
        Some("IKEv2 on this Mac carries only selected networks, so names alone cannot use it.")
    } else {
        None
    }
}

/// The session's directory under [`RUN_ROOT`].
pub(crate) fn session_dir(id: uuid::Uuid) -> PathBuf {
    Path::new(RUN_ROOT).join(format!("s{}", id.simple()))
}

/// Whether `path` is a session directory this controller names.
pub(crate) fn is_session_dir(path: &str) -> bool {
    path.strip_prefix(RUN_ROOT)
        .and_then(|rest| rest.strip_prefix("/s"))
        .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What the guard passes to the server outside the tunnel.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Transport {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    /// Hosts ESP may go to unencapsulated.
    pub esp: Vec<IpAddr>,
    /// Hosts of a PPTP data channel.
    pub gre: Vec<IpAddr>,
}

/// The guard's transport to the server. `port` is that of a protocol over TLS;
/// the others have fixed ones.
pub(crate) fn transport(
    protocol: RemoteProtocol,
    server: IpAddr,
    port: Option<u16>,
) -> Result<Transport, FailureCode> {
    let ike = |server: IpAddr| vec![SocketAddr::new(server, 500), SocketAddr::new(server, 4500)];
    let ipv4 = || {
        ipv4_server(server)
            .map(IpAddr::V4)
            .ok_or(FailureCode::UnsupportedConfiguration)
    };
    Ok(match protocol {
        // kernel-libipsec carries ESP in UDP only (`encap = yes`).
        RemoteProtocol::Ikev2 => Transport {
            udp: ike(server),
            ..Default::default()
        },
        RemoteProtocol::L2tp => {
            let server = ipv4()?;
            let mut udp = ike(server);
            udp.push(SocketAddr::new(server, 1701));
            Transport {
                udp,
                esp: vec![server],
                ..Default::default()
            }
        }
        RemoteProtocol::Pptp => {
            let server = ipv4()?;
            Transport {
                tcp: vec![SocketAddr::new(server, 1723)],
                gre: vec![server],
                ..Default::default()
            }
        }
        // OpenConnect over TLS alone: the bundled helper turns DTLS and ESP off.
        RemoteProtocol::Sstp
        | RemoteProtocol::AnyConnect
        | RemoteProtocol::GlobalProtect
        | RemoteProtocol::Fortinet => Transport {
            tcp: vec![SocketAddr::new(
                ipv4()?,
                port.ok_or(FailureCode::UnsupportedConfiguration)?,
            )],
            ..Default::default()
        },
    })
}

/// strongswan.conf for one session: its own VICI socket, random local ports
/// and virtual addresses, each on a utun kernel-pfroute creates and
/// kernel-libipsec reads. `install_routes = no` keeps charon's own routing
/// table logic off; kernel-libipsec still routes the negotiated remote
/// selectors into the utun, so those are the selection ([`remote_selectors`]).
/// `syslog` keeps charon's own messages, which quote the server, out of the
/// system log; without it charon would log there by default.
pub(crate) fn charon_configuration(dir: &Path, mtu: Option<u16>) -> String {
    let dir = dir.display();
    // kernel-pfroute's default, 1400, unless the profile sets one.
    let mtu = mtu.unwrap_or(1400);
    format!(
        "charon {{
  load = {PLUGINS}
  port = 0
  port_nat_t = 0
  install_routes = no
  install_virtual_ip = yes
  retransmit_tries = 3
  retransmit_timeout = 2.0
  close_ike_on_child_failure = yes
  syslog {{
    daemon {{
      default = -1
    }}
  }}
  plugins {{
    vici {{
      socket = unix://{dir}/charon.vici
    }}
    kernel-pfroute {{
      mtu = {mtu}
    }}
    # The hook reads the server's DNS from PLUTO_DNS4_n, which the updown
    # plugin sets, and asks for, only as the DNS attribute handler.
    updown {{
      dns_handler = yes
    }}
  }}
}}
"
    )
}

/// What the CHILD_SA proposes to tunnel: the selection, and the profile's
/// DNS servers that it does not cover. kernel-libipsec routes exactly what
/// is negotiated, so this is the routing; unlike Linux, the whole space is
/// proposed only when the whole space is selected.
pub(crate) fn remote_selectors(destinations: &[IpNet], dns: &[IpAddr]) -> Vec<String> {
    let mut selectors: Vec<String> = destinations.iter().map(ToString::to_string).collect();
    for server in dns {
        if !covered(destinations, *server) {
            let host = IpNet::from(*server).to_string();
            if !selectors.contains(&host) {
                selectors.push(host);
            }
        }
    }
    selectors
}

/// [`remote_selectors`] for `request`, less what other VPNs it keeps
/// reachable take.
pub(crate) fn proposed(request: &Request) -> Vec<String> {
    let dns = request.requested_dns();
    let left = crate::other_vpns::Yield::to(&request.other_vpns, dns, None);
    remote_selectors(&left.destinations(&request.routes), dns)
}

/// Whether one of `destinations` holds `address`.
pub(crate) fn covered(destinations: &[IpNet], address: IpAddr) -> bool {
    destinations
        .iter()
        .any(|destination| destination.contains(&address))
}

/// `load-conn` for IKEv2 on macOS: the Linux connection without its
/// xfrm interface, mark and request ID, which kernel-libipsec has no use for,
/// and proposing `remote_ts` rather than everything.
pub(crate) fn connection(
    profile: &RemoteAccessProfile,
    server: IpAddr,
    dir: &Path,
    username: &str,
    remote_ts: &[String],
) -> Result<Message, FailureCode> {
    if remote_ts.is_empty() {
        return Err(FailureCode::UnsupportedConfiguration);
    }
    let ikev2 = profile
        .ikev2()
        .filter(|_| profile.protocol() == RemoteProtocol::Ikev2)
        .ok_or(FailureCode::UnsupportedConfiguration)?;
    let (ike, esp) = profile.proposals();
    let local_id = ikev2
        .local_id
        .clone()
        .unwrap_or_else(|| username.to_owned());
    let local = match ikev2.auth {
        Ikev2Auth::EapMschapv2 => Message::new()
            .text("auth", "eap-mschapv2")
            .text("id", &local_id)
            .text("eap_id", username),
        Ikev2Auth::Certificate | Ikev2Auth::Psk => {
            let mut local = Message::new().text(
                "auth",
                if ikev2.auth == Ikev2Auth::Psk {
                    "psk"
                } else {
                    "pubkey"
                },
            );
            if ikev2.auth == Ikev2Auth::Certificate
                && let Some(certificate) = profile.client_certificate()
            {
                local = local.list("certs", [certificate]);
            }
            match &ikev2.local_id {
                Some(id) => local.text("id", id),
                None => local,
            }
        }
    };
    let mut remote = Message::new()
        .text(
            "auth",
            if ikev2.auth == Ikev2Auth::Psk {
                "psk"
            } else {
                "pubkey"
            },
        )
        .text("id", profile.remote_identity());
    if ikev2.auth != Ikev2Auth::Psk {
        remote = remote.text("revocation", "relaxed");
        if !profile.ca_certificates().is_empty() {
            // Only the profile's authorities vouch for this server.
            remote = remote.list(
                "cacerts",
                profile.ca_certificates().iter().map(Vec::as_slice),
            );
        }
    }
    let child = Message::new()
        .list("esp_proposals", esp.iter())
        .list("local_ts", ["dynamic"])
        .list("remote_ts", remote_ts.iter())
        .text("mode", "tunnel")
        .text("start_action", "none")
        .text("dpd_action", "clear")
        .text("close_action", "none")
        .text("rekey_time", "1h")
        .text("life_time", "66m")
        .text("updown", format!("{HOOK} {}", dir.display()));
    let conn = Message::new()
        .text("version", "2")
        .list("remote_addrs", [server.to_string()])
        .list("proposals", ike.iter())
        .list("vips", ["0.0.0.0", "::"])
        .text("encap", "yes")
        .text("mobike", "no")
        .text("fragmentation", "yes")
        .text("dpd_delay", "10s")
        .text("keyingtries", "1")
        .text("unique", "never")
        .text("rekey_time", "4h")
        .section("local-1", local)
        .section("remote-1", remote)
        .section("children", Message::new().section(CONNECTION, child));
    Ok(Message::new().section(CONNECTION, conn))
}

/// The secrets and certificates to load before the connection, in order.
/// `system` gives the trusted authorities when the profile names none.
pub(crate) fn credentials(
    profile: &RemoteAccessProfile,
    username: &str,
    password: &str,
    system: impl FnOnce() -> Result<Vec<Vec<u8>>, FailureCode>,
) -> Result<Vec<(&'static str, Message)>, FailureCode> {
    let ikev2 = profile
        .ikev2()
        .filter(|_| profile.protocol() == RemoteProtocol::Ikev2)
        .ok_or(FailureCode::UnsupportedConfiguration)?;
    let shared = |kind: &str, data: &str, owner: Option<&str>| {
        let message = Message::new()
            .text("type", kind)
            .bytes("data", data.as_bytes());
        match owner {
            Some(owner) => message.list("owners", [owner]),
            None => message,
        }
    };
    let mut requests = Vec::new();
    if ikev2.auth != Ikev2Auth::Psk && profile.ca_certificates().is_empty() {
        for der in system()? {
            requests.push((
                "load-cert",
                Message::new()
                    .text("type", "X509")
                    .text("flag", "CA")
                    .bytes("data", &der),
            ));
        }
    }
    match ikev2.auth {
        Ikev2Auth::EapMschapv2 => {
            requests.push(("load-shared", shared("EAP", password, Some(username))))
        }
        Ikev2Auth::Certificate => {
            let key = profile
                .client_key()
                .ok_or(FailureCode::UnsupportedConfiguration)?;
            let kind = match key.kind {
                KeyKind::Pkcs8 => "any",
                KeyKind::Rsa => "rsa",
                KeyKind::Ec => "ecdsa",
            };
            requests.push((
                "load-key",
                Message::new().text("type", kind).bytes("data", &key.der),
            ));
        }
        Ikev2Auth::Psk => {
            let psk = ikev2
                .psk
                .as_ref()
                .ok_or(FailureCode::UnsupportedConfiguration)?;
            requests.push(("load-shared", shared("IKE", psk, None)));
        }
    }
    Ok(requests)
}

/// The bytes charon has moved through the session's CHILD_SAs, from one
/// `list-sa` event: (received, sent).
pub(crate) fn child_counters(event: &Message) -> Option<(u64, u64)> {
    let children = event.section_of(CONNECTION)?.section_of("child-sas")?;
    let mut total = None;
    for (_, value) in &children.entries {
        let mastervpn_core::remote_access::vici::Value::Section(child) = value else {
            continue;
        };
        let read = |key: &str| child.str(key).and_then(|text| text.parse::<u64>().ok());
        if let (Some(received), Some(sent)) = (read("bytes-in"), read("bytes-out")) {
            let (r, s) = total.unwrap_or((0u64, 0u64));
            total = Some((r.saturating_add(received), s.saturating_add(sent)));
        }
    }
    total
}

/// The hook's description of the CHILD_SA: written once it is up, and
/// again, as `report-down`, when it goes down.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
}

const MAX_REPORT: u64 = 4096;

impl Report {
    /// `verb=…`, `address=…` and `dns=…` lines; anything else, or more than
    /// 16 values, is refused.
    pub fn parse(text: &str, verb: &str) -> Option<Self> {
        let mut report = Self::default();
        let mut seen_verb = false;
        for line in text.lines() {
            let (key, value) = line.split_once('=')?;
            match key {
                "verb" if value == verb && !seen_verb => seen_verb = true,
                "address" | "dns" => {
                    let address: IpAddr = value.parse().ok()?;
                    if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
                        return None;
                    }
                    let list = if key == "address" {
                        &mut report.addresses
                    } else {
                        &mut report.dns
                    };
                    if !list.contains(&address) {
                        list.push(address);
                    }
                }
                _ => return None,
            }
        }
        (seen_verb && report.addresses.len() <= 16 && report.dns.len() <= 16).then_some(report)
    }
}

/// Reads `report-<verb>` from the session directory: a private regular file
/// of this user, never through a link. `Err` when it is not one.
pub(crate) fn read_report(dir: &Path, verb: &str) -> Result<Option<Report>, ()> {
    let path = dir.join(format!("report-{verb}"));
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let metadata = file.metadata().map_err(|_| ())?;
    // SAFETY: geteuid has no arguments.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
        || metadata.len() > MAX_REPORT
    {
        return Err(());
    }
    let mut text = String::new();
    file.take(MAX_REPORT)
        .read_to_string(&mut text)
        .map_err(|_| ())?;
    Report::parse(&text, verb).map(Some).ok_or(())
}

/// The DNS servers the session publishes: the request's or the profile's
/// replacements, else the server's; only those of a family the tunnel
/// carries. None at all is `DnsMissing`.
pub(crate) fn dns_servers(
    replacements: &[IpAddr],
    assigned: &[IpAddr],
    carries_v4: bool,
    carries_v6: bool,
) -> Result<Vec<IpAddr>, FailureCode> {
    let chosen = if replacements.is_empty() {
        assigned
    } else {
        replacements
    };
    let servers: Vec<IpAddr> = chosen
        .iter()
        .copied()
        .filter(|server| {
            if server.is_ipv4() {
                carries_v4
            } else {
                carries_v6
            }
        })
        .collect();
    if servers.is_empty() {
        return Err(FailureCode::DnsMissing);
    }
    Ok(servers)
}

/// Each interface's addresses in `ifconfig -a` output: (name, address).
pub(crate) fn interface_addresses(text: &str) -> Vec<(String, IpAddr)> {
    let mut found = Vec::new();
    let mut name = String::new();
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            // "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400"
            name = line.split(':').next().unwrap_or("").to_owned();
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let address = match words.as_slice() {
            ["inet", address, ..] => address.parse().ok(),
            ["inet6", address, ..] => address.split('%').next().and_then(|a| a.parse().ok()),
            _ => None,
        };
        if let Some(address) = address {
            found.push((name.clone(), address));
        }
    }
    found
}

/// The utun that holds `address`: the one charon's kernel-pfroute created
/// for the virtual address. `None` until it exists, or when two do.
pub(crate) fn utun_holding(text: &str, address: IpAddr) -> Option<String> {
    let mut holders = interface_addresses(text)
        .into_iter()
        .filter(|(name, held)| *held == address && is_utun(name))
        .map(|(name, _)| name);
    let first = holders.next()?;
    holders.all(|other| other == first).then_some(first)
}

/// `utun` followed by digits.
pub(crate) fn is_utun(name: &str) -> bool {
    numbered(name, "utun")
}

/// `ppp` followed by digits: the link of an L2TP service.
pub(crate) fn is_ppp(name: &str) -> bool {
    numbered(name, "ppp")
}

fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// One value of a SystemConfiguration dictionary.
pub(crate) enum Setting {
    Text(Zeroizing<String>),
    Number(i64),
    Texts(Vec<String>),
}

impl Setting {
    fn text(value: impl Into<String>) -> Self {
        Self::Text(Zeroizing::new(value.into()))
    }
}

pub(crate) type Dictionary = Vec<(&'static str, Setting)>;

/// The PPP layer of the L2TP service: the server, MS-CHAPv2 only, LCP echo
/// to notice a dead server, and no dial-on-demand. Disconnecting on logout
/// or user switch is left to the controller. Credentials are not stored.
pub(crate) fn ppp_configuration(server: std::net::Ipv4Addr, mtu: Option<u16>) -> Dictionary {
    let mut settings = vec![
        ("CommRemoteAddress", Setting::text(server.to_string())),
        ("AuthProtocol", Setting::Texts(vec!["MSCHAP2".into()])),
        ("LCPEchoEnabled", Setting::Number(1)),
        ("LCPEchoInterval", Setting::Number(10)),
        ("LCPEchoFailure", Setting::Number(3)),
        ("DialOnDemand", Setting::Number(0)),
        ("DisconnectOnIdle", Setting::Number(0)),
        ("DisconnectOnLogout", Setting::Number(0)),
        ("DisconnectOnFastUserSwitch", Setting::Number(0)),
        ("IPCPCompressionVJ", Setting::Number(0)),
        ("CCPEnabled", Setting::Number(0)),
    ];
    if let Some(mtu) = mtu {
        settings.push(("LCPMTU", Setting::Number(i64::from(mtu))));
        settings.push(("LCPMRU", Setting::Number(i64::from(mtu))));
    }
    settings
}

/// The IPsec layer: a shared secret, given only at connect.
pub(crate) fn ipsec_configuration() -> Dictionary {
    vec![("AuthenticationMethod", Setting::text("SharedSecret"))]
}

/// IPv4 by PPP, never the primary service: the controller routes the
/// selection and publishes DNS itself.
pub(crate) fn ipv4_configuration() -> Dictionary {
    vec![
        ("ConfigMethod", Setting::text("PPP")),
        ("OverridePrimary", Setting::Number(0)),
    ]
}

/// `SCNetworkConnectionStart`'s user options: the PPP credentials and the
/// IPsec shared secret, which never reach the preferences file.
pub(crate) fn user_options(
    username: &str,
    password: &str,
    psk: &str,
) -> Vec<(&'static str, Dictionary)> {
    vec![
        (
            "PPP",
            vec![
                ("AuthName", Setting::text(username)),
                ("AuthPassword", Setting::text(password)),
            ],
        ),
        (
            "IPSec",
            vec![
                ("AuthenticationMethod", Setting::text("SharedSecret")),
                ("SharedSecret", Setting::text(psk)),
            ],
        ),
    ]
}

/// The failure an L2TP service's extended status describes after it fell
/// back to disconnected. `last_cause` is pppd's exit code, `device_cause`
/// the L2TP or IPsec layer's.
pub(crate) fn l2tp_failure(last_cause: Option<i64>, device_cause: Option<i64>) -> FailureCode {
    match last_cause {
        Some(19 | 11) => FailureCode::AuthenticationRejected,
        Some(15 | 16 | 8) => FailureCode::PeerUnreachable,
        Some(10) => FailureCode::UnsupportedConfiguration,
        _ if device_cause.is_some_and(|cause| cause != 0) => FailureCode::PeerUnreachable,
        _ => FailureCode::EngineFailed,
    }
}

/// A process, by PID and start time, so a reused PID is never signalled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProcessRecord {
    pub pid: u32,
    pub start_seconds: u64,
    pub start_microseconds: u64,
}

/// What a session leaves outside the pf anchor, endpoint routes and DNS
/// entry: charon and the L2TP service. Written beside the journal before
/// each exists, so a restarted controller or "restore networking" removes
/// what a killed one left.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Leftovers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charon: Option<ProcessRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2tp_service: Option<String>,
}

const LEFTOVERS_FILE: &str = "remote-access.json";

/// System Configuration service IDs are UUID strings.
pub(crate) fn plain_service_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Leftovers {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// The record in `directory`; nothing when absent. A record that is not
    /// ours is an error: recovery must not guess.
    pub fn read(directory: &Path) -> std::io::Result<Self> {
        let text = match fs::read_to_string(directory.join(LEFTOVERS_FILE)) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error),
        };
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        if text.len() > MAX_REPORT as usize {
            return Err(invalid());
        }
        let record: Self = serde_json::from_str(&text).map_err(|_| invalid())?;
        if record
            .run_directory
            .as_deref()
            .is_some_and(|dir| !is_session_dir(dir))
            || record
                .l2tp_service
                .as_deref()
                .is_some_and(|id| !plain_service_id(id))
        {
            return Err(invalid());
        }
        Ok(record)
    }

    /// Replaces the record (mode 0600), or removes it when empty.
    pub fn write(&self, directory: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        let path = directory.join(LEFTOVERS_FILE);
        if self.is_empty() {
            return match fs::remove_file(path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            };
        }
        let temporary = path.with_extension("tmp");
        let text = serde_json::to_string(self).map_err(std::io::Error::from)?;
        let result = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::policy::RoutePlan;
    use mastervpn_core::{
        model::DnsChoice,
        remote_access::{Platform, vici::Value},
    };
    use mastervpn_ipc::RemoteAccessInput;
    use serde_json::json;

    fn profile(document: serde_json::Value) -> RemoteAccessProfile {
        RemoteAccessProfile::parse(Zeroizing::new(document.to_string())).unwrap()
    }

    fn ikev2(auth: serde_json::Value) -> RemoteAccessProfile {
        profile(json!({
            "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
            "server": "vpn.example.com", "ikev2": auth,
        }))
    }

    fn request(protocol: &str, dns: Option<DnsChoice>) -> Request {
        request_with(protocol, dns, &["0.0.0.0/0", "::/0"], None)
    }

    fn request_with(
        protocol: &str,
        dns: Option<DnsChoice>,
        destinations: &[&str],
        domains: Option<mastervpn_ipc::DomainSelection>,
    ) -> Request {
        let mut document = json!({
            "format": "mastervpn-remote-access", "version": 1,
            "protocol": protocol, "server": "192.0.2.1",
        });
        match protocol {
            "IKEv2" => document["ikev2"] = json!({ "auth": "eapMschapv2" }),
            "L2TP" => document["l2tp"] = json!({ "psk": "shared" }),
            _ => {}
        }
        Request::parse(
            RemoteAccessInput {
                source: Zeroizing::new(document.to_string()),
                allow_bootstrap_dns: false,
                // PPTP is always legacy.
                allow_legacy_crypto: protocol == "PPTP",
                allow_lan: false,
                other_vpns: Vec::new(),
                app_rules: None,
                destinations: destinations.iter().map(|value| (*value).into()).collect(),
                domains,
                dns,
                username: Zeroizing::new("alice".into()),
                password: Zeroizing::new("secret".into()),
                code: Zeroizing::default(),
            },
            &[],
            Platform::Linux,
        )
        .unwrap()
    }

    #[test]
    fn only_names_alone_over_ikev2_are_refused() {
        assert_eq!(unsupported(&request("IKEv2", None)), None);
        assert_eq!(unsupported(&request("L2TP", None)), None);
        assert_eq!(unsupported(&request("PPTP", None)), None);
        let split = DnsChoice {
            split: true,
            ..Default::default()
        };
        assert_eq!(unsupported(&request("IKEv2", Some(split))), None);
        // Names alone: not over IKEv2, whose selectors are the networks.
        let names = || {
            Some(mastervpn_ipc::DomainSelection {
                tunnel: vec!["example.com".into()],
                ..Default::default()
            })
        };
        assert!(unsupported(&request_with("IKEv2", None, &[], names())).is_some());
        assert_eq!(unsupported(&request_with("L2TP", None, &[], names())), None);
        assert_eq!(unsupported(&request_with("PPTP", None, &[], names())), None);
        assert_eq!(
            unsupported(&request_with("IKEv2", None, &["198.51.100.0/24"], names())),
            None
        );
        let servers = DnsChoice {
            servers: vec!["192.0.2.53".into()],
            ..Default::default()
        };
        let replaced = request("IKEv2", Some(servers));
        assert_eq!(unsupported(&replaced), None);
        assert_eq!(
            replaced.requested_dns(),
            ["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
        assert!(request("IKEv2", None).requested_dns().is_empty());
    }

    #[test]
    fn the_guard_passes_each_protocols_own_transport() {
        let server: IpAddr = "192.0.2.1".parse().unwrap();
        let ikev2 = transport(RemoteProtocol::Ikev2, server, None).unwrap();
        assert_eq!(
            ikev2.udp,
            [
                "192.0.2.1:500".parse().unwrap(),
                "192.0.2.1:4500".parse().unwrap()
            ]
        );
        assert!(ikev2.esp.is_empty() && ikev2.tcp.is_empty() && ikev2.gre.is_empty());
        let l2tp = transport(RemoteProtocol::L2tp, server, None).unwrap();
        assert!(l2tp.udp.contains(&"192.0.2.1:1701".parse().unwrap()));
        assert_eq!(l2tp.udp.len(), 3);
        assert_eq!(l2tp.esp, [server]);
        assert_eq!(
            transport(RemoteProtocol::Pptp, server, None).unwrap(),
            Transport {
                tcp: vec!["192.0.2.1:1723".parse().unwrap()],
                gre: vec![server],
                ..Default::default()
            }
        );
        for protocol in [
            RemoteProtocol::Sstp,
            RemoteProtocol::AnyConnect,
            RemoteProtocol::GlobalProtect,
            RemoteProtocol::Fortinet,
        ] {
            assert_eq!(
                transport(protocol, server, Some(8443)).unwrap(),
                Transport {
                    tcp: vec!["192.0.2.1:8443".parse().unwrap()],
                    ..Default::default()
                }
            );
            assert!(transport(protocol, server, None).is_err());
            assert!(transport(protocol, "2001:db8::1".parse().unwrap(), Some(443)).is_err());
        }
        for protocol in [RemoteProtocol::L2tp, RemoteProtocol::Pptp] {
            assert!(transport(protocol, "2001:db8::1".parse().unwrap(), Some(443)).is_err());
        }
        assert!(transport(RemoteProtocol::Ikev2, "2001:db8::1".parse().unwrap(), None).is_ok());
    }

    #[test]
    fn charon_loads_only_plugins_that_its_build_has() {
        // What strongSwan 6.2.0 builds without being asked to.
        const DEFAULT: [&str; 14] = [
            "random",
            "nonce",
            "openssl",
            "pem",
            "pkcs1",
            "pkcs8",
            "x509",
            "revocation",
            "constraints",
            "pubkey",
            "kdf",
            "socket-default",
            "vici",
            "updown",
        ];
        let script = include_str!("../../../packaging/macos/build-strongswan.sh");
        assert!(script.contains("STRONGSWAN_VERSION=6.2.0\n"));
        let (_, flags) = script.split_once("STRONGSWAN_FLAGS=\"").unwrap();
        let (flags, _) = flags.split_once('"').unwrap();
        let has = |flag: String| flags.split_whitespace().any(|word| word == flag);
        for plugin in PLUGINS.split_whitespace() {
            let plugin = plugin.trim_end_matches('!');
            assert!(
                DEFAULT.contains(&plugin) || has(format!("--enable-{plugin}")),
                "{plugin}"
            );
            assert!(!has(format!("--disable-{plugin}")), "{plugin}");
        }
    }

    #[test]
    fn charon_uses_its_own_socket_libipsec_and_no_resolver_plugin() {
        let dir = session_dir(uuid::Uuid::nil());
        let text = charon_configuration(&dir, None);
        assert!(text.contains("mtu = 1400\n"));
        assert!(charon_configuration(&dir, Some(1280)).contains("mtu = 1280\n"));
        assert!(text.starts_with("charon {"));
        assert!(text.contains(&format!("socket = unix://{}/charon.vici", dir.display())));
        for required in ["kernel-libipsec!", "kernel-pfroute!", "vici!", "updown!"] {
            assert!(text.contains(required), "{required}");
        }
        assert!(!text.contains("resolve") && !text.contains("osx-attr"));
        assert!(!text.contains("kernel-netlink") && !text.contains("stroke"));
        assert!(text.contains("install_routes = no"));
        assert!(text.contains("install_virtual_ip = yes"));
        assert!(text.contains("updown {\n      dns_handler = yes\n    }"));
        // charon's messages quote the server: none goes to the system log.
        assert!(text.contains("syslog {\n    daemon {\n      default = -1\n    }\n  }"));
        assert!(text.contains("port = 0\n") && text.contains("port_nat_t = 0"));
    }

    #[test]
    fn session_directories_are_recognised_by_their_exact_name() {
        let dir = session_dir(uuid::Uuid::nil());
        assert!(is_session_dir(&dir.to_string_lossy()));
        for other in [
            "/var/run/mastervpn/remote-access/s",
            "/var/run/mastervpn/remote-access/s0000/../x",
            "/tmp/s00000000000000000000000000000000",
            "/var/run/mastervpn/remote-access/x00000000000000000000000000000000",
        ] {
            assert!(!is_session_dir(other), "{other}");
        }
    }

    #[test]
    fn the_connection_has_no_linux_keys_and_runs_the_hook() {
        let dir = session_dir(uuid::Uuid::nil());
        let profile = ikev2(json!({ "auth": "eapMschapv2" }));
        let everything = ["0.0.0.0/0".to_owned(), "::/0".to_owned()];
        let message = connection(
            &profile,
            "192.0.2.1".parse().unwrap(),
            &dir,
            "alice",
            &everything,
        )
        .unwrap();
        let conn = message.section_of(CONNECTION).unwrap();
        assert_eq!(conn.str("version"), Some("2"));
        assert_eq!(conn.list_of("remote_addrs"), ["192.0.2.1"]);
        assert_eq!(conn.list_of("vips"), ["0.0.0.0", "::"]);
        assert_eq!(conn.str("encap"), Some("yes"));
        assert_eq!(conn.str("mobike"), Some("no"));
        let local = conn.section_of("local-1").unwrap();
        assert_eq!(local.str("auth"), Some("eap-mschapv2"));
        assert_eq!(local.str("eap_id"), Some("alice"));
        let remote = conn.section_of("remote-1").unwrap();
        assert_eq!(remote.str("auth"), Some("pubkey"));
        assert_eq!(remote.str("id"), Some("vpn.example.com"));
        let child = conn
            .section_of("children")
            .and_then(|children| children.section_of(CONNECTION))
            .unwrap();
        assert_eq!(child.list_of("remote_ts"), ["0.0.0.0/0", "::/0"]);
        assert_eq!(
            child.str("updown").unwrap(),
            format!("{HOOK} {}", dir.display())
        );
        for key in ["if_id_in", "if_id_out", "reqid", "set_mark_out"] {
            assert!(child.get(key).is_none(), "{key}");
        }
        let psk = ikev2(json!({ "auth": "psk", "psk": "secret", "localId": "me" }));
        assert!(connection(&psk, "192.0.2.1".parse().unwrap(), &dir, "", &[]).is_err());
        let message =
            connection(&psk, "192.0.2.1".parse().unwrap(), &dir, "", &everything).unwrap();
        let conn = message.section_of(CONNECTION).unwrap();
        assert_eq!(conn.section_of("local-1").unwrap().str("auth"), Some("psk"));
        assert_eq!(conn.section_of("local-1").unwrap().str("id"), Some("me"));
        let remote = conn.section_of("remote-1").unwrap();
        assert_eq!(remote.str("auth"), Some("psk"));
        assert!(remote.get("revocation").is_none());
    }

    #[test]
    fn the_selection_and_uncovered_profile_dns_are_proposed() {
        let whole =
            RoutePlan::from_destinations(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
                .unwrap();
        let dns: IpAddr = "198.51.100.53".parse().unwrap();
        assert_eq!(
            remote_selectors(whole.destinations(), &[dns]),
            ["0.0.0.0/0", "::/0"]
        );
        let split = RoutePlan::from_destinations(&["203.0.113.0/24".parse().unwrap()]).unwrap();
        assert_eq!(
            remote_selectors(split.destinations(), &[dns, dns]),
            ["203.0.113.0/24", "198.51.100.53/32"]
        );
        assert!(covered(
            split.destinations(),
            "203.0.113.9".parse().unwrap()
        ));
        assert!(!covered(split.destinations(), dns));
    }

    #[test]
    fn credentials_load_system_authorities_only_without_the_profiles() {
        let profile = ikev2(json!({ "auth": "eapMschapv2" }));
        let loaded = credentials(&profile, "alice", "secret", || {
            Ok(vec![vec![1, 2], vec![3]])
        })
        .unwrap();
        let commands: Vec<_> = loaded.iter().map(|(command, _)| *command).collect();
        assert_eq!(commands, ["load-cert", "load-cert", "load-shared"]);
        let shared = &loaded[2].1;
        assert_eq!(shared.str("type"), Some("EAP"));
        assert_eq!(shared.list_of("owners"), ["alice"]);
        assert!(
            credentials(&profile, "alice", "secret", || Err(
                FailureCode::EngineFailed
            ))
            .is_err()
        );
        let psk = ikev2(json!({ "auth": "psk", "psk": "secret" }));
        let loaded = credentials(&psk, "", "", || panic!("not asked")).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].1.str("type"), Some("IKE"));
        assert!(loaded[0].1.get("owners").is_none());
    }

    #[test]
    fn list_sas_counters_add_up_the_session_children() {
        let child = |received: &str, sent: &str| {
            Message::new()
                .text("state", "INSTALLED")
                .text("bytes-in", received)
                .text("bytes-out", sent)
        };
        let event = Message::new().section(
            CONNECTION,
            Message::new().text("state", "ESTABLISHED").section(
                "child-sas",
                Message::new()
                    .section("mvpn-1", child("100", "20"))
                    .section("mvpn-2", child("5", "7")),
            ),
        );
        assert_eq!(child_counters(&event), Some((105, 27)));
        assert_eq!(child_counters(&Message::new()), None);
        let other = Message::new().section("other", Message::new());
        assert_eq!(child_counters(&other), None);
        assert!(matches!(
            event.section_of(CONNECTION).unwrap().get("child-sas"),
            Some(Value::Section(_))
        ));
    }

    #[test]
    fn reports_hold_only_addresses_and_dns() {
        let report = Report::parse(
            "verb=up\naddress=198.51.100.2\naddress=2001:db8::2\ndns=198.51.100.53\n",
            "up",
        )
        .unwrap();
        assert_eq!(report.addresses.len(), 2);
        assert_eq!(report.dns, ["198.51.100.53".parse::<IpAddr>().unwrap()]);
        for bad in [
            "address=198.51.100.2\n",
            "verb=down\n",
            "verb=up\nlink=utun3\n",
            "verb=up\naddress=0.0.0.0\n",
            "verb=up\ndns=127.0.0.1\n",
            "verb=up\nverb=up\n",
        ] {
            assert!(Report::parse(bad, "up").is_none(), "{bad:?}");
        }
    }

    #[test]
    fn reports_are_read_only_from_private_files() {
        let dir =
            std::env::temp_dir().join(format!("mastervpn-mac-report-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_report(&dir, "up"), Ok(None));
        let path = dir.join("report-up");
        fs::write(&path, "verb=up\naddress=198.51.100.2\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_report(&dir, "up").unwrap().unwrap().addresses.len(), 1);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_report(&dir, "up").is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &path).unwrap();
        assert!(read_report(&dir, "up").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dns_prefers_replacements_and_keeps_carried_families() {
        let v4: IpAddr = "198.51.100.53".parse().unwrap();
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        let replacement: IpAddr = "203.0.113.53".parse().unwrap();
        assert_eq!(dns_servers(&[], &[v4, v6], true, true), Ok(vec![v4, v6]));
        assert_eq!(dns_servers(&[], &[v4, v6], true, false), Ok(vec![v4]));
        assert_eq!(
            dns_servers(&[replacement], &[v4], true, false),
            Ok(vec![replacement])
        );
        assert_eq!(
            dns_servers(&[], &[v6], true, false),
            Err(FailureCode::DnsMissing)
        );
        assert_eq!(
            dns_servers(&[], &[], true, true),
            Err(FailureCode::DnsMissing)
        );
    }

    #[test]
    fn the_utun_is_found_by_its_virtual_address() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\
en0: flags=8863<UP,BROADCAST> mtu 1500\n\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n\
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet6 fe80::1%utun3 prefixlen 64 scopeid 0x10\n\
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 198.51.100.2 --> 198.51.100.2 netmask 0xffffffff\n\tinet6 2001:db8::2 prefixlen 128\n\
ppp0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 203.0.113.9 --> 203.0.113.1 netmask 0xffffff00\n";
        assert_eq!(
            utun_holding(text, "198.51.100.2".parse().unwrap()).as_deref(),
            Some("utun5")
        );
        assert_eq!(
            utun_holding(text, "2001:db8::2".parse().unwrap()).as_deref(),
            Some("utun5")
        );
        // Only utun interfaces count.
        assert_eq!(utun_holding(text, "192.0.2.10".parse().unwrap()), None);
        assert_eq!(utun_holding(text, "203.0.113.9".parse().unwrap()), None);
        let twice = format!(
            "{text}utun6: flags=8051<UP> mtu 1400\n\tinet 198.51.100.2 --> 198.51.100.2 netmask 0xffffffff\n"
        );
        assert_eq!(utun_holding(&twice, "198.51.100.2".parse().unwrap()), None);
    }

    #[test]
    fn link_names_are_checked_exactly() {
        assert!(is_utun("utun0") && is_ppp("ppp0") && is_ppp("ppp12"));
        for name in ["ppp", "pppx", "ppp0 ", "ppp0;ls", "utun", "en0", ""] {
            assert!(!is_ppp(name), "{name}");
        }
        assert!(!is_ppp("utun1") && !is_utun("ppp1"));
    }

    fn text(dictionary: &Dictionary, key: &str) -> String {
        match dictionary.iter().find(|(name, _)| *name == key) {
            Some((_, Setting::Text(value))) => value.to_string(),
            _ => panic!("{key}"),
        }
    }

    fn number(dictionary: &Dictionary, key: &str) -> i64 {
        match dictionary.iter().find(|(name, _)| *name == key) {
            Some((_, Setting::Number(value))) => *value,
            _ => panic!("{key}"),
        }
    }

    #[test]
    fn the_l2tp_service_never_becomes_primary_and_stores_no_secret() {
        let ppp = ppp_configuration("192.0.2.1".parse().unwrap(), None);
        assert!(!ppp.iter().any(|(key, _)| *key == "LCPMTU"));
        let sized = ppp_configuration("192.0.2.1".parse().unwrap(), Some(1280));
        assert_eq!(number(&sized, "LCPMTU"), 1280);
        assert_eq!(number(&sized, "LCPMRU"), 1280);
        assert_eq!(text(&ppp, "CommRemoteAddress"), "192.0.2.1");
        assert!(matches!(
            ppp.iter().find(|(key, _)| *key == "AuthProtocol"),
            Some((_, Setting::Texts(list))) if list == &["MSCHAP2"]
        ));
        assert_eq!(number(&ppp, "DialOnDemand"), 0);
        assert_eq!(number(&ppp, "LCPEchoEnabled"), 1);
        let ipv4 = ipv4_configuration();
        assert_eq!(number(&ipv4, "OverridePrimary"), 0);
        assert_eq!(text(&ipv4, "ConfigMethod"), "PPP");
        let ipsec = ipsec_configuration();
        assert_eq!(text(&ipsec, "AuthenticationMethod"), "SharedSecret");
        for dictionary in [&ppp, &ipv4, &ipsec] {
            for (key, _) in dictionary.iter() {
                assert!(
                    !["AuthName", "AuthPassword", "SharedSecret"].contains(key),
                    "{key}"
                );
            }
        }
        let options = user_options("alice", "secret", "shared");
        let ppp = &options.iter().find(|(key, _)| *key == "PPP").unwrap().1;
        assert_eq!(text(ppp, "AuthName"), "alice");
        assert_eq!(text(ppp, "AuthPassword"), "secret");
        let ipsec = &options.iter().find(|(key, _)| *key == "IPSec").unwrap().1;
        assert_eq!(text(ipsec, "SharedSecret"), "shared");
    }

    #[test]
    fn l2tp_causes_map_to_failures() {
        assert_eq!(
            l2tp_failure(Some(19), None),
            FailureCode::AuthenticationRejected
        );
        assert_eq!(
            l2tp_failure(Some(11), Some(3)),
            FailureCode::AuthenticationRejected
        );
        assert_eq!(l2tp_failure(Some(16), None), FailureCode::PeerUnreachable);
        assert_eq!(
            l2tp_failure(Some(10), None),
            FailureCode::UnsupportedConfiguration
        );
        assert_eq!(l2tp_failure(Some(0), Some(2)), FailureCode::PeerUnreachable);
        assert_eq!(l2tp_failure(None, Some(0)), FailureCode::EngineFailed);
        assert_eq!(l2tp_failure(None, None), FailureCode::EngineFailed);
    }

    #[test]
    fn leftovers_survive_a_restart_and_foreign_records_are_refused() {
        let dir =
            std::env::temp_dir().join(format!("mastervpn-leftovers-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        assert!(Leftovers::read(&dir).unwrap().is_empty());
        let record = Leftovers {
            charon: Some(ProcessRecord {
                pid: 42,
                start_seconds: 1_700_000_000,
                start_microseconds: 5,
            }),
            run_directory: Some(
                session_dir(uuid::Uuid::nil())
                    .to_string_lossy()
                    .into_owned(),
            ),
            l2tp_service: Some("0F3C6E52-6A3B-4C55-9B44-6E2D4B1F7A10".into()),
        };
        record.write(&dir).unwrap();
        assert_eq!(Leftovers::read(&dir).unwrap(), record);
        for foreign in [
            r#"{"runDirectory":"/etc"}"#,
            r#"{"l2tpService":"a;b"}"#,
            r#"{"extra":1}"#,
            "not json",
        ] {
            fs::write(dir.join(LEFTOVERS_FILE), foreign).unwrap();
            assert!(Leftovers::read(&dir).is_err(), "{foreign}");
        }
        Leftovers::default().write(&dir).unwrap();
        assert!(Leftovers::read(&dir).unwrap().is_empty());
        Leftovers::default().write(&dir).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
