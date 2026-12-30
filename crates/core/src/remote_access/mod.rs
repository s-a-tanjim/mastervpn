//! IKEv2/IPsec, L2TP/IPsec, PPTP, SSTP, AnyConnect, GlobalProtect and Fortinet
//! profiles ("remote access").
//!
//! A profile is one JSON document (`format: mastervpn-remote-access`). The
//! desktop's manual form and the `.sswan` importer both produce it, so every
//! profile, however it arrived, is checked by the same parser. Usernames and
//! passwords are never part of it: they are entered at connect time.
pub mod openconnect;
pub mod pem;
mod sswan;
pub mod system_ikev2;
#[cfg(test)]
mod tests;
pub mod vici;

use crate::{
    authentication::displayable,
    config::{ImportError, MAX_PROFILE_BYTES},
    model::{
        IgnoredOption, OpenConnectSettings, OpenVpnWebSignIn, ProfileSummary, Protocol,
        RemoteAccessSettings, RoutingMode,
    },
};
use openconnect::{OpenConnectDocument, OpenConnectSignIn};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::SystemTime,
};
use zeroize::Zeroizing;

pub const FORMAT: &str = "mastervpn-remote-access";
pub const VERSION: u32 = 1;
/// The longest username or password accepted for PPP or EAP sign-in.
pub const MAX_CREDENTIAL_BYTES: usize = 255;
const MAX_PROPOSALS: usize = 16;
const MAX_DNS_SERVERS: usize = 8;
const MAX_IDENTITY_BYTES: usize = 255;
const MAX_PSK_BYTES: usize = 255;
/// The longest name or address, with its port, that Windows dials.
const MAX_WINDOWS_PHONE: usize = 128;
/// HTTPS, which carries SSTP.
pub const SSTP_PORT: u16 = 443;

/// IKE proposals offered for IKEv2 when the profile names none.
pub const IKEV2_PROPOSALS: &[&str] = &[
    "aes256gcm16-prfsha384-ecp384",
    "aes256gcm16-prfsha256-ecp256",
    "aes128gcm16-prfsha256-x25519",
    "chacha20poly1305-prfsha256-x25519",
    "aes256-sha256-modp2048",
];
pub const IKEV2_ESP_PROPOSALS: &[&str] = &["aes256gcm16", "aes128gcm16", "aes256-sha256"];
/// IKEv1 proposals for L2TP/IPsec when the profile names none.
pub const L2TP_PROPOSALS: &[&str] = &[
    "aes256-sha256-modp2048",
    "aes256-sha1-modp2048",
    "aes128-sha1-modp2048",
];
pub const L2TP_ESP_PROPOSALS: &[&str] = &["aes256-sha1", "aes128-sha1"];
/// Added only with the user's consent for this profile.
pub const LEGACY_PROPOSALS: &[&str] = &["aes256-sha1-modp1024", "3des-sha1-modp1024"];
pub const LEGACY_ESP_PROPOSALS: &[&str] = &["3des-sha1"];
/// Algorithm names that need the user's consent when a profile lists them.
const LEGACY_ALGORITHMS: &[&str] = &["modp1024", "modp1024s160", "3des"];
/// strongSwan's names for the algorithms a profile may list without consent.
/// Any other name is refused, even with consent: strongSwan also knows null
/// ciphers (`null`, `aes256gmac`), key exchange without a secret (`modpnull`)
/// and broken algorithms.
#[rustfmt::skip]
const ALGORITHMS: &[&str] = &[
    "aes", "aes128", "aes192", "aes256", "aes128ctr", "aes192ctr", "aes256ctr",
    "aes128ccm8", "aes128ccm64", "aes128ccm12", "aes128ccm96", "aes128ccm16", "aes128ccm128", "aes128ccm",
    "aes192ccm8", "aes192ccm64", "aes192ccm12", "aes192ccm96", "aes192ccm16", "aes192ccm128", "aes192ccm",
    "aes256ccm8", "aes256ccm64", "aes256ccm12", "aes256ccm96", "aes256ccm16", "aes256ccm128", "aes256ccm",
    "aes128gcm8", "aes128gcm64", "aes128gcm12", "aes128gcm96", "aes128gcm16", "aes128gcm128", "aes128gcm",
    "aes192gcm8", "aes192gcm64", "aes192gcm12", "aes192gcm96", "aes192gcm16", "aes192gcm128", "aes192gcm",
    "aes256gcm8", "aes256gcm64", "aes256gcm12", "aes256gcm96", "aes256gcm16", "aes256gcm128", "aes256gcm",
    "chacha20poly1305", "camellia", "camellia128", "camellia192", "camellia256",
    "sha", "sha1", "sha256", "sha384", "sha512", "aesxcbc", "aescmac",
    "prfsha1", "prfsha256", "prfsha384", "prfsha512", "prfaesxcbc", "prfaescmac",
    "modp1536", "modp2048", "modp3072", "modp4096", "modp6144", "modp8192", "modp2048s224", "modp2048s256",
    "ecp224", "ecp256", "ecp384", "ecp521", "ecp224bp", "ecp256bp", "ecp384bp", "ecp512bp",
    "curve25519", "x25519", "curve448", "x448", "esn", "noesn",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteProtocol {
    #[serde(rename = "IKEv2")]
    Ikev2,
    #[serde(rename = "L2TP")]
    L2tp,
    #[serde(rename = "PPTP")]
    Pptp,
    #[serde(rename = "SSTP")]
    Sstp,
    /// Cisco AnyConnect, and ocserv.
    AnyConnect,
    /// Palo Alto GlobalProtect.
    GlobalProtect,
    /// Fortinet SSL VPN.
    Fortinet,
}

impl RemoteProtocol {
    pub fn model(self) -> Protocol {
        match self {
            Self::Ikev2 => Protocol::IKEv2,
            Self::L2tp => Protocol::L2TP,
            Self::Pptp => Protocol::PPTP,
            Self::Sstp => Protocol::SSTP,
            Self::AnyConnect => Protocol::AnyConnect,
            Self::GlobalProtect => Protocol::GlobalProtect,
            Self::Fortinet => Protocol::Fortinet,
        }
    }
    pub fn from_model(protocol: &Protocol) -> Option<Self> {
        match protocol {
            Protocol::IKEv2 => Some(Self::Ikev2),
            Protocol::L2TP => Some(Self::L2tp),
            Protocol::PPTP => Some(Self::Pptp),
            Protocol::SSTP => Some(Self::Sstp),
            Protocol::AnyConnect => Some(Self::AnyConnect),
            Protocol::GlobalProtect => Some(Self::GlobalProtect),
            Protocol::Fortinet => Some(Self::Fortinet),
            Protocol::WireGuard | Protocol::OpenVPN => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Ikev2 => "IKEv2",
            Self::L2tp => "L2TP",
            Self::Pptp => "PPTP",
            Self::Sstp => "SSTP",
            Self::AnyConnect => "AnyConnect",
            Self::GlobalProtect => "GlobalProtect",
            Self::Fortinet => "Fortinet",
        }
    }
    /// The PPP protocols carry IPv4 only (pppd runs with `noipv6`).
    pub fn carries_ipv6(self) -> bool {
        self == Self::Ikev2 || self.is_openconnect()
    }
    /// Whether the server itself may have an IPv6 address.
    pub fn reaches_ipv6(self) -> bool {
        self == Self::Ikev2
    }
    /// Whether the `openconnect` program connects it.
    pub fn is_openconnect(self) -> bool {
        matches!(
            self,
            Self::AnyConnect | Self::GlobalProtect | Self::Fortinet
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Ikev2Auth {
    /// EAP-MSCHAPv2 with a username and password, server by certificate.
    EapMschapv2,
    /// A client certificate and key, server by certificate.
    Certificate,
    /// A pre-shared key on both sides.
    Psk,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ikev2Document {
    pub auth: Ikev2Auth,
    #[serde(default)]
    pub remote_id: Option<String>,
    #[serde(default)]
    pub local_id: Option<String>,
    #[serde(default)]
    pub ca_certificates: Vec<String>,
    #[serde(default)]
    pub client_certificate: Option<String>,
    #[serde(default)]
    pub client_key: Option<Zeroizing<String>>,
    #[serde(default)]
    pub psk: Option<Zeroizing<String>>,
    #[serde(default)]
    pub ike_proposals: Vec<String>,
    #[serde(default)]
    pub esp_proposals: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct L2tpDocument {
    pub psk: Zeroizing<String>,
}

/// SSTP proves its server by a TLS certificate for the server's name or
/// address, on every connection. What vouches for that certificate is the
/// system's trusted roots unless the profile names something else.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SstpDocument {
    pub port: u16,
    /// PEM authorities the certificate must chain to, in place of the
    /// system's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_certificates: Vec<String>,
    /// The SHA-256 fingerprint of the one certificate accepted, in place of a
    /// chain: 64 hexadecimal digits, with or without colons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

/// The stored profile. Holds secrets: never derive Debug or log it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Document {
    pub format: String,
    pub version: u32,
    pub protocol: RemoteProtocol,
    pub server: String,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub legacy_crypto: bool,
    #[serde(default)]
    pub ikev2: Option<Ikev2Document>,
    #[serde(default)]
    pub l2tp: Option<L2tpDocument>,
    /// Absent uses [`SSTP_PORT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sstp: Option<SstpDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openconnect: Option<OpenConnectDocument>,
}

/// The server as written: a name, or an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Server {
    Name(String),
    Address(IpAddr),
}

impl Server {
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Name(_) => None,
        }
    }
    pub fn host(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Address(address) => address.to_string(),
        }
    }
}

/// Where a profile can run. Decided here so the desktop's tags and the
/// controller's refusals agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Windows,
    MacOs,
    Android,
    Ios,
}

impl Platform {
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "ios") {
            Self::Ios
        } else {
            Self::Linux
        }
    }
}

pub struct RemoteAccessProfile {
    source: Zeroizing<String>,
    document: Document,
    server: Server,
    dns_servers: Vec<IpAddr>,
    ca_der: Vec<Vec<u8>>,
    pin: Option<[u8; 32]>,
    client_der: Option<Vec<u8>>,
    client_key: Option<pem::PrivateKey>,
    certificate_dates: Vec<pem::Dates>,
    legacy: Vec<&'static str>,
    ignored: Vec<IgnoredOption>,
    summary: ProfileSummary,
}

fn error(message: impl Into<String>) -> ImportError {
    ImportError::new(message)
}

/// Whether a stored source is a remote-access document (or a `.sswan` file).
pub fn is_json(source: &str) -> bool {
    source
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('{')
}

impl RemoteAccessProfile {
    pub fn parse(source: Zeroizing<String>) -> Result<Self, ImportError> {
        Self::parse_with(source, false)
    }

    /// `allow_legacy` is the user's stored consent for this profile.
    pub fn parse_with(source: Zeroizing<String>, allow_legacy: bool) -> Result<Self, ImportError> {
        if source.len() > MAX_PROFILE_BYTES {
            return Err(error("The profile is too large."));
        }
        let text = source.trim_start_matches('\u{feff}');
        let document: Document = serde_json::from_str(text)
            .map_err(|_| error("This is not a MasterVPN remote-access profile."))?;
        Self::from_document(document, allow_legacy)
    }

    /// Check a document and store it in its canonical form.
    pub fn from_document(mut document: Document, allow_legacy: bool) -> Result<Self, ImportError> {
        if document.format != FORMAT {
            return Err(error("This is not a MasterVPN remote-access profile."));
        }
        if document.version != VERSION {
            return Err(error(
                "This profile was written by a newer MasterVPN. Update MasterVPN to use it.",
            ));
        }
        let protocol = document.protocol;
        let server = parse_server(&document.server)?;
        if let Server::Address(IpAddr::V6(_)) = server
            && !protocol.reaches_ipv6()
        {
            return Err(error(format!(
                "{} servers must have an IPv4 address or a name.",
                protocol.label()
            )));
        }
        if document.dns_servers.len() > MAX_DNS_SERVERS {
            return Err(error("Use at most 8 DNS servers."));
        }
        let mut dns_servers = Vec::new();
        for value in &document.dns_servers {
            let address: IpAddr = value
                .trim()
                .parse()
                .map_err(|_| error("Enter each DNS server as an IP address."))?;
            if !usable_dns(address) || (address.is_ipv6() && !protocol.carries_ipv6()) {
                return Err(error("A DNS server has an address the VPN cannot carry."));
            }
            if !dns_servers.contains(&address) {
                dns_servers.push(address);
            }
        }
        if let Some(mtu) = document.mtu
            && !(576..=1500).contains(&mtu)
        {
            return Err(error("The MTU must be between 576 and 1500."));
        }
        if document.sstp.is_some() && protocol != RemoteProtocol::Sstp {
            return Err(error("Only SSTP profiles have SSTP settings."));
        }
        if document.openconnect.is_some() && !protocol.is_openconnect() {
            return Err(error(format!(
                "{} profiles have no openconnect settings.",
                protocol.label()
            )));
        }
        let mut legacy = Vec::new();
        let mut ca_der = Vec::new();
        let mut pin = None;
        let mut client_der = None;
        let mut client_key = None;
        let mut certificate_dates = Vec::new();
        match protocol {
            RemoteProtocol::Ikev2 => {
                if document.l2tp.is_some() {
                    return Err(error("An IKEv2 profile has no L2TP settings."));
                }
                let ikev2 = document
                    .ikev2
                    .as_ref()
                    .ok_or_else(|| error("An IKEv2 profile needs its sign-in settings."))?;
                for id in [&ikev2.remote_id, &ikev2.local_id].into_iter().flatten() {
                    check_identity(id)?;
                }
                if let Some(id) = &ikev2.remote_id {
                    check_remote_identity(id)?;
                }
                for text in &ikev2.ca_certificates {
                    for (der, dates) in pem::certificates(text)? {
                        ca_der.push(der);
                        certificate_dates.push(dates);
                    }
                }
                if ca_der.len() > 16 {
                    return Err(error("Use at most 16 CA certificates."));
                }
                match ikev2.auth {
                    Ikev2Auth::EapMschapv2 => {
                        if ikev2.client_certificate.is_some()
                            || ikev2.client_key.is_some()
                            || ikev2.psk.is_some()
                        {
                            return Err(error(
                                "EAP sign-in uses a username and password, not a certificate or pre-shared key.",
                            ));
                        }
                    }
                    Ikev2Auth::Certificate => {
                        let (Some(certificate), Some(key)) =
                            (&ikev2.client_certificate, &ikev2.client_key)
                        else {
                            return Err(error(
                                "Certificate sign-in needs a client certificate and its private key.",
                            ));
                        };
                        if ikev2.psk.is_some() {
                            return Err(error("Certificate sign-in has no pre-shared key."));
                        }
                        let (der, dates, key) = pem::client_identity(certificate, key)?;
                        client_der = Some(der);
                        certificate_dates.push(dates);
                        client_key = Some(key);
                    }
                    Ikev2Auth::Psk => {
                        if ikev2.client_certificate.is_some() || ikev2.client_key.is_some() {
                            return Err(error("Pre-shared key sign-in has no certificate."));
                        }
                        check_psk(ikev2.psk.as_ref().map(|psk| psk.as_str()))?;
                    }
                }
                check_proposals(&ikev2.ike_proposals, true, &mut legacy)?;
                check_proposals(&ikev2.esp_proposals, false, &mut legacy)?;
            }
            RemoteProtocol::L2tp => {
                if document.ikev2.is_some() {
                    return Err(error("An L2TP profile has no IKEv2 settings."));
                }
                let l2tp = document
                    .l2tp
                    .as_ref()
                    .ok_or_else(|| error("An L2TP/IPsec profile needs its pre-shared key."))?;
                check_psk(Some(&l2tp.psk))?;
            }
            RemoteProtocol::Pptp => {
                if document.ikev2.is_some() || document.l2tp.is_some() {
                    return Err(error("A PPTP profile has no IPsec settings."));
                }
                if document.legacy_crypto {
                    return Err(error("PPTP has no algorithm choice."));
                }
                // MS-CHAPv2 and MPPE (RC4) only: always legacy.
                legacy.push("mppe");
            }
            RemoteProtocol::Sstp => {
                if document.ikev2.is_some() || document.l2tp.is_some() {
                    return Err(error("An SSTP profile has no IPsec settings."));
                }
                if document.legacy_crypto {
                    return Err(error("SSTP has no algorithm choice."));
                }
                if let Some(sstp) = &mut document.sstp {
                    if sstp.port == 0 {
                        return Err(error("The port must be between 1 and 65535."));
                    }
                    trusted_authorities(
                        &sstp.ca_certificates,
                        &mut ca_der,
                        &mut certificate_dates,
                    )?;
                    if let Some(text) = &mut sstp.certificate_sha256 {
                        if !ca_der.is_empty() {
                            return Err(error(
                                "Use a CA certificate or a certificate fingerprint, not both.",
                            ));
                        }
                        let hash = fingerprint(text).ok_or_else(|| {
                            error("Enter the certificate's SHA-256 fingerprint: 64 hexadecimal digits.")
                        })?;
                        *text = hash.iter().map(|byte| format!("{byte:02x}")).collect();
                        pin = Some(hash);
                    }
                }
            }
            RemoteProtocol::AnyConnect
            | RemoteProtocol::GlobalProtect
            | RemoteProtocol::Fortinet => {
                if document.ikev2.is_some() || document.l2tp.is_some() {
                    return Err(error(format!(
                        "{} profiles have no IPsec settings.",
                        protocol.label()
                    )));
                }
                if document.legacy_crypto {
                    return Err(error(format!(
                        "{} has no algorithm choice.",
                        protocol.label()
                    )));
                }
                let section = document.openconnect.as_mut().ok_or_else(|| {
                    error(format!(
                        "{} profiles need their sign-in settings.",
                        protocol.label()
                    ))
                })?;
                let material = openconnect::check(section, protocol)?;
                ca_der = material.ca_der;
                certificate_dates = material.dates;
                (client_der, client_key) = material.client.unzip();
                if section.dtls {
                    legacy.extend(["aes-cbc", "sha1"]);
                }
            }
        }
        if document.legacy_crypto {
            for name in ["modp1024", "3des"] {
                if !legacy.contains(&name) {
                    legacy.push(name);
                }
            }
        }
        if !legacy.is_empty() && !allow_legacy {
            return Err(error(format!(
                "This profile uses legacy algorithms ({}). Allow legacy algorithms to import it.",
                legacy.join(", ")
            )));
        }
        let summary = ProfileSummary {
            protocol: protocol.model(),
            addresses: vec![],
            endpoints: vec![host_and_port(&server, tls_port(&document))],
            dns_servers: dns_servers.iter().map(ToString::to_string).collect(),
            routes: vec![],
            peer_count: 1,
            routing: RoutingMode::ServerAssigned,
            warnings: vec![],
            legacy_crypto: !legacy.is_empty(),
            proxy: None,
            random_server: false,
            web_sign_in: document
                .openconnect
                .as_ref()
                .filter(|section| section.sign_in == OpenConnectSignIn::Browser)
                .map(|section| OpenVpnWebSignIn {
                    sites: section.sign_in_sites.clone(),
                }),
            shared_key: document.l2tp.is_some()
                || document
                    .ikev2
                    .as_ref()
                    .is_some_and(|ikev2| ikev2.auth == Ikev2Auth::Psk),
        };
        let source = Zeroizing::new(
            serde_json::to_string_pretty(&document)
                .map_err(|_| error("Profile encoding failed."))?,
        );
        // The stored form must stay readable: it can be longer than the import.
        if source.len() > MAX_PROFILE_BYTES {
            return Err(error("The profile is too large."));
        }
        Ok(Self {
            source,
            document,
            server,
            dns_servers,
            ca_der,
            pin,
            client_der,
            client_key,
            certificate_dates,
            legacy,
            ignored: Vec::new(),
            summary,
        })
    }

    /// Import a strongSwan `.sswan` file.
    pub fn from_sswan(text: &str, allow_legacy: bool) -> Result<Self, ImportError> {
        let (document, ignored) = sswan::read(text)?;
        let mut profile = Self::from_document(document, allow_legacy)?;
        profile.ignored = ignored;
        Ok(profile)
    }

    /// Settings a `.sswan` import left out. The stored source has none.
    pub fn ignored_options(&self) -> &[IgnoredOption] {
        &self.ignored
    }

    pub fn summary(&self) -> &ProfileSummary {
        &self.summary
    }
    pub fn source(&self) -> &Zeroizing<String> {
        &self.source
    }
    pub fn protocol(&self) -> RemoteProtocol {
        self.document.protocol
    }
    pub fn server(&self) -> &Server {
        &self.server
    }
    /// The server as written, with a TLS port other than HTTPS's.
    pub fn host_and_port(&self) -> String {
        host_and_port(&self.server, tls_port(&self.document))
    }
    pub fn dns_servers(&self) -> &[IpAddr] {
        &self.dns_servers
    }
    pub fn mtu(&self) -> Option<u16> {
        self.document.mtu
    }
    pub fn legacy_algorithms(&self) -> &[&'static str] {
        &self.legacy
    }
    pub fn ikev2(&self) -> Option<&Ikev2Document> {
        self.document.ikev2.as_ref()
    }
    pub fn l2tp_psk(&self) -> Option<&str> {
        self.document.l2tp.as_ref().map(|l2tp| l2tp.psk.as_str())
    }
    pub fn openconnect(&self) -> Option<&OpenConnectDocument> {
        self.document.openconnect.as_ref()
    }
    /// The TCP port of a server reached over TLS; `None` for the protocols
    /// whose ports are fixed.
    pub fn tls_port(&self) -> Option<u16> {
        tls_port(&self.document)
    }
    /// DER certificates the server's certificate must chain to. Empty means
    /// the system's trusted roots.
    pub fn ca_certificates(&self) -> &[Vec<u8>] {
        &self.ca_der
    }
    /// The SHA-256 of the one certificate an SSTP server may present.
    pub fn certificate_pin(&self) -> Option<&[u8; 32]> {
        self.pin.as_ref()
    }
    pub fn client_certificate(&self) -> Option<&[u8]> {
        self.client_der.as_deref()
    }
    pub fn client_key(&self) -> Option<&pem::PrivateKey> {
        self.client_key.as_ref()
    }
    /// The identity the server must prove: the profile's, else the server as written.
    pub fn remote_identity(&self) -> String {
        self.ikev2()
            .and_then(|ikev2| ikev2.remote_id.clone())
            .unwrap_or_else(|| self.server.host())
    }

    /// Whether a username and password are entered at connect time.
    pub fn requires_password(&self) -> bool {
        match self.document.protocol {
            RemoteProtocol::Ikev2 => self
                .ikev2()
                .is_some_and(|ikev2| ikev2.auth == Ikev2Auth::EapMschapv2),
            RemoteProtocol::L2tp | RemoteProtocol::Pptp | RemoteProtocol::Sstp => true,
            RemoteProtocol::AnyConnect
            | RemoteProtocol::GlobalProtect
            | RemoteProtocol::Fortinet => self.openconnect().is_some_and(|section| {
                matches!(
                    section.sign_in,
                    OpenConnectSignIn::Password | OpenConnectSignIn::PasswordAndCode
                )
            }),
        }
    }

    /// Whether a one-time code is entered too.
    pub fn requires_code(&self) -> bool {
        self.openconnect()
            .is_some_and(|section| section.sign_in == OpenConnectSignIn::PasswordAndCode)
    }

    /// The same profile with the sites the user approved for browser sign-in.
    pub fn with_sign_in_sites(&self, sites: &[String]) -> Result<Self, ImportError> {
        let mut document = self.document.clone();
        if let Some(section) = &mut document.openconnect {
            section.sign_in_sites = sites.to_vec();
        }
        Self::from_document(document, !self.legacy.is_empty())
    }

    /// IKE and ESP proposals in strongSwan syntax.
    pub fn proposals(&self) -> (Vec<String>, Vec<String>) {
        let owned = |list: &[&str]| list.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
        let (mut ike, mut esp) = match self.document.protocol {
            RemoteProtocol::Ikev2 => {
                let ikev2 = self.ikev2().expect("checked at parse");
                (
                    if ikev2.ike_proposals.is_empty() {
                        owned(IKEV2_PROPOSALS)
                    } else {
                        ikev2.ike_proposals.clone()
                    },
                    if ikev2.esp_proposals.is_empty() {
                        owned(IKEV2_ESP_PROPOSALS)
                    } else {
                        ikev2.esp_proposals.clone()
                    },
                )
            }
            RemoteProtocol::L2tp => (owned(L2TP_PROPOSALS), owned(L2TP_ESP_PROPOSALS)),
            RemoteProtocol::Pptp
            | RemoteProtocol::Sstp
            | RemoteProtocol::AnyConnect
            | RemoteProtocol::GlobalProtect
            | RemoteProtocol::Fortinet => (vec![], vec![]),
        };
        if self.document.legacy_crypto {
            ike.extend(owned(LEGACY_PROPOSALS));
            esp.extend(owned(LEGACY_ESP_PROPOSALS));
        }
        (ike, esp)
    }

    /// Call at preview, save and connect; parsing alone ignores the clock.
    pub fn validate_at(&self, now: SystemTime) -> Result<(), ImportError> {
        self.certificate_dates
            .iter()
            .try_for_each(|dates| dates.validate_at(now))
    }

    /// Why this profile cannot run on `platform`, or `None` when it can.
    pub fn unsupported_on(&self, platform: Platform) -> Option<&'static str> {
        match (platform, self.document.protocol) {
            (Platform::Windows, RemoteProtocol::Ikev2) => {
                let ikev2 = self.ikev2()?;
                if ikev2.auth != Ikev2Auth::EapMschapv2 {
                    Some("Windows signs in to IKEv2 with a username and password only.")
                } else if !ikev2.ca_certificates.is_empty() {
                    Some("Windows checks IKEv2 servers against its own trusted roots only.")
                } else if !ikev2.ike_proposals.is_empty()
                    || !ikev2.esp_proposals.is_empty()
                    || self.document.legacy_crypto
                {
                    Some("Windows chooses its own IKEv2 algorithms.")
                } else if ikev2.local_id.is_some() {
                    Some("Windows sets the IKEv2 identity from the username.")
                } else if !windows_identity(&self.remote_identity(), &self.server) {
                    Some("Windows checks an IKEv2 server against its own name or address only.")
                } else {
                    None
                }
            }
            (Platform::Windows, RemoteProtocol::Sstp) => {
                if !self.ca_der.is_empty() || self.pin.is_some() {
                    Some("Windows roots only: this profile names its own CA or certificate.")
                } else if self.host_and_port().len() > MAX_WINDOWS_PHONE {
                    Some("Windows dials an SSTP server name of at most 128 characters.")
                } else {
                    None
                }
            }
            (Platform::Android, RemoteProtocol::Ikev2) => system_ikev2::refusal(self),
            // Nothing iOS documents says that its client refuses a server
            // without a certificate, or which routes and DNS are in force.
            (Platform::Ios, RemoteProtocol::Ikev2) => Some("MasterVPN has no IKEv2 on iOS."),
            _ => None,
        }
    }

    pub fn settings(&self) -> RemoteAccessSettings {
        RemoteAccessSettings {
            remote_protocol: self.document.protocol.model(),
            server: self.document.server.clone(),
            dns_servers: self.document.dns_servers.clone(),
            mtu: self.document.mtu,
            remote_id: self.ikev2().and_then(|ikev2| ikev2.remote_id.clone()),
            port: self.tls_port(),
            certificate_sha256: self
                .document
                .sstp
                .as_ref()
                .and_then(|sstp| sstp.certificate_sha256.clone()),
            openconnect: self.openconnect().map(|section| OpenConnectSettings {
                sign_in: section.sign_in,
                path: section.path.clone(),
                auth_group: section.auth_group.clone(),
                public_key_pin: section.public_key_pin.clone(),
                sign_in_sites: section.sign_in_sites.clone(),
                dtls: section.dtls,
            }),
        }
    }

    /// The same profile with edited plain settings. Secrets and the sign-in
    /// method are kept; changing those needs a new profile.
    pub fn with_settings(&self, settings: &RemoteAccessSettings) -> Result<Self, ImportError> {
        if settings.remote_protocol != self.document.protocol.model() {
            return Err(error("Import a new profile to change its VPN protocol."));
        }
        let mut document = self.document.clone();
        document.server = settings.server.trim().to_owned();
        document.dns_servers = settings
            .dns_servers
            .iter()
            .map(|server| server.trim().to_owned())
            .filter(|server| !server.is_empty())
            .collect();
        document.mtu = settings.mtu;
        match (&mut document.ikev2, &settings.remote_id) {
            (Some(ikev2), remote_id) => {
                ikev2.remote_id = remote_id
                    .as_ref()
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty());
            }
            (None, Some(_)) => return Err(error("Only IKEv2 profiles have a server identity.")),
            (None, None) => {}
        }
        if self.document.protocol == RemoteProtocol::Sstp {
            let port = settings
                .port
                .ok_or_else(|| error("Enter the server's port."))?;
            document.sstp = Some(SstpDocument {
                port,
                ca_certificates: document
                    .sstp
                    .map(|sstp| sstp.ca_certificates)
                    .unwrap_or_default(),
                certificate_sha256: settings
                    .certificate_sha256
                    .clone()
                    .filter(|text| !text.trim().is_empty()),
            });
        } else if settings.certificate_sha256.is_some()
            || (settings.port.is_some() && document.openconnect.is_none())
        {
            return Err(error("Only SSTP profiles have SSTP settings."));
        }
        match (&mut document.openconnect, &settings.openconnect) {
            (Some(section), Some(edited)) if section.sign_in == edited.sign_in => {
                section.port = settings
                    .port
                    .ok_or_else(|| error("Enter the server's port."))?;
                section.path = edited.path.clone();
                section.auth_group = edited.auth_group.clone();
                section.public_key_pin = edited.public_key_pin.clone();
                section.sign_in_sites = edited.sign_in_sites.clone();
                section.dtls = edited.dtls;
            }
            (None, None) => {}
            _ => {
                return Err(error("Import a new profile to change how it signs in."));
            }
        }
        // Turning DTLS on in an edit is its consent.
        let dtls = document
            .openconnect
            .as_ref()
            .is_some_and(|section| section.dtls);
        Self::from_document(document, dtls || !self.legacy.is_empty())
    }
}

fn tls_port(document: &Document) -> Option<u16> {
    if document.protocol == RemoteProtocol::Sstp {
        return Some(document.sstp.as_ref().map_or(SSTP_PORT, |sstp| sstp.port));
    }
    document.openconnect.as_ref().map(|section| section.port)
}

fn host_and_port(server: &Server, tls_port: Option<u16>) -> String {
    match tls_port {
        // These servers have no IPv6 address, which would need brackets.
        Some(port) if port != openconnect::PORT => format!("{}:{port}", server.host()),
        _ => server.host(),
    }
}

/// The authorities of `texts`, at most 16, each usable as one.
fn trusted_authorities(
    texts: &[String],
    ca_der: &mut Vec<Vec<u8>>,
    dates: &mut Vec<pem::Dates>,
) -> Result<(), ImportError> {
    for text in texts {
        for (der, validity) in pem::certificates(text)? {
            pem::check_authority(&der)?;
            ca_der.push(der);
            dates.push(validity);
        }
        if ca_der.len() > 16 {
            return Err(error("Use at most 16 CA certificates."));
        }
    }
    Ok(())
}

/// 32 bytes as hexadecimal, bare or with a colon between every two digits as
/// OpenSSL and browsers print them.
fn fingerprint(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let digits = if text.contains(':') {
        let pairs: Vec<&str> = text.split(':').collect();
        if pairs.iter().any(|pair| pair.len() != 2) {
            return None;
        }
        pairs.concat()
    } else {
        text.to_owned()
    };
    if digits.len() != 64 || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    let mut hash = [0; 32];
    for (byte, pair) in hash.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(hash)
}

fn parse_server(value: &str) -> Result<Server, ImportError> {
    let value = value.trim();
    let bad = || error("Enter the server as a name such as vpn.example.com, or an IP address.");
    if let Ok(address) = value.parse::<IpAddr>() {
        if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
            return Err(bad());
        }
        return Ok(Server::Address(address));
    }
    let name = value.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.contains('.') && name != "localhost" {
        return Err(bad());
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(bad());
        }
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Err(bad());
    }
    Ok(Server::Name(name.to_ascii_lowercase()))
}

fn usable_dns(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// strongSwan identities are free text but go into configuration; keep them
/// printable and short.
fn check_identity(id: &str) -> Result<(), ImportError> {
    if id.is_empty()
        || id.len() > MAX_IDENTITY_BYTES
        || !displayable(id)
        || id.contains(['"', '\\'])
    {
        return Err(error(
            "An IKEv2 identity must be printable text without quotes or backslashes.",
        ));
    }
    Ok(())
}

/// The server must prove one identity. strongSwan reads several forms as many
/// identities, or as any, and would then accept every certificate the
/// authorities vouch for (`identification_create_from_string`): `%any`, the
/// unspecified addresses, wildcards, and address networks and ranges. A
/// numeric type (`{1}:`) or a hexadecimal value (`fqdn:#2a`) can hide one.
fn check_remote_identity(id: &str) -> Result<(), ImportError> {
    let id = id.trim().to_ascii_lowercase();
    let several = ["ipv4net:", "ipv6net:", "ipv4range:", "ipv6range:"];
    if id.starts_with(['%', '{'])
        || id.contains('*')
        || id.contains(":#")
        || several.iter().any(|prefix| id.starts_with(prefix))
        || id
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_unspecified())
        || id
            .split_once(['/', '-'])
            .is_some_and(|(address, _)| address.parse::<IpAddr>().is_ok())
    {
        return Err(error(
            "Set the server ID to the server's name, address or certificate subject.",
        ));
    }
    Ok(())
}

fn check_psk(psk: Option<&str>) -> Result<(), ImportError> {
    match psk {
        Some(psk) if !psk.is_empty() && psk.len() <= MAX_PSK_BYTES => {
            if psk.chars().any(char::is_control) {
                Err(error("The pre-shared key has control characters."))
            } else {
                Ok(())
            }
        }
        _ => Err(error("Enter a pre-shared key of 1 to 255 characters.")),
    }
}

/// What an accepted algorithm name does in a proposal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A cipher that also proves its data whole (AEAD).
    Combined,
    /// A cipher that leaves that to an integrity algorithm.
    Cipher,
    Integrity,
    Prf,
    Group,
    Sequence,
}

fn part(algorithm: &str) -> Part {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| algorithm.starts_with(prefix));
    if algorithm.contains("gcm") || algorithm.contains("ccm") || starts(&["chacha20"]) {
        Part::Combined
    } else if starts(&["prf"]) {
        Part::Prf
    } else if starts(&["sha", "aesxcbc", "aescmac"]) {
        Part::Integrity
    } else if starts(&["aes", "camellia", "3des"]) {
        Part::Cipher
    } else if starts(&["esn", "noesn"]) {
        Part::Sequence
    } else {
        Part::Group
    }
}

/// Whether what the proposal's algorithms agree on is always both encrypted and
/// protected against changes. strongSwan accepts an ESP proposal that is not
/// (`check_proposal`), and drops the other incomplete ones.
fn complete(algorithms: &[&str], ike: bool) -> bool {
    let has = |wanted| {
        algorithms
            .iter()
            .any(|&algorithm| part(algorithm) == wanted)
    };
    // The server chooses the cipher: with both kinds it could choose the one
    // that leaves the integrity algorithm out.
    let protected = match (has(Part::Combined), has(Part::Cipher)) {
        (true, false) => true,
        (false, true) => has(Part::Integrity),
        _ => false,
    };
    protected && (!ike || (has(Part::Group) && (has(Part::Prf) || has(Part::Integrity))))
}

fn check_proposals(
    proposals: &[String],
    ike: bool,
    legacy: &mut Vec<&'static str>,
) -> Result<(), ImportError> {
    if proposals.len() > MAX_PROPOSALS {
        return Err(error("Use at most 16 proposals."));
    }
    for proposal in proposals {
        let tokens: Vec<_> = proposal.split('-').collect();
        if proposal.len() > 128
            || tokens.len() < if ike { 2 } else { 1 }
            || tokens.iter().any(|token| {
                token.is_empty()
                    || !token
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
        {
            return Err(error(
                "Write each proposal in strongSwan's form, such as aes256gcm16-prfsha256-ecp256.",
            ));
        }
        for &token in &tokens {
            if let Some(&name) = LEGACY_ALGORITHMS.iter().find(|&&name| name == token) {
                if !legacy.contains(&name) {
                    legacy.push(name);
                }
            } else if !ALGORITHMS.contains(&token) {
                return Err(error("A proposal names an algorithm that is not accepted."));
            }
        }
        if !complete(&tokens, ike) {
            return Err(error(if ike {
                "Each IKE proposal needs a cipher, an integrity algorithm or PRF, and a key exchange group."
            } else {
                "Each ESP proposal needs a cipher with integrity, such as aes256gcm16 or aes256-sha256."
            }));
        }
    }
    Ok(())
}

/// Windows dials an IKEv2 server by the identity its certificate must carry
/// and pins a name to the server's address in the hosts file, so the
/// identity is the server's own: its address, or its DNS name of at most 128
/// characters.
fn windows_identity(identity: &str, server: &Server) -> bool {
    if let Ok(address) = identity.parse::<IpAddr>() {
        return server.address().is_none_or(|server| server == address);
    }
    let name = identity.trim_end_matches('.');
    matches!(server, Server::Name(server) if server.eq_ignore_ascii_case(name))
        && name.len() <= MAX_WINDOWS_PHONE
        && dns_name(name)
}

/// Whether this is a whole DNS name, with at least one dot.
fn dns_name(name: &str) -> bool {
    name.len() <= 253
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

/// Whether a PPP or EAP username or password can be passed on safely: pppd
/// reads options as quoted words, so quotes, backslashes and control
/// characters are refused rather than escaped.
pub fn credential_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CREDENTIAL_BYTES
        && !value
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
}

/// The IPv4 server address for the PPP protocols after any lookup.
pub fn ipv4_server(address: IpAddr) -> Option<Ipv4Addr> {
    match address {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}
