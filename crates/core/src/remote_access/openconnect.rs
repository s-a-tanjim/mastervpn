//! The TLS VPNs that the `openconnect` program connects: Cisco AnyConnect
//! (and ocserv), Palo Alto GlobalProtect and Fortinet SSL VPN. Here are their
//! profile section, and the report `openconnect` sends the controller about
//! the tunnel, every value of which the VPN server chose.
pub mod channel;

use super::{ImportError, RemoteProtocol, error, pem, trusted_authorities};
use crate::{
    authentication::displayable,
    domain::MAX_AUTOMATIC,
    openvpn::web_sign_in::{MAX_URL_BYTES, PageRefusal, SignInPage, providers},
    policy::usable_unicast,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ts_rs::TS;
use zeroize::Zeroizing;

/// HTTPS, which carries the sign-in and, without DTLS, the tunnel.
pub const PORT: u16 = 443;
/// The one UDP port DTLS may use: a server that names another stays on TLS.
pub const DTLS_PORT: u16 = 443;
const MAX_PATH_BYTES: usize = 255;
const MAX_GROUP_BYTES: usize = 255;
const PIN_PREFIX: &str = "pin-sha256:";

/// How the user signs in. A server that asks for anything else is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum OpenConnectSignIn {
    #[default]
    Password,
    /// A password, then a one-time code.
    PasswordAndCode,
    /// The client certificate alone.
    Certificate,
    /// The server's page in the system's browser (AnyConnect only).
    Browser,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenConnectDocument {
    pub port: u16,
    /// The path of the server's address, without the first slash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The choice in the server's list of groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_group: Option<String>,
    pub sign_in: OpenConnectSignIn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<Zeroizing<String>>,
    /// PEM authorities the certificate must chain to, in place of the
    /// system's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_certificates: Vec<String>,
    /// The SHA-256 of the one public key accepted, in place of a chain and a
    /// name: `pin-sha256:` and its base64 form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pin: Option<String>,
    /// Sites the browser may reach outside the tunnel while signing in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_in_sites: Vec<String>,
    /// Lets the tunnel use DTLS too. The server alone chooses its cipher,
    /// AES-CBC with SHA-1 included, so this needs the legacy-crypto consent.
    #[serde(default)]
    pub dtls: bool,
}

/// What a checked section adds to its profile.
#[derive(Default)]
pub(super) struct Material {
    pub ca_der: Vec<Vec<u8>>,
    pub client: Option<(Vec<u8>, pem::PrivateKey)>,
    pub dates: Vec<pem::Dates>,
}

/// Checks a section and rewrites it in its canonical form.
pub(super) fn check(
    section: &mut OpenConnectDocument,
    protocol: RemoteProtocol,
) -> Result<Material, ImportError> {
    if section.port == 0 {
        return Err(error("The port must be between 1 and 65535."));
    }
    let any_connect = protocol == RemoteProtocol::AnyConnect;
    section.path = trimmed(section.path.take());
    section.auth_group = trimmed(section.auth_group.take());
    if !any_connect {
        // The others' UDP tunnels are ESP or a DTLS of their own, which the
        // guard does not admit.
        if section.path.is_some() || section.auth_group.is_some() || section.dtls {
            return Err(error(
                "Only AnyConnect profiles have a path, group or DTLS.",
            ));
        }
        if matches!(
            section.sign_in,
            OpenConnectSignIn::Certificate | OpenConnectSignIn::Browser
        ) || section.client_certificate.is_some()
            || section.client_key.is_some()
        {
            return Err(error(format!(
                "{} signs in with a username and password, and a one-time code.",
                protocol.label()
            )));
        }
    }
    if let Some(path) = &mut section.path {
        *path = path.trim_start_matches('/').to_owned();
        if path.is_empty()
            || path.len() > MAX_PATH_BYTES
            || !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte))
        {
            return Err(error(
                "Write the path with letters, digits and - . _ ~ / only.",
            ));
        }
    }
    if let Some(group) = &section.auth_group
        && (group.len() > MAX_GROUP_BYTES || !displayable(group))
    {
        return Err(error("The group must be at most 255 printable characters."));
    }
    let sites = providers(&section.sign_in_sites).map_err(|refusal| error(refusal.to_string()))?;
    if !sites.is_empty() && section.sign_in != OpenConnectSignIn::Browser {
        return Err(error("Only browser sign-in has sign-in sites."));
    }
    section.sign_in_sites = sites.iter().map(ToString::to_string).collect();

    let mut material = Material::default();
    trusted_authorities(
        &section.ca_certificates,
        &mut material.ca_der,
        &mut material.dates,
    )?;
    section.public_key_pin = trimmed(section.public_key_pin.take());
    if let Some(pin) = &mut section.public_key_pin {
        if !material.ca_der.is_empty() {
            return Err(error("Use a CA certificate or a public key pin, not both."));
        }
        *pin = canonical_pin(pin).ok_or_else(|| {
            error("Enter the server's public key pin: pin-sha256: and 44 base64 characters.")
        })?;
    }
    match (&section.client_certificate, &section.client_key) {
        (Some(_), Some(_)) if section.sign_in == OpenConnectSignIn::Browser => {
            return Err(error("Browser sign-in has no client certificate."));
        }
        (Some(certificate), Some(key)) => {
            let (der, dates, key) = pem::client_identity(certificate, key)?;
            material.dates.push(dates);
            material.client = Some((der, key));
        }
        (None, None) if section.sign_in != OpenConnectSignIn::Certificate => {}
        _ => {
            return Err(error(
                "Certificate sign-in needs a client certificate and its private key.",
            ));
        }
    }
    Ok(material)
}

fn trimmed(text: Option<String>) -> Option<String> {
    text.map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// openconnect accepts a shortened pin, which more than one key can match,
/// so all 32 bytes are required here.
fn canonical_pin(text: &str) -> Option<String> {
    let encoded = text.strip_prefix(PIN_PREFIX).unwrap_or(text);
    let hash = STANDARD.decode(encoded).ok()?;
    (hash.len() == 32).then(|| format!("{PIN_PREFIX}{}", STANDARD.encode(hash)))
}

/// Whether openconnect takes `value` whole from its configuration file, which
/// drops the white space around a value.
pub fn username_ok(value: &str) -> bool {
    super::credential_ok(value) && value.trim() == value
}

/// The longest report. openconnect's own limits on what it takes from the
/// server are higher; such a report is refused.
pub const MAX_REPORT: usize = 16 * 1024;
const MAX_DNS: usize = 8;
const TUNNEL: &str = "tunnel";
const SIGN_IN: &str = "sign-in";
/// The variables of openconnect's script interface that the controller uses.
/// Routes, the proxy script and the banner go no further than a count.
const FORWARDED: [&str; 12] = [
    "CISCO_DEF_DOMAIN",
    "CISCO_IPV6_SPLIT_EXC",
    "CISCO_IPV6_SPLIT_INC",
    "CISCO_SPLIT_DNS",
    "CISCO_SPLIT_EXC",
    "CISCO_SPLIT_INC",
    "INTERNAL_IP4_ADDRESS",
    "INTERNAL_IP4_DNS",
    "INTERNAL_IP4_MTU",
    "INTERNAL_IP6_ADDRESS",
    BANNER,
    PROXY,
];
const BANNER: &str = "CISCO_BANNER";
const PROXY: &str = "CISCO_PROXY_PAC";

/// The tunnel message for the variables openconnect gave its script; `None`
/// when a value cannot be one line of it.
pub fn tunnel_message(variable: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut message = format!("{TUNNEL}\n");
    for name in FORWARDED {
        let Some(mut value) = variable(name) else {
            continue;
        };
        if matches!(name, BANNER | PROXY) {
            value = value.len().to_string();
        }
        if value.chars().any(char::is_control) {
            return None;
        }
        message.push_str(&format!("{name}={value}\n"));
    }
    (message.len() <= MAX_REPORT).then_some(message)
}

/// The message for the page openconnect wants in a browser.
pub fn sign_in_message(url: &str) -> Option<String> {
    (url.len() <= MAX_URL_BYTES && !url.chars().any(char::is_control))
        .then(|| format!("{SIGN_IN}\n{url}\n"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Report {
    Tunnel(TunnelReport),
    SignIn(Result<SignInPage, PageRefusal>),
}

/// What the server assigns the tunnel. Its routes are counted only: the
/// user's selection alone decides what uses the tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelReport {
    /// At most one per family, as a single address.
    pub addresses: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    /// Unchecked names: `AutomaticNames` keeps the valid ones.
    pub domains: Vec<String>,
    pub mtu: u16,
    /// Networks the server routes, IPv4 then IPv6; none at all is everything.
    pub included: [u32; 2],
    pub excluded: [u32; 2],
    pub proxy_script: bool,
    /// The length of the server's banner.
    pub banner: usize,
}

impl TunnelReport {
    /// Whether the server gave the tunnel an address of the family and, when
    /// it routes only some networks, one of them is of the family.
    pub fn carries(&self, ipv4: bool) -> bool {
        self.addresses
            .iter()
            .any(|address| address.addr().is_ipv4() == ipv4)
            && (self.included == [0; 2] || self.included[usize::from(!ipv4)] > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("openconnect's report is malformed.")]
pub struct ReportError;

impl Report {
    pub fn parse(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > MAX_REPORT {
            return Err(ReportError);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ReportError)?;
        let text = text.strip_suffix('\n').ok_or(ReportError)?;
        let mut lines = text.split('\n');
        match lines.next() {
            Some(TUNNEL) => TunnelReport::parse(lines).map(Self::Tunnel),
            Some(SIGN_IN) => match (lines.next(), lines.next()) {
                (Some(url), None) => Ok(Self::SignIn(SignInPage::from_url(url))),
                _ => Err(ReportError),
            },
            _ => Err(ReportError),
        }
    }
}

impl TunnelReport {
    fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Self, ReportError> {
        let mut values = [None; FORWARDED.len()];
        for line in lines {
            let (name, value) = line.split_once('=').ok_or(ReportError)?;
            let index = FORWARDED
                .iter()
                .position(|known| *known == name)
                .ok_or(ReportError)?;
            if values[index].replace(value).is_some() || value.chars().any(char::is_control) {
                return Err(ReportError);
            }
        }
        let value = |name: &str| {
            let index = FORWARDED.iter().position(|known| *known == name)?;
            values[index].filter(|value| !value.is_empty())
        };
        let count =
            |name| value(name).map_or(Ok(0), |text| text.parse::<u32>().map_err(|_| ReportError));
        let mtu = value("INTERNAL_IP4_MTU")
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|mtu| *mtu >= 576)
            .ok_or(ReportError)?
            .min(1500) as u16;
        let mut addresses = Vec::new();
        if let Some(text) = value("INTERNAL_IP4_ADDRESS") {
            let address: Ipv4Addr = text.parse().map_err(|_| ReportError)?;
            addresses.push(IpNet::from(IpAddr::V4(address)));
        }
        if let Some(text) = value("INTERNAL_IP6_ADDRESS") {
            let address: Ipv6Addr = text.parse().map_err(|_| ReportError)?;
            // A link this small carries no IPv6.
            if mtu >= 1280 {
                addresses.push(IpNet::from(IpAddr::V6(address)));
            }
        }
        if addresses.is_empty()
            || !addresses
                .iter()
                .all(|address| usable_unicast(address.addr()))
        {
            return Err(ReportError);
        }
        let mut dns = Vec::new();
        for text in value("INTERNAL_IP4_DNS")
            .unwrap_or_default()
            .split_ascii_whitespace()
        {
            let address: IpAddr = text.parse().map_err(|_| ReportError)?;
            if !usable_unicast(address) || dns.len() == MAX_DNS {
                return Err(ReportError);
            }
            if !dns.contains(&address) {
                dns.push(address);
            }
        }
        let domains: Vec<String> = value("CISCO_SPLIT_DNS")
            .into_iter()
            .chain(value("CISCO_DEF_DOMAIN"))
            .flat_map(|names| names.split([',', ' ']))
            .filter(|name| !name.is_empty())
            .take(MAX_AUTOMATIC)
            .map(str::to_owned)
            .collect();
        Ok(Self {
            addresses,
            dns,
            domains,
            mtu,
            included: [count("CISCO_SPLIT_INC")?, count("CISCO_IPV6_SPLIT_INC")?],
            excluded: [count("CISCO_SPLIT_EXC")?, count("CISCO_IPV6_SPLIT_EXC")?],
            proxy_script: value(PROXY).is_some(),
            banner: count(BANNER)? as usize,
        })
    }
}
