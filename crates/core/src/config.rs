//! Parse untrusted profiles without reading paths, executing hooks, or exposing keys.
use crate::model::{ProfileSummary, Protocol, RoutingMode, SettingsField};
use crate::wireguard::{Endpoint, WireGuardConfig, WireGuardPeer};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_PROFILE_BYTES: usize = 256 * 1024;
const MAX_PEERS: usize = 64;

/// Why a profile or an edit is refused, in fixed words: never the input's.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("{}{message}", place(.line, .option))]
pub struct ImportError {
    pub message: String,
    /// OpenVPN: the line at fault.
    pub line: Option<usize>,
    /// OpenVPN: the option on that line, from our own list of names.
    pub option: Option<&'static str>,
    /// The setting at fault in an edit.
    pub field: Option<SettingsField>,
}

impl ImportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            line: None,
            option: None,
            field: None,
        }
    }
}

fn place(line: &Option<usize>, option: &Option<&'static str>) -> String {
    match (line, option) {
        (Some(line), Some(option)) => format!("OpenVPN line {line}, {option}: "),
        (Some(line), None) => format!("OpenVPN line {line}: "),
        _ => String::new(),
    }
}

fn error(message: impl Into<String>) -> ImportError {
    ImportError::new(message)
}

pub struct ValidatedProfile {
    pub summary: ProfileSummary,
    pub source: Zeroizing<String>,
    pub wireguard: WireGuardConfig,
}

#[derive(Default)]
struct Peer {
    public_key: Option<String>,
    preshared_key: Option<Zeroizing<String>>,
    endpoint: Option<Endpoint>,
    persistent_keepalive: Option<u16>,
    routes: Vec<IpNet>,
    seen: HashSet<String>,
}

/// Only the documented WireGuard subset is accepted. The original profile is secret data.
pub fn parse_profile(source: Zeroizing<String>) -> Result<ValidatedProfile, ImportError> {
    if source.len() > MAX_PROFILE_BYTES {
        return Err(error("Profile is too large. The limit is 256 KiB."));
    }
    if source
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(error("Profile contains unsupported control characters."));
    }
    let first = source
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .find(|line| !line.is_empty());
    if first != Some("[Interface]") {
        return Err(error(
            "Choose a WireGuard .conf profile beginning with [Interface]. OpenVPN import is not available in this build.",
        ));
    }

    let mut interface_seen = false;
    let mut fields = HashSet::new();
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut search: Vec<String> = Vec::new();
    let mut peers: Vec<Peer> = Vec::new();
    let mut private_key = None;
    let mut mtu = None;
    let mut listen_port = None;

    for (index, raw) in source.trim_start_matches('\u{feff}').lines().enumerate() {
        let number = index + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[Interface]" {
            if interface_seen {
                return Err(error(format!(
                    "Line {number}: only one [Interface] section is allowed."
                )));
            }
            interface_seen = true;
            continue;
        }
        if line == "[Peer]" {
            if peers.len() >= MAX_PEERS {
                return Err(error("A profile can contain at most 64 peers."));
            }
            peers.push(Peer::default());
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            error(format!(
                "Line {number}: expected a setting in the form Name = Value."
            ))
        })?;
        let (key, value) = (key.trim(), value.trim());
        // Never echo untrusted setting names or values: either can contain a credential.
        let bad = || {
            error(format!(
                "Line {number}: this setting is unsupported or has an invalid value. Check the supported profile format."
            ))
        };
        if value.is_empty() {
            return Err(bad());
        }
        if matches!(
            key,
            "PreUp" | "PostUp" | "PreDown" | "PostDown" | "SaveConfig"
        ) {
            return Err(error(format!(
                "Line {number}: executable hooks and automatic config rewriting are not allowed. Remove this setting before importing."
            )));
        }
        if let Some(peer) = peers.last_mut() {
            if !matches!(
                key,
                "PublicKey" | "PresharedKey" | "Endpoint" | "AllowedIPs" | "PersistentKeepalive"
            ) {
                return Err(bad());
            }
            if key != "AllowedIPs" && !peer.seen.insert(key.to_owned()) {
                return Err(error(format!("Line {number}: duplicate peer setting.")));
            }
            match key {
                "PublicKey" => {
                    validate_key(value).map_err(|_| bad())?;
                    peer.public_key = Some(value.into());
                }
                "PresharedKey" => {
                    validate_key(value).map_err(|_| bad())?;
                    peer.preshared_key = Some(Zeroizing::new(value.into()));
                }
                "Endpoint" => {
                    peer.endpoint = Some(parse_endpoint(value).map_err(|_| bad())?);
                }
                "AllowedIPs" => {
                    for part in value.split(',') {
                        peer.routes
                            .push(part.trim().parse::<IpNet>().map_err(|_| bad())?.trunc());
                    }
                }
                "PersistentKeepalive" => {
                    peer.persistent_keepalive = Some(value.parse::<u16>().map_err(|_| bad())?);
                }
                _ => unreachable!(),
            }
        } else {
            if !matches!(key, "PrivateKey" | "Address" | "DNS" | "MTU" | "ListenPort") {
                return Err(bad());
            }
            if !matches!(key, "Address" | "DNS") && !fields.insert(key.to_owned()) {
                return Err(error(format!(
                    "Line {number}: duplicate interface setting."
                )));
            }
            match key {
                "PrivateKey" => {
                    validate_key(value).map_err(|_| bad())?;
                    private_key = Some(Zeroizing::new(value.into()));
                }
                "Address" => {
                    for part in value.split(',') {
                        addresses.push(part.trim().parse::<IpNet>().map_err(|_| bad())?);
                    }
                }
                // Like wg-quick, an entry that is not an address is a search
                // domain: its names are looked up through the tunnel.
                "DNS" => {
                    for part in value.split(',') {
                        let part = part.trim();
                        match part.parse::<IpAddr>() {
                            Ok(address) => dns.push(address),
                            Err(_) => {
                                let domain = crate::domain::DomainPattern::parse(part)
                                    .ok()
                                    .filter(|pattern| !pattern.subdomains_only())
                                    .ok_or_else(bad)?;
                                if search.len() >= crate::domain::MAX_AUTOMATIC {
                                    return Err(bad());
                                }
                                search.push(domain.name().to_owned());
                            }
                        }
                    }
                }
                "MTU" => {
                    let parsed_mtu = value.parse::<u16>().map_err(|_| bad())?;
                    if !(576..=9000).contains(&parsed_mtu) {
                        return Err(bad());
                    }
                    mtu = Some(parsed_mtu);
                }
                "ListenPort" => {
                    listen_port = Some(value.parse::<u16>().map_err(|_| bad())?);
                }
                _ => unreachable!(),
            }
        }
    }
    if private_key.is_none() {
        return Err(error("The interface is missing its private key."));
    }
    if addresses.is_empty() {
        return Err(error(
            "Add at least one interface address with a prefix, such as 10.0.0.2/32.",
        ));
    }
    if peers.is_empty() {
        return Err(error("Add at least one [Peer] section."));
    }
    let mut public_keys = HashSet::new();
    let mut routes = Vec::new();
    let mut endpoints = Vec::new();
    for (index, peer) in peers.iter().enumerate() {
        let n = index + 1;
        let public_key = peer
            .public_key
            .as_ref()
            .ok_or_else(|| error(format!("Peer {n} is missing its public key.")))?;
        if !public_keys.insert(public_key) {
            return Err(error(
                "Two peers use the same public key. Merge or remove the duplicate peer.",
            ));
        }
        if peer.routes.is_empty() {
            return Err(error(format!(
                "Peer {n} needs at least one AllowedIPs route."
            )));
        }
        let endpoint = peer.endpoint.as_ref().ok_or_else(|| {
            error(format!(
                "Peer {n} needs an endpoint for this client to initiate a connection."
            ))
        })?;
        endpoints.push(endpoint.to_string());
        routes.extend(peer.routes.iter().copied());
    }
    routes.sort();
    routes.dedup();
    let v4_default = routes.iter().any(|r| r.to_string() == "0.0.0.0/0");
    let v6_default = routes.iter().any(|r| r.to_string() == "::/0");
    let routing = match (v4_default, v6_default) {
        (true, true) => RoutingMode::Full,
        (true, false) => RoutingMode::Ipv4Only,
        (false, true) => RoutingMode::Ipv6Only,
        (false, false) => RoutingMode::Split,
    };
    let mut warnings = Vec::new();
    if dns.is_empty() {
        warnings.push("No DNS server is specified. Choose a DNS policy before connecting.".into());
    }
    if routing == RoutingMode::Ipv4Only {
        warnings.push(
            "Only IPv4 has a default route. MasterVPN blocks IPv6 while connected so it cannot bypass the tunnel."
                .into(),
        );
    }
    if routing == RoutingMode::Ipv6Only {
        warnings.push(
            "Only IPv6 has a default route. IPv4 protection must be configured before connecting."
                .into(),
        );
    }
    if peers.len() > 1 {
        warnings.push(
            "This profile has multiple peers. Engine compatibility still needs verification."
                .into(),
        );
    }

    Ok(ValidatedProfile {
        summary: ProfileSummary {
            protocol: Protocol::WireGuard,
            addresses: addresses.iter().map(ToString::to_string).collect(),
            endpoints,
            dns_servers: dns.iter().map(ToString::to_string).collect(),
            routes: routes.iter().map(ToString::to_string).collect(),
            peer_count: peers.len() as u32,
            routing,
            warnings,
            legacy_crypto: false,
            proxy: None,
            random_server: false,
            web_sign_in: None,
            shared_key: false,
        },
        source,
        wireguard: WireGuardConfig {
            private_key: private_key.unwrap(),
            addresses,
            dns_servers: dns,
            dns_search_domains: search,
            mtu,
            listen_port,
            peers: peers
                .into_iter()
                .map(|mut peer| {
                    peer.routes.sort();
                    peer.routes.dedup();
                    WireGuardPeer {
                        public_key: peer.public_key.unwrap(),
                        preshared_key: peer.preshared_key,
                        endpoint: peer.endpoint.unwrap(),
                        allowed_ips: peer.routes,
                        persistent_keepalive: peer.persistent_keepalive,
                    }
                })
                .collect(),
        },
    })
}

fn validate_key(value: &str) -> Result<(), ()> {
    let decoded = Zeroizing::new(STANDARD.decode(value).map_err(|_| ())?);
    if decoded.len() != 32 || decoded.iter().all(|b| *b == 0) {
        return Err(());
    }
    Ok(())
}

pub(crate) fn parse_endpoint(value: &str) -> Result<Endpoint, ()> {
    let (host, port) = value.rsplit_once(':').ok_or(())?;
    let port = port.parse::<u16>().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    let address = if host.starts_with('[') && host.ends_with(']') {
        Some(IpAddr::V6(host[1..host.len() - 1].parse().map_err(|_| ())?))
    } else if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
        Some(IpAddr::V4(address))
    } else {
        if host.len() > 253 || host.is_empty() {
            return Err(());
        }
        for label in host.trim_end_matches('.').split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(());
            }
        }
        None
    };
    let socket = address.map(|address| SocketAddr::new(address, port));
    let host = socket
        .map(|socket| socket.ip().to_string())
        .unwrap_or_else(|| host.to_ascii_lowercase());
    Ok(Endpoint { host, port, socket })
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../../../tests/fixtures/wireguard-test.conf");
    fn parse(text: &str) -> Result<ValidatedProfile, ImportError> {
        parse_profile(Zeroizing::new(text.into()))
    }

    #[test]
    fn previews_dual_stack_without_disclosing_keys() {
        let profile = parse(FIXTURE).unwrap();
        assert_eq!(profile.summary.routing, RoutingMode::Full);
        assert_eq!(profile.summary.addresses, ["10.8.0.2/32", "fd00::2/128"]);
        let json = serde_json::to_string(&profile.summary).unwrap();
        assert!(!json.contains("AQEBA"));
        assert!(!json.contains("PrivateKey"));
        assert!(profile.summary.warnings.is_empty());
    }

    #[test]
    fn rejects_hooks_unknown_settings_and_duplicate_keys() {
        for setting in [
            "PostUp = touch /tmp/unsafe",
            "PreDown = run",
            "Table = off",
            "PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "SecretValue = credential",
        ] {
            let text = FIXTURE.replace("[Peer]", &format!("{setting}\n[Peer]"));
            assert!(parse(&text).is_err(), "accepted {setting}");
        }
    }

    #[test]
    fn rejects_malformed_or_incomplete_profiles_without_echoing_secrets() {
        for text in [
            String::new(),
            "client\ndev tun".into(),
            FIXTURE.replace(
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "VERY_PRIVATE_SECRET",
            ),
            FIXTURE.replace(
                "Endpoint = vpn.example.com:51820",
                "Endpoint = host;command:51820",
            ),
            FIXTURE.replace("[Peer]", "[Something]"),
            FIXTURE.replace("10.8.0.2/32", "10.8.0.2/99"),
            "x".repeat(MAX_PROFILE_BYTES + 1),
        ] {
            let err = parse(&text).err().expect("profile should be invalid");
            assert!(!err.to_string().contains("VERY_PRIVATE_SECRET"));
        }
    }

    #[test]
    fn accepts_crlf_comments_and_bracketed_ipv6_endpoint() {
        let text = FIXTURE
            .replace("vpn.example.com:51820", "[2001:db8::1]:51820")
            .replace('\n', "\r\n");
        assert!(parse(&format!("\u{feff}# comment\n{text}")).is_ok());
    }

    #[test]
    fn reports_partial_default_routes_and_missing_dns() {
        let text = FIXTURE
            .replace("0.0.0.0/0, ::/0", "0.0.0.0/0")
            .replace("DNS = 10.8.0.1\n", "");
        let profile = parse(&text).unwrap();
        assert_eq!(profile.summary.routing, RoutingMode::Ipv4Only);
        assert_eq!(profile.summary.warnings.len(), 2);
        let text = FIXTURE.replace("0.0.0.0/0, ::/0", "10.10.0.8/16");
        assert_eq!(parse(&text).unwrap().summary.routes, ["10.10.0.0/16"]);
    }

    #[test]
    fn dns_names_are_search_domains_like_wg_quick() {
        let profile = parse(&FIXTURE.replace(
            "DNS = 10.8.0.1\n",
            "DNS = 10.8.0.1, corp.example, Lab.Example.\n",
        ))
        .unwrap();
        assert_eq!(
            profile.wireguard.dns_servers(),
            &["10.8.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            profile.wireguard.dns_search_domains(),
            ["corp.example", "lab.example"]
        );
        // Editing keeps them on the DNS line.
        let settings = profile.wireguard.settings();
        assert_eq!(
            settings.dns_servers,
            ["10.8.0.1", "corp.example", "lab.example"]
        );
        let edited = profile.wireguard.with_settings(&settings).unwrap();
        assert_eq!(
            edited.wireguard.dns_search_domains(),
            ["corp.example", "lab.example"]
        );
        for bad in ["*.corp.example", "corp..example", "10.8.0.1/32"] {
            assert!(
                parse(&FIXTURE.replace("DNS = 10.8.0.1\n", &format!("DNS = {bad}\n"))).is_err()
            );
        }
    }
}
