//! The options an edit can change: their bounds, and their two forms, the
//! profile's directives and the settings the desktop shows.
use super::*;
use crate::{
    authentication::displayable,
    model::{
        MssfixMode, OpenVpnAdvanced, OpenVpnMssfix, OpenVpnProxySettings, OpenVpnServerName,
        OpenVpnWebSignIn, ProxySignIn, ServerNameKind, SettingsField, TlsVersion,
    },
    openvpn::{proxy::HttpProxy, web_sign_in::providers},
    policy::usable_unicast,
};
use std::ops::RangeInclusive;

pub(super) type Options = BTreeMap<String, Vec<Zeroizing<String>>>;

/// TUN MTU window. 1280 is the IPv6 minimum: the profile cannot know whether
/// the server will assign IPv6, and a smaller MTU would refuse that tunnel.
/// Above 1500 only enlarges packets, which is never what a profile needs.
pub(super) const TUN_MTU: RangeInclusive<u32> = 1280..=1500;
/// OpenVPN 3 Core's own mssfix floor; the ceiling matches the TUN window.
pub(super) const MSSFIX: RangeInclusive<u32> = 576..=1500;
/// Shorter renewals load the server and leave no time for a slow handshake.
/// Core drops a key at twice this age, so none lives longer than a day.
const RENEGOTIATE: RangeInclusive<u32> = 300..=43_200;
/// What other clients take too: a longer time, or 0 to leave it to the server.
const RENEGOTIATE_READ: RangeInclusive<u32> = 300..=86_400;
/// One attempt's wait; the controller's own deadline follows it.
const CONNECT_TIMEOUT: RangeInclusive<u32> = 5..=120;
/// Servers usually ping every 10 seconds; less than two pings is no silence.
const SILENCE: RangeInclusive<u32> = 20..=600;
/// Core reads at most this much of `verify-x509-name`.
const SERVER_NAME_BYTES: usize = 256;

/// The directives [`write`] owns; an edit replaces them all.
pub(super) const OWNED: [&str; 15] = [
    "remote",
    "remote-random",
    "remote-random-hostname",
    "http-proxy",
    "data-ciphers",
    "cipher",
    "auth",
    "tls-version-min",
    "verify-x509-name",
    "tun-mtu",
    "mssfix",
    "reneg-sec",
    "server-poll-timeout",
    "ping-restart",
    "push-peer-info",
];
/// The controller's own work, which the engine must not repeat.
pub(super) const CONTROLLER_ONLY: [&str; 3] =
    ["remote-random", "remote-random-hostname", "http-proxy"];

/// A canonical decimal in `range`: digits only, no sign or leading zero, so the
/// stored text reparses identically and Core reads the same number.
pub(super) fn decimal(value: &str, range: RangeInclusive<u32>) -> bool {
    !value.starts_with('0')
        && value.len() <= 5
        && value.bytes().all(|b| b.is_ascii_digit())
        && value.parse().is_ok_and(|n| range.contains(&n))
}

pub(super) fn renegotiate(value: &str) -> bool {
    value == "0" || decimal(value, RENEGOTIATE_READ)
}
/// Our longest time, for a readable value that asks for more or for none.
pub(super) fn latest_renewal(value: &str) -> Option<String> {
    (!decimal(value, RENEGOTIATE)).then(|| RENEGOTIATE.end().to_string())
}
pub(super) fn connect_timeout(value: &str) -> bool {
    decimal(value, CONNECT_TIMEOUT)
}
pub(super) fn silence(value: &str) -> bool {
    decimal(value, SILENCE)
}
pub(super) fn server_name(args: &[Zeroizing<String>]) -> bool {
    (1..=2).contains(&args.len())
        && !args[0].is_empty()
        && args[0].len() <= SERVER_NAME_BYTES
        && displayable(&args[0])
        && args
            .get(1)
            .is_none_or(|kind| matches!(kind.as_str(), "subject" | "name" | "name-prefix"))
}

/// `http-proxy host port [sign-in]` in the stored form, whose sign-in is
/// absent, `auto-nct` (Digest) or `auto` (Digest, or Basic with consent).
pub(super) fn proxy(
    tokens: &[Zeroizing<String>],
    consents: &Consents,
) -> Result<HttpProxy, &'static str> {
    const ENDPOINT: &str = "Use an HTTP proxy's address or hostname and a port from 1 to 65535.";
    let args = &tokens[1..];
    if !(2..=3).contains(&args.len()) {
        return Err(ENDPOINT);
    }
    let host = args[0].as_str();
    let ipv6 = host.parse::<std::net::Ipv6Addr>().is_ok();
    let text = if ipv6 {
        format!("[{host}]:{}", args[1].as_str())
    } else {
        format!("{host}:{}", args[1].as_str())
    };
    let endpoint = parse_endpoint(&text).map_err(|_| ENDPOINT)?;
    if let Some(address) = endpoint.socket_addr().map(|socket| socket.ip()) {
        if address.is_loopback() {
            return Err("A proxy on this computer is not supported.");
        }
        if !usable_unicast(address) {
            return Err(ENDPOINT);
        }
    }
    let sign_in = match args.get(2).map(|value| value.as_str()) {
        None => ProxySignIn::None,
        Some("auto-nct") => ProxySignIn::Digest,
        Some("auto") if consents.proxy_basic_auth => ProxySignIn::Basic,
        Some("auto") => return Err("Basic proxy sign-in needs your consent."),
        Some(_) => return Err("Unsupported proxy sign-in."),
    };
    Ok(HttpProxy {
        remote: Remote {
            endpoint,
            transport: "tcp-client",
        },
        sign_in,
    })
}

/// What an imported `http-proxy` becomes in the stored form: a credentials
/// file is never read, and Basic is never switched on by a file.
pub(super) fn imported_proxy(
    tokens: &[Zeroizing<String>],
) -> Result<Vec<Zeroizing<String>>, &'static str> {
    let source = tokens.get(3).map(|value| value.as_str());
    let method = tokens.get(4).map(|value| value.as_str());
    if [source, method]
        .iter()
        .flatten()
        .any(|value| matches!(*value, "ntlm" | "ntlm2"))
    {
        return Err("NTLM proxy sign-in is not supported.");
    }
    let mut stored = tokens[..tokens.len().min(3)].to_vec();
    let digest = match (source, method) {
        (None | Some("none"), None) | (_, Some("none")) => false,
        // A sign-in method, or a credentials file.
        (Some(_), None | Some("digest" | "auto-nct" | "basic")) => true,
        _ => return Err("Unsupported proxy sign-in."),
    };
    if tokens.len() > 5 {
        return Err("Unsupported proxy sign-in.");
    }
    if digest {
        stored.push(Zeroizing::new("auto-nct".into()));
    }
    Ok(stored)
}

/// The stored form of what the user allowed for web sign-in. It is no
/// directive, so a file can never switch it on.
pub(super) fn web_sign_in(
    allowed: Option<&OpenVpnWebSignIn>,
) -> Result<Option<OpenVpnWebSignIn>, ImportError> {
    allowed
        .map(|allowed| {
            let sites = providers(&allowed.sites).map_err(|error| ImportError {
                field: Some(SettingsField::WebSignIn),
                ..ImportError::new(error.to_string())
            })?;
            Ok(OpenVpnWebSignIn {
                sites: sites.iter().map(ToString::to_string).collect(),
            })
        })
        .transpose()
}

/// The settings in checked `options`; web sign-in is none of them.
pub(super) fn read(options: &Options, proxy: Option<&HttpProxy>) -> OpenVpnAdvanced {
    let first = |name: &str| options.get(name).map(|tokens| tokens[1].as_str());
    let number = |name: &str| first(name).and_then(|value| value.parse().ok());
    let second = |name: &str| {
        options
            .get(name)
            .and_then(|tokens| tokens.get(2))
            .map(|value| value.as_str())
    };
    OpenVpnAdvanced {
        remote_random: options.contains_key("remote-random"),
        random_hostname: options.contains_key("remote-random-hostname"),
        proxy: proxy.map(|proxy| OpenVpnProxySettings {
            endpoint: proxy.remote.endpoint.to_string(),
            sign_in: proxy.sign_in,
        }),
        data_ciphers: first("data-ciphers")
            .map(|list| list.split(':').map(str::to_owned).collect())
            .unwrap_or_default(),
        cipher: first("cipher").map(str::to_owned),
        auth: first("auth").map(str::to_owned),
        tls_version_min: match first("tls-version-min") {
            Some("1.3") => TlsVersion::V1_3,
            _ => TlsVersion::V1_2,
        },
        server_name: first("verify-x509-name").map(|name| OpenVpnServerName {
            name: name.to_owned(),
            kind: match second("verify-x509-name") {
                Some("name") => ServerNameKind::Name,
                Some("name-prefix") => ServerNameKind::NamePrefix,
                _ => ServerNameKind::Subject,
            },
        }),
        tun_mtu: number("tun-mtu").and_then(|value: u32| value.try_into().ok()),
        mssfix: number("mssfix")
            .and_then(|value: u32| value.try_into().ok())
            .map(|size| OpenVpnMssfix {
                size,
                mode: match second("mssfix") {
                    Some("mtu") => MssfixMode::Mtu,
                    Some("fixed") => MssfixMode::Fixed,
                    _ => MssfixMode::Payload,
                },
            }),
        renegotiate_seconds: number("reneg-sec"),
        connect_timeout_seconds: number("server-poll-timeout"),
        silence_seconds: number("ping-restart"),
        push_peer_info: options.contains_key("push-peer-info"),
        web_sign_in: None,
    }
}

/// The setting that `option`, one of [`OWNED`], comes from.
pub(super) fn field(option: &str) -> Option<SettingsField> {
    Some(match option {
        "http-proxy" => SettingsField::Proxy,
        "verify-x509-name" => SettingsField::ServerName,
        "data-ciphers" => SettingsField::DataCiphers,
        "cipher" => SettingsField::Cipher,
        "auth" => SettingsField::Auth,
        "tun-mtu" => SettingsField::TunMtu,
        "mssfix" => SettingsField::Mssfix,
        "reneg-sec" => SettingsField::RenegotiateSeconds,
        "server-poll-timeout" => SettingsField::ConnectTimeoutSeconds,
        "ping-restart" => SettingsField::SilenceSeconds,
        _ => return None,
    })
}

/// Appends `settings` as directives. Values are checked here so a refusal can
/// name the field; the import allowlist still decides over the result.
pub(super) fn write(settings: &OpenVpnAdvanced, source: &mut String) -> Result<(), ImportError> {
    let refused = |field: SettingsField, message: &str| ImportError {
        field: Some(field),
        ..ImportError::new(message)
    };
    let mut line = |name: &str, args: &[&str]| {
        source.push_str(name);
        for arg in args {
            source.push(' ');
            lex::quote(arg, source);
        }
        source.push('\n');
    };
    for (on, name) in [
        (settings.remote_random, "remote-random"),
        (settings.random_hostname, "remote-random-hostname"),
        (settings.push_peer_info, "push-peer-info"),
    ] {
        if on {
            line(name, &[]);
        }
    }
    if let Some(proxy) = &settings.proxy {
        let endpoint = (proxy.endpoint.len() <= 300)
            .then(|| parse_endpoint(proxy.endpoint.trim()).ok())
            .flatten()
            .ok_or_else(|| {
                refused(
                    SettingsField::Proxy,
                    "Use an HTTP proxy's address or hostname with its port.",
                )
            })?;
        let (host, port) = (endpoint.host().to_owned(), endpoint.port().to_string());
        match proxy.sign_in {
            ProxySignIn::None => line("http-proxy", &[&host, &port]),
            ProxySignIn::Digest => line("http-proxy", &[&host, &port, "auto-nct"]),
            ProxySignIn::Basic => line("http-proxy", &[&host, &port, "auto"]),
        }
    }
    let known = |value: &str| aead(value) || legacy_cipher(value).is_some();
    if !settings.data_ciphers.iter().all(|value| known(value)) {
        return Err(refused(
            SettingsField::DataCiphers,
            "Choose supported data ciphers.",
        ));
    }
    if !settings.cipher.iter().all(|value| known(value)) {
        return Err(refused(SettingsField::Cipher, "Choose a supported cipher."));
    }
    if !settings.data_ciphers.is_empty() {
        line("data-ciphers", &[&settings.data_ciphers.join(":")]);
    }
    if let Some(cipher) = &settings.cipher {
        line("cipher", &[cipher]);
    }
    if let Some(auth) = &settings.auth {
        if !matches!(auth.as_str(), "SHA1" | "SHA256" | "SHA384" | "SHA512") {
            return Err(refused(
                SettingsField::Auth,
                "Choose a supported packet authentication.",
            ));
        }
        line("auth", &[auth]);
    }
    line(
        "tls-version-min",
        &[match settings.tls_version_min {
            TlsVersion::V1_2 => "1.2",
            TlsVersion::V1_3 => "1.3",
        }],
    );
    if let Some(server) = &settings.server_name {
        if server.name.is_empty()
            || server.name.len() > SERVER_NAME_BYTES
            || !displayable(&server.name)
        {
            return Err(refused(
                SettingsField::ServerName,
                "Use a certificate name of 1 to 256 bytes without control characters.",
            ));
        }
        match server.kind {
            // What the option means without a kind.
            ServerNameKind::Subject => line("verify-x509-name", &[&server.name]),
            ServerNameKind::Name => line("verify-x509-name", &[&server.name, "name"]),
            ServerNameKind::NamePrefix => {
                line("verify-x509-name", &[&server.name, "name-prefix"]);
            }
        }
    }
    for (name, field, value, valid, message) in [
        (
            "tun-mtu",
            SettingsField::TunMtu,
            settings.tun_mtu.map(u32::from),
            (|value| TUN_MTU.contains(&value)) as fn(u32) -> bool,
            "Use a tunnel MTU from 1280 to 1500.",
        ),
        (
            "reneg-sec",
            SettingsField::RenegotiateSeconds,
            settings.renegotiate_seconds,
            |value| RENEGOTIATE.contains(&value),
            "Renew keys every 300 to 43200 seconds.",
        ),
        (
            "server-poll-timeout",
            SettingsField::ConnectTimeoutSeconds,
            settings.connect_timeout_seconds,
            |value| CONNECT_TIMEOUT.contains(&value),
            "Use a connect timeout from 5 to 120 seconds.",
        ),
        (
            "ping-restart",
            SettingsField::SilenceSeconds,
            settings.silence_seconds,
            |value| SILENCE.contains(&value),
            "Reconnect after 20 to 600 seconds of silence.",
        ),
    ] {
        if let Some(value) = value {
            if !valid(value) {
                return Err(refused(field, message));
            }
            line(name, &[&value.to_string()]);
        }
    }
    if let Some(mssfix) = &settings.mssfix {
        if !MSSFIX.contains(&u32::from(mssfix.size)) {
            return Err(refused(
                SettingsField::Mssfix,
                "Use an MSS from 576 to 1500.",
            ));
        }
        let size = mssfix.size.to_string();
        match mssfix.mode {
            MssfixMode::Payload => line("mssfix", &[&size]),
            MssfixMode::Mtu => line("mssfix", &[&size, "mtu"]),
            MssfixMode::Fixed => line("mssfix", &[&size, "fixed"]),
        }
    }
    Ok(())
}
