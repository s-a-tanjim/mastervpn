use super::*;
use std::net::IpAddr;

/// Room for a random label and its dot before a server's name.
const PREFIXED_NAME_BYTES: usize = 253 - crate::openvpn::selection::PREFIX_BYTES;

/// Directives that are accepted and dropped from the normalized profile. Each
/// is logging, Windows-only, or local tuning whose engine default is safe;
/// routing is chosen in the app. Arguments are never interpreted or stored.
const IGNORED: [&str; 8] = [
    "verb",
    "mute",
    "float",
    "route-method",
    "explicit-exit-notify",
    "ping",
    "redirect-gateway",
    "resolv-retry",
];

/// Timing directives: an import drops a value outside our bounds, with a note,
/// so a provider's file still works. A stored profile never holds one.
const TIMING: [&str; 3] = ["reneg-sec", "server-poll-timeout", "ping-restart"];

/// Why an import dropped `option`, for its review.
pub(super) fn ignored_because(option: &str) -> &'static str {
    match option {
        "verb" | "mute" => "Logging only",
        "route-method" => "Windows routing only",
        "float" => "Only the chosen server address is used",
        "ping" => "Set by the server",
        "redirect-gateway" => "You choose the traffic when you connect",
        "resolv-retry" => "Server names are looked up when you connect, if you allow it",
        "reneg-sec" | "server-poll-timeout" => "Out of range; the engine default is used",
        "ping-restart" => "Out of range; the server decides",
        _ => "The engine default is used",
    }
}

/// Server-authentication EKU names that OpenVPN Core compares exactly.
const SERVER_EKU: [&str; 2] = ["TLS Web Server Authentication", "1.3.6.1.5.5.7.3.1"];

pub(super) fn parse(
    source: Zeroizing<String>,
    allow_files: bool,
    consents: Consents,
) -> Result<OpenVpnDraft, ImportError> {
    parse_lines(&source, allow_files, &consents).map_err(|error| ImportError {
        option: error.line.and_then(|line| option_at(&source, line)),
        ..error
    })
}

/// The option or block on a line, if it is one we know.
fn option_at(source: &str, line: usize) -> Option<&'static str> {
    let raw = source
        .trim_start_matches('\u{feff}')
        .lines()
        .nth(line - 1)?;
    let tokens = lex::tokens(raw.trim_end_matches('\r'), line).ok()?;
    let name = tokens.first()?.as_str();
    names::known(
        name.strip_prefix('<')
            .and_then(|name| name.strip_suffix('>'))
            .unwrap_or(name),
    )
}

fn parse_lines(
    source: &str,
    allow_files: bool,
    consents: &Consents,
) -> Result<OpenVpnDraft, ImportError> {
    let allow_legacy = consents.legacy_crypto;
    let cipher = |value: &str| aead(value) || (allow_legacy && legacy_cipher(value).is_some());
    if source.is_empty() || source.len() > MAX_PROFILE_BYTES {
        return Err(ImportError::new(
            "Choose a nonempty profile of at most 256 KiB.",
        ));
    }
    if source
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(ImportError::new("Unsupported control characters."));
    }
    let web_sign_in = tunables::web_sign_in(consents.web_sign_in.as_ref())?;
    let mut options = BTreeMap::new();
    let mut remotes = Vec::new();
    let mut blocks = BTreeMap::new();
    let mut required = BTreeMap::new();
    let mut ignored: Vec<&'static str> = Vec::new();
    // Line of a bare `mssfix` or `mssfix 0`, which only restate Core's default.
    let mut default_mssfix = None;
    let mut proxy = None;
    let mut lines = source.trim_start_matches('\u{feff}').lines().enumerate();
    while let Some((index, raw)) = lines.next() {
        let number = index + 1;
        let tokens = lex::tokens(raw.trim_end_matches('\r'), number)?;
        if tokens.is_empty() {
            continue;
        }
        let name = tokens[0].as_str();
        if name.starts_with('<') {
            let name = name
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .ok_or_else(|| invalid(number, "Unsupported inline block."))?;
            if names::refused_block(name) {
                return Err(invalid(number, names::refusal(name)));
            }
            if tokens.len() != 1
                || !(MaterialKind::from_tag(name).is_some()
                    || matches!(name, "crl-verify" | "extra-certs"))
                || blocks.contains_key(name)
                || MaterialKind::from_tag(name).is_some_and(|k| required.contains_key(&k))
            {
                return Err(invalid(number, "Unknown or duplicate inline block."));
            }
            let closing = format!("</{name}>");
            let mut body = Zeroizing::new(String::with_capacity(16_384));
            let mut body_bytes = 0;
            let mut closed = false;
            for (_, value) in lines.by_ref() {
                if value.trim() == closing {
                    closed = true;
                    break;
                }
                body_bytes += value.len() + 1;
                if body_bytes > 16_384 {
                    return Err(invalid(number, "Inline material exceeds 16 KiB."));
                }
                // PEM readers differ on comments inside encoded material.
                // Remove them before handing canonical text to an engine.
                if value.trim().is_empty() || value.trim().starts_with('#') {
                    continue;
                }
                writeln!(&mut *body, "{}", value.trim()).unwrap();
            }
            if !closed {
                return Err(invalid(number, "Unclosed inline block."));
            }
            blocks.insert(name.to_owned(), (number, body));
            continue;
        }
        if let Some(kind) = MaterialKind::from_tag(name) {
            if !allow_files {
                return Err(invalid(
                    number,
                    "Certificate/key paths require explicit file selection during import.",
                ));
            }
            if !(tokens.len() == 2 || (kind == MaterialKind::TlsAuth && tokens.len() == 3))
                || !reference_is_safe(&tokens[1])
                || blocks.contains_key(name)
                || required.insert(kind, number).is_some()
            {
                return Err(invalid(
                    number,
                    "Invalid or duplicate material reference. Traversal, URLs, and inline placeholders are unsupported.",
                ));
            }
            if tokens.len() == 3 {
                if !matches!(tokens[2].as_str(), "0" | "1") || options.contains_key("key-direction")
                {
                    return Err(invalid(number, "Invalid or duplicate key direction."));
                }
                options.insert(
                    "key-direction".into(),
                    vec![Zeroizing::new("key-direction".into()), tokens[2].clone()],
                );
            }
            continue;
        }
        if name == "remote" {
            if !(2..=4).contains(&tokens.len()) || remotes.len() == 8 {
                return Err(invalid(
                    number,
                    "Use one to eight remote servers with optional port and transport.",
                ));
            }
            remotes.push((number, tokens));
            continue;
        }
        if let Some(&known) = IGNORED.iter().find(|&&known| known == name) {
            if !ignored.contains(&known) {
                ignored.push(known);
            }
            continue;
        }
        if name == "http-proxy" {
            if proxy.is_some() {
                return Err(invalid(number, "Set more than once."));
            }
            let stored = if allow_files {
                tunables::imported_proxy(&tokens).map_err(|reason| invalid(number, reason))?
            } else {
                tokens
            };
            proxy =
                Some(tunables::proxy(&stored, consents).map_err(|reason| invalid(number, reason))?);
            options.insert("http-proxy".into(), stored);
            continue;
        }
        let args = &tokens[1..];
        // OpenVPN 2 reads a bare `mssfix` as its default clamp and `mssfix 0` as
        // off; Core disables on the first and keeps its default on the second.
        // Dropping both leaves Core's default clamp, which is always safe.
        if name == "mssfix" && (args.is_empty() || (args.len() == 1 && *args[0] == "0")) {
            if default_mssfix.replace(number).is_some() || options.contains_key(name) {
                return Err(invalid(number, "Set more than once."));
            }
            ignored.push("mssfix");
            continue;
        }
        if allow_files
            && let Some(&known) = TIMING.iter().find(|&&known| known == name)
            && !timing(name, args)
        {
            if !ignored.contains(&known) {
                ignored.push(known);
            }
            continue;
        }
        let valid = match name {
            "client"
            | "nobind"
            | "persist-key"
            | "persist-tun"
            | "auth-user-pass"
            | "remote-random"
            | "remote-random-hostname"
            | "push-peer-info" => args.is_empty(),
            "reneg-sec" | "server-poll-timeout" | "ping-restart" => timing(name, args),
            // Framing without compression. Everything else that names a
            // compressor could switch one on.
            "comp-lzo" if args.len() == 1 && *args[0] == "no" => true,
            "compress"
                if args.is_empty()
                    || (args.len() == 1 && matches!(args[0].as_str(), "stub" | "stub-v2")) =>
            {
                true
            }
            "dev" => args.len() == 1 && *args[0] == "tun",
            "proto" => args.len() == 1 && protocol(&args[0]).is_some(),
            "remote-cert-tls" => args.len() == 1 && *args[0] == "server",
            "remote-cert-eku" => args.len() == 1 && SERVER_EKU.contains(&args[0].as_str()),
            // Core compares the leaf certificate's subject, or its CN exactly
            // or by prefix.
            "verify-x509-name" => tunables::server_name(args),
            "key-direction" => args.len() == 1 && matches!(args[0].as_str(), "0" | "1"),
            "cipher" => args.len() == 1 && cipher(&args[0]),
            "auth" => {
                args.len() == 1
                    && (matches!(args[0].as_str(), "SHA256" | "SHA384" | "SHA512")
                        || (allow_legacy && *args[0] == "SHA1"))
            }
            "tls-version-min" => args.len() == 1 && matches!(args[0].as_str(), "1.2" | "1.3"),
            "tun-mtu" => args.len() == 1 && tunables::decimal(&args[0], tunables::TUN_MTU),
            "mssfix" => {
                default_mssfix.is_none()
                    && (1..=2).contains(&args.len())
                    && tunables::decimal(&args[0], tunables::MSSFIX)
                    && args
                        .get(1)
                        .is_none_or(|flag| matches!(flag.as_str(), "mtu" | "fixed"))
            }
            "data-ciphers" => {
                args.len() == 1 && {
                    let values: Vec<_> = args[0].split(':').collect();
                    !values.is_empty()
                        && values.len() <= if allow_legacy { 6 } else { 3 }
                        && values.iter().all(|v| cipher(v))
                        && values
                            .iter()
                            .enumerate()
                            .all(|(i, v)| !values[..i].contains(v))
                }
            }
            "static-challenge" => {
                args.len() == 2
                    && Challenge::from_profile(&args[0], false).is_ok()
                    && matches!(args[1].as_str(), "0" | "1")
            }
            _ => {
                return Err(invalid(number, names::refusal(name)));
            }
        };
        if !valid {
            return Err(invalid(number, "Unsupported value."));
        }
        if options.insert(name.to_owned(), tokens).is_some() {
            return Err(invalid(number, "Set more than once."));
        }
    }
    if let Some(tokens) = options.get_mut("reneg-sec")
        && let Some(latest) = tunables::latest_renewal(&tokens[1])
    {
        tokens[1] = Zeroizing::new(latest);
    }
    if !options.contains_key("client") || !options.contains_key("dev") || remotes.is_empty() {
        return Err(ImportError::new(
            "Require client, dev tun, and a remote server.",
        ));
    }
    if options.contains_key("comp-lzo") && options.contains_key("compress") {
        return Err(ImportError::new("Choose one compression framing."));
    }
    if proxy.is_some() && options.contains_key("remote-random-hostname") {
        return Err(ImportError::new(
            "Random server names cannot be used with an HTTP proxy.",
        ));
    }
    // Without a certificate-type check any certificate from the profile's CA,
    // a client's included, would pass as the server. OpenVPN does not require
    // one, so many published profiles omit it; add it instead of refusing.
    let mut added: Vec<&'static str> = Vec::new();
    if !options.contains_key("remote-cert-tls") && !options.contains_key("remote-cert-eku") {
        options.insert(
            "remote-cert-tls".into(),
            vec![
                Zeroizing::new("remote-cert-tls".into()),
                Zeroizing::new("server".into()),
            ],
        );
        added.push("remote-cert-tls server");
    }
    let password = options.contains_key("auth-user-pass");
    if options.contains_key("static-challenge") && !password {
        return Err(ImportError::new(
            "Static challenges require username/password authentication.",
        ));
    }
    let certificate = !password
        || blocks.contains_key("cert")
        || blocks.contains_key("key")
        || required.contains_key(&MaterialKind::ClientCertificate)
        || required.contains_key(&MaterialKind::PrivateKey);
    for kind in [
        MaterialKind::Ca,
        MaterialKind::ClientCertificate,
        MaterialKind::PrivateKey,
    ] {
        if kind != MaterialKind::Ca && !certificate {
            continue;
        }
        if !blocks.contains_key(kind.tag()) && !required.contains_key(&kind) {
            if !allow_files {
                return Err(ImportError::new(
                    "Required inline certificate/key material is missing.",
                ));
            }
            required.insert(kind, 1);
        }
    }
    let has = |name: &str| {
        blocks.contains_key(name)
            || MaterialKind::from_tag(name).is_some_and(|k| required.contains_key(&k))
    };
    if ["tls-auth", "tls-crypt", "tls-crypt-v2"]
        .into_iter()
        .filter(|name| has(name))
        .count()
        > 1
        || (options.contains_key("key-direction") && !has("tls-auth"))
    {
        return Err(ImportError::new(
            "Choose one control-channel key type. Key direction requires tls-auth.",
        ));
    }
    let mut legacy: Vec<&'static str> = Vec::new();
    for name in ["cipher", "data-ciphers"] {
        for value in options.get(name).map_or("", |v| v[1].as_str()).split(':') {
            if let Some(known) = legacy_cipher(value).filter(|k| !legacy.contains(k)) {
                legacy.push(known);
            }
        }
    }
    // Without `auth`, Core signs the packets of tls-auth and AES-CBC with SHA1.
    let default_sha1 = !options.contains_key("auth") && (has("tls-auth") || !legacy.is_empty());
    if default_sha1 && allow_files && !allow_legacy {
        return Err(ImportError::new(
            "This profile uses SHA1 for packet authentication.",
        ));
    }
    // A profile stored before that rule keeps working without the consent.
    if (default_sha1 && allow_legacy) || options.get("auth").is_some_and(|v| *v[1] == "SHA1") {
        legacy.push("SHA1");
    }
    let default_protocol = options
        .get("proto")
        .and_then(|v| protocol(&v[1]))
        .unwrap_or("udp");
    let mut endpoints = Vec::new();
    let mut selected_remotes = Vec::new();
    // Insert the default in sorted position so the stored source reparses to
    // identical text.
    options.entry("tls-version-min".into()).or_insert_with(|| {
        vec![
            Zeroizing::new("tls-version-min".into()),
            Zeroizing::new("1.2".into()),
        ]
    });
    let mut normalized = Zeroizing::new(String::with_capacity(MAX_PROFILE_BYTES));
    for (name, tokens) in &options {
        normalized.push_str(name);
        if name == "proto" {
            normalized.push(' ');
            lex::quote(protocol(&tokens[1]).unwrap(), &mut normalized);
        } else {
            for token in &tokens[1..] {
                normalized.push(' ');
                lex::quote(token, &mut normalized);
            }
        }
        normalized.push('\n');
    }
    for (number, tokens) in remotes {
        let host = tokens[1].as_str();
        let port = tokens.get(2).map(|s| s.as_str()).unwrap_or("1194");
        let transport = match tokens.get(3) {
            Some(p) => {
                protocol(p).ok_or_else(|| invalid(number, "Unsupported remote transport."))?
            }
            None => default_protocol,
        };
        let address = host.parse::<IpAddr>().ok();
        let endpoint = if address.is_some_and(|a| a.is_ipv6()) {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let endpoint = parse_endpoint(&endpoint).map_err(|_| {
            invalid(
                number,
                "Use a numeric IP or DNS hostname and a port from 1 to 65535.",
            )
        })?;
        if endpoint
            .socket_addr()
            .map(|socket| socket.ip())
            .is_some_and(|a| {
                !crate::policy::usable_unicast(a)
                    || (transport.contains('4') && a.is_ipv6())
                    || (transport.contains('6') && a.is_ipv4())
            })
        {
            return Err(invalid(
                number,
                "The remote address is unusable or conflicts with its transport family.",
            ));
        }
        if proxy.is_some() && transport.starts_with("udp") {
            return Err(invalid(number, "An HTTP proxy needs TCP servers."));
        }
        if options.contains_key("remote-random-hostname")
            && address.is_none()
            && host.len() > PREFIXED_NAME_BYTES
        {
            return Err(invalid(
                number,
                "This server name is too long for a random prefix.",
            ));
        }
        writeln!(
            &mut *normalized,
            "remote {} {} {transport}",
            endpoint.host(),
            endpoint.port()
        )
        .unwrap();
        endpoints.push(format!("{} ({transport})", endpoint));
        selected_remotes.push(Remote {
            endpoint,
            transport,
        });
    }
    let auth = if password && certificate {
        "Username/password and a client certificate are required."
    } else if password {
        "This profile requires a username and password."
    } else {
        "This profile uses an inline client certificate and private key."
    };
    let mut warnings = vec![auth.into()];
    if !legacy.is_empty() {
        warnings.push(format!(
            "Legacy encryption allowed for this profile: {}. It protects traffic less well than AES-GCM or ChaCha20-Poly1305. Use it only for servers that offer nothing newer.",
            legacy.join(", ")
        ));
    }
    Ok(OpenVpnDraft {
        summary: ProfileSummary {
            protocol: Protocol::OpenVPN,
            addresses: vec![],
            endpoints,
            dns_servers: vec![],
            routes: vec![],
            peer_count: 0,
            routing: RoutingMode::ServerAssigned,
            warnings,
            legacy_crypto: !legacy.is_empty(),
            proxy: proxy.as_ref().map(|proxy| ProxySummary {
                endpoint: proxy.remote().endpoint().to_string(),
                basic_auth: proxy.sign_in() == ProxySignIn::Basic,
            }),
            random_server: options.contains_key("remote-random"),
            web_sign_in: web_sign_in.clone(),
            shared_key: false,
        },
        advanced: Box::new(OpenVpnAdvanced {
            web_sign_in,
            ..tunables::read(&options, proxy.as_ref())
        }),
        proxy,
        source: normalized,
        blocks,
        required,
        remotes: selected_remotes,
        requires_password: password,
        ignored,
        added,
        legacy,
        static_challenge: options.get("static-challenge").map(|option| {
            Challenge::from_profile(&option[1], *option[2] == "1")
                .expect("validated static challenge")
        }),
    })
}

fn timing(name: &str, args: &[Zeroizing<String>]) -> bool {
    args.len() == 1
        && match name {
            "reneg-sec" => tunables::renegotiate(&args[0]),
            "server-poll-timeout" => tunables::connect_timeout(&args[0]),
            _ => tunables::silence(&args[0]),
        }
}

// References are discarded, never interpreted as paths or used for I/O.
fn reference_is_safe(value: &str) -> bool {
    !value.is_empty()
        && value != "[inline]"
        && !value.contains("://")
        && !value.starts_with("\\\\")
        && !value.starts_with("//")
        && !value.chars().any(|c| c.is_control())
        && !value.split(['/', '\\']).any(|part| part == "..")
        && !value.ends_with(['/', '\\'])
        && value != "."
}
