use super::*;
use crate::import::{ImportedProfile, ProfileSource, parse_import};

const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");
fn parse(source: &str) -> Result<OpenVpnProfile, ImportError> {
    OpenVpnProfile::parse(Zeroizing::new(source.to_owned()))
}

#[test]
fn retains_remote_order_defaults_and_exact_transport_targets() {
    use crate::openvpn::remote::TransportProtocol;
    let input = FIXTURE.replace("proto udp", "proto tcp-client").replace(
        "remote 198.51.100.1 1194",
        "remote 198.51.100.1\nremote 2001:db8::2 443 udp6\nremote vpn.example.com 8443 tcp6",
    );
    let profile = parse(&input).unwrap();
    let first = profile.remotes()[0].numeric_target().unwrap();
    let second = profile.remotes()[1].numeric_target().unwrap();
    assert_eq!(first.address(), "198.51.100.1:1194".parse().unwrap());
    assert_eq!(first.protocol(), TransportProtocol::Tcp);
    assert_eq!(second.address(), "[2001:db8::2]:443".parse().unwrap());
    assert_eq!(second.protocol(), TransportProtocol::Udp);
    assert_eq!(profile.remotes()[2].endpoint().host(), "vpn.example.com");
    assert_eq!(profile.remotes()[2].transport(), "tcp6-client");
    assert!(profile.remotes()[2].numeric_target().is_none());
    let v4 = first.to_abi();
    assert_eq!((v4.remote.family, v4.port, v4.protocol), (4, 1194, 6));
    assert_eq!(&v4.remote.bytes[..4], &[198, 51, 100, 1]);
    assert_eq!(&v4.remote.bytes[4..], &[0; 12]);
    let v6 = second.to_abi();
    assert_eq!((v6.remote.family, v6.port, v6.protocol), (6, 443, 17));
    assert_eq!(
        std::net::Ipv6Addr::from(v6.remote.bytes).to_string(),
        "2001:db8::2"
    );
    let reparsed = parse(profile.source()).unwrap();
    assert_eq!(reparsed.remotes().len(), 3);
    for (before, after) in profile.remotes().iter().zip(reparsed.remotes()) {
        assert_eq!(before.endpoint(), after.endpoint());
        assert_eq!(before.transport(), after.transport());
        assert!(before.numeric_target() == after.numeric_target());
    }
}

#[test]
fn resolved_remotes_keep_profile_port_transport_and_family_constraints() {
    use crate::openvpn::remote::TransportProtocol;
    for protocol in [
        "udp",
        "udp4",
        "udp6",
        "tcp-client",
        "tcp4-client",
        "tcp6-client",
    ] {
        let profile = parse(&FIXTURE.replace(
            "remote 198.51.100.1 1194",
            &format!("remote vpn.example.com 8443 {protocol}"),
        ))
        .unwrap();
        let remote = &profile.remotes()[0];
        for ip in ["192.0.2.2", "2001:db8::2"] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let target = remote.resolved_target(ip);
            let allowed =
                !(protocol.contains('4') && ip.is_ipv6() || protocol.contains('6') && ip.is_ipv4());
            assert_eq!(target.is_some(), allowed);
            if let Some(target) = target {
                assert_eq!(target.address(), std::net::SocketAddr::new(ip, 8443));
                assert_eq!(
                    target.protocol(),
                    if protocol.starts_with("udp") {
                        TransportProtocol::Udp
                    } else {
                        TransportProtocol::Tcp
                    }
                );
            }
        }
        assert!(remote.numeric_target().is_none());
        assert_eq!(remote.endpoint().host(), "vpn.example.com");
    }
}

#[test]
fn resolved_remotes_reject_unsafe_answers_and_numeric_replacement() {
    let profile = parse(&FIXTURE.replace("198.51.100.1", "vpn.example.com")).unwrap();
    for ip in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.0.2.2",
    ] {
        assert!(
            profile.remotes()[0]
                .resolved_target(ip.parse().unwrap())
                .is_none()
        );
    }
    let numeric = parse(FIXTURE).unwrap();
    for ip in ["198.51.100.1", "198.51.100.2", "2001:db8::2"] {
        assert!(
            numeric.remotes()[0]
                .resolved_target(ip.parse().unwrap())
                .is_none()
        );
    }
}

#[test]
fn attachment_completion_preserves_remote_selection_without_granting_dns() {
    let (prefix, ca) = FIXTURE.split_once("<ca>\n").unwrap();
    let draft = OpenVpnDraft::prepare(
        format!(
            "{}ca selected.pem\n",
            prefix.replace("198.51.100.1", "vpn.example.com")
        )
        .into(),
    )
    .unwrap();
    let profile = draft
        .complete(vec![ImportMaterial {
            kind: MaterialKind::Ca,
            content: ca.split_once("</ca>").unwrap().0.to_owned().into(),
        }])
        .unwrap();
    assert_eq!(profile.remotes().len(), 1);
    assert!(profile.remotes()[0].numeric_target().is_none());
    assert_eq!(profile.remotes()[0].endpoint().port(), 1194);
}

#[test]
fn normalizes_supported_input_without_claiming_negotiated_networks_or_crypto_validation() {
    let profile = parse(FIXTURE).unwrap();
    assert_eq!(profile.summary().protocol, Protocol::OpenVPN);
    assert_eq!(profile.summary().routing, RoutingMode::ServerAssigned);
    assert_eq!(profile.summary().endpoints, ["198.51.100.1:1194 (udp)"]);
    assert!(
        profile.summary().addresses.is_empty()
            && profile.summary().routes.is_empty()
            && profile.summary().dns_servers.is_empty()
    );
    assert!(profile.source().contains("tls-version-min \"1.2\""));
    let again = parse(profile.source()).unwrap();
    assert_eq!(profile.source(), again.source());
    assert_eq!(profile.summary(), again.summary());
    let public = serde_json::to_string(profile.summary()).unwrap();
    assert!(!public.contains("MIIBZT") && !public.contains("BEGIN CERTIFICATE"));
    assert!(public.contains("username and password"));
}

#[test]
fn supports_bounded_numeric_and_hostname_remotes_without_resolving_them() {
    let profile = parse(&FIXTURE.replace("proto udp", "proto tcp").replace(
        "remote 198.51.100.1 1194",
        "remote 'VPN.Example.COM' 443\nremote 2001:db8::1 1194 udp6",
    ))
    .unwrap();
    assert_eq!(
        profile.summary().endpoints,
        [
            "vpn.example.com:443 (tcp-client)",
            "[2001:db8::1]:1194 (udp6)"
        ]
    );
    assert!(profile.source().contains("proto \"tcp-client\""));
    assert_eq!(profile.source(), parse(profile.source()).unwrap().source());
    for remote in [
        "remote 0.0.0.0",
        "remote [::1]",
        "remote 255.255.255.255",
        "remote fe80::1",
        "remote ::ffff:192.0.2.1",
        "remote 198.51.100.1 0",
        "remote 198.51.100.1 1194 udp6",
        "remote example..com",
        "remote example.com 1194 tcp-server",
        "remote secret@example.com",
    ] {
        assert!(
            parse(&FIXTURE.replace("remote 198.51.100.1 1194", remote)).is_err(),
            "{remote}"
        );
    }
    assert!(parse(&(FIXTURE.to_owned() + &"remote 198.51.100.2\n".repeat(8))).is_err());
}

#[test]
fn handles_comments_crlf_bom_and_quoted_prompts_but_never_persists_comments_in_metadata() {
    let input = format!(
        "\u{feff}; secret-comment-sentinel\nstatic-challenge \"Code \\\"A\\\" #1\" 0\n{FIXTURE}"
    )
    .replace('\n', "\r\n");
    let profile = parse(&input).unwrap();
    let challenge = profile.static_challenge().unwrap();
    assert_eq!(challenge.prompt(), "Code \"A\" #1");
    assert!(!challenge.echo() && challenge.response_required());
    assert!(
        profile
            .source()
            .contains("static-challenge \"Code \\\"A\\\" #1\" \"0\"")
    );
    assert!(!profile.source().contains("secret-comment-sentinel"));
    let public = serde_json::to_string(profile.summary()).unwrap();
    assert!(!public.contains("Code") && !public.contains("secret-comment-sentinel"));
    assert_eq!(profile.source(), parse(profile.source()).unwrap().source());
    for directive in [
        "static-challenge \"unterminated 1",
        "static-challenge \"Code\"joined 1",
        "static-challenge \"Code\\x\" 1",
        "static-challenge \"\u{202e}Code\" 1",
        "static-challenge \"Code\" 2",
        "static-challenge \"\" 0",
    ] {
        assert!(parse(&format!("{directive}\n{FIXTURE}")).is_err());
    }
}

#[test]
fn refuses_scripts_files_compression_unknowns_duplicates_and_extra_arguments_without_echoing_them()
{
    for directive in [
        "up secret-sentinel",
        "plugin secret-sentinel",
        "config secret-sentinel",
        "auth-user-pass secret-sentinel",
        "ca secret-sentinel",
        "compress lz4",
        "compress lz4-v2",
        "compress migrate",
        "compress stub extra",
        "comp-lzo",
        "comp-lzo yes",
        "comp-lzo adaptive",
        "allow-compression yes",
        "comp-lzo no\ncompress stub",
        "socks-proxy 192.0.2.8 1080",
        "http-proxy-option AGENT secret-sentinel",
        "<http-proxy-user-pass>\nsecret-sentinel\nsecret-sentinel\n</http-proxy-user-pass>",
        "crl-verify secret-sentinel.pem",
        "extra-certs secret-sentinel.pem",
        "dev tap",
        "client extra",
        "secret-sentinel value",
        "remote-cert-tls client",
        "proto udp\nproto tcp",
        "<connection>\nremote 198.51.100.2\n</connection>",
        "cipher none",
        "auth MD5",
        "tls-version-min 1.0",
        "data-ciphers AES-256-GCM:AES-256-GCM",
    ] {
        let error = parse(&format!("{directive}\n{FIXTURE}"))
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("secret-sentinel"));
    }
    assert!(parse(&FIXTURE.replace("dev tun\n", "")).is_err());
    assert!(parse(&FIXTURE.replace("auth-user-pass\n", "")).is_err());
    assert!(parse(&FIXTURE.replace("</ca>", "</cert>")).is_err());
    assert!(parse(&format!("{FIXTURE}\0")).is_err());
}

#[test]
fn validates_inline_material_and_keeps_private_material_out_of_metadata() {
    let key = format!(
        "<key>\n{}</key>\n",
        include_str!("../../../../tests/fixtures/openvpn/ed25519.key")
    );
    let cert = format!(
        "<cert>\n{}</cert>\n",
        include_str!("../../../../tests/fixtures/openvpn/ed25519.crt")
    );
    let profile = parse(&format!("{FIXTURE}{cert}{key}")).unwrap();
    assert!(profile.source().contains("BEGIN PRIVATE KEY"));
    assert!(
        !serde_json::to_string(profile.summary())
            .unwrap()
            .contains("PRIVATE KEY")
    );
    for key in [
        key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
        "<key>\n-----BEGIN PRIVATE KEY-----\nnot-base64\n-----END PRIVATE KEY-----\n</key>\n"
            .into(),
        "<key>\n-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n-----END PRIVATE KEY-----\n</key>\n".into(),
    ] {
        assert!(parse(&format!("{FIXTURE}{cert}{key}")).is_err());
    }
    assert!(parse(&format!("{FIXTURE}{cert}")).is_err());
    let static_key = format!(
        "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n</tls-auth>\nkey-direction 1\n",
        "a".repeat(512)
    );
    assert!(parse(&format!("{FIXTURE}{static_key}")).is_ok());
    assert!(
        parse(&format!(
            "{FIXTURE}{}",
            static_key.replace(&"a".repeat(512), &"a".repeat(511))
        ))
        .is_err()
    );
    assert!(parse(&format!("{FIXTURE}key-direction 1\n")).is_err());
}

#[test]
fn enforces_profile_argument_and_material_limits() {
    assert!(parse(&"#".repeat(MAX_PROFILE_BYTES + 1)).is_err());
    assert!(
        parse(&format!(
            "static-challenge \"{}\" 1\n{FIXTURE}",
            "a".repeat(1025)
        ))
        .is_err()
    );
    assert!(parse(&FIXTURE.replace("</ca>", &format!("{}\n</ca>", "a".repeat(16_384)))).is_err());
    assert!(parse(&format!("remote {}\n{FIXTURE}", "a".repeat(4097))).is_err());
    assert!(
        parse(&FIXTURE.replace("<ca>", &format!("<ca>\n{}", "# padding\n".repeat(1700)))).is_err()
    );
    let with_comments = FIXTURE.replace("MIIBZT", "# discarded inline comment\nMIIBZT");
    let normalized = parse(&with_comments).unwrap();
    assert!(!normalized.source().contains("discarded inline comment"));
    assert_eq!(normalized.source(), parse(FIXTURE).unwrap().source());
}

#[test]
fn import_dispatch_preserves_the_wireguard_engine_boundary() {
    let profile = parse_import(FIXTURE.to_owned().into()).unwrap();
    assert!(matches!(profile, ImportedProfile::OpenVpn(_)));
    assert!(profile.wireguard().is_err());
    let wireguard = parse_import(
        include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .to_owned()
            .into(),
    )
    .unwrap();
    assert_eq!(wireguard.summary().protocol, Protocol::WireGuard);
    assert!(wireguard.wireguard().is_ok());
}

#[test]
fn legacy_data_channel_algorithms_require_per_profile_consent() {
    use crate::import::{legacy_requirement, parse_import_with};
    use crate::model::{OpenVpnRemoteSettings, OpenVpnSettings};
    const LEGACY: Consents = Consents {
        legacy_crypto: true,
        proxy_basic_auth: false,
        web_sign_in: None,
    };
    let legacy = format!(
        "cipher AES-128-CBC\ndata-ciphers AES-256-GCM:AES-128-CBC\nauth SHA1\nresolv-retry infinite\n{FIXTURE}"
    );
    for directive in [
        "cipher AES-128-CBC",
        "cipher AES-256-CBC",
        "auth SHA1",
        "data-ciphers AES-256-GCM:AES-128-CBC",
    ] {
        assert!(parse(&format!("{directive}\n{FIXTURE}")).is_err());
    }
    assert!(parse(&legacy).is_err());

    let profile = OpenVpnProfile::parse_with(legacy.clone().into(), LEGACY).unwrap();
    assert_eq!(profile.legacy_algorithms(), ["AES-128-CBC", "SHA1"]);
    assert!(profile.summary().legacy_crypto);
    assert!(
        profile
            .summary()
            .warnings
            .iter()
            .any(|w| w.contains("AES-128-CBC, SHA1"))
    );
    assert!(profile.ignored_options()[0].option == "resolv-retry");
    assert!(!profile.source().contains("resolv-retry"));
    // The stored source still needs consent; the record supplies it.
    assert!(parse(profile.source()).is_err());
    let stored = parse_import_with(profile.source().clone(), LEGACY).unwrap();
    assert_eq!(stored.summary(), profile.summary());

    // Consent alone never marks a modern profile legacy.
    let modern = OpenVpnProfile::parse_with(FIXTURE.to_owned().into(), LEGACY).unwrap();
    assert!(!modern.summary().legacy_crypto && modern.legacy_algorithms().is_empty());
    assert_eq!(modern.summary(), parse(FIXTURE).unwrap().summary());

    // Weak or unauthenticated algorithms stay refused even with consent.
    for directive in [
        "cipher BF-CBC",
        "cipher none",
        "cipher DES-CBC",
        "auth MD5",
        "auth none",
        "data-ciphers AES-128-CBC:BF-CBC",
    ] {
        assert!(
            OpenVpnProfile::parse_with(format!("{directive}\n{FIXTURE}").into(), LEGACY).is_err()
        );
    }

    assert_eq!(
        legacy_requirement(legacy.clone().into()).unwrap(),
        ["AES-128-CBC", "SHA1"]
    );
    assert!(
        legacy_requirement(FIXTURE.to_owned().into())
            .unwrap()
            .is_empty()
    );
    // Consent cannot fix other problems; the remaining error is reported.
    let unchecked = legacy.replace("dev tun\n", "");
    assert!(legacy_requirement(unchecked.into()).is_err());

    let edited = profile
        .with_settings(&OpenVpnSettings {
            remotes: vec![OpenVpnRemoteSettings {
                endpoint: "198.51.100.9:443".into(),
                transport: "tcp-client".into(),
            }],
            advanced: profile.settings().advanced,
        })
        .unwrap();
    assert!(edited.summary().legacy_crypto);
}

#[test]
fn packet_size_directives_are_bounded_canonical_and_kept() {
    let profile = parse(&format!("{FIXTURE}tun-mtu 1400\nmssfix 1360 mtu\n")).unwrap();
    let source = profile.source().as_str();
    assert!(source.contains("tun-mtu \"1400\"\n"));
    assert!(source.contains("mssfix \"1360\" \"mtu\"\n"));
    assert!(profile.ignored_options().is_empty());
    assert_eq!(parse(source).unwrap().source(), profile.source());
    for accepted in [
        "tun-mtu 1280",
        "tun-mtu 1500",
        "tun-mtu \"1300\"",
        "mssfix 576",
        "mssfix 1500",
        "mssfix 1450 fixed",
    ] {
        let profile = parse(&format!("{FIXTURE}{accepted}\n")).unwrap();
        assert!(profile.ignored_options().is_empty(), "{accepted}");
    }
    for refused in [
        "tun-mtu",
        "tun-mtu 1279",
        "tun-mtu 576",
        "tun-mtu 1501",
        "tun-mtu 9000",
        "tun-mtu 01400",
        "tun-mtu +1400",
        "tun-mtu 1400 1400",
        "tun-mtu 1400\ntun-mtu 1400",
        "tun-mtu 99999999999",
        "mssfix 575",
        "mssfix 1501",
        "mssfix 00",
        "mssfix 1400 both",
        "mssfix 1400 mtu fixed",
        "mssfix 1400\nmssfix 1400",
        "mssfix 1400\nmssfix",
        "mssfix 0\nmssfix 1400",
        "mssfix\nmssfix 0",
        "tun-mtu-max 1400",
    ] {
        let error = parse(&format!("{FIXTURE}{refused}\n")).err();
        assert!(error.is_some(), "{refused}");
    }
}

#[test]
fn default_mssfix_forms_are_dropped_with_a_review_note() {
    for form in ["mssfix", "mssfix 0"] {
        let profile = parse(&format!("{FIXTURE}{form}\n")).unwrap();
        assert!(!profile.source().contains("mssfix"), "{form}");
        let ignored = profile.ignored_options();
        assert!(ignored.len() == 1 && ignored[0].option == "mssfix");
        assert!(
            parse(profile.source())
                .unwrap()
                .ignored_options()
                .is_empty()
        );
    }
}
