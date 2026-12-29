use super::*;
use crate::{
    model::{
        MssfixMode, OpenVpnMssfix, OpenVpnProxySettings, OpenVpnServerName, OpenVpnWebSignIn,
        ServerNameKind, SettingsField, TlsVersion,
    },
    openvpn::selection,
};
use std::time::{Duration, UNIX_EPOCH};

const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");
const CERT: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.crt");
const KEY: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.key");
const CLIENT_CA: &str = include_str!("../../../../tests/fixtures/openvpn/client-ca.crt");
const CRL: &str = include_str!("../../../../tests/fixtures/openvpn/current.crl");
const V1_CRL: &str = include_str!("../../../../tests/fixtures/openvpn/v1.crl");
const EXPIRED_CRL: &str = include_str!("../../../../tests/fixtures/openvpn/expired.crl");

fn import(directives: &str) -> Result<OpenVpnProfile, ImportError> {
    OpenVpnDraft::prepare(format!("{directives}\n{FIXTURE}").into())?.complete(vec![])
}
/// Over TCP, as a proxy needs.
fn import_tcp(directives: &str) -> Result<OpenVpnProfile, ImportError> {
    let fixture = FIXTURE
        .replace("proto udp", "proto tcp")
        .replace("198.51.100.1", "vpn.example.com");
    OpenVpnDraft::prepare(format!("{directives}\n{fixture}").into())?.complete(vec![])
}
/// A stored profile must reparse to the same text and summary.
fn stored(profile: &OpenVpnProfile) -> OpenVpnProfile {
    let consents = Consents::from(profile.summary());
    let stored = OpenVpnProfile::parse_with(profile.source().clone(), consents).unwrap();
    assert_eq!(stored.source(), profile.source());
    assert_eq!(stored.summary(), profile.summary());
    assert_eq!(stored.settings(), profile.settings());
    stored
}
fn edited(
    profile: &OpenVpnProfile,
    change: impl FnOnce(&mut OpenVpnAdvanced),
) -> Result<OpenVpnProfile, ImportError> {
    let mut settings = profile.settings();
    change(&mut settings.advanced);
    profile.with_settings(&settings)
}
fn v2_key(bytes: usize) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let text = STANDARD.encode(vec![7; bytes]);
    format!(
        "<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{text}\n-----END OpenVPN tls-crypt-v2 client key-----\n</tls-crypt-v2>"
    )
}

#[test]
fn every_advanced_option_round_trips_through_an_edit_and_can_be_cleared() {
    let original = import("").unwrap();
    let advanced = OpenVpnAdvanced {
        remote_random: true,
        random_hostname: true,
        proxy: None,
        data_ciphers: vec!["CHACHA20-POLY1305".into(), "AES-256-GCM".into()],
        cipher: Some("AES-128-GCM".into()),
        auth: Some("SHA512".into()),
        tls_version_min: TlsVersion::V1_3,
        server_name: Some(OpenVpnServerName {
            name: "vpn \"east\" \\ 1".into(),
            kind: ServerNameKind::NamePrefix,
        }),
        tun_mtu: Some(1400),
        mssfix: Some(OpenVpnMssfix {
            size: 1300,
            mode: MssfixMode::Mtu,
        }),
        renegotiate_seconds: Some(43_200),
        connect_timeout_seconds: Some(20),
        silence_seconds: Some(60),
        push_peer_info: true,
        web_sign_in: Some(OpenVpnWebSignIn {
            sites: vec!["*.example.com".into(), "example.net".into()],
        }),
    };
    let changed = edited(&original, |settings| *settings = advanced.clone()).unwrap();
    assert_eq!(changed.advanced(), &advanced);
    assert!(changed.summary().random_server);
    assert!(changed.ignored_options().is_empty());
    stored(&changed);
    let cleared = edited(&changed, |settings| *settings = OpenVpnAdvanced::default()).unwrap();
    assert_eq!(cleared.source(), original.source());
    assert_eq!(cleared.summary(), original.summary());
}

#[test]
fn an_edit_refuses_values_outside_their_bounds_without_echoing_them() {
    let original = import("").unwrap();
    type Change = fn(&mut OpenVpnAdvanced);
    let refused: [(SettingsField, Change); 20] = [
        (SettingsField::TunMtu, |s| s.tun_mtu = Some(1279)),
        (SettingsField::TunMtu, |s| s.tun_mtu = Some(1501)),
        (SettingsField::Mssfix, |s| {
            s.mssfix = Some(OpenVpnMssfix {
                size: 575,
                mode: MssfixMode::Fixed,
            })
        }),
        (SettingsField::RenegotiateSeconds, |s| {
            s.renegotiate_seconds = Some(0)
        }),
        (SettingsField::RenegotiateSeconds, |s| {
            s.renegotiate_seconds = Some(299)
        }),
        (SettingsField::RenegotiateSeconds, |s| {
            s.renegotiate_seconds = Some(43_201)
        }),
        (SettingsField::ConnectTimeoutSeconds, |s| {
            s.connect_timeout_seconds = Some(4)
        }),
        (SettingsField::ConnectTimeoutSeconds, |s| {
            s.connect_timeout_seconds = Some(121)
        }),
        (SettingsField::SilenceSeconds, |s| {
            s.silence_seconds = Some(19)
        }),
        (SettingsField::SilenceSeconds, |s| {
            s.silence_seconds = Some(601)
        }),
        (SettingsField::DataCiphers, |s| {
            s.data_ciphers = vec!["secret-sentinel".into()]
        }),
        (SettingsField::DataCiphers, |s| {
            s.data_ciphers = vec!["AES-256-GCM".into(), "AES-256-GCM".into()]
        }),
        (SettingsField::Cipher, |s| {
            s.cipher = Some("AES-256-CBC".into())
        }),
        (SettingsField::Auth, |s| s.auth = Some("SHA1".into())),
        (SettingsField::Auth, |s| {
            s.auth = Some("SHA256\nup secret-sentinel".into())
        }),
        (SettingsField::ServerName, |s| {
            s.server_name = Some(OpenVpnServerName {
                name: "secret-sentinel\nup x".into(),
                kind: ServerNameKind::Name,
            })
        }),
        (SettingsField::ServerName, |s| {
            s.server_name = Some(OpenVpnServerName {
                name: "x".repeat(257),
                kind: ServerNameKind::Name,
            })
        }),
        (SettingsField::Proxy, |s| {
            s.proxy = Some(OpenVpnProxySettings {
                endpoint: "secret-sentinel\r\n:1".into(),
                sign_in: ProxySignIn::None,
            })
        }),
        (SettingsField::WebSignIn, |s| {
            s.web_sign_in = Some(OpenVpnWebSignIn {
                sites: vec!["secret-sentinel".into()],
            })
        }),
        (SettingsField::WebSignIn, |s| {
            s.web_sign_in = Some(OpenVpnWebSignIn {
                sites: (0..17).map(|n| format!("s{n}.example.com")).collect(),
            })
        }),
    ];
    for (index, (field, change)) in refused.into_iter().enumerate() {
        let error = edited(&original, change)
            .err()
            .unwrap_or_else(|| panic!("change {index} was accepted"));
        assert_eq!(error.field, Some(field), "change {index}");
        assert!(!error.message.contains("sentinel") && error.message.len() < 200);
    }
    // What only the parser can tell belongs to the server on its line.
    let error = edited(&original, |s| {
        s.proxy = Some(OpenVpnProxySettings {
            endpoint: "192.0.2.8:3128".into(),
            sign_in: ProxySignIn::None,
        })
    })
    .err()
    .unwrap();
    assert_eq!(error.field, Some(SettingsField::Server(0)));
    assert_eq!(error.to_string(), "An HTTP proxy needs TCP servers.");
}

#[test]
fn timing_outside_the_bounds_is_dropped_on_import_and_refused_in_a_stored_profile() {
    for (directive, kept) in [
        ("reneg-sec 0", true),
        ("reneg-sec 300", true),
        ("reneg-sec 86400", true),
        ("reneg-sec 60", false),
        ("reneg-sec 100000", false),
        ("server-poll-timeout 5", true),
        ("server-poll-timeout 120", true),
        ("server-poll-timeout 4", false),
        ("ping-restart 20", true),
        ("ping-restart 600", true),
        ("ping-restart 0", false),
        ("ping-restart 030", false),
    ] {
        let profile = import(directive).unwrap();
        let name = directive.split(' ').next().unwrap();
        assert_eq!(profile.source().contains(name), kept, "{directive}");
        assert_eq!(profile.ignored_options().is_empty(), kept, "{directive}");
        stored(&profile);
        let direct = OpenVpnProfile::parse(format!("{directive}\n{FIXTURE}").into());
        assert_eq!(direct.is_ok(), kept, "{directive}");
    }
    assert!(import("reneg-sec 600\nreneg-sec 600").is_err());
    assert!(import("ping-restart 60\nping-exit 60").is_err());
}

#[test]
fn keys_are_renewed_at_least_every_twelve_hours() {
    for (value, used) in [
        ("0", 43_200),
        ("86400", 43_200),
        ("43201", 43_200),
        ("43200", 43_200),
        ("300", 300),
    ] {
        let directive = format!("reneg-sec {value}");
        let direct = OpenVpnProfile::parse(format!("{directive}\n{FIXTURE}").into()).unwrap();
        for profile in [import(&directive).unwrap(), direct] {
            assert_eq!(profile.advanced().renegotiate_seconds, Some(used));
            assert!(
                profile
                    .engine_source()
                    .contains(&format!("reneg-sec \"{used}\"\n"))
            );
            stored(&profile);
        }
    }
}

#[test]
fn packet_authentication_with_sha1_by_default_needs_consent_at_import_only() {
    let tls_auth = format!(
        "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n</tls-auth>",
        "a".repeat(512)
    );
    assert!(import(&tls_auth).is_err());
    assert!(import(&format!("{tls_auth}\nauth SHA256")).is_ok());
    let source = format!("{tls_auth}\n{FIXTURE}");
    assert_eq!(
        crate::import::legacy_requirement(source.clone().into()).unwrap(),
        ["SHA1"]
    );
    // Stored before the rule.
    let stored_before = OpenVpnProfile::parse(source.into()).unwrap();
    assert!(stored_before.legacy_algorithms().is_empty());
}

#[test]
fn only_framing_without_compression_is_accepted() {
    for (directive, canonical) in [
        ("comp-lzo no", "comp-lzo \"no\"\n"),
        ("compress", "compress\n"),
        ("compress stub", "compress \"stub\"\n"),
        ("compress stub-v2", "compress \"stub-v2\"\n"),
    ] {
        let profile = import(directive).unwrap();
        assert!(profile.source().contains(canonical), "{directive}");
        stored(&profile);
    }
    for directive in ["comp-lzo", "comp-lzo yes", "compress lzo", "compress lz4"] {
        let error = import(directive).err().unwrap().message;
        assert!(error.contains("Compression can reveal"), "{error}");
    }
}

#[test]
fn revocation_lists_are_checked_for_form_and_age() {
    let block = |list: &str| format!("<crl-verify>\n{list}</crl-verify>");
    let day = Duration::from_secs(86_400);
    let in_2028 = UNIX_EPOCH + day * 21_300;
    // `openssl ca -gencrl` writes version 1 unless its configuration has a CRL number.
    for list in [CRL, V1_CRL] {
        let current = import(&block(list)).unwrap();
        current.validate_at(in_2028).unwrap();
        assert!(current.validate_at(UNIX_EPOCH).is_err());
        stored(&current);
    }
    let expired = import(&block(EXPIRED_CRL)).unwrap();
    let error = expired.validate_at(in_2028).err().unwrap().message;
    assert!(error.contains("revocation list is out of date"), "{error}");
    for refused in [
        block(CERT),
        block(&format!("{CRL}{CRL}")),
        block(&CRL.replacen("MI", "MA", 1)),
        block(&V1_CRL.replacen("MI", "MA", 1)),
        block(&format!("{V1_CRL}{V1_CRL}")),
        "<crl-verify>\n</crl-verify>".into(),
        format!("{}\n{}", block(CRL), block(CRL)),
    ] {
        assert!(import(&refused).is_err());
    }
}

#[test]
fn intermediates_join_the_client_certificate() {
    let pair = format!("<cert>\n{CERT}</cert>\n<key>\n{KEY}</key>");
    let extra = format!("<extra-certs>\n{CLIENT_CA}</extra-certs>");
    let profile = import(&format!("{extra}\n{pair}")).unwrap();
    assert!(!profile.source().contains("extra-certs"));
    let chain = profile
        .source()
        .split_once("<cert>\n")
        .unwrap()
        .1
        .split_once("</cert>")
        .unwrap()
        .0
        .to_owned();
    assert_eq!(chain, format!("{CERT}{CLIENT_CA}"));
    stored(&profile);
    assert!(import(&extra).is_err());
    // An intermediate must be a certificate authority.
    assert!(import(&format!("<extra-certs>\n{CERT}</extra-certs>\n{pair}")).is_err());
}

#[test]
fn per_client_control_keys_are_bounded_and_exclusive() {
    let profile = import(&v2_key(600)).unwrap();
    stored(&profile);
    assert!(!format!("{:?}", profile.summary()).contains("BwcH"));
    for bytes in [255, 545, 1281] {
        assert!(import(&v2_key(bytes)).is_err(), "{bytes}");
    }
    assert!(import(&v2_key(600).replace("BwcH", "Bw*H")).is_err());
    assert!(import(&format!("tls-crypt a.key\n{}", v2_key(600))).is_err());
    let draft =
        OpenVpnDraft::prepare(format!("tls-crypt-v2 client.key\n{FIXTURE}").into()).unwrap();
    assert_eq!(draft.required(), [MaterialKind::TlsCryptV2]);
}

#[test]
fn an_imported_proxy_never_brings_credentials_or_basic_with_it() {
    for (directive, canonical) in [
        (
            "http-proxy 192.0.2.8 3128",
            "http-proxy \"192.0.2.8\" \"3128\"\n",
        ),
        (
            "http-proxy Proxy.example.com 3128 none",
            "http-proxy \"Proxy.example.com\" \"3128\"\n",
        ),
        (
            "http-proxy 192.0.2.8 3128 auto-nct",
            "http-proxy \"192.0.2.8\" \"3128\" \"auto-nct\"\n",
        ),
        (
            "http-proxy 192.0.2.8 3128 auto",
            "http-proxy \"192.0.2.8\" \"3128\" \"auto-nct\"\n",
        ),
        (
            "http-proxy 192.0.2.8 3128 secret-sentinel",
            "http-proxy \"192.0.2.8\" \"3128\" \"auto-nct\"\n",
        ),
        (
            "http-proxy 192.0.2.8 3128 secret-sentinel basic",
            "http-proxy \"192.0.2.8\" \"3128\" \"auto-nct\"\n",
        ),
        (
            "http-proxy 192.0.2.8 3128 secret-sentinel digest",
            "http-proxy \"192.0.2.8\" \"3128\" \"auto-nct\"\n",
        ),
    ] {
        let profile = import_tcp(directive).unwrap();
        assert!(profile.source().contains(canonical), "{directive}");
        assert!(!profile.source().contains("sentinel"));
        assert!(!profile.summary().proxy.as_ref().unwrap().basic_auth);
        stored(&profile);
    }
    for refused in [
        "http-proxy 192.0.2.8",
        "http-proxy 192.0.2.8 0",
        "http-proxy 127.0.0.1 3128",
        "http-proxy ::1 3128",
        "http-proxy 0.0.0.0 3128",
        "http-proxy \"proxy example\" 3128",
        "http-proxy 192.0.2.8 3128 file ntlm",
        "http-proxy 192.0.2.8 3128 file ntlm2",
        "http-proxy 192.0.2.8 3128 file basic extra",
        "http-proxy 192.0.2.8 3128 file unknown",
        "http-proxy 192.0.2.8 3128\nhttp-proxy 192.0.2.9 3128",
        "http-proxy 192.0.2.8 3128\nremote-random-hostname",
        "http-proxy 192.0.2.8 3128\nremote 198.51.100.2 1194 udp",
    ] {
        assert!(import_tcp(refused).is_err(), "{refused}");
    }
    assert!(import("http-proxy 192.0.2.8 3128").is_err());
}

#[test]
fn basic_proxy_sign_in_needs_the_recorded_consent() {
    let digest = import_tcp("http-proxy 192.0.2.8 3128 auto-nct").unwrap();
    let basic = edited(&digest, |s| {
        s.proxy.as_mut().unwrap().sign_in = ProxySignIn::Basic
    })
    .unwrap();
    assert!(basic.summary().proxy.as_ref().unwrap().basic_auth);
    stored(&basic);
    // Neither the source alone nor another consent switches it on.
    assert!(OpenVpnProfile::parse(basic.source().clone()).is_err());
    let legacy = Consents {
        legacy_crypto: true,
        proxy_basic_auth: false,
        web_sign_in: None,
    };
    assert!(OpenVpnProfile::parse_with(basic.source().clone(), legacy).is_err());
    let back = edited(&basic, |s| {
        s.proxy.as_mut().unwrap().sign_in = ProxySignIn::Digest
    })
    .unwrap();
    assert_eq!(back.source(), digest.source());
}

#[test]
fn web_sign_in_is_stored_beside_the_profile_and_never_in_it() {
    let original = import("").unwrap();
    assert_eq!(original.advanced().web_sign_in, None);
    let allowed = edited(&original, |s| {
        s.web_sign_in = Some(OpenVpnWebSignIn {
            sites: vec!["Login.example.com ".into(), "login.example.com".into()],
        })
    })
    .unwrap();
    let sites = &allowed.summary().web_sign_in.as_ref().unwrap().sites;
    assert_eq!(sites, &["login.example.com"]);
    assert_eq!(allowed.source(), original.source());
    stored(&allowed);
    let without = OpenVpnProfile::parse(allowed.source().clone()).unwrap();
    assert_eq!(without.summary().web_sign_in, None);
}

#[test]
fn proxy_credentials_are_bounded_and_cannot_break_out_of_a_header() {
    let digest = import_tcp("http-proxy 192.0.2.8 3128 auto-nct").unwrap();
    let proxy = digest.proxy().unwrap();
    assert!(proxy.requires_password());
    assert!(proxy.accepts("user", "p:a\"s\\s"));
    for (username, password) in [
        ("", "x"),
        ("x", ""),
        ("a:b", "x"),
        ("a\"b", "x"),
        ("a\\b", "x"),
        ("a\r\nHost: x", "x"),
        ("a", "x\r\n"),
        ("a", "x\0"),
    ] {
        assert!(!proxy.accepts(username, password));
    }
    assert!(!proxy.accepts(&"x".repeat(256), "x"));
    let open = import_tcp("http-proxy 192.0.2.8 3128").unwrap();
    assert!(open.proxy().unwrap().accepts("", ""));
    assert!(!open.proxy().unwrap().accepts("user", "password"));
}

#[test]
fn the_engine_never_sees_what_the_controller_does_itself() {
    let profile =
        import_tcp("remote-random\nhttp-proxy 192.0.2.8 3128 auto-nct\nreneg-sec 600").unwrap();
    let engine = profile.engine_source();
    for hidden in ["remote-random", "http-proxy", "192.0.2.8"] {
        assert!(!engine.contains(hidden));
    }
    assert!(
        engine.contains("reneg-sec \"600\"\n") && engine.contains("remote vpn.example.com 1194")
    );
    let plain = import("").unwrap();
    assert_eq!(&plain.engine_source(), plain.source());
}

#[test]
fn a_random_server_and_name_stay_inside_the_profile() {
    let fixture = FIXTURE.replace(
        "remote 198.51.100.1 1194",
        "remote vpn.example.com 1194\nremote 198.51.100.2 1194\nremote b.example.com 1194",
    );
    let parse = |directives: &str| {
        OpenVpnProfile::parse(format!("{directives}\n{fixture}").into()).unwrap()
    };
    let random = parse("remote-random\nremote-random-hostname");
    for (word, expected) in [(0u32, 0), (1, 1), (5, 2), (u32::MAX, 0)] {
        let index = selection::choose(&random, None, word.to_le_bytes());
        assert_eq!(index, Some(expected));
    }
    assert_eq!(selection::choose(&random, Some(2), [0; 4]), Some(2));
    assert_eq!(selection::choose(&random, Some(3), [0; 4]), None);
    let ordered = parse("");
    assert_eq!(selection::choose(&ordered, None, [0; 4]), None);

    let bytes = [0x00, 0x9f, 0xff, 0x10, 0xab, 0x01];
    let name = selection::lookup_name(&random, &random.remotes()[0], bytes);
    assert_eq!(name, "009fff10ab01.vpn.example.com");
    assert!(parse_endpoint(&format!("{name}:1194")).is_ok());
    assert_eq!(
        selection::lookup_name(&random, &random.remotes()[1], bytes),
        "198.51.100.2"
    );
    assert_eq!(
        selection::lookup_name(&ordered, &ordered.remotes()[0], bytes),
        "vpn.example.com"
    );
    // The longest name the prefix fits before, and one byte more.
    let label = "a".repeat(63);
    for (last, fits) in [(48, true), (49, false)] {
        let host = format!("{label}.{label}.{label}.{}", "b".repeat(last));
        let source = format!("remote-random-hostname\n{fixture}").replace("vpn.example.com", &host);
        assert_eq!(OpenVpnProfile::parse(source.into()).is_ok(), fits, "{last}");
    }
}
