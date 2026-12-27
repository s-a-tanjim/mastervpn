use super::*;
use crate::import::{ImportDraft, ImportedProfile, legacy_requirement, parse_import, start_import};
use serde_json::{Value, json};
use std::time::{Duration, UNIX_EPOCH};

const CA: &str = include_str!("../../../../tests/fixtures/openvpn/server-ca.crt");
const P256_CERT: &str = include_str!("../../../../tests/fixtures/openvpn/p256.crt");
const P256_KEY: &str = include_str!("../../../../tests/fixtures/openvpn/p256.key");
const RSA_KEY: &str = include_str!("../../../../tests/fixtures/openvpn/rsa.key");
const SSTP_CA: &str = include_str!("../../../../tests/fixtures/sstp/ca.crt");
const EXPIRED: &str = include_str!("../../../../tests/fixtures/openvpn/expired.crt");

const EVERY_PLATFORM: [Platform; 5] = [
    Platform::Linux,
    Platform::Windows,
    Platform::MacOs,
    Platform::Android,
    Platform::Ios,
];

fn document(protocol: &str) -> Value {
    let mut value = json!({
        "format": FORMAT,
        "version": VERSION,
        "protocol": protocol,
        "server": "vpn.example.com",
    });
    match protocol {
        "IKEv2" => value["ikev2"] = json!({ "auth": "eapMschapv2" }),
        "L2TP" => value["l2tp"] = json!({ "psk": "shared secret" }),
        _ => {}
    }
    value
}

fn parse(value: &Value) -> Result<RemoteAccessProfile, ImportError> {
    RemoteAccessProfile::parse(Zeroizing::new(value.to_string()))
}

/// PPTP is always legacy: its fixtures carry the user's consent.
fn parse_consented(value: &Value) -> Result<RemoteAccessProfile, ImportError> {
    RemoteAccessProfile::parse_with(
        Zeroizing::new(value.to_string()),
        value["protocol"] == "PPTP",
    )
}

fn message(value: &Value) -> String {
    parse(value).err().expect("refused").message
}

#[test]
fn each_protocol_parses_with_a_server_assigned_summary() {
    for (protocol, model, password) in [
        ("IKEv2", Protocol::IKEv2, true),
        ("L2TP", Protocol::L2TP, true),
        ("PPTP", Protocol::PPTP, true),
        ("SSTP", Protocol::SSTP, true),
    ] {
        let profile = parse_consented(&document(protocol)).unwrap();
        assert_eq!(profile.summary().protocol, model);
        assert_eq!(profile.summary().endpoints, ["vpn.example.com"]);
        assert_eq!(profile.summary().routing, RoutingMode::ServerAssigned);
        assert_eq!(profile.summary().legacy_crypto, protocol == "PPTP");
        assert_eq!(profile.requires_password(), password);
        assert_eq!(profile.server(), &Server::Name("vpn.example.com".into()));
    }
}

#[test]
fn summaries_and_settings_never_carry_secrets() {
    let mut value = document("L2TP");
    value["l2tp"]["psk"] = json!("hunter2-secret");
    let profile = parse(&value).unwrap();
    let summary = serde_json::to_string(profile.summary()).unwrap();
    let settings = serde_json::to_string(&profile.settings()).unwrap();
    assert!(!summary.contains("hunter2"));
    assert!(!settings.contains("hunter2"));
    assert!(profile.source().contains("hunter2-secret"));
}

#[test]
fn refuses_unknown_fields_other_formats_and_newer_versions() {
    let mut extra = document("PPTP");
    extra["username"] = json!("alice");
    assert!(message(&extra).contains("not a MasterVPN"));
    let mut format = document("PPTP");
    format["format"] = json!("other");
    assert!(message(&format).contains("not a MasterVPN"));
    let mut version = document("PPTP");
    version["version"] = json!(2);
    assert!(message(&version).contains("newer MasterVPN"));
}

#[test]
fn checks_server_names_addresses_and_families() {
    for bad in [
        "",
        "localhost",
        "-bad.example.com",
        "host;rm.example.com",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "nodots",
    ] {
        let mut value = document("IKEv2");
        value["server"] = json!(bad);
        assert!(parse(&value).is_err(), "{bad}");
    }
    let mut v6 = document("IKEv2");
    v6["server"] = json!("2001:db8::1");
    assert_eq!(
        parse(&v6).unwrap().server(),
        &Server::Address("2001:db8::1".parse().unwrap())
    );
    for protocol in ["L2TP", "PPTP", "SSTP"] {
        let mut value = document(protocol);
        value["server"] = json!("2001:db8::1");
        assert!(message(&value).contains("IPv4"));
        value["server"] = json!("192.0.2.10");
        assert_eq!(
            parse_consented(&value).unwrap().server().address(),
            Some("192.0.2.10".parse().unwrap())
        );
        value["dnsServers"] = json!(["2001:db8::53"]);
        assert!(parse(&value).is_err());
    }
    let mut upper = document("IKEv2");
    upper["server"] = json!("VPN.Example.COM.");
    assert_eq!(parse(&upper).unwrap().server().host(), "vpn.example.com");
}

#[test]
fn checks_dns_servers_and_mtu() {
    let mut value = document("IKEv2");
    value["dnsServers"] = json!(["192.0.2.53", " 2001:db8::53 ", "192.0.2.53"]);
    assert_eq!(
        parse(&value).unwrap().summary().dns_servers,
        ["192.0.2.53", "2001:db8::53"]
    );
    for bad in [
        "127.0.0.53",
        "169.254.1.1",
        "fe80::1",
        "not-an-ip",
        "::ffff:192.0.2.1",
    ] {
        value["dnsServers"] = json!([bad]);
        assert!(parse(&value).is_err(), "{bad}");
    }
    value["dnsServers"] = json!([]);
    for (mtu, ok) in [(575, false), (576, true), (1500, true), (1501, false)] {
        value["mtu"] = json!(mtu);
        assert_eq!(parse(&value).is_ok(), ok, "{mtu}");
    }
}

#[test]
fn sections_must_match_the_protocol() {
    let mut ikev2 = document("IKEv2");
    ikev2["l2tp"] = json!({ "psk": "x" });
    assert!(parse(&ikev2).is_err());
    let mut l2tp = document("L2TP");
    l2tp["ikev2"] = json!({ "auth": "psk", "psk": "x" });
    assert!(parse(&l2tp).is_err());
    let mut missing = document("L2TP");
    missing.as_object_mut().unwrap().remove("l2tp");
    assert!(message(&missing).contains("pre-shared key"));
    let mut pptp = document("PPTP");
    pptp["l2tp"] = json!({ "psk": "x" });
    assert!(parse(&pptp).is_err());
    let mut empty_psk = document("L2TP");
    empty_psk["l2tp"]["psk"] = json!("");
    assert!(parse(&empty_psk).is_err());
    empty_psk["l2tp"]["psk"] = json!("a\nb");
    assert!(parse(&empty_psk).is_err());
}

#[test]
fn ikev2_sign_in_methods_need_their_own_material() {
    let mut eap = document("IKEv2");
    eap["ikev2"]["psk"] = json!("x");
    assert!(parse(&eap).is_err());

    let mut certificate = document("IKEv2");
    certificate["ikev2"] = json!({
        "auth": "certificate",
        "caCertificates": [CA],
        "clientCertificate": P256_CERT,
        "clientKey": P256_KEY,
    });
    let profile = parse(&certificate).unwrap();
    assert!(!profile.requires_password());
    assert_eq!(profile.ca_certificates().len(), 1);
    assert!(profile.client_certificate().is_some());
    assert_eq!(profile.client_key().unwrap().kind, pem::KeyKind::Pkcs8);

    certificate["ikev2"]["clientKey"] = json!(RSA_KEY);
    assert!(message(&certificate).contains("does not match"));
    certificate["ikev2"]
        .as_object_mut()
        .unwrap()
        .remove("clientKey");
    assert!(parse(&certificate).is_err());

    let mut psk = document("IKEv2");
    psk["ikev2"] = json!({ "auth": "psk", "psk": "secret" });
    assert!(!parse(&psk).unwrap().requires_password());
    psk["ikev2"]["clientCertificate"] = json!(P256_CERT);
    assert!(parse(&psk).is_err());
}

#[test]
fn identities_are_printable_and_default_to_the_server() {
    let mut value = document("IKEv2");
    assert_eq!(parse(&value).unwrap().remote_identity(), "vpn.example.com");
    value["ikev2"]["remoteId"] = json!("CN=gateway");
    assert_eq!(parse(&value).unwrap().remote_identity(), "CN=gateway");
    for bad in ["a\"b", "a\\b", "a\nb", "a\u{202e}b", ""] {
        value["ikev2"]["remoteId"] = json!(bad);
        assert!(parse(&value).is_err(), "{bad:?}");
    }
}

#[test]
fn the_server_id_names_one_server() {
    let mut value = document("IKEv2");
    for refused in [
        "%any",
        "%any6",
        "*.example.com",
        "CN=*",
        "0.0.0.0",
        "::",
        "0::0",
        "{0}:any",
        "{4}:#00000000",
        "fqdn:#2a",
        "IPv4Net:192.0.2.0/24",
        "ipv6range:2001:db8::1-2001:db8::9",
        "192.0.2.0/24",
        "0.0.0.0/0",
        "192.0.2.1-192.0.2.9",
        "2001:db8::/32",
    ] {
        value["ikev2"]["remoteId"] = json!(refused);
        assert!(message(&value).contains("server ID"), "{refused}");
    }
    for accepted in [
        "vpn.example.com",
        "@vpn.example.com",
        "C=CH, O=Org, CN=vpn.example.com",
        "192.0.2.1",
        "2001:db8::1",
        "vpn-1.example.com",
        "C=CH, O=Org/Unit, CN=192.0.2.1",
    ] {
        value["ikev2"]["remoteId"] = json!(accepted);
        assert_eq!(parse(&value).unwrap().remote_identity(), accepted);
    }
    // Only the server's identity: the local one is the user's to choose.
    value["ikev2"]["remoteId"] = json!("vpn.example.com");
    value["ikev2"]["localId"] = json!("%any");
    assert!(parse(&value).is_ok());
}

#[test]
fn oversized_profiles_are_refused_before_and_after_normalization() {
    let sswan = json!({ "type": "ikev2-eap", "remote": { "addr": "vpn.example.com" } });
    assert!(RemoteAccessProfile::from_sswan(&sswan.to_string(), false).is_ok());
    let padded = format!("{sswan}{}", " ".repeat(MAX_PROFILE_BYTES));
    assert!(RemoteAccessProfile::from_sswan(&padded, false).is_err());
    // A document that did not come from text is bounded in its stored form.
    let mut value = document("IKEv2");
    let pem = format!("{CA}{}", "\n".repeat(MAX_PROFILE_BYTES / 2));
    value["ikev2"]["caCertificates"] = json!([pem]);
    let document: Document = serde_json::from_value(value).unwrap();
    assert!(RemoteAccessProfile::from_document(document, false).is_err());
}

#[test]
fn refusals_do_not_echo_the_profile() {
    let mut value = document("IKEv2");
    value["dnsServers"] = json!(["private-sentinel"]);
    assert!(!message(&value).contains("sentinel"));
    value["dnsServers"] = json!([]);
    for proposal in ["PRIVATE-sentinel", "sentinel-sha256"] {
        value["ikev2"]["ikeProposals"] = json!([proposal]);
        assert!(!message(&value).contains("sentinel"));
    }
}

#[test]
fn certificate_dates_are_checked_only_at_validation() {
    let mut value = document("IKEv2");
    value["ikev2"]["caCertificates"] = json!([EXPIRED]);
    let profile = parse(&value).unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    assert!(profile.validate_at(now).is_err());
    value["ikev2"]["caCertificates"] = json!([CA]);
    assert!(parse(&value).unwrap().validate_at(now).is_ok());
    value["ikev2"]["caCertificates"] =
        json!(["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]);
    assert!(parse(&value).is_err());
    value["ikev2"]["caCertificates"] = json!([P256_KEY]);
    assert!(parse(&value).is_err());
}

#[test]
fn proposals_default_per_protocol_and_legacy_needs_consent() {
    let ikev2 = parse(&document("IKEv2")).unwrap();
    let (ike, esp) = ikev2.proposals();
    assert_eq!(ike, IKEV2_PROPOSALS);
    assert_eq!(esp, IKEV2_ESP_PROPOSALS);
    let l2tp = parse(&document("L2TP")).unwrap();
    assert_eq!(l2tp.proposals().0, L2TP_PROPOSALS);
    assert!(
        parse_consented(&document("PPTP"))
            .unwrap()
            .proposals()
            .0
            .is_empty()
    );

    let mut custom = document("IKEv2");
    custom["ikev2"]["ikeProposals"] = json!(["aes128-sha256-modp3072"]);
    assert_eq!(
        parse(&custom).unwrap().proposals().0,
        ["aes128-sha256-modp3072"]
    );
    for bad in [
        "AES128",
        "aes128;sha256",
        "aes128",
        "des-sha1-modp2048",
        "aes128--sha1",
        "null-sha256-modp2048",
        "aes256gmac-sha256-modp2048",
        "blowfish256-sha256-modp2048",
        "cast128-sha256-modp2048",
        "aes256-md5-modp2048",
        "aes256-sha256-prfmd5-modp2048",
        "aes256-sha256-modpnull",
        "aes256-sha256-modp768",
        "aes256-sha256-ecp192",
        "aes256-sha256-unknown",
    ] {
        custom["ikev2"]["ikeProposals"] = json!([bad]);
        let source = Zeroizing::new(custom.to_string());
        assert!(
            RemoteAccessProfile::parse_with(source, true).is_err(),
            "{bad}"
        );
    }

    custom["ikev2"]["ikeProposals"] = json!(["aes128-sha1-modp1024"]);
    assert!(message(&custom).contains("legacy"));
    let consented =
        RemoteAccessProfile::parse_with(Zeroizing::new(custom.to_string()), true).unwrap();
    assert!(consented.summary().legacy_crypto);
    assert_eq!(consented.legacy_algorithms(), ["modp1024"]);

    let mut flagged = document("L2TP");
    flagged["legacyCrypto"] = json!(true);
    assert!(parse(&flagged).is_err());
    let flagged =
        RemoteAccessProfile::parse_with(Zeroizing::new(flagged.to_string()), true).unwrap();
    let (ike, esp) = flagged.proposals();
    assert!(ike.iter().any(|p| p.contains("modp1024")));
    assert!(esp.iter().any(|p| p.contains("3des")));
    let mut pptp = document("PPTP");
    pptp["legacyCrypto"] = json!(true);
    assert!(RemoteAccessProfile::parse_with(Zeroizing::new(pptp.to_string()), true).is_err());
}

#[test]
fn pptp_always_needs_consent() {
    let pptp = document("PPTP");
    let refused = message(&pptp);
    assert!(
        refused.contains("legacy") && refused.contains("mppe"),
        "{refused}"
    );
    let consented = parse_consented(&pptp).unwrap();
    assert!(consented.summary().legacy_crypto);
    assert_eq!(consented.legacy_algorithms(), ["mppe"]);
    assert_eq!(
        legacy_requirement(Zeroizing::new(pptp.to_string())).unwrap(),
        ["mppe"]
    );
    // An edit keeps the consent the profile was saved with.
    let mut settings = consented.settings();
    settings.server = "192.0.2.30".into();
    assert!(
        consented
            .with_settings(&settings)
            .unwrap()
            .summary()
            .legacy_crypto
    );
}

#[test]
fn sstp_has_a_port_and_no_way_around_the_certificate() {
    let mut value = document("SSTP");
    let profile = parse(&value).unwrap();
    assert_eq!(profile.tls_port(), Some(SSTP_PORT));
    assert!(profile.legacy_algorithms().is_empty());
    assert!(profile.proposals().0.is_empty());
    value["sstp"] = json!({ "port": 443 });
    assert_eq!(
        parse(&value).unwrap().summary().endpoints,
        ["vpn.example.com"]
    );
    value["sstp"] = json!({ "port": 8443 });
    let profile = parse(&value).unwrap();
    assert_eq!(profile.tls_port(), Some(8443));
    assert_eq!(profile.summary().endpoints, ["vpn.example.com:8443"]);
    // Certificate checks have no setting, so a document that asks for one is
    // refused rather than read without it.
    for sstp in [
        json!({}),
        json!({ "port": 0 }),
        json!({ "port": 65536 }),
        json!({ "port": 443, "ignoreCertificate": true }),
        json!({ "port": 443, "caCertificates": ["not PEM"] }),
        json!({ "port": 443, "proxy": "proxy.example.com:3128" }),
    ] {
        value["sstp"] = sstp.clone();
        assert!(parse(&value).is_err(), "{sstp}");
    }
    let mut legacy = document("SSTP");
    legacy["legacyCrypto"] = json!(true);
    assert!(RemoteAccessProfile::parse_with(Zeroizing::new(legacy.to_string()), true).is_err());
    let mut ipsec = document("SSTP");
    ipsec["l2tp"] = json!({ "psk": "x" });
    assert!(message(&ipsec).contains("IPsec"));
    for protocol in ["IKEv2", "L2TP", "PPTP"] {
        let mut other = document(protocol);
        other["sstp"] = json!({ "port": 443 });
        assert!(message(&other).contains("SSTP settings"), "{protocol}");
        assert!(
            parse_consented(&document(protocol))
                .unwrap()
                .tls_port()
                .is_none()
        );
    }
}

#[test]
fn sstp_trusts_a_ca_or_one_certificate_instead_of_the_system() {
    let mut value = document("SSTP");
    let plain = parse(&value).unwrap();
    assert!(plain.ca_certificates().is_empty() && plain.certificate_pin().is_none());

    value["sstp"] = json!({ "port": 443, "caCertificates": [SSTP_CA] });
    let ca = parse(&value).unwrap();
    assert_eq!(ca.ca_certificates().len(), 1);
    assert!(ca.certificate_pin().is_none());
    // The authority survives saving and editing.
    let mut settings = ca.settings();
    settings.port = Some(8443);
    let edited = ca.with_settings(&settings).unwrap();
    assert_eq!(edited.ca_certificates(), ca.ca_certificates());
    // Too many, and one no chain could end at.
    value["sstp"]["caCertificates"] = json!(vec![SSTP_CA; 17]);
    assert!(message(&value).contains("at most 16"));
    assert!(pem::check_authority(b"not a certificate").is_err());

    let digits = "0A".repeat(32);
    let colons = vec!["0a"; 32].join(":");
    for text in [&digits, &colons, &format!(" {digits}\n")] {
        value["sstp"] = json!({ "port": 443, "certificateSha256": text });
        let pinned = parse(&value).unwrap();
        assert_eq!(pinned.certificate_pin(), Some(&[0x0a; 32]));
        // One spelling is kept.
        assert_eq!(
            pinned.settings().certificate_sha256.as_deref(),
            Some("0a".repeat(32).as_str())
        );
    }
    for text in [
        String::new(),
        "0a".repeat(31),
        "0a".repeat(20),
        "0g".repeat(32),
        format!("{}:", "0a:".repeat(31)),
        "é".repeat(32),
        "+a".repeat(32),
    ] {
        value["sstp"] = json!({ "port": 443, "certificateSha256": text });
        assert!(message(&value).contains("SHA-256"), "{text}");
    }
    value["sstp"] =
        json!({ "port": 443, "caCertificates": [SSTP_CA], "certificateSha256": digits });
    assert!(message(&value).contains("not both"));
}

#[test]
fn windows_checks_an_sstp_server_against_its_own_roots() {
    let mut value = document("SSTP");
    let sstp = parse(&value).unwrap();
    for platform in EVERY_PLATFORM {
        assert!(sstp.unsupported_on(platform).is_none());
    }
    for trust in [
        json!({ "port": 443, "caCertificates": [SSTP_CA] }),
        json!({ "port": 443, "certificateSha256": "0a".repeat(32) }),
    ] {
        value["sstp"] = trust;
        let profile = parse(&value).unwrap();
        assert!(
            profile
                .unsupported_on(Platform::Windows)
                .unwrap()
                .starts_with("Windows roots only")
        );
        assert!(profile.unsupported_on(Platform::Linux).is_none());
        assert!(profile.unsupported_on(Platform::MacOs).is_none());
    }
    let mut long = document("SSTP");
    long["server"] = json!(format!("{}example.com", "a.".repeat(60)));
    let long = parse(&long).unwrap();
    assert!(long.unsupported_on(Platform::Windows).is_some());
    assert!(long.unsupported_on(Platform::Linux).is_none());
}

#[test]
fn a_system_bundle_yields_each_certificate() {
    let text = "junk\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
                -----BEGIN CERTIFICATE-----\nBA\nUG\n-----END CERTIFICATE-----\n\
                -----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n";
    assert_eq!(pem::bundle(text), [vec![1, 2, 3], vec![4, 5, 6]]);
    assert!(pem::bundle("").is_empty());
}

#[test]
fn an_edit_changes_the_tls_port() {
    let profile = parse(&document("SSTP")).unwrap();
    let mut settings = profile.settings();
    assert_eq!(settings.port, Some(443));
    settings.port = Some(8443);
    let edited = profile.with_settings(&settings).unwrap();
    assert_eq!(edited.tls_port(), Some(8443));
    for port in [Some(0), None] {
        settings.port = port;
        assert!(profile.with_settings(&settings).is_err());
    }
    // A fingerprint can be added, and removed again.
    let mut settings = profile.settings();
    settings.certificate_sha256 = Some("0a".repeat(32));
    let pinned = profile.with_settings(&settings).unwrap();
    assert!(pinned.certificate_pin().is_some());
    settings.certificate_sha256 = Some(" ".into());
    let plain = pinned.with_settings(&settings).unwrap();
    assert!(plain.certificate_pin().is_none());
    let l2tp = parse(&document("L2TP")).unwrap();
    let mut settings = l2tp.settings();
    assert_eq!(settings.port, None);
    settings.certificate_sha256 = Some("0a".repeat(32));
    assert!(l2tp.with_settings(&settings).is_err());
    settings.certificate_sha256 = None;
    settings.port = Some(1701);
    assert!(l2tp.with_settings(&settings).is_err());
}

#[test]
fn platform_limits() {
    let pptp = parse_consented(&document("PPTP")).unwrap();
    assert!(pptp.unsupported_on(Platform::MacOs).is_none());
    assert!(pptp.unsupported_on(Platform::Windows).is_none());
    assert!(pptp.unsupported_on(Platform::Linux).is_none());
    let eap = parse(&document("IKEv2")).unwrap();
    assert!(eap.unsupported_on(Platform::Windows).is_none());
    let mut psk = document("IKEv2");
    psk["ikev2"] = json!({ "auth": "psk", "psk": "secret" });
    let psk = parse(&psk).unwrap();
    assert!(psk.unsupported_on(Platform::Windows).is_some());
    assert!(psk.unsupported_on(Platform::MacOs).is_none());
    let mut ca = document("IKEv2");
    ca["ikev2"]["caCertificates"] = json!([CA]);
    assert!(
        parse(&ca)
            .unwrap()
            .unsupported_on(Platform::Windows)
            .is_some()
    );
    // Windows checks the server against the name or address it dials.
    for (remote_id, supported) in [
        ("CN=vpn.example.com", false),
        ("vpn@example.com", false),
        ("vpn.example.com", true),
        ("VPN.Example.com.", true),
        // The name is pinned to the server's address: only its own.
        ("other.example", false),
        ("192.0.2.1", true),
    ] {
        let mut id = document("IKEv2");
        id["ikev2"]["remoteId"] = json!(remote_id);
        let id = parse(&id).unwrap();
        assert_eq!(
            id.unsupported_on(Platform::Windows).is_none(),
            supported,
            "{remote_id}"
        );
        assert!(id.unsupported_on(Platform::Linux).is_none());
    }
    for (server, remote_id, supported) in [
        ("192.0.2.1", "192.0.2.1", true),
        ("192.0.2.1", "192.0.2.2", false),
        ("192.0.2.1", "vpn.example.com", false),
    ] {
        let mut id = document("IKEv2");
        id["server"] = json!(server);
        id["ikev2"]["remoteId"] = json!(remote_id);
        assert_eq!(
            parse(&id)
                .unwrap()
                .unsupported_on(Platform::Windows)
                .is_none(),
            supported,
            "{server} {remote_id}"
        );
    }
}

#[test]
fn edits_keep_secrets_and_the_protocol() {
    let mut value = document("L2TP");
    value["l2tp"]["psk"] = json!("kept-secret");
    let profile = parse(&value).unwrap();
    let mut settings = profile.settings();
    settings.server = " 192.0.2.20 ".into();
    settings.dns_servers = vec!["192.0.2.53".into(), "".into()];
    let edited = profile.with_settings(&settings).unwrap();
    assert_eq!(edited.server().host(), "192.0.2.20");
    assert_eq!(edited.l2tp_psk(), Some("kept-secret"));
    assert_eq!(
        edited.dns_servers(),
        ["192.0.2.53".parse::<IpAddr>().unwrap()]
    );
    settings.remote_id = Some("x".into());
    assert!(profile.with_settings(&settings).is_err());
    settings.remote_id = None;
    settings.remote_protocol = Protocol::PPTP;
    assert!(profile.with_settings(&settings).is_err());

    let ikev2 = parse(&document("IKEv2")).unwrap();
    let mut settings = ikev2.settings();
    settings.remote_id = Some("  ".into());
    assert_eq!(
        ikev2.with_settings(&settings).unwrap().remote_identity(),
        "vpn.example.com"
    );
}

#[test]
fn credentials_safe_for_ppp_options() {
    assert!(credential_ok("alice@example.com"));
    assert!(credential_ok("pässwörd with spaces"));
    for bad in ["", "a\"b", "a\\b", "a\nb", "a\0b"] {
        assert!(!credential_ok(bad), "{bad:?}");
    }
    assert!(!credential_ok(&"a".repeat(256)));
}

#[test]
fn import_paths_recognise_documents_and_sswan_files() {
    let source = Zeroizing::new(document("L2TP").to_string());
    let ImportDraft::Ready(ImportedProfile::RemoteAccess(profile)) =
        start_import(source.clone()).unwrap()
    else {
        panic!("expected a ready remote-access import");
    };
    assert_eq!(profile.summary().protocol, Protocol::L2TP);
    assert!(matches!(
        parse_import(profile.source().clone()).unwrap(),
        ImportedProfile::RemoteAccess(_)
    ));

    let mut legacy = document("L2TP");
    legacy["legacyCrypto"] = json!(true);
    assert_eq!(
        legacy_requirement(Zeroizing::new(legacy.to_string())).unwrap(),
        ["modp1024", "3des"]
    );

    let sswan = json!({
        "uuid": "8e5a3b9c-0000-4000-8000-000000000001",
        "name": "Example",
        "type": "ikev2-eap",
        "remote": { "addr": "vpn.example.com", "id": "vpn.example.com" },
        "local": { "eap_id": "alice" },
        "ike-proposal": "aes256-sha256-modp2048",
        "dns-servers": "192.0.2.53 2001:db8::53",
    });
    let ImportDraft::Ready(ImportedProfile::RemoteAccess(profile)) =
        start_import(Zeroizing::new(sswan.to_string())).unwrap()
    else {
        panic!("expected a ready .sswan import");
    };
    assert_eq!(profile.summary().protocol, Protocol::IKEv2);
    assert_eq!(profile.proposals().0, ["aes256-sha256-modp2048"]);
    assert_eq!(profile.dns_servers().len(), 2);
    // Stored as the canonical document, not as .sswan.
    assert!(profile.source().contains(FORMAT));
    assert!(!profile.source().contains("alice"));
}

#[test]
fn sswan_refuses_what_it_cannot_map() {
    for (kind, extra) in [
        ("ikev2-cert", json!({})),
        ("ikev2-eap-tls", json!({})),
        ("ikev2-byod-eap", json!({})),
        ("ikev2-eap", json!({ "local": { "p12": "AAAA" } })),
        (
            "ikev2-eap",
            json!({ "remote": { "addr": "vpn.example.com", "port": 4501 } }),
        ),
    ] {
        let mut value = json!({ "type": kind, "remote": { "addr": "vpn.example.com" } });
        for (key, item) in extra.as_object().unwrap() {
            value[key] = item.clone();
        }
        assert!(
            RemoteAccessProfile::from_sswan(&value.to_string(), false).is_err(),
            "{value}"
        );
    }
    let der = {
        use base64::Engine;
        let body: String = CA
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD.encode(
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap(),
        )
    };
    let value = json!({ "type": "ikev2-eap", "remote": { "addr": "192.0.2.1", "cert": der } });
    let profile = RemoteAccessProfile::from_sswan(&value.to_string(), false).unwrap();
    assert_eq!(profile.ca_certificates().len(), 1);
}

#[test]
fn sswan_settings_are_left_out_by_name_or_refused() {
    let import = |extra: Value| {
        let mut value = json!({
            "uuid": "8e5a3b9c-0000-4000-8000-000000000001",
            "name": "Example",
            "type": "ikev2-eap",
            "remote": { "addr": "vpn.example.com" },
        });
        for (key, item) in extra.as_object().unwrap() {
            value[key] = item.clone();
        }
        RemoteAccessProfile::from_sswan(&value.to_string(), false)
    };
    let remote = |mut settings: Value| {
        settings["addr"] = json!("vpn.example.com");
        json!({ "remote": settings })
    };
    let ignored = |extra: Value| -> Vec<String> {
        let profile = import(extra).unwrap();
        // Only the import knows: what is stored has none of it.
        let stored = RemoteAccessProfile::parse(profile.source().clone()).unwrap();
        assert!(stored.ignored_options().is_empty());
        let options = profile.ignored_options();
        assert!(options.iter().all(|option| !option.reason.is_empty()));
        options.iter().map(|option| option.option.clone()).collect()
    };
    assert!(ignored(json!({})).is_empty());
    assert_eq!(
        ignored(json!({
            "split-tunneling": { "subnets": ["192.0.2.0/24"], "block-ipv6": true },
            "apps": ["com.example.app"],
            "local": { "eap_id": "alice", "shared_secret": "PRIVATE-sentinel" },
        })),
        [
            "apps",
            "split-tunneling",
            "local.eap_id",
            "local.shared_secret"
        ]
    );
    let not_strict = json!({ "revocation": { "strict": false } });
    assert!(ignored(remote(not_strict)).is_empty());
    assert_eq!(
        ignored(remote(
            json!({ "certreq": false, "revocation": { "ocsp": false } })
        )),
        ["remote.certreq", "remote.revocation.ocsp"]
    );
    for (extra, named) in [
        (
            remote(json!({ "revocation": { "strict": true } })),
            "remote.revocation.strict",
        ),
        (
            remote(json!({ "revocation": { "crl": true } })),
            "remote.revocation.crl",
        ),
        (
            remote(json!({ "revocation": { "crl": false, "ocsp": true } })),
            "remote.revocation.ocsp",
        ),
        (
            remote(json!({ "revocation": { "pin": "x" } })),
            "remote.revocation.pin",
        ),
        (
            remote(json!({ "cert_policy": "1.2.3" })),
            "remote.cert_policy",
        ),
        (json!({ "kill-switch": true }), "kill-switch"),
        (json!({ "local": { "aaa_id": "x" } }), "local.aaa_id"),
    ] {
        let refusal = import(extra).err().unwrap().to_string();
        assert!(refusal.contains(named), "{refusal}");
    }
    // A name that does not look like one is not repeated.
    for name in ["PRIVATE sentinel".to_owned(), "a".repeat(33), String::new()] {
        let refusal = import(json!({ name.clone(): 1 }))
            .err()
            .unwrap()
            .to_string();
        assert!(refusal.ends_with("not supported."), "{refusal}");
    }
}

#[test]
fn every_proposal_has_encryption_and_integrity() {
    let check = |list: &str, proposal: &str| {
        let mut value = document("IKEv2");
        value["ikev2"][list] = json!([proposal]);
        RemoteAccessProfile::parse_with(Zeroizing::new(value.to_string()), true).is_ok()
    };
    for good in [
        "aes256gcm16",
        "aes128ccm12-x25519",
        "chacha20poly1305-esn",
        "aes256-sha256",
        "aes256-aes128-sha256-modp2048-noesn",
        "camellia256-aesxcbc",
        "aes128ctr-aescmac",
        "3des-sha1",
    ] {
        assert!(check("espProposals", good), "{good}");
    }
    for bad in [
        "aes256",
        "aes",
        "aes256ctr",
        "camellia256",
        "3des",
        "aes256-esn",
        "aes256-modp2048",
        // A PRF protects nothing in ESP, and strongSwan drops it.
        "aes256-prfsha256",
        // Integrity or a group without encryption.
        "sha256",
        "modp2048",
        // The server could choose the cipher without integrity.
        "aes256gcm16-aes256",
        "aes256gcm16-aes256-sha256",
    ] {
        assert!(!check("espProposals", bad), "{bad}");
    }
    for good in [
        "aes256gcm16-prfsha256-ecp256",
        "aes256-sha256-modp2048",
        "aes256-sha256-prfsha384-x25519",
        "3des-sha1-modp1024",
    ] {
        assert!(check("ikeProposals", good), "{good}");
    }
    for bad in [
        "aes256-modp2048",
        "aes256-prfsha256-modp2048",
        "aes256gcm16-ecp256",
        "aes256-sha256",
        "sha256-modp2048",
        "aes256gcm16-aes256-prfsha256-ecp256",
    ] {
        assert!(!check("ikeProposals", bad), "{bad}");
    }
    // The app's own proposals pass their own check.
    for (ike, list) in [
        (true, IKEV2_PROPOSALS),
        (true, L2TP_PROPOSALS),
        (true, LEGACY_PROPOSALS),
        (false, IKEV2_ESP_PROPOSALS),
        (false, L2TP_ESP_PROPOSALS),
        (false, LEGACY_ESP_PROPOSALS),
    ] {
        for proposal in list {
            let algorithms: Vec<_> = proposal.split('-').collect();
            assert!(complete(&algorithms, ike), "{proposal}");
        }
    }
    // Every accepted name has the part its kind gives it.
    for (name, expected) in [
        ("sha", Part::Integrity),
        ("prfaescmac", Part::Prf),
        ("curve25519", Part::Group),
        ("ecp224bp", Part::Group),
        ("camellia", Part::Cipher),
        ("aes192ccm64", Part::Combined),
        ("noesn", Part::Sequence),
    ] {
        assert!(
            ALGORITHMS.contains(&name) && part(name) == expected,
            "{name}"
        );
    }
}

#[test]
fn editable_settings_round_trip_through_their_tag() {
    use crate::model::EditableSettings;
    let profile = parse(&document("IKEv2")).unwrap();
    let settings = EditableSettings::RemoteAccess(profile.settings());
    let text = serde_json::to_string(&settings).unwrap();
    assert!(text.contains("\"protocol\":\"RemoteAccess\""));
    assert!(text.contains("\"remoteProtocol\":\"IKEv2\""));
    assert_eq!(
        serde_json::from_str::<EditableSettings>(&text).unwrap(),
        settings
    );
}

const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn openconnect(protocol: &str, section: Value) -> Value {
    let mut value = document(protocol);
    value["openconnect"] = section;
    value
}

#[test]
fn openconnect_profiles_name_how_they_sign_in() {
    for (sign_in, password, code) in [
        ("password", true, false),
        ("passwordAndCode", true, true),
        ("browser", false, false),
    ] {
        let value = openconnect("AnyConnect", json!({ "port": 443, "signIn": sign_in }));
        let profile = parse(&value).unwrap();
        assert_eq!(profile.summary().protocol, Protocol::AnyConnect);
        assert_eq!(profile.requires_password(), password);
        assert_eq!(profile.requires_code(), code);
        assert_eq!(profile.tls_port(), Some(443));
        let browser = sign_in == "browser";
        assert_eq!(profile.summary().web_sign_in.is_some(), browser);
    }
    let certificate = json!({ "port": 8443, "signIn": "certificate",
        "clientCertificate": P256_CERT, "clientKey": P256_KEY });
    let profile = parse(&openconnect("AnyConnect", certificate.clone())).unwrap();
    assert!(!profile.requires_password() && profile.client_certificate().is_some());
    assert_eq!(profile.summary().endpoints, ["vpn.example.com:8443"]);
    // What the program reads is what was checked.
    let text = pem::certificate_text(profile.client_certificate().unwrap());
    assert_eq!(pem::certificates(&text).unwrap().len(), 1);
    let key = pem::private_key(&profile.client_key().unwrap().text()).unwrap();
    assert!(key.matches(profile.client_certificate().unwrap()));

    let mut without = certificate.clone();
    without.as_object_mut().unwrap().remove("clientKey");
    assert!(message(&openconnect("AnyConnect", without)).contains("private key"));
    let mut other = certificate;
    other["clientKey"] = json!(RSA_KEY);
    assert!(message(&openconnect("AnyConnect", other)).contains("does not match"));
    assert!(message(&document("AnyConnect")).contains("sign-in settings"));
    assert!(
        message(&openconnect(
            "SSTP",
            json!({ "port": 443, "signIn": "password" })
        ))
        .contains("no openconnect settings")
    );
}

#[test]
fn globalprotect_and_fortinet_take_passwords_and_codes_over_tls_alone() {
    for protocol in ["GlobalProtect", "Fortinet"] {
        let plain = json!({ "port": 443, "signIn": "passwordAndCode" });
        let profile = parse(&openconnect(protocol, plain)).unwrap();
        assert!(!profile.openconnect().unwrap().dtls);
        for section in [
            json!({ "port": 443, "signIn": "browser" }),
            json!({ "port": 443, "signIn": "certificate",
                "clientCertificate": P256_CERT, "clientKey": P256_KEY }),
            json!({ "port": 443, "signIn": "password",
                "clientCertificate": P256_CERT, "clientKey": P256_KEY }),
            json!({ "port": 443, "signIn": "password", "authGroup": "staff" }),
            json!({ "port": 443, "signIn": "password", "path": "portal" }),
            json!({ "port": 443, "signIn": "password", "dtls": true }),
        ] {
            let source = Zeroizing::new(openconnect(protocol, section.clone()).to_string());
            assert!(
                RemoteAccessProfile::parse_with(source, true).is_err(),
                "{section}"
            );
        }
    }
}

#[test]
fn dtls_is_off_unless_the_profile_turns_it_on_with_consent() {
    let section = json!({ "port": 443, "signIn": "password" });
    let profile = parse(&openconnect("AnyConnect", section.clone())).unwrap();
    assert!(!profile.openconnect().unwrap().dtls && !profile.summary().legacy_crypto);
    let mut with_dtls = section;
    with_dtls["dtls"] = json!(true);
    let value = openconnect("AnyConnect", with_dtls);
    assert!(message(&value).contains("aes-cbc, sha1"));
    let consented =
        RemoteAccessProfile::parse_with(Zeroizing::new(value.to_string()), true).unwrap();
    assert!(consented.openconnect().unwrap().dtls && consented.summary().legacy_crypto);
}

#[test]
fn an_openconnect_server_is_never_trusted_unchecked() {
    let with = |extra: Value| {
        let mut section = json!({ "port": 443, "signIn": "password" });
        for (name, value) in extra.as_object().unwrap() {
            section[name] = value.clone();
        }
        openconnect("AnyConnect", section)
    };
    let pinned = parse(&with(json!({ "publicKeyPin": PIN }))).unwrap();
    assert_eq!(
        pinned.openconnect().unwrap().public_key_pin.as_deref(),
        Some(PIN)
    );
    let bare = parse(&with(json!({ "publicKeyPin": &PIN[11..] }))).unwrap();
    assert_eq!(
        bare.openconnect().unwrap().public_key_pin.as_deref(),
        Some(PIN)
    );
    assert!(parse(&with(json!({ "caCertificates": [SSTP_CA] }))).is_ok());
    for extra in [
        json!({ "publicKeyPin": "ACCEPT" }),
        // openconnect would take a shortened pin.
        json!({ "publicKeyPin": "pin-sha256:AAAA" }),
        json!({ "publicKeyPin": format!("sha256:{}", "0a".repeat(32)) }),
        json!({ "publicKeyPin": PIN, "caCertificates": [SSTP_CA] }),
        json!({ "caCertificates": ["not PEM"] }),
        json!({ "ignoreCertificate": true }),
        json!({ "port": 0 }),
        json!({ "path": "a b" }),
        json!({ "path": "a\nservercert=ACCEPT" }),
        json!({ "authGroup": "a\nservercert=ACCEPT" }),
        json!({ "signInSites": ["idp.example"] }),
    ] {
        assert!(parse(&with(extra.clone())).is_err(), "{extra}");
    }
    let mut v6 = with(json!({}));
    v6["server"] = json!("2001:db8::1");
    assert!(message(&v6).contains("IPv4"));
}

#[test]
fn openconnect_settings_change_but_not_the_sign_in() {
    let value = openconnect(
        "AnyConnect",
        json!({ "port": 443, "signIn": "browser", "signInSites": ["idp.example"] }),
    );
    let profile = parse(&value).unwrap();
    let mut settings = profile.settings();
    let section = settings.openconnect.as_mut().unwrap();
    section.path = Some("/staff".into());
    section.auth_group = Some(" Staff ".into());
    section.dtls = true;
    settings.port = Some(8443);
    let edited = profile.with_settings(&settings).unwrap();
    let section = edited.openconnect().unwrap();
    assert_eq!(section.path.as_deref(), Some("staff"));
    assert_eq!(section.auth_group.as_deref(), Some("Staff"));
    assert!(section.dtls && section.port == 8443);
    // The edit was the consent, stored with the profile until the next one.
    assert!(!profile.summary().legacy_crypto && edited.summary().legacy_crypto);
    settings.openconnect.as_mut().unwrap().dtls = false;
    let edited = edited.with_settings(&settings).unwrap();
    assert!(!edited.summary().legacy_crypto);
    settings.openconnect.as_mut().unwrap().sign_in = OpenConnectSignIn::Password;
    assert!(profile.with_settings(&settings).is_err());
    settings.openconnect = None;
    assert!(profile.with_settings(&settings).is_err());

    // A site approved while signing in lives in the record until an edit.
    let sites = ["idp.example".to_owned(), "login.example.com".to_owned()];
    let mut summary = profile.summary().clone();
    summary.web_sign_in.as_mut().unwrap().sites = sites.to_vec();
    let stored =
        crate::import::parse_import_with(profile.source().clone(), (&summary).into()).unwrap();
    let ImportedProfile::RemoteAccess(stored) = stored else {
        panic!("not remote access")
    };
    assert_eq!(*stored.summary(), summary);
    assert_eq!(stored.settings().openconnect.unwrap().sign_in_sites, sites);
}

#[test]
fn openconnect_runs_on_every_platform() {
    for protocol in ["AnyConnect", "GlobalProtect", "Fortinet"] {
        let section = json!({ "port": 443, "signIn": "password" });
        let profile = parse(&openconnect(protocol, section)).unwrap();
        for platform in EVERY_PLATFORM {
            assert!(profile.unsupported_on(platform).is_none());
        }
    }
}

mod report {
    use super::super::openconnect::*;
    use crate::openvpn::web_sign_in::PageRefusal;
    use std::collections::BTreeMap;

    fn tunnel(values: &[(&str, &str)]) -> Option<Result<TunnelReport, ReportError>> {
        let values: BTreeMap<_, _> = values.iter().copied().collect();
        let message = tunnel_message(|name| values.get(name).map(|value| (*value).to_owned()))?;
        Some(
            Report::parse(message.as_bytes()).map(|report| match report {
                Report::Tunnel(report) => report,
                Report::SignIn(_) => panic!("not a tunnel"),
            }),
        )
    }

    const V4: [(&str, &str); 2] = [
        ("INTERNAL_IP4_ADDRESS", "198.51.100.7"),
        ("INTERNAL_IP4_MTU", "1390"),
    ];

    #[test]
    fn the_program_forwards_only_what_the_controller_uses() {
        let mut values = V4.to_vec();
        values.extend([
            ("INTERNAL_IP4_DNS", "198.51.100.53 2001:db8::53"),
            ("CISCO_SPLIT_DNS", "corp.example,lab.example"),
            ("CISCO_DEF_DOMAIN", "example.com"),
            ("CISCO_SPLIT_INC", "3"),
            ("CISCO_IPV6_SPLIT_EXC", "1"),
            ("CISCO_PROXY_PAC", "http://proxy.example/pac"),
            ("CISCO_BANNER", "Hello\nthere"),
            ("CISCO_CSTP_OPTIONS", "X-CSTP-Secret=1"),
            ("PATH", "/tmp"),
        ]);
        let report = tunnel(&values).unwrap().unwrap();
        assert_eq!(report.addresses, ["198.51.100.7/32".parse().unwrap()]);
        assert_eq!(report.dns.len(), 2);
        assert_eq!(
            report.domains,
            ["corp.example", "lab.example", "example.com"]
        );
        assert_eq!((report.included, report.excluded), ([3, 0], [0, 1]));
        assert!(report.proxy_script && report.banner == 11 && report.mtu == 1390);
        assert!(report.carries(true) && !report.carries(false));
        let message = tunnel_message(|name| Some(name.to_owned())).unwrap();
        for private in ["http", "Hello", "CSTP", "PATH"] {
            assert!(!message.contains(private));
        }
    }

    #[test]
    fn a_family_the_server_routes_nothing_of_is_not_carried() {
        let mut values = V4.to_vec();
        values.push(("INTERNAL_IP6_ADDRESS", "2001:db8::7"));
        assert!(tunnel(&values).unwrap().unwrap().carries(false));
        values.push(("CISCO_SPLIT_INC", "1"));
        assert!(!tunnel(&values).unwrap().unwrap().carries(false));
        values.push(("CISCO_IPV6_SPLIT_INC", "1"));
        assert!(tunnel(&values).unwrap().unwrap().carries(false));
        // Too small a link for IPv6.
        values[1].1 = "1200";
        assert_eq!(tunnel(&values).unwrap().unwrap().addresses.len(), 1);
    }

    #[test]
    fn malformed_values_are_refused() {
        for (name, value) in [
            ("INTERNAL_IP4_ADDRESS", "127.0.0.1"),
            ("INTERNAL_IP4_ADDRESS", "198.51.100.7/24"),
            ("INTERNAL_IP4_ADDRESS", ""),
            ("INTERNAL_IP6_ADDRESS", "fe80::1"),
            ("INTERNAL_IP4_DNS", "127.0.0.53"),
            ("INTERNAL_IP4_DNS", "dns.example.com"),
            ("INTERNAL_IP4_MTU", "68"),
            ("INTERNAL_IP4_MTU", "-1"),
            ("CISCO_SPLIT_INC", "4294967296"),
        ] {
            let mut values = V4.to_vec();
            values.retain(|(known, _)| *known != name);
            values.push((name, value));
            assert!(tunnel(&values).unwrap().is_err(), "{name}={value}");
        }
        let mut values = V4.to_vec();
        values.push(("CISCO_DEF_DOMAIN", "a\nCISCO_SPLIT_INC=1"));
        assert!(tunnel(&values).is_none());
        let long = "a".repeat(MAX_REPORT);
        values[2].1 = &long;
        assert!(tunnel(&values).is_none());
        for text in [
            "",
            "tunnel",
            "tunnel\n",
            "other\n",
            "tunnel\nINTERNAL_IP4_MTU=1400\nINTERNAL_IP4_MTU=1400\n",
            "tunnel\nINTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP4_MTU=1400\nX=1\n",
            "sign-in\n",
            "sign-in\nhttps://a.example/\nmore\n",
        ] {
            assert_eq!(Report::parse(text.as_bytes()), Err(ReportError), "{text}");
        }
    }

    #[test]
    fn a_sign_in_page_is_checked_like_any_other() {
        let parse = |url: &str| Report::parse(sign_in_message(url).unwrap().as_bytes());
        let Ok(Report::SignIn(Ok(page))) = parse("https://vpn.example.com/+CSCOE+/saml") else {
            panic!("refused")
        };
        assert_eq!(page.host(), "vpn.example.com");
        assert_eq!(
            parse("http://vpn.example.com/"),
            Ok(Report::SignIn(Err(PageRefusal::Scheme)))
        );
        assert!(sign_in_message("https://a.example/\nx").is_none());
        assert!(sign_in_message(&"a".repeat(4096)).is_none());
    }
}
