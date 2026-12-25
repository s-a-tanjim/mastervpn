use base64::{Engine, engine::general_purpose::STANDARD};
use mastervpn_core::{
    authentication::displayable,
    config::{ImportError, MAX_PROFILE_BYTES},
    import::{
        ImportDraft, ImportedProfile, ProfileSource, legacy_requirement, parse_import_with,
        start_import_with,
    },
    model::{EditableSettings, ProxySignIn},
    openvpn::profile::{Consents, OpenVpnDraft},
    remote_access::{Platform, RemoteAccessProfile, RemoteProtocol, pem, system_ikev2},
};
use std::{net::IpAddr, time::UNIX_EPOCH};
use zeroize::Zeroizing;

const CERTIFICATE: &str = include_str!("../../../tests/fixtures/openvpn/p256.crt");
/// A profile that takes its authority, certificate and key from other files.
const DETACHED: &str = "client\ndev tun\nproto udp\nremote 198.51.100.1 1194\n\
    remote-cert-tls server\nca ca.crt\ncert client.crt\nkey client.key\n";

/// Refusals are fixed texts: a line number, a known option's name or an
/// algorithm's at most.
fn assert_fixed(error: &ImportError) {
    let text = error.to_string();
    assert!(text.len() < 400 && displayable(&text));
    assert!(error.option.is_none() || error.line.is_some());
}

/// Imports as the desktop does, first without the consent to legacy
/// algorithms. `files` are selected when the profile asks for material.
fn import(source: &str, files: &[&str]) -> Option<ImportedProfile> {
    let read = |allow_legacy| -> Result<ImportedProfile, ImportError> {
        match start_import_with(source.to_owned().into(), allow_legacy)? {
            ImportDraft::Ready(profile) => Ok(profile),
            ImportDraft::NeedsMaterial(draft) => {
                assert!(!draft.required().is_empty());
                let files = files.iter().map(|&file| file.to_owned().into()).collect();
                draft
                    .complete_unlabeled(files)
                    .map(ImportedProfile::OpenVpn)
            }
        }
    };
    let modern = read(false).inspect_err(assert_fixed).ok();
    let consented = read(true).inspect_err(assert_fixed).ok();
    let Some(profile) = modern else {
        if let Some(profile) = &consented {
            assert!(profile.summary().legacy_crypto);
            assert!(
                !legacy_requirement(source.to_owned().into())
                    .unwrap()
                    .is_empty()
            );
        }
        return consented;
    };
    assert!(!profile.summary().legacy_crypto);
    assert!(consented.unwrap().source() == profile.source());
    Some(profile)
}

/// What holds for every imported profile, whatever its protocol.
fn check(profile: &ImportedProfile) {
    let source = profile.source();
    assert!(source.len() <= MAX_PROFILE_BYTES);
    // A stored profile reads back as the one that was reviewed.
    let consents = Consents::from(profile.summary());
    let stored = parse_import_with(source.clone(), consents).unwrap();
    assert!(stored.source() == source);
    assert_eq!(stored.summary(), profile.summary());
    assert_eq!(stored.settings(), profile.settings());
    let _ = profile.validate_at(UNIX_EPOCH);
    for check in profile.server_checks() {
        assert!(check.option.len() <= 512 && displayable(&check.option));
    }
    assert!(profile.import_notes().iter().all(|note| displayable(note)));
    assert!(profile.ignored_options().iter().all(|ignored| {
        ignored.option.len() < 40 && displayable(&ignored.option) && !ignored.reason.is_empty()
    }));
    // What an import dropped is not in the profile it stores.
    assert!(stored.ignored_options().is_empty());
}

/// Saving the settings as shown keeps the profile, but for spaces.
fn check_edit(profile: &ImportedProfile) {
    let edited = profile.with_settings(&profile.settings()).unwrap();
    assert_eq!(edited.summary(), profile.summary());
    let again = edited.with_settings(&edited.settings()).unwrap();
    assert!(again.source() == edited.source());
}

/// Input: the text of a WireGuard profile.
pub fn wireguard_profile(data: &[u8]) -> bool {
    let Ok(source) = std::str::from_utf8(data) else {
        return false;
    };
    let Some(profile @ ImportedProfile::WireGuard(_)) = import(source, &[]) else {
        return false;
    };
    check(&profile);
    let EditableSettings::WireGuard(settings) = profile.settings() else {
        unreachable!()
    };
    let networks: usize = settings
        .peers
        .iter()
        .map(|peer| peer.allowed_ips.len())
        .sum();
    // An edit writes one value per line, which may exceed the size limit.
    if settings.addresses.len() + settings.dns_servers.len() + networks <= 512 {
        check_edit(&profile);
    }
    let wireguard = &profile.wireguard().unwrap().wireguard;
    let endpoints: Vec<_> = wireguard
        .peers()
        .iter()
        .map(|peer| (IpAddr::from([192, 0, 2, 1]), peer.endpoint().port()).into())
        .collect();
    let device = wireguard.device_config(&endpoints, None).unwrap();
    // Only the engine's own fields, whatever the profile held.
    for line in device.lines().filter(|line| !line.is_empty()) {
        let field = line.split(" = ").next().unwrap();
        assert!(matches!(
            field,
            "[Interface]"
                | "PrivateKey"
                | "ListenPort"
                | "[Peer]"
                | "PublicKey"
                | "PresharedKey"
                | "Endpoint"
                | "AllowedIPs"
                | "PersistentKeepalive"
        ));
    }
    true
}

/// Input: the text of an OpenVPN profile, then the files selected with it,
/// separated by NUL (which no accepted file holds).
pub fn openvpn_profile(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let mut parts = text.split('\0');
    let source = parts.next().unwrap();
    let files: Vec<_> = parts.collect();
    let Some(profile) = import(source, &files) else {
        return false;
    };
    let ImportedProfile::OpenVpn(openvpn) = &profile else {
        return false;
    };
    check(&profile);
    check_edit(&profile);
    assert!((1..=8).contains(&openvpn.remotes().len()));
    check_proxy(&profile);
    if let Some(challenge) = openvpn.static_challenge() {
        assert!(displayable(challenge.prompt()));
    }
    // The engine reads the stored source: nothing in it runs a program, opens
    // a path or reaches another configuration.
    let mut block = None;
    for line in openvpn.source().lines() {
        if let Some(tag) = block {
            if line
                .strip_prefix("</")
                .and_then(|end| end.strip_suffix('>'))
                == Some(tag)
            {
                block = None;
            }
        } else if let Some(tag) = line.strip_prefix('<') {
            let tag = tag.strip_suffix('>').unwrap();
            assert!(matches!(
                tag,
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "crl-verify"
            ));
            block = Some(tag);
        } else {
            let directive = line.split([' ', '"']).next().unwrap();
            assert!(!matches!(
                directive,
                "" | "ca"
                    | "cert"
                    | "key"
                    | "config"
                    | "plugin"
                    | "management"
                    | "script-security"
                    | "up"
                    | "down"
                    | "route-up"
                    | "ipchange"
                    | "tls-verify"
                    | "http-proxy-user-pass"
            ));
            // Framing only: no compressor is ever named.
            if matches!(directive, "compress" | "comp-lzo") {
                let line = line.replace('"', "");
                assert!(matches!(
                    line.as_str(),
                    "compress" | "compress stub" | "compress stub-v2" | "comp-lzo no"
                ));
            }
        }
    }
    assert!(block.is_none());
    true
}

/// A file never switches on Basic sign-in at its proxy; the user can.
fn check_proxy(profile: &ImportedProfile) {
    let EditableSettings::OpenVPN(mut settings) = profile.settings() else {
        unreachable!()
    };
    let Some(imported) = settings.advanced.proxy.as_ref().map(|proxy| proxy.sign_in) else {
        return;
    };
    assert_ne!(imported, ProxySignIn::Basic);
    for sign_in in [ProxySignIn::None, ProxySignIn::Digest, ProxySignIn::Basic] {
        settings.advanced.proxy.as_mut().unwrap().sign_in = sign_in;
        let edited = profile
            .with_settings(&EditableSettings::OpenVPN(settings.clone()))
            .unwrap();
        let basic = sign_in == ProxySignIn::Basic;
        assert_eq!(edited.summary().proxy.as_ref().unwrap().basic_auth, basic);
        // Without the consent, the stored profile is refused.
        let consents = Consents {
            proxy_basic_auth: false,
            ..Consents::from(edited.summary())
        };
        assert_eq!(
            parse_import_with(edited.source().clone(), consents).is_err(),
            basic
        );
    }
}

/// Input: a MasterVPN remote-access document, or a `.sswan` file.
pub fn remote_access_profile(data: &[u8]) -> bool {
    let Ok(source) = std::str::from_utf8(data) else {
        return false;
    };
    let Some(profile) = import(source, &[]) else {
        return false;
    };
    let ImportedProfile::RemoteAccess(remote) = &profile else {
        return false;
    };
    check(&profile);
    check_edit(&profile);
    check_remote_access(remote);
    true
}

fn check_remote_access(profile: &RemoteAccessProfile) {
    if profile.protocol() == RemoteProtocol::Sstp {
        let (own, pin) = (profile.ca_certificates(), profile.certificate_pin());
        assert!(own.len() <= 16 && (own.is_empty() || pin.is_none()));
        // Windows would leave out either check, so it refuses both.
        let refused = profile.unsupported_on(Platform::Windows).is_some();
        assert!(refused || (own.is_empty() && pin.is_none()));
    }
    if let Some(section) = profile.openconnect() {
        assert!(profile.protocol().is_openconnect());
        // Each value is one line of openconnect's configuration file.
        for value in [&section.path, &section.auth_group, &section.public_key_pin]
            .into_iter()
            .flatten()
        {
            assert!(displayable(value) && !value.is_empty() && value.trim() == value);
        }
        if let Some(pin) = &section.public_key_pin {
            assert!(pin.starts_with("pin-sha256:") && pin.len() == 55);
            assert!(profile.ca_certificates().is_empty());
        }
        assert!(!section.dtls || profile.protocol() == RemoteProtocol::AnyConnect);
        assert_eq!(section.dtls, profile.summary().legacy_crypto);
    }
    for platform in [
        Platform::Linux,
        Platform::Windows,
        Platform::MacOs,
        Platform::Android,
        Platform::Ios,
    ] {
        let _ = profile.unsupported_on(platform);
    }
    if profile.protocol() == RemoteProtocol::Ikev2
        && profile.unsupported_on(Platform::Android).is_none()
    {
        // What was not refused can be asked for whole.
        assert!(system_ikev2::remote_id(profile).is_ok());
        assert!(system_ikev2::local_id(profile, "alice").is_ok());
        let proposals = system_ikev2::proposals(profile).unwrap();
        assert!(!proposals.ike.is_empty() && !proposals.esp.is_empty());
        for proposal in &proposals.ike {
            assert!(!proposal.encryption.is_empty() && !proposal.prf.is_empty());
            assert!(!proposal.groups.is_empty());
        }
    }
    let identity = profile.remote_identity();
    assert!(displayable(&identity));
    // One identity in strongSwan's reading: no wildcard, type prefix or
    // encoding that can hide one, unspecified address, network or range.
    let typed = identity.to_ascii_lowercase();
    assert!(!["*", ":#"].iter().any(|form| typed.contains(form)));
    assert!(
        !["%", "{", "ipv4net:", "ipv6net:", "ipv4range:", "ipv6range:"]
            .iter()
            .any(|form| typed.starts_with(form))
    );
    let address = identity.split(['/', '-']).next().unwrap().parse::<IpAddr>();
    assert!(address.is_err() || identity.parse() == address);
    assert!(!address.is_ok_and(|address| address.is_unspecified()));
    let (ike, esp) = profile.proposals();
    for algorithm in ike
        .iter()
        .chain(&esp)
        .flat_map(|proposal| proposal.split('-'))
    {
        let refused = ["null", "des", "blowfish", "cast", "md5", "gmac"];
        assert!(
            algorithm == "3des" || !refused.iter().any(|name| algorithm.contains(name)),
            "{algorithm}"
        );
    }
    // No ESP that an observer could change unnoticed.
    for proposal in &esp {
        let combined = |name: &str| {
            ["gcm", "ccm", "poly1305"]
                .iter()
                .any(|kind| name.contains(kind))
        };
        let integrity = |name: &str| {
            ["sha", "aesxcbc", "aescmac"]
                .iter()
                .any(|kind| name.starts_with(kind))
        };
        assert!(
            proposal.split('-').any(combined) || proposal.split('-').any(integrity),
            "{proposal}"
        );
    }
}

/// Input: PEM text in a certificate or key field.
pub fn certificate_pem(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let certificates = pem::certificates(text).inspect_err(assert_fixed);
    if let Ok(certificates) = &certificates {
        assert!((1..=16).contains(&certificates.len()));
        for (der, dates) in certificates {
            assert!(der.len() < text.len());
            let _ = dates.validate_at(UNIX_EPOCH);
        }
    }
    let key = pem::private_key(text).inspect_err(assert_fixed);
    if let Ok(key) = &key {
        assert!(certificates.is_err());
        let (der, _) = pem::certificates(CERTIFICATE).unwrap().remove(0);
        let _ = key.matches(&der);
    }
    certificates.is_ok() || key.is_ok()
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap());
        text.push('\n');
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

/// Input: the DER of a certificate or private key, as each of the PEM blocks
/// that may hold it, in both profile formats.
pub fn certificate_der(data: &[u8]) -> bool {
    let mut accepted = false;
    for label in [
        "CERTIFICATE",
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
    ] {
        let block = pem(label, data);
        accepted |= certificate_pem(block.as_bytes());
        let draft = OpenVpnDraft::prepare(DETACHED.to_owned().into()).unwrap();
        // The authority is the input too, or the fixture: a certificate is
        // checked in each of its roles.
        for files in [
            vec![block.clone()],
            vec![block.clone(), CERTIFICATE.to_owned().into()],
        ] {
            if let Err(error) = draft.complete_unlabeled(files) {
                assert_fixed(&error);
            }
        }
    }
    accepted
}
