use super::*;
use crate::remote_access::{Platform, RemoteProtocol};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const CA: &str = include_str!("../../../../../tests/fixtures/sstp/ca.crt");
const LEAF: &str = include_str!("../../../../../tests/fixtures/openvpn/p256.crt");
const KEY: &str = include_str!("../../../../../tests/fixtures/openvpn/p256.key");

fn document(ikev2: Value) -> Value {
    json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2",
        "server": "vpn.example.com", "ikev2": ikev2,
    })
}

fn eap(more: Value) -> Value {
    let mut ikev2 = json!({ "auth": "eapMschapv2" });
    let more = more.as_object().unwrap().clone();
    ikev2.as_object_mut().unwrap().extend(more);
    document(ikev2)
}

fn parse(document: &Value) -> RemoteAccessProfile {
    // As consented, so that only this platform's own rules refuse.
    RemoteAccessProfile::parse_with(Zeroizing::new(document.to_string()), true).unwrap()
}

fn proposing(ike: &str, esp: &str) -> RemoteAccessProfile {
    parse(&eap(
        json!({ "ikeProposals": [ike], "espProposals": [esp] }),
    ))
}

#[test]
fn android_refuses_what_its_client_would_leave_out() {
    let with = |key: &str, value: Value| {
        let mut document = eap(json!({}));
        document[key] = value;
        document
    };
    let cases = [
        (
            document(json!({
                "auth": "certificate", "clientCertificate": LEAF, "clientKey": KEY,
            })),
            "certificate sign-in",
        ),
        (
            eap(json!({ "caCertificates": [CA, CA.trim_end()] })),
            "one CA",
        ),
        (
            document(json!({ "auth": "psk", "psk": "shared", "caCertificates": [CA] })),
            "pre-shared key",
        ),
        (with("legacyCrypto", json!(true)), "Legacy"),
        (with("dnsServers", json!(["10.8.0.1"])), "DNS servers"),
        (with("mtu", json!(1279)), "1280"),
        (
            eap(json!({ "remoteId": "vpn@example.com" })),
            "server identity",
        ),
        (
            eap(json!({ "remoteId": "CN=vpn.example.com" })),
            "server identity",
        ),
        (eap(json!({ "remoteId": "gateway" })), "server identity"),
        (eap(json!({ "localId": "CN=alice" })), "client identity"),
        (eap(json!({ "localId": "@alice" })), "client identity"),
        (
            eap(json!({ "ikeProposals": ["aes256gcm16-prfsha384-ecp384"] })),
            "algorithm",
        ),
        (eap(json!({ "espProposals": ["aes256ccm16"] })), "algorithm"),
    ];
    for (document, reason) in cases {
        let profile = parse(&document);
        let refused = profile.unsupported_on(Platform::Android);
        assert!(
            refused.is_some_and(|text| text.contains(reason)),
            "{document}: {refused:?}"
        );
        assert!(profile.unsupported_on(Platform::Linux).is_none());
        assert!(profile.unsupported_on(Platform::MacOs).is_none());
    }
}

#[test]
fn android_takes_a_password_or_a_key_and_ios_neither() {
    for document in [
        eap(json!({})),
        eap(json!({ "caCertificates": [CA], "remoteId": "VPN.example.com." })),
        eap(json!({ "remoteId": "192.0.2.1", "localId": "alice@example.com" })),
        document(json!({ "auth": "psk", "psk": "shared" })),
    ] {
        let profile = parse(&document);
        assert_eq!(profile.protocol(), RemoteProtocol::Ikev2);
        assert_eq!(profile.unsupported_on(Platform::Android), None);
        assert!(profile.unsupported_on(Platform::Ios).is_some());
    }
}

/// The desktops' list, in its order, without the curves Android does not have.
#[test]
fn a_profile_without_proposals_gets_the_desktops() {
    let proposals = proposals(&parse(&eap(json!({})))).unwrap();
    let ike = |cipher, integrity: &[Integrity], group| IkeProposal {
        encryption: vec![cipher],
        integrity: integrity.to_vec(),
        prf: vec![Prf::Sha256],
        groups: vec![group],
    };
    assert_eq!(
        proposals.ike,
        [
            ike((Cipher::AesGcm16, 128), &[], Group::Curve25519),
            ike((Cipher::Chacha20Poly1305, 0), &[], Group::Curve25519),
            ike((Cipher::AesCbc, 256), &[Integrity::Sha256], Group::Modp2048),
        ]
    );
    let esp = |cipher, integrity: &[Integrity]| EspProposal {
        encryption: vec![cipher],
        integrity: integrity.to_vec(),
        groups: Vec::new(),
    };
    assert_eq!(
        proposals.esp,
        [
            esp((Cipher::AesGcm16, 256), &[]),
            esp((Cipher::AesGcm16, 128), &[]),
            esp((Cipher::AesCbc, 256), &[Integrity::Sha256]),
        ]
    );
}

#[test]
fn a_profiles_proposals_keep_their_meaning() {
    // Without a PRF the integrity algorithm gives it; a combined cipher needs
    // nothing else of it.
    let all = proposals(&proposing(
        "aes256gcm16-sha384-modp3072-x25519",
        "aes192ctr-aescmac-noesn-modp4096",
    ))
    .unwrap();
    assert_eq!(
        all.ike,
        [IkeProposal {
            encryption: vec![(Cipher::AesGcm16, 256)],
            integrity: Vec::new(),
            prf: vec![Prf::Sha384],
            groups: vec![Group::Modp3072, Group::Curve25519],
        }]
    );
    assert_eq!(
        all.esp,
        [EspProposal {
            encryption: vec![(Cipher::AesCtr, 192)],
            integrity: vec![Integrity::AesCmac],
            groups: vec![Group::Modp4096],
        }]
    );
    for (token, cipher) in [
        ("aes", (Cipher::AesCbc, 128)),
        ("aes192", (Cipher::AesCbc, 192)),
        ("aes128gcm64", (Cipher::AesGcm8, 128)),
        ("aes256gcm12", (Cipher::AesGcm12, 256)),
        ("aes256gcm", (Cipher::AesGcm16, 256)),
    ] {
        assert_eq!(super::cipher(token), Some(cipher), "{token}");
    }
}

/// Every name a profile may use is either translated or refused, never
/// dropped.
#[test]
fn an_algorithm_android_does_not_have_refuses_the_proposal() {
    for name in crate::remote_access::ALGORITHMS {
        let alone = Parts::read(name).ok();
        let known = alone.is_some_and(|parts| {
            let found = parts.encryption.len()
                + parts.integrity.len()
                + parts.prf.len()
                + parts.groups.len();
            assert_eq!(found, usize::from(*name != "noesn"), "{name}");
            true
        });
        let lacking = ["ccm", "camellia", "ecp", "448", "6144", "8192", "2048s"];
        let expected = !lacking.iter().any(|part| name.contains(part)) && *name != "esn";
        assert_eq!(known, expected, "{name}");
    }
    for (ike, esp) in [
        ("aes256-sha256-modp1024", "aes256gcm16"),
        ("3des-sha1-modp2048", "aes256gcm16"),
        ("aes256gcm16-sha256-prfsha256-modp2048", "aes256gcm16"),
        ("aes256-sha256-modp2048", "aes256gcm16-sha256"),
        ("aes256-sha256-modp2048", "aes256-sha256-prfsha256"),
        ("aes256-sha256-modp2048", "aes256-sha256-esn"),
    ] {
        let document = json!({ "ikeProposals": [ike], "espProposals": [esp] });
        let parsed =
            RemoteAccessProfile::parse_with(Zeroizing::new(eap(document).to_string()), true);
        // The parser of profiles may refuse it first.
        if let Ok(profile) = parsed {
            assert!(proposals(&profile).is_err(), "{ike} {esp}");
        }
    }
}

#[test]
fn identities_have_the_form_strongswan_gives_them() {
    let remote = |id: &str| remote_id(&parse(&eap(json!({ "remoteId": id }))));
    assert_eq!(
        remote("gateway.example.com"),
        Ok(Identity::Name("gateway.example.com".into()))
    );
    assert_eq!(
        remote("192.0.2.1"),
        Ok(Identity::Address("192.0.2.1".parse().unwrap()))
    );
    // Without one it is the server's own name.
    assert_eq!(
        remote_id(&parse(&eap(json!({})))),
        Ok(Identity::Name("vpn.example.com".into()))
    );
    let plain = parse(&eap(json!({})));
    for (username, expected) in [
        ("alice", Some(Identity::Name("alice".into()))),
        (
            "alice@example.com",
            Some(Identity::Email("alice@example.com".into())),
        ),
        ("zoë", Some(Identity::KeyId("zoë".into()))),
        (
            "192.0.2.9",
            Some(Identity::Address("192.0.2.9".parse().unwrap())),
        ),
        // A domain's user is a name like any other.
        (
            "EXAMPLE\\alice",
            Some(Identity::Name("EXAMPLE\\alice".into())),
        ),
        ("", None),
    ] {
        assert_eq!(local_id(&plain, username), Ok(expected), "{username}");
    }
    let own = parse(&eap(json!({ "localId": "phone.example.com" })));
    assert_eq!(
        local_id(&own, "alice"),
        Ok(Some(Identity::Name("phone.example.com".into())))
    );
}

#[test]
fn selectors_hold_exactly_the_networks() {
    let of = |networks: &[&str]| {
        let networks: Vec<IpNet> = networks.iter().map(|one| one.parse().unwrap()).collect();
        selectors(&networks).map(|all| {
            all.iter()
                .map(|one| format!("{}-{}", one.first, one.last))
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        of(&["::/0", "0.0.0.0/0"]).unwrap(),
        [
            "0.0.0.0-255.255.255.255",
            "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        ]
    );
    // All but a local network: two ranges, however many networks.
    let around = crate::policy::everything_but(&["192.168.7.0/24".parse().unwrap()]);
    let around: Vec<_> = around
        .into_iter()
        .filter(|network| network.addr().is_ipv4())
        .collect();
    assert_eq!(selectors(&around).unwrap().len(), 2);
    assert_eq!(
        of(&["10.0.1.0/24", "10.0.0.0/24", "10.0.3.0/24"]).unwrap(),
        ["10.0.0.0-10.0.1.255", "10.0.3.0-10.0.3.255"]
    );
    assert_eq!(of(&[]), None);
    let apart = |count: usize| -> Vec<IpNet> {
        let network = |index| format!("10.{index}.0.0/24").parse().unwrap();
        (0..count).map(network).collect()
    };
    assert_eq!(
        selectors(&apart(MAX_SELECTORS)).unwrap().len(),
        MAX_SELECTORS
    );
    assert_eq!(selectors(&apart(MAX_SELECTORS + 1)), None);
}
