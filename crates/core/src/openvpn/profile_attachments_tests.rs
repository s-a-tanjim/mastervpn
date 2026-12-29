use super::*;

const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");
const CERT: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.crt");
const KEY: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.key");
fn ca() -> &'static str {
    FIXTURE
        .split_once("<ca>\n")
        .unwrap()
        .1
        .split_once("</ca>")
        .unwrap()
        .0
}
fn selected(kind: MaterialKind, text: &str) -> ImportMaterial {
    ImportMaterial {
        kind,
        content: text.to_owned().into(),
    }
}
fn detached() -> String {
    format!(
        "{}ca 'certs/private-ca-sentinel.pem'\n",
        FIXTURE.split_once("<ca>").unwrap().0
    )
}

#[test]
fn explicit_selection_embeds_only_selected_content_and_discards_reference_paths() {
    for reference in [
        "certs/private-ca-sentinel.pem",
        "/no/such/file.pem",
        "ca with spaces.pem",
    ] {
        let source = detached().replace("certs/private-ca-sentinel.pem", reference);
        assert!(OpenVpnProfile::parse(source.clone().into()).is_err());
        let draft = OpenVpnDraft::prepare(source.into()).unwrap();
        assert_eq!(draft.required(), [MaterialKind::Ca]);
        assert!(draft.complete(vec![]).is_err());
        let complete = draft
            .complete(vec![selected(MaterialKind::Ca, ca())])
            .unwrap();
        assert_eq!(
            complete.source(),
            OpenVpnProfile::parse(FIXTURE.to_owned().into())
                .unwrap()
                .source()
        );
        assert!(!complete.source().contains(reference));
        assert!(
            !serde_json::to_string(complete.summary())
                .unwrap()
                .contains(reference)
        );
    }
}

#[test]
fn mixes_inline_and_selected_material_and_normalizes_tls_auth_direction() {
    let draft = OpenVpnDraft::prepare(
        format!("{FIXTURE}cert client.crt\nkey client.key\ntls-auth ta.key 1\nauth SHA256\n")
            .into(),
    )
    .unwrap();
    assert_eq!(
        draft.required(),
        [
            MaterialKind::ClientCertificate,
            MaterialKind::PrivateKey,
            MaterialKind::TlsAuth
        ]
    );
    let tls = format!(
        "-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
        "ab".repeat(256)
    );
    let profile = draft
        .complete(vec![
            selected(MaterialKind::TlsAuth, &tls),
            selected(MaterialKind::PrivateKey, KEY),
            selected(
                MaterialKind::ClientCertificate,
                &format!("\u{feff}# discarded\r\n{}", CERT.replace('\n', "\r\n")),
            ),
        ])
        .unwrap();
    assert!(profile.source().contains("key-direction \"1\""));
    assert!(!profile.source().contains("client.key") && !profile.source().contains("discarded"));
    assert_eq!(
        profile.source(),
        OpenVpnProfile::parse(profile.source().clone())
            .unwrap()
            .source()
    );
}

#[test]
fn rejects_ambiguous_unsafe_and_executable_references_before_requesting_files() {
    for suffix in [
        "ca two.pem",
        "ca ../../sentinel",
        "ca 'certs/../sentinel'",
        "ca https://example.com/ca",
        "ca [inline]",
        "ca file extra",
        "config another.conf",
        "up command",
        "auth-user-pass password.txt",
        "pkcs12 bundle.p12",
        "<connection>\n</connection>",
    ] {
        assert!(OpenVpnDraft::prepare(format!("{}{suffix}\n", detached()).into()).is_err());
    }
    for source in [
        format!("{FIXTURE}ca another.pem\n"),
        format!("ca another.pem\n{FIXTURE}"),
        format!("{FIXTURE}tls-auth ta.key 1\nkey-direction 1\n"),
        format!("{FIXTURE}tls-auth ta.key\ntls-crypt tc.key\n"),
    ] {
        assert!(OpenVpnDraft::prepare(source.into()).is_err());
    }
    // Traversal is rejected independently of the duplicate-reference case.
    assert!(
        OpenVpnDraft::prepare(
            detached()
                .replace("certs/private-ca-sentinel.pem", "../sentinel")
                .into()
        )
        .is_err()
    );
}

#[test]
fn refuses_wrong_missing_duplicate_oversized_and_injected_material_and_allows_correction() {
    let draft = OpenVpnDraft::prepare(format!("{FIXTURE}cert client.crt\nkey client.key\n").into())
        .unwrap();
    for files in [
        vec![],
        vec![selected(MaterialKind::ClientCertificate, CERT)],
        vec![
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::ClientCertificate, CERT),
        ],
        vec![
            selected(MaterialKind::Ca, ca()),
            selected(MaterialKind::PrivateKey, KEY),
        ],
        vec![
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::PrivateKey, ""),
        ],
        vec![
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::PrivateKey, &"a".repeat(16_385)),
        ],
        vec![
            selected(MaterialKind::ClientCertificate, CERT),
            selected(
                MaterialKind::PrivateKey,
                &format!("{KEY}</key>\nup sentinel\n<key>\n"),
            ),
        ],
        vec![
            selected(MaterialKind::ClientCertificate, CERT),
            selected(
                MaterialKind::PrivateKey,
                include_str!("../../../../tests/fixtures/openvpn/p256.key"),
            ),
        ],
    ] {
        let error = draft.complete(files).err().unwrap();
        assert!(!error.message.contains("sentinel"));
    }
    let files = vec![
        selected(MaterialKind::ClientCertificate, CERT),
        selected(MaterialKind::PrivateKey, KEY),
    ];
    assert!(draft.complete(files).is_ok());
}

#[test]
fn requests_missing_ca_and_certificate_pair_without_inventing_password_authentication() {
    let source = FIXTURE
        .split_once("<ca>")
        .unwrap()
        .0
        .replace("auth-user-pass\n", "");
    assert!(OpenVpnProfile::parse(source.clone().into()).is_err());
    let draft = OpenVpnDraft::prepare(source.into()).unwrap();
    assert_eq!(
        draft.required(),
        [
            MaterialKind::Ca,
            MaterialKind::ClientCertificate,
            MaterialKind::PrivateKey
        ]
    );
    let profile = draft
        .complete(vec![
            selected(MaterialKind::Ca, ca()),
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::PrivateKey, KEY),
        ])
        .unwrap();
    assert!(!profile.source().contains("auth-user-pass"));
    assert_eq!(
        profile.source(),
        OpenVpnProfile::parse(profile.source().clone())
            .unwrap()
            .source()
    );
}

// Shape of a common firewall SSL-VPN export: separate files, an EKU-only server
// check, and logging/tuning/Windows options that the app handles itself.
const FIREWALL_EXPORT: &str = "client
remote-cert-eku \"TLS Web Server Authentication\"
dev tun
tun-mtu 1500
# fragment 1300
mssfix
proto udp
float
remote vpn.example.net 1194
nobind
persist-key
persist-tun
ca firewall-ca.pem
cert firewall-cert.pem
key firewall-cert.key
verb 3
mute 20
#auth-nocache
auth-user-pass
route-method exe
#http-proxy server_IP port
reneg-sec 0
#comp-lzo yes
redirect-gateway

explicit-exit-notify
";

#[test]
fn imports_firewall_exports_and_reports_ignored_options_only_at_review() {
    let draft = OpenVpnDraft::prepare(FIREWALL_EXPORT.to_owned().into()).unwrap();
    assert_eq!(
        draft.required(),
        [
            MaterialKind::Ca,
            MaterialKind::ClientCertificate,
            MaterialKind::PrivateKey
        ]
    );
    let profile = draft
        .complete(vec![
            selected(MaterialKind::Ca, ca()),
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::PrivateKey, KEY),
        ])
        .unwrap();
    let source = profile.source().as_str();
    assert!(source.contains("remote-cert-eku \"TLS Web Server Authentication\"\n"));
    assert!(!source.contains("remote-cert-tls"));
    // tun-mtu is kept; a bare mssfix only restates Core's default clamp.
    assert!(source.contains("tun-mtu \"1500\"\n"));
    assert!(source.contains("reneg-sec \"43200\"\n"));
    for dropped in [
        "verb",
        "mute",
        "float",
        "route-method",
        "explicit-exit-notify",
        "mssfix",
        "redirect-gateway",
        "firewall-",
    ] {
        assert!(
            !source.contains(dropped),
            "{dropped} reached the stored source"
        );
    }
    let ignored = profile.ignored_options();
    assert_eq!(
        ignored
            .iter()
            .map(|item| item.option.as_str())
            .collect::<Vec<_>>(),
        [
            "mssfix",
            "float",
            "verb",
            "mute",
            "route-method",
            "redirect-gateway",
            "explicit-exit-notify"
        ]
    );
    assert!(ignored.iter().all(|item| !item.reason.is_empty()));
    assert!(
        !profile
            .summary()
            .warnings
            .iter()
            .any(|w| w.contains("Ignored"))
    );
    // Stored source reparses to the same summary, so saved metadata stays valid.
    let stored = OpenVpnProfile::parse(profile.source().clone()).unwrap();
    assert_eq!(stored.summary(), profile.summary());
    assert_eq!(stored.source(), profile.source());
    assert!(stored.ignored_options().is_empty());
}

#[test]
fn accepts_only_server_authentication_for_remote_cert_eku() {
    let base = FIXTURE.replace("remote-cert-tls server\n", "");
    for value in ["\"TLS Web Server Authentication\"", "1.3.6.1.5.5.7.3.1"] {
        assert!(OpenVpnProfile::parse(format!("remote-cert-eku {value}\n{base}").into()).is_ok());
    }
    for value in [
        "\"TLS Web Client Authentication\"",
        "serverAuth",
        "\"\"",
        "",
    ] {
        assert!(OpenVpnProfile::parse(format!("remote-cert-eku {value}\n{base}").into()).is_err());
    }
    // With no check at all, the importer adds the certificate-type check.
    let added = OpenVpnProfile::parse(base.into()).unwrap();
    assert_eq!(
        added.server_checks(),
        [ServerCheck {
            option: "remote-cert-tls server".into(),
            added: true
        }]
    );
    let stored = OpenVpnProfile::parse(added.source().clone()).unwrap();
    assert_eq!(stored.source(), added.source());
    assert!(!stored.server_checks()[0].added);
}

#[test]
fn verify_x509_name_is_kept_beside_the_certificate_type_check() {
    let base = FIXTURE.replace("remote-cert-tls server\n", "");
    for (line, shown) in [
        (
            "verify-x509-name opengw.net name",
            "verify-x509-name opengw.net name",
        ),
        (
            "verify-x509-name vpn- name-prefix",
            "verify-x509-name vpn- name-prefix",
        ),
        (
            "verify-x509-name 'C=US, CN=vpn.example.com'",
            "verify-x509-name \"C=US, CN=vpn.example.com\"",
        ),
        (
            "verify-x509-name \"C=US, CN=vpn.example.com\" subject",
            "verify-x509-name \"C=US, CN=vpn.example.com\" subject",
        ),
    ] {
        let profile = OpenVpnProfile::parse(format!("{line}\n{base}").into()).unwrap();
        assert_eq!(
            profile.server_checks(),
            [
                ServerCheck {
                    option: "remote-cert-tls server".into(),
                    added: true
                },
                ServerCheck {
                    option: shown.into(),
                    added: false
                },
            ],
            "{line}"
        );
        let stored = OpenVpnProfile::parse(profile.source().clone()).unwrap();
        assert_eq!(stored.source(), profile.source());
        // Editing the servers keeps the name check.
        let edited = stored.with_settings(&stored.settings()).unwrap();
        assert_eq!(edited.advanced().server_name, stored.advanced().server_name);
        assert_eq!(edited.server_checks().len(), 2);
    }
    let long = "a".repeat(257);
    for line in [
        "verify-x509-name",
        "verify-x509-name \"\"",
        "verify-x509-name \"vpn\u{202e}example\" name",
        "verify-x509-name \"vpn\texample\" name",
        "verify-x509-name opengw.net cn",
        "verify-x509-name opengw.net name extra",
        "verify-x509-name opengw.net name\nverify-x509-name other name",
        &format!("verify-x509-name {long} name"),
    ] {
        assert!(
            OpenVpnProfile::parse(format!("{line}\n{FIXTURE}").into()).is_err(),
            "{line}"
        );
    }
    // An existing certificate-type check is kept and nothing is added.
    let kept = OpenVpnProfile::parse(format!("verify-x509-name opengw.net name\n{FIXTURE}").into())
        .unwrap();
    assert!(kept.server_checks().iter().all(|check| !check.added));
}

fn unlabeled(files: &[&str]) -> Vec<Zeroizing<String>> {
    files
        .iter()
        .map(|f| Zeroizing::new((*f).to_owned()))
        .collect()
}

#[test]
fn assigns_unlabeled_selections_by_content_in_any_order() {
    let draft = OpenVpnDraft::prepare(FIREWALL_EXPORT.to_owned().into()).unwrap();
    let labeled = draft
        .complete(vec![
            selected(MaterialKind::Ca, ca()),
            selected(MaterialKind::ClientCertificate, CERT),
            selected(MaterialKind::PrivateKey, KEY),
        ])
        .unwrap();
    for order in [[KEY, CERT, ca()], [ca(), KEY, CERT], [CERT, ca(), KEY]] {
        let profile = draft.complete_unlabeled(unlabeled(&order)).unwrap();
        assert_eq!(profile.source(), labeled.source());
    }
    // Repeating a file is harmless; a role already inline is ignored.
    assert!(
        draft
            .complete_unlabeled(unlabeled(&[KEY, CERT, ca(), CERT]))
            .is_ok()
    );
    let inline_ca = OpenVpnDraft::prepare(
        FIXTURE
            .replace("auth-user-pass\n", "")
            .replace(
                "remote-cert-tls server\n",
                "remote-cert-tls server\ncert c.pem\nkey c.key\n",
            )
            .into(),
    )
    .unwrap();
    assert!(
        inline_ca
            .complete_unlabeled(unlabeled(&[ca(), CERT, KEY]))
            .is_ok()
    );
}

#[test]
fn unlabeled_selection_reports_missing_duplicate_and_unrecognized_files_without_echoing_them() {
    let draft = OpenVpnDraft::prepare(FIREWALL_EXPORT.to_owned().into()).unwrap();
    let error = |files: &[&str]| {
        draft
            .complete_unlabeled(unlabeled(files))
            .err()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        error(&[CERT]),
        "Also select the server CA certificate and the client private key."
    );
    let other_key = include_str!("../../../../tests/fixtures/openvpn/p256-sec1.key");
    assert!(error(&[ca(), CERT, KEY, other_key]).contains("client private key"));
    assert!(!error(&[ca(), CERT, "secret-sentinel\n"]).contains("secret-sentinel"));
    assert!(error(&[]).contains("at most 8"));
    assert!(error(&[KEY; 9]).contains("at most 8"));
    // Content is still fully validated after assignment.
    let p256 = include_str!("../../../../tests/fixtures/openvpn/p256.crt");
    assert!(
        draft
            .complete_unlabeled(unlabeled(&[ca(), p256, KEY]))
            .is_err()
    );
}
