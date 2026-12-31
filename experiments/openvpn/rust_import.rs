//! Reparse normalized Rust imports with the pinned native policy and Core API.
use super::{ProfileInfo, pyxis_ovpn_create, pyxis_ovpn_destroy};
use pyxis_core::{
    import::ImportMaterial,
    model::MaterialKind,
    openvpn::{
        abi::{AuthOffer, TransportTarget},
        profile::{OpenVpnDraft, OpenVpnProfile},
    },
};
use std::ffi::c_void;

// SAFETY, of every call here: the handle is live and owned by the test, or null
// where that is the case tested; buffers outlive the call; records are the ABI's.
unsafe extern "C" {
    fn pyxis_ovpn_auth_read(handle: *mut c_void, out: *mut AuthOffer) -> i32;
    fn pyxis_ovpn_transport_pin(handle: *mut c_void, target: *const TransportTarget) -> i32;
    fn pyxis_ovpn_transport_pin_resolved(
        handle: *mut c_void,
        remote_index: u32,
        target: *const TransportTarget,
    ) -> i32;
}

pub(super) fn check() {
    assert_eq!(std::mem::size_of::<TransportTarget>(), 28);
    assert_eq!(std::mem::offset_of!(TransportTarget, port), 20);
    assert_eq!(std::mem::offset_of!(TransportTarget, protocol), 24);
    let fixture = include_str!("fixture.ovpn");
    let mut sources = vec![
        fixture.to_owned(),
        fixture.replace("proto udp", "proto tcp"),
        fixture.replace(
            "remote 198.51.100.1 1194",
            "remote 2001:db8::1 443 tcp6-client",
        ),
        format!("\u{feff}; discarded comment\nstatic-challenge \"Code \\\"A\\\" #1\" 0\n{fixture}"),
    ];
    for (host, protocols) in [
        (
            "198.51.100.1",
            ["udp", "udp4", "tcp", "tcp-client", "tcp4", "tcp4-client"],
        ),
        (
            "2001:db8::1",
            ["udp", "udp6", "tcp", "tcp-client", "tcp6", "tcp6-client"],
        ),
    ] {
        for protocol in protocols {
            sources.push(
                fixture
                    .replace("proto udp", &format!("proto {protocol}"))
                    .replace("198.51.100.1", host),
            );
            sources.push(fixture.replace(
                "remote 198.51.100.1 1194",
                &format!("remote {host} 443 {protocol}"),
            ));
        }
    }
    sources.push(fixture.replace("proto udp\n", "").replace("1194", "65535"));
    sources.push(fixture.replace("remote 198.51.100.1 1194", "remote 2001:db8::1"));
    for (cert, key) in [
        (
            include_str!("../../tests/fixtures/openvpn/ed25519.crt"),
            include_str!("../../tests/fixtures/openvpn/ed25519.key"),
        ),
        (
            include_str!("../../tests/fixtures/openvpn/rsa.crt"),
            include_str!("../../tests/fixtures/openvpn/rsa-pkcs1.key"),
        ),
        (
            include_str!("../../tests/fixtures/openvpn/p256.crt"),
            include_str!("../../tests/fixtures/openvpn/p256-sec1.key"),
        ),
        (
            include_str!("../../tests/fixtures/openvpn/p384.crt"),
            include_str!("../../tests/fixtures/openvpn/p384.key"),
        ),
        (
            include_str!("../../tests/fixtures/openvpn/p521.crt"),
            include_str!("../../tests/fixtures/openvpn/p521.key"),
        ),
    ] {
        sources.push(format!(
            "{fixture}<cert>\n{cert}</cert>\n<key>\n{key}</key>\n"
        ));
    }
    let (prefix, material) = fixture.split_once("<ca>\n").unwrap();
    let ca = material.split_once("</ca>").unwrap().0;
    let draft =
        OpenVpnDraft::prepare(format!("{prefix}ca not-read-from-disk.pem\n").into()).unwrap();
    let selected = draft
        .complete(vec![ImportMaterial {
            kind: MaterialKind::Ca,
            content: ca.to_owned().into(),
        }])
        .unwrap();
    sources.push(selected.source().to_string());
    // Firewall-style export: EKU-only server check, separate files, and
    // options the Rust importer drops before native input exists.
    let firewall = OpenVpnDraft::prepare(
        "client\nremote-cert-eku \"TLS Web Server Authentication\"\ndev tun\ntun-mtu 1500\nmssfix\n\
         proto udp\nfloat\nremote 198.51.100.1 1194\nnobind\npersist-key\npersist-tun\nca ca.pem\n\
         cert c.pem\nkey c.key\nverb 3\nmute 20\nauth-user-pass\nroute-method exe\nreneg-sec 0\n\
         redirect-gateway\nexplicit-exit-notify\n"
            .to_owned()
            .into(),
    )
    .unwrap()
    .complete(vec![
        ImportMaterial {
            kind: MaterialKind::Ca,
            content: ca.to_owned().into(),
        },
        ImportMaterial {
            kind: MaterialKind::ClientCertificate,
            content: include_str!("../../tests/fixtures/openvpn/ed25519.crt")
                .to_owned()
                .into(),
        },
        ImportMaterial {
            kind: MaterialKind::PrivateKey,
            content: include_str!("../../tests/fixtures/openvpn/ed25519.key")
                .to_owned()
                .into(),
        },
    ])
    .unwrap();
    sources.push(firewall.source().to_string());
    for (endpoint, transport) in [
        ("192.0.2.4:1194", "udp"),
        ("192.0.2.4:1194", "udp4"),
        ("[2001:db8::4]:1194", "udp6"),
        ("192.0.2.4:443", "tcp-client"),
        ("192.0.2.4:443", "tcp4-client"),
        ("[2001:db8::4]:443", "tcp6-client"),
    ] {
        let mut settings = selected.settings();
        settings.remotes[0].endpoint = endpoint.into();
        settings.remotes[0].transport = transport.into();
        sources.push(
            selected
                .with_settings(&settings)
                .unwrap()
                .source()
                .to_string(),
        );
    }
    // Each name-check form the importer accepts also passes the native gate,
    // and a profile without a server check gains `remote-cert-tls server`.
    let unchecked = fixture.replace("remote-cert-tls server\n", "");
    for check in [
        "verify-x509-name opengw.net name",
        "verify-x509-name vpn- name-prefix",
        "verify-x509-name \"C=US, CN=vpn.example.com\"",
        "verify-x509-name \"C=US, CN=vpn.example.com\" subject",
    ] {
        sources.push(
            OpenVpnProfile::parse(format!("{check}\n{unchecked}").into())
                .unwrap()
                .source()
                .to_string(),
        );
    }
    for source in sources {
        let profile = OpenVpnProfile::parse(source.into()).unwrap();
        let input = profile.source();
        let mut handle = std::ptr::null_mut();
        let mut info = ProfileInfo::default();
        assert_eq!(
            unsafe { pyxis_ovpn_create(input.as_ptr(), input.len(), 0, &mut info, &mut handle) },
            0
        );
        assert!(!handle.is_null() && info.requires_password == 1);
        let target = profile.remotes()[0].numeric_target().unwrap().to_abi();
        let mut wrong = target;
        wrong.remote.bytes[3] ^= 1;
        assert_eq!(unsafe { pyxis_ovpn_transport_pin(handle, &wrong) }, 2);
        assert_eq!(unsafe { pyxis_ovpn_transport_pin(handle, &target) }, 0);
        assert_eq!(unsafe { pyxis_ovpn_transport_pin(handle, &target) }, 4);
        if info.static_challenge == 1 {
            let mut auth = AuthOffer::default();
            assert_eq!(unsafe { pyxis_ovpn_auth_read(handle, &mut auth) }, 0);
            assert_eq!(
                &auth.prompt[..auth.prompt_length as usize],
                b"Code \"A\" #1"
            );
            assert_eq!((auth.state, auth.echo, auth.response_required), (1, 0, 1));
            let challenge = profile.static_challenge().unwrap();
            assert_eq!(
                challenge.prompt().as_bytes(),
                &auth.prompt[..auth.prompt_length as usize]
            );
            assert_eq!(u32::from(challenge.echo()), auth.echo);
            assert!(challenge.response_required());
        }
        assert_eq!(unsafe { pyxis_ovpn_destroy(handle) }, 0);
    }
    // The native gate independently refuses non-server EKU checks and options
    // the Rust importer would have dropped.
    let canonical = OpenVpnProfile::parse(fixture.to_owned().into())
        .unwrap()
        .source()
        .to_string();
    for replacement in [
        "remote-cert-eku \"TLS Web Client Authentication\"",
        "remote-cert-eku serverAuth",
        "remote-cert-eku \"TLS Web Server Authentication\"\nverb 3",
        "remote-cert-eku \"TLS Web Server Authentication\"\nredirect-gateway",
        // No server certificate check at all.
        "",
        "remote-cert-tls \"server\"\nverify-x509-name \"opengw.net\" \"cn\"",
        "remote-cert-tls \"server\"\nverify-x509-name \"\" \"name\"",
        "remote-cert-tls \"server\"\nverify-x509-name \"opengw.net\" \"name\" \"extra\"",
    ] {
        let input = canonical.replace("remote-cert-tls \"server\"", replacement);
        assert_ne!(input, canonical);
        let mut handle = std::ptr::null_mut();
        let mut info = ProfileInfo::default();
        assert_ne!(
            unsafe { pyxis_ovpn_create(input.as_ptr(), input.len(), 0, &mut info, &mut handle) },
            0
        );
        assert!(handle.is_null());
    }
    // Synthetic DNS results cross the actual ABI without performing lookup.
    for protocol in [
        "udp",
        "udp4",
        "udp6",
        "tcp-client",
        "tcp4-client",
        "tcp6-client",
    ] {
        for address in ["192.0.2.2", "2001:db8::2"] {
            let profile = OpenVpnProfile::parse(
                format!("{fixture}remote vpn.example.com 8443 {protocol}\n").into(),
            )
            .unwrap();
            let remote = &profile.remotes()[1];
            let Some(target) = remote.resolved_target(address.parse().unwrap()) else {
                continue;
            };
            assert!(remote.numeric_target().is_none());
            let mut handle = std::ptr::null_mut();
            let mut info = ProfileInfo::default();
            assert_eq!(
                unsafe {
                    pyxis_ovpn_create(
                        profile.source().as_ptr(),
                        profile.source().len(),
                        0,
                        &mut info,
                        &mut handle,
                    )
                },
                0
            );
            let target = target.to_abi();
            assert_eq!(unsafe { pyxis_ovpn_transport_pin(handle, &target) }, 2);
            // An index cannot replace the existing numeric remote, and wrong
            // port/protocol attempts leave the hostname selection available.
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 0, &target) },
                2
            );
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 2, &target) },
                2
            );
            let mut wrong = target;
            wrong.port += 1;
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 1, &wrong) },
                2
            );
            wrong = target;
            wrong.protocol = if target.protocol == 6 { 17 } else { 6 };
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 1, &wrong) },
                2
            );
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 1, &target) },
                0
            );
            assert_eq!(
                unsafe { pyxis_ovpn_transport_pin_resolved(handle, 1, &target) },
                4
            );
            assert_eq!(unsafe { pyxis_ovpn_destroy(handle) }, 0);
        }
    }
    println!(
        "OpenVPN normalized imports: numeric and supplied DNS targets bind to native profile remotes across both transports and families; no DNS lookup performed."
    );
}
