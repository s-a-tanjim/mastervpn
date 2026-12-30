use super::*;
use mastervpn_core::remote_access::{Platform, openconnect::Report};
use mastervpn_ipc::RemoteAccessInput;
use serde_json::json;

const CERTIFICATE: &str = include_str!("../../../../tests/fixtures/openvpn/p256.crt");
const KEY: &str = include_str!("../../../../tests/fixtures/openvpn/p256.key");
/// The helper's own messages, and STARTs its parser accepts.
const VECTORS: &str = include_str!("../../../../tests/fixtures/openconnect-channel.txt");

pub(crate) fn vector(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no vector {name}"));
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A request as the controller reads it where these protocols are on.
pub(crate) fn request(protocol: &str, section: serde_json::Value, mtu: Option<u16>) -> Request {
    let (user, password, code) = match section["signIn"].as_str() {
        Some("password") => ("alice", "secret", ""),
        Some("passwordAndCode") => ("alice", "secret", "123456"),
        _ => ("", "", ""),
    };
    let secret = |text: &str| Zeroizing::new(text.to_owned());
    let mut source = json!({
        "format": "mastervpn-remote-access",
        "version": 1,
        "protocol": protocol,
        "server": "vpn.example.com",
        "openconnect": section,
    });
    if let Some(mtu) = mtu {
        source["mtu"] = json!(mtu);
    }
    let input = RemoteAccessInput {
        source: Zeroizing::new(source.to_string()),
        allow_bootstrap_dns: true,
        allow_legacy_crypto: true,
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        destinations: vec!["0.0.0.0/0".into()],
        domains: None,
        dns: None,
        username: secret(user),
        password: secret(password),
        code: secret(code),
    };
    Request::parse(input, &[], Platform::Linux).unwrap()
}

fn message(config: &Request) -> Vec<u8> {
    start_message(
        config,
        "192.0.2.1".parse().unwrap(),
        NonZeroU32::new(7).unwrap(),
    )
    .unwrap()
    .to_vec()
}

fn has(message: &[u8], part: &[u8]) -> bool {
    message.windows(part.len()).any(|window| window == part)
}

#[test]
fn an_attempt_starts_with_what_the_profile_and_the_user_say() {
    let plain = json!({ "port": 443, "signIn": "password" });
    // The bytes the helper is tested against.
    assert_eq!(
        message(&request("AnyConnect", plain.clone(), None)),
        vector("start-password")
    );
    assert_eq!(
        message(&request(
            "GlobalProtect",
            json!({ "port": 443, "signIn": "passwordAndCode" }),
            None
        )),
        vector("start-globalprotect")
    );
    assert_eq!(
        message(&request(
            "AnyConnect",
            json!({ "port": 443, "signIn": "browser" }),
            None
        )),
        vector("start-browser")
    );
    // A profile's MTU is asked for, and never more than the limit.
    let mtu = |value: u16| [&[0, 7, 0, 0, 0, 0, 0, 2][..], &value.to_be_bytes()].concat();
    let fortinet = message(&request("Fortinet", plain.clone(), Some(1300)));
    assert!(has(&fortinet, &mtu(1300)));
    let large = message(&request("AnyConnect", plain, Some(1500)));
    assert!(has(&large, &mtu(1400)));

    let full = message(&request(
        "AnyConnect",
        json!({
            "port": 8443, "path": "staff", "authGroup": "Remote users", "signIn": "certificate",
            "clientCertificate": CERTIFICATE, "clientKey": KEY, "caCertificates": [CERTIFICATE],
        }),
        None,
    ));
    for part in [
        "staff",
        "Remote users",
        "BEGIN CERTIFICATE",
        "BEGIN PRIVATE KEY",
    ] {
        assert!(has(&full, part.as_bytes()), "{part}");
    }
    assert!(has(&full, &[0, 13, 0, 0, 0, 0, 0, 1, 2]));
    assert!(!has(&full, b"alice"));

    let pin = [7u8; 32];
    let pinned = message(&request(
        "AnyConnect",
        json!({
            "port": 443, "signIn": "password",
            "publicKeyPin": format!("pin-sha256:{}", STANDARD.encode(pin)),
        }),
        None,
    ));
    assert!(has(
        &pinned,
        &[
            &[0, 13, 0, 0, 0, 0, 0, 1, 3, 0, 15, 0, 0, 0, 0, 0, 32][..],
            &pin
        ]
        .concat()
    ));
    assert_eq!(key_pin("pin-sha256:AAAA"), Err(Refused("key pin")));
}

#[test]
fn a_page_waits_for_the_user_and_a_refused_one_keeps_its_reason() {
    let page = SignInPage::from_url("https://login.example.com/start").unwrap();
    assert_eq!(
        sign_in_request(Ok(page.clone())),
        SignInRequest::Page {
            page,
            timeout: None
        }
    );
    assert_eq!(
        sign_in_request(Err(PageRefusal::Scheme)),
        SignInRequest::Refused(PageRefusal::Scheme)
    );
}

#[test]
fn a_browser_sign_in_is_refused_where_there_is_none() {
    let check = |sign_in: &str, web_sign_in| {
        let section = json!({ "port": 443, "signIn": sign_in });
        check_sign_in(&request("AnyConnect", section, None).profile, web_sign_in)
    };
    assert_eq!(check("password", false), Ok(()));
    assert_eq!(check("browser", true), Ok(()));
    assert_eq!(check("browser", false), Err(FailureCode::SignInUnsupported));
}

#[test]
fn a_profile_that_allows_dtls_connects_over_tls_alone() {
    let section = json!({ "port": 443, "signIn": "password", "dtls": true });
    let request = request("AnyConnect", section, None);
    assert!(request.profile.openconnect().unwrap().dtls);
    assert_eq!(check_sign_in(&request.profile, false), Ok(()));
    // The helper is told exactly what it is told without the permission.
    assert_eq!(message(&request), vector("start-password"));
    // Nor may anything but the one TCP connection leave.
    assert_eq!(
        crate::remote_access_windows::server_transports(&request.profile),
        [crate::remote_access_windows::Carrier::Tcp(443)]
    );
}

fn tunnel(lines: &str) -> TunnelReport {
    match Report::parse(format!("tunnel\n{lines}").as_bytes()) {
        Ok(Report::Tunnel(tunnel)) => tunnel,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_link_keeps_to_the_requested_mtu_and_the_routed_families() {
    let config = |mtu| {
        request(
            "AnyConnect",
            json!({ "port": 443, "signIn": "password" }),
            mtu,
        )
    };
    let both = "INTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP6_ADDRESS=2001:db8:1::7\n";
    let link = |mtu, lines: &str| {
        let requested = requested_mtu(&config(mtu).profile);
        Link::new(tunnel(&format!("{both}{lines}")), requested)
    };
    let (v4, v6): (IpAddr, IpAddr) = (
        "198.51.100.7".parse().unwrap(),
        "2001:db8:1::7".parse().unwrap(),
    );
    let whole = link(None, "INTERNAL_IP4_MTU=1500\n");
    assert_eq!((whole.mtu, whole.addresses), (1400, vec![v4, v6]));
    assert_eq!(link(Some(1300), "INTERNAL_IP4_MTU=1500\n").mtu, 1300);
    assert_eq!(link(None, "INTERNAL_IP4_MTU=1290\n").mtu, 1290);
    // Too small for IPv6.
    assert_eq!(link(None, "INTERNAL_IP4_MTU=1200\n").addresses, [v4]);
    // The smallest link that carries it.
    assert_eq!(link(None, "INTERNAL_IP4_MTU=1280\n").addresses, [v4, v6]);
    assert_eq!(link(Some(1279), "INTERNAL_IP4_MTU=1500\n").addresses, [v4]);
    let split = "INTERNAL_IP4_MTU=1400\nCISCO_SPLIT_INC=2\n";
    assert_eq!(link(None, split).addresses, [v4]);
    let named = link(
        None,
        "INTERNAL_IP4_MTU=1400\nINTERNAL_IP4_DNS=192.0.2.53\nCISCO_DEF_DOMAIN=example.com\n",
    );
    assert_eq!(named.dns, ["192.0.2.53".parse::<IpAddr>().unwrap()]);
    assert_eq!(named.domains, ["example.com"]);
}

pub(crate) fn ipv4(source: &str, destination: &str, length: usize) -> Vec<u8> {
    let mut packet = vec![0; length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    for (at, address) in [(12, source), (16, destination)] {
        let address: std::net::Ipv4Addr = address.parse().unwrap();
        packet[at..at + 4].copy_from_slice(&address.octets());
    }
    packet
}

pub(crate) fn ipv6(source: &str, destination: &str, length: usize) -> Vec<u8> {
    let mut packet = vec![0; length];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(length as u16 - 40).to_be_bytes());
    for (at, address) in [(8, source), (24, destination)] {
        let address: std::net::Ipv6Addr = address.parse().unwrap();
        packet[at..at + 16].copy_from_slice(&address.octets());
    }
    packet
}

#[test]
fn only_whole_packets_that_fit_pass_and_none_with_a_false_source() {
    let link = Link {
        mtu: 1300,
        addresses: vec![
            "198.51.100.7".parse().unwrap(),
            "2001:db8:1::7".parse().unwrap(),
        ],
        dns: Vec::new(),
        domains: Vec::new(),
    };
    let (ours, theirs) = ("198.51.100.7", "203.0.113.9");
    let (ours6, theirs6) = ("2001:db8:1::7", "2001:db8:2::1");
    for (packet, sends, takes) in [
        (ipv4(ours, theirs, 1300), true, false),
        (ipv4(theirs, ours, 1300), false, true),
        (ipv4(ours, theirs, 1301), false, false),
        (ipv4(theirs, ours, 1301), false, false),
        (ipv6(ours6, theirs6, 1300), true, false),
        (ipv6(theirs6, ours6, 40), false, true),
        // To another host, a group or everyone; or from ourselves.
        (ipv4(theirs, "198.51.100.8", 60), false, false),
        (ipv4(theirs, "224.0.0.251", 60), false, false),
        (ipv4(theirs, "255.255.255.255", 60), false, false),
        (ipv6(theirs6, "ff02::1", 60), false, false),
        (ipv4(ours, ours, 60), true, false),
        // Windows announces itself from the adapter's link-local address.
        (ipv6("fe80::1", "ff02::2", 60), false, false),
        (Vec::new(), false, false),
        (vec![0x45], false, false),
        (vec![0x45; 19], false, false),
        (vec![0x60; 39], false, false),
    ] {
        assert_eq!(
            (link.sends(&packet), link.takes(&packet)),
            (sends, takes),
            "{packet:?}"
        );
    }
    for (at, value) in [(0, 0x55), (0, 0x44), (0, 0x05), (3, 0)] {
        for (source, destination) in [(ours, theirs), (theirs, ours)] {
            let mut packet = ipv4(source, destination, 100);
            packet[at] = value;
            assert!(!link.sends(&packet) && !link.takes(&packet), "{at} {value}");
        }
    }
    // An address of a family the tunnel does not carry is not its own.
    let only_ipv4 = Link {
        mtu: 1300,
        addresses: vec![ours.parse().unwrap()],
        ..link
    };
    assert!(!only_ipv4.takes(&ipv6(theirs6, ours6, 40)));
}

#[test]
fn an_attempt_that_may_have_sent_the_password_is_not_repeated() {
    use FailureCode::*;
    for code in [Transport, PeerUnreachable] {
        assert_eq!(settled(code, false, false), code);
        assert_eq!(settled(code, true, false), AuthenticationRejected);
    }
    // A tunnel that was up is lost; one assigned as the time ran out never was.
    assert_eq!(settled(Transport, true, true), Transport);
    assert_eq!(settled(PeerUnreachable, true, true), AuthenticationRejected);
    // What the channel says stands otherwise, also once a tunnel was up.
    for code in [CertificateRejected, UnsupportedConfiguration, EngineFailed] {
        for assigned in [false, true] {
            assert_eq!(settled(code, true, assigned), code);
        }
    }
}
