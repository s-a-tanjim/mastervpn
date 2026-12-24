use super::*;
use crate::openconnect_channel::STOP;
use mastervpn_core::remote_access::{Platform, openconnect::Report};
use mastervpn_ipc::RemoteAccessInput;
use serde_json::json;

const VECTORS: &str = include_str!("../../../../../tests/fixtures/openconnect-channel.txt");
const CERTIFICATE: &str = include_str!("../../../../../tests/fixtures/openvpn/p256.crt");
const KEY: &str = include_str!("../../../../../tests/fixtures/openvpn/p256.key");

/// A request as the controller reads it where these protocols are on.
fn request(protocol: &str, section: serde_json::Value, mtu: Option<u16>) -> Request {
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
        other_vpns: Vec::new(),
        app_rules: None,
        destinations: vec!["0.0.0.0/0".into()],
        domains: None,
        dns: None,
        username: secret(user),
        password: secret(password),
        code: secret(code),
    };
    Request::parse(input, &[], Platform::Linux).unwrap()
}

fn vector(name: &str) -> Vec<u8> {
    let line = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
        .collect()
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

/// SHA-1 of a text shorter than one block.
fn sha1(text: &[u8]) -> [u32; 5] {
    assert!(text.len() < 56);
    let mut block = [0u8; 64];
    block[..text.len()].copy_from_slice(text);
    block[text.len()] = 0x80;
    block[56..].copy_from_slice(&(text.len() as u64 * 8).to_be_bytes());
    let mut words: Vec<u32> = block
        .chunks(4)
        .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
        .collect();
    for at in 16..80 {
        let mixed = words[at - 3] ^ words[at - 8] ^ words[at - 14] ^ words[at - 16];
        words.push(mixed.rotate_left(1));
    }
    let start = [
        0x6745_2301u32,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let [mut a, mut b, mut c, mut d, mut e] = start;
    for (at, word) in words.iter().enumerate() {
        let (mix, constant) = match at / 20 {
            0 => ((b & c) | (!b & d), 0x5A82_7999),
            1 => (b ^ c ^ d, 0x6ED9_EBA1),
            2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(*word);
        (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
    }
    let end = [a, b, c, d, e];
    std::array::from_fn(|at| start[at].wrapping_add(end[at]))
}

#[test]
fn the_account_is_the_services_own() {
    assert_eq!(
        sha1(b"abc"),
        [
            0xA999_3E36,
            0x4706_816A,
            0xBA3E_2571,
            0x7850_C26C,
            0x9CD0_D89D
        ]
    );
    // Windows hashes the upper-case name as UTF-16LE and reads the hash as
    // little-endian numbers.
    let name: Vec<u8> = SERVICE
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let parts = sha1(&name).map(|part| part.swap_bytes().to_string());
    assert_eq!(ACCOUNT_SID, format!("S-1-5-80-{}", parts.join("-")));
    assert_eq!(ACCOUNT, format!(r"NT SERVICE\{SERVICE}"));
}

#[test]
fn a_service_with_more_rights_than_the_installer_gives_is_not_started() {
    let path = r"C:\Program Files\MasterVPN\service\openconnect\openconnect-helper.exe";
    let sound = || Installed {
        own_process: true,
        account: ACCOUNT.to_ascii_lowercase(),
        command: format!("\"{path}\""),
        restricted: true,
        privileges: vec![PRIVILEGE.into()],
    };
    let fault = |installed: Installed| installed.fault(|program| program == path);
    assert_eq!(fault(sound()), None);
    for (changed, expected) in [
        (
            Installed {
                own_process: false,
                ..sound()
            },
            "shares its process",
        ),
        (
            Installed {
                account: "LocalSystem".into(),
                ..sound()
            },
            "runs as another account",
        ),
        (
            Installed {
                restricted: false,
                ..sound()
            },
            "has no restricted SID",
        ),
        // Without a list the account keeps all of its privileges.
        (
            Installed {
                privileges: Vec::new(),
                ..sound()
            },
            "has other privileges",
        ),
        (
            Installed {
                privileges: vec![PRIVILEGE.into(), "SeImpersonatePrivilege".into()],
                ..sound()
            },
            "has other privileges",
        ),
    ] {
        assert_eq!(fault(changed), Some(expected));
    }
    for command in [
        path.to_owned(),
        format!("\"{path}\" extra"),
        format!("\"{path}"),
        r#""C:\other.exe""#.to_owned(),
        r#""""#.to_owned(),
        String::new(),
    ] {
        let changed = Installed { command, ..sound() };
        assert_eq!(fault(changed), Some("starts another program"));
    }
    assert_eq!(program(r"C:\helper.exe"), Some(r"C:\helper.exe"));
}

#[test]
fn the_pipes_are_the_attempts_and_open_to_the_helper_alone() {
    assert_eq!(
        pipe_names("00112233445566778899aabbccddeeff"),
        [
            r"\\.\pipe\MasterVPN-openconnect-00112233445566778899aabbccddeeff-control",
            r"\\.\pipe\MasterVPN-openconnect-00112233445566778899aabbccddeeff-packets",
        ]
    );
    // Protected, and nobody but LocalSystem and the account is named.
    assert_eq!(
        pipe_sddl(),
        format!("D:P(A;;GA;;;SY)(A;;0x12019f;;;{ACCOUNT_SID})")
    );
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
    assert!(key_pin("pin-sha256:AAAA").is_err());
}

#[test]
fn what_windows_cannot_carry_is_refused_with_its_reason() {
    let code = |section, browser| {
        refusal(&request("AnyConnect", section, None), browser).map(|(code, _)| code)
    };
    let password = json!({ "port": 443, "signIn": "password" });
    let dtls = json!({ "port": 443, "signIn": "password", "dtls": true });
    let browser = json!({ "port": 443, "signIn": "browser" });
    assert_eq!(code(password, false), None);
    assert_eq!(
        code(dtls, true),
        Some(FailureCode::UnsupportedConfiguration)
    );
    assert_eq!(
        code(browser.clone(), false),
        Some(FailureCode::SignInUnsupported)
    );
    assert_eq!(code(browser, true), None);
}

fn tunnel(lines: &str) -> TunnelReport {
    match Report::parse(format!("tunnel\n{lines}").as_bytes()) {
        Ok(Report::Tunnel(tunnel)) => tunnel,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_adapter_keeps_to_the_requested_mtu_and_the_routed_families() {
    let config = |mtu| {
        request(
            "AnyConnect",
            json!({ "port": 443, "signIn": "password" }),
            mtu,
        )
    };
    let both = "INTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP6_ADDRESS=2001:db8:1::7\n";
    let link = |mtu, lines: &str| Link::new(&config(mtu), &tunnel(&format!("{both}{lines}")));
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
    let split = "INTERNAL_IP4_MTU=1400\nCISCO_SPLIT_INC=2\n";
    assert_eq!(link(None, split).addresses, [v4]);
}

fn ipv4(source: &str, destination: &str, length: usize) -> Vec<u8> {
    let mut packet = vec![0; length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    for (at, address) in [(12, source), (16, destination)] {
        let address: std::net::Ipv4Addr = address.parse().unwrap();
        packet[at..at + 4].copy_from_slice(&address.octets());
    }
    packet
}

fn ipv6(source: &str, destination: &str, length: usize) -> Vec<u8> {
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
    };
    assert!(!only_ipv4.takes(&ipv6(theirs6, ours6, 40)));
}

#[test]
fn an_attempt_that_may_have_sent_the_password_is_not_repeated() {
    use FailureCode::*;
    for code in [Transport, PeerUnreachable] {
        assert_eq!(settled(code, false, false), code);
        assert_eq!(settled(code, true, false), AuthenticationRejected);
        assert_eq!(settled(code, true, true), code);
    }
    // What the channel says stands otherwise, also once a tunnel was up.
    for code in [CertificateRejected, UnsupportedConfiguration, EngineFailed] {
        for carried in [false, true] {
            assert_eq!(settled(code, true, carried), code);
        }
    }
}

/// Fails at the step named, and writes down each one.
#[derive(Default)]
struct Fake {
    steps: Vec<&'static str>,
    fails: Option<&'static str>,
    clients: Option<[u32; 2]>,
    current: Option<u32>,
    sent: Vec<Vec<u8>>,
}

const PROCESS: u32 = 4242;

impl Fake {
    fn step(&mut self, name: &'static str) -> io::Result<()> {
        self.steps.push(name);
        if self.fails != Some(name) {
            return Ok(());
        }
        Err(io::Error::other("refused"))
    }
}

impl Helper for Fake {
    fn stop_service(&mut self) -> io::Result<()> {
        self.step("stop")
    }
    fn check_service(&mut self) -> Result<(), Unfit> {
        self.step("check").map_err(|_| Unfit::Changed("is another"))
    }
    fn create_pipes(&mut self) -> io::Result<()> {
        self.step("pipes")
    }
    fn start_service(&mut self) -> io::Result<u32> {
        self.step("start").map(|()| PROCESS)
    }
    fn check_program(&mut self) -> io::Result<()> {
        self.step("program")
    }
    fn confine(&mut self) -> io::Result<()> {
        self.step("job")
    }
    fn clients(&mut self) -> io::Result<[u32; 2]> {
        self.step("clients")?;
        Ok(self.clients.unwrap_or([PROCESS; 2]))
    }
    fn service_process(&mut self) -> io::Result<u32> {
        self.step("process")?;
        Ok(self.current.unwrap_or(PROCESS))
    }
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.step("send")?;
        self.sent.push(message.to_vec());
        Ok(())
    }
    fn wait_exit(&mut self, limit: Duration) {
        assert_eq!(limit, LOGOUT);
        self.steps.push("wait");
    }
    fn close(&mut self) {
        self.steps.push("close");
    }
}

const START_ORDER: [&str; 9] = [
    "stop", "check", "pipes", "start", "program", "job", "clients", "process", "send",
];

#[test]
fn the_helper_hears_its_message_last_and_no_failure_leaves_it_running() {
    let mut sound = Fake::default();
    start(&mut sound, b"message").unwrap();
    assert_eq!(sound.steps, START_ORDER);
    assert_eq!(sound.sent, [b"message"]);

    for (at, step) in START_ORDER.into_iter().enumerate() {
        let mut fake = Fake {
            fails: Some(step),
            ..Fake::default()
        };
        let error = start(&mut fake, b"message").unwrap_err();
        assert_eq!(fake.steps[..=at], START_ORDER[..=at]);
        assert_eq!(fake.steps[at + 1..], ["close", "stop"], "{step}");
        assert!(fake.sent.is_empty(), "{step}");
        let expected = if step == "check" {
            FailureCode::UnsupportedConfiguration
        } else {
            FailureCode::EngineFailed
        };
        assert_eq!(error.failure(), expected, "{step}");
    }
}

#[test]
fn another_program_at_a_pipe_never_gets_the_message() {
    for (clients, current) in [
        (Some([7, PROCESS]), None),
        (Some([PROCESS, 7]), None),
        (Some([7, 7]), None),
        (None, Some(7)),
    ] {
        let mut fake = Fake {
            clients,
            current,
            ..Fake::default()
        };
        assert!(matches!(
            start(&mut fake, b"message"),
            Err(NotStarted::Stranger)
        ));
        assert!(fake.sent.is_empty());
        assert_eq!(fake.steps[fake.steps.len() - 2..], ["close", "stop"]);
    }
}

#[test]
fn an_end_asks_first_then_kills_and_sees_the_service_stopped() {
    let mut fake = Fake::default();
    end(&mut fake).unwrap();
    assert_eq!(fake.steps, ["send", "wait", "close", "stop"]);
    assert_eq!(fake.sent, [STOP]);
    // A helper that is gone already is not waited for.
    let mut gone = Fake {
        fails: Some("send"),
        ..Fake::default()
    };
    end(&mut gone).unwrap();
    assert_eq!(gone.steps, ["send", "close", "stop"]);
    // One that stays is reported.
    let mut stays = Fake {
        fails: Some("stop"),
        ..Fake::default()
    };
    assert!(end(&mut stays).is_err());
}
