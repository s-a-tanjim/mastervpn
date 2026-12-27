use super::*;
use std::fmt::Write as _;

/// The helper's own messages, and STARTs its parser accepts.
const VECTORS: &str = include_str!("../../../../../../tests/fixtures/openconnect-channel.txt");

fn vector(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no vector {name}"));
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

const IDENTITY: Identity = Identity {
    certificate: "synthetic certificate\n",
    key: "synthetic key\r\n",
};

fn password(identity: Option<Identity<'static>>) -> SignIn<'static> {
    SignIn::Password {
        username: "alice",
        password: "secret",
        code: None,
        identity,
    }
}

fn start(sign_in: SignIn<'_>) -> Start<'_> {
    Start {
        protocol: RemoteProtocol::AnyConnect,
        host: "vpn.example.com",
        port: NonZeroU16::new(443).unwrap(),
        path: None,
        address: "192.0.2.1".parse().unwrap(),
        interface: NonZeroU32::new(7).unwrap(),
        mtu: 1400,
        sign_in,
        group: None,
        trust: Trust::System,
    }
}

fn refusal(start: &Start<'_>) -> &'static str {
    start.encode().unwrap_err().0
}

#[test]
fn a_start_has_the_bytes_the_helpers_parser_accepts() {
    let pin = std::array::from_fn(|at| at as u8);
    let usual = || start(password(None));
    for (name, start) in [
        ("start-password", usual()),
        (
            "start-code-group-path-pin-ipv6",
            Start {
                host: "2001:db8::1",
                port: NonZeroU16::new(8443).unwrap(),
                path: Some("staff/~a"),
                address: "2001:db8::1".parse().unwrap(),
                group: Some("Remote users"),
                trust: Trust::Pin(&pin),
                ..start(SignIn::Password {
                    username: "Jürgen",
                    password: "p ß 😀",
                    code: Some("123456"),
                    identity: None,
                })
            },
        ),
        (
            "start-password-certificate-authorities",
            Start {
                trust: Trust::Authorities("synthetic authority\n"),
                ..start(password(Some(IDENTITY)))
            },
        ),
        ("start-certificate", start(SignIn::Certificate(IDENTITY))),
        ("start-browser", start(SignIn::Browser)),
        (
            "start-globalprotect",
            Start {
                protocol: RemoteProtocol::GlobalProtect,
                ..start(SignIn::Password {
                    username: "alice",
                    password: "secret",
                    code: Some("123456"),
                    identity: None,
                })
            },
        ),
        (
            "start-fortinet",
            Start {
                protocol: RemoteProtocol::Fortinet,
                port: NonZeroU16::MAX,
                interface: NonZeroU32::MAX,
                mtu: 576,
                ..usual()
            },
        ),
    ] {
        let encoded = start.encode().unwrap();
        assert_eq!(hex(&encoded), hex(&vector(name)), "{name}");
        // Written in one piece: no copy of a secret was left behind.
        assert_eq!(encoded.capacity(), encoded.len());
    }
    assert_eq!(STOP.to_vec(), vector("stop"));
}

#[test]
fn a_start_keeps_every_limit_of_the_helper() {
    let long = "a".repeat(MAX_CA + 1);
    let accepts = |start: Start<'_>| assert!(start.encode().is_ok());
    // Each value at its limit, one above, and empty.
    let usual = || start(password(None));
    let host = |host| Start { host, ..usual() };
    accepts(host(&long[..MAX_HOST]));
    assert_eq!(refusal(&host(&long[..MAX_HOST + 1])), "host");
    let path = |path| Start {
        path: Some(path),
        ..usual()
    };
    accepts(path(&long[..MAX_TEXT]));
    assert_eq!(refusal(&path(&long[..MAX_TEXT + 1])), "path");
    let group = |group| Start {
        group: Some(group),
        ..usual()
    };
    accepts(group(&long[..MAX_TEXT]));
    assert_eq!(refusal(&group(&long[..MAX_TEXT + 1])), "group");
    let credentials = |username, password, code| {
        start(SignIn::Password {
            username,
            password,
            code: Some(code),
            identity: None,
        })
    };
    let longest = &long[..MAX_TEXT];
    accepts(credentials(longest, longest, longest));
    let above = &long[..MAX_TEXT + 1];
    let authorities = |pem| Start {
        trust: Trust::Authorities(pem),
        ..usual()
    };
    accepts(authorities(&long[..MAX_CA]));
    assert_eq!(refusal(&authorities(&long)), "CA certificates");
    let identity = |certificate, key| start(SignIn::Certificate(Identity { certificate, key }));
    accepts(identity(&long[..MAX_CERTIFICATE], &long[..MAX_KEY]));
    let certificate = identity(&long[..MAX_CERTIFICATE + 1], "k");
    assert_eq!(refusal(&certificate), "client certificate");
    assert_eq!(refusal(&identity("c", &long[..MAX_KEY + 1])), "client key");

    for bad in ["", above, "a\nb", "a\0b", "a\u{7f}b", "a\u{85}b"] {
        assert_eq!(refusal(&credentials(bad, "p", "1")), "username");
        assert_eq!(refusal(&credentials("u", bad, "1")), "password");
        assert_eq!(refusal(&credentials("u", "p", bad)), "code");
        assert_eq!(refusal(&group(bad)), "group");
        assert_eq!(refusal(&path(bad)), "path");
    }
    for bad in ["", "-----BEGIN\0", "é", "a\u{7f}"] {
        assert_eq!(refusal(&authorities(bad)), "CA certificates");
        assert_eq!(refusal(&identity(bad, "k")), "client certificate");
        assert_eq!(refusal(&identity("c", bad)), "client key");
    }
    for bad in [
        "",
        "vpn.example.com/path",
        "user@vpn.example.com",
        "vpn.example.com:443",
        "[2001:db8::1]",
        "fe80::1%en0",
        "vpn example.com",
        "vpn.exämple.com",
    ] {
        assert_eq!(refusal(&host(bad)), "host", "{bad}");
    }
    for bad in ["a?b", "a b", "a%20b", "a#b"] {
        assert_eq!(refusal(&path(bad)), "path", "{bad}");
    }
    for (mtu, accepted) in [(575, false), (576, true), (1500, true), (1501, false)] {
        assert_eq!(Start { mtu, ..usual() }.encode().is_ok(), accepted, "{mtu}");
    }
}

#[test]
fn a_start_with_everything_at_its_limit_fits() {
    let long = "a".repeat(MAX_CA);
    let text = &long[..MAX_TEXT];
    let largest = Start {
        host: &long[..MAX_HOST],
        path: Some(text),
        group: Some(text),
        address: "2001:db8::1".parse().unwrap(),
        trust: Trust::Authorities(&long),
        ..start(SignIn::Password {
            username: text,
            password: text,
            code: Some(text),
            identity: Some(Identity {
                certificate: &long[..MAX_CERTIFICATE],
                key: &long[..MAX_KEY],
            }),
        })
    };
    let length = largest.encode().unwrap().len() - HEADER_SIZE;
    assert!(length <= MAX_START, "{length}");
}

#[test]
fn only_anyconnect_has_paths_groups_certificates_and_browsers() {
    for protocol in [RemoteProtocol::GlobalProtect, RemoteProtocol::Fortinet] {
        let other = |sign_in| Start {
            protocol,
            ..start(sign_in)
        };
        assert!(other(password(None)).encode().is_ok());
        for sign_in in [
            password(Some(IDENTITY)),
            SignIn::Certificate(IDENTITY),
            SignIn::Browser,
        ] {
            assert_eq!(refusal(&other(sign_in)), "sign-in");
        }
        let path = Start {
            path: Some("x"),
            ..other(password(None))
        };
        assert_eq!(refusal(&path), "path");
        let group = Start {
            group: Some("Staff"),
            ..other(password(None))
        };
        assert_eq!(refusal(&group), "group");
    }
    let foreign = Start {
        protocol: RemoteProtocol::Ikev2,
        ..start(password(None))
    };
    assert_eq!(refusal(&foreign), "protocol");
}

fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = header(kind, body.len() as u32).to_vec();
    bytes.extend_from_slice(body);
    bytes
}

fn ended(status: u16) -> Vec<u8> {
    message(ENDED, &status.to_be_bytes())
}

/// Reads all of `bytes`, given in pieces of `size`.
fn read(reader: &mut Reader, bytes: &[u8], size: usize) -> Result<Vec<Message>, Malformed> {
    let mut messages = Vec::new();
    for mut piece in bytes.chunks(size) {
        while let Some(message) = reader.next(&mut piece)? {
            messages.push(message);
        }
        assert!(piece.is_empty());
    }
    Ok(messages)
}

/// What a helper with a browser sign-in makes of these messages.
fn says(messages: &[&[u8]]) -> Result<Vec<Message>, Malformed> {
    read(&mut Reader::new(true), &messages.concat(), usize::MAX)
}

fn tunnel() -> TunnelReport {
    TunnelReport {
        addresses: vec![
            "198.51.100.7/32".parse().unwrap(),
            "2001:db8:1::7/128".parse().unwrap(),
        ],
        dns: vec![
            "192.0.2.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ],
        domains: ["corp.example", "lab.example", "example.com"]
            .map(str::to_owned)
            .to_vec(),
        mtu: 1400,
        included: [2, 1],
        excluded: [1, 0],
        proxy_script: true,
        banner: 12,
    }
}

#[test]
fn the_helpers_messages_are_read_from_pieces_of_any_size() {
    let whole = [
        vector("reached"),
        vector("report-sign-in"),
        vector("report-tunnel"),
        vector("reconnecting"),
        vector("reconnected"),
        vector("ended-session-ended"),
    ]
    .concat();
    let page = SignInPage::from_url("https://login.example.com/start?code=synthetic");
    assert!(page.is_ok());
    for size in 1..=whole.len() {
        let mut reader = Reader::new(true);
        assert_eq!(
            read(&mut reader, &whole, size).unwrap(),
            [
                Message::Reached,
                Message::SignIn(page.clone()),
                Message::Tunnel(tunnel()),
                Message::Reconnecting,
                Message::Reconnected,
                Message::Ended {
                    status: Status::SessionEnded,
                    failure: FailureCode::Transport,
                },
            ]
        );
        assert_eq!(reader.finish(), Ok(()));
    }
    let refused = [vector("reached"), vector("ended-sign-in-refused")].concat();
    assert_eq!(
        read(&mut Reader::new(false), &refused, 3).unwrap()[1],
        Message::Ended {
            status: Status::SignInRefused,
            failure: FailureCode::AuthenticationRejected,
        }
    );
    let forced = vector("ended-compression-forced");
    let compressed = [vector("reached"), vector("report-tunnel"), forced].concat();
    assert_eq!(
        read(&mut Reader::new(false), &compressed, 3).unwrap()[2],
        Message::Ended {
            status: Status::CompressionForced,
            failure: FailureCode::UnsupportedConfiguration,
        }
    );
}

#[test]
fn a_stream_that_is_cut_short_is_an_error() {
    let whole = [vector("reached"), vector("report-tunnel"), ended(18)].concat();
    for length in 0..whole.len() {
        let mut reader = Reader::new(false);
        read(&mut reader, &whole[..length], 7).unwrap();
        assert_eq!(reader.finish(), Err(Malformed::CutShort), "{length}");
    }
}

#[test]
fn a_page_the_browser_never_opens_is_passed_on_as_refused() {
    let report = message(REPORT, b"sign-in\nhttps://192.0.2.1/\n");
    let read = says(&[&vector("reached"), &report]).unwrap();
    assert!(matches!(read[1], Message::SignIn(Err(_))));
}

#[test]
fn messages_out_of_their_turn_are_refused() {
    let (reached, page, tunnel) = (
        vector("reached"),
        vector("report-sign-in"),
        vector("report-tunnel"),
    );
    let (reconnecting, reconnected) = (vector("reconnecting"), vector("reconnected"));
    let end = ended(0);
    for messages in [
        vec![&reconnecting],
        vec![&reached, &reconnecting],
        vec![&reached, &reconnected],
        vec![&end, &reconnecting],
        vec![&page],
        vec![&tunnel],
        vec![&reached, &reached],
        vec![&reached, &page, &page],
        vec![&reached, &page, &reached],
        vec![&reached, &tunnel, &tunnel],
        vec![&reached, &tunnel, &page],
        vec![&reached, &tunnel, &reached],
        vec![&end, &end],
        vec![&end, &reached],
    ] {
        let messages: Vec<&[u8]> = messages.into_iter().map(Vec::as_slice).collect();
        assert_eq!(says(&messages), Err(Malformed::Turn));
    }
    // Not even one byte follows the end.
    assert_eq!(says(&[&end, &[0]]), Err(Malformed::Turn));
    // No page without a browser sign-in.
    let page = [reached, page].concat();
    assert_eq!(
        read(&mut Reader::new(false), &page, usize::MAX),
        Err(Malformed::Turn)
    );
}

#[test]
fn malformed_headers_are_refused_before_their_body() {
    // Types of the controller's, unknown ones, and a second field.
    for kind in [0, START, STOP_TYPE, 15, 21, 0x1000, u16::MAX] {
        assert_eq!(says(&[&header(kind, 0)]), Err(Malformed::Header), "{kind}");
    }
    for at in [2, 3] {
        let mut bytes = vector("reached");
        bytes[at] = 1;
        assert_eq!(says(&[&bytes]), Err(Malformed::Header));
    }
    let reached = vector("reached");
    for (kind, length) in [
        (REPORT, 0),
        (REPORT, MAX_REPORT as u32 + 1),
        (REPORT, u32::MAX),
        (ENDED, 0),
        (ENDED, 1),
        (ENDED, 3),
        (ENDED, u32::MAX),
    ] {
        let refused = says(&[&reached, &header(kind, length)]);
        assert_eq!(refused, Err(Malformed::Length), "{kind} {length}");
    }
    assert_eq!(says(&[&header(REACHED, 1)]), Err(Malformed::Length));
    let tunnel = vector("report-tunnel");
    for kind in [RECONNECTING, RECONNECTED] {
        let refused = says(&[&reached, &tunnel, &header(kind, 1)]);
        assert_eq!(refused, Err(Malformed::Length), "{kind}");
    }
}

#[test]
fn a_report_is_read_at_its_limit_and_never_held_beyond_it() {
    let begun =
        "tunnel\nINTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP4_MTU=1400\nCISCO_DEF_DOMAIN=";
    let domain = "a".repeat(MAX_REPORT - begun.len() - 1);
    let report = format!("{begun}{domain}\n");
    assert_eq!(report.len(), MAX_REPORT);
    let mut reader = Reader::new(false);
    let bytes = [vector("reached"), message(REPORT, report.as_bytes())].concat();
    assert_eq!(read(&mut reader, &bytes, 1000).unwrap().len(), 2);

    // A body is held only as it arrives, whatever its header promises.
    let mut reader = Reader::new(false);
    let begun = [&vector("reached")[..], &header(REPORT, MAX_REPORT as u32)].concat();
    read(&mut reader, &begun, usize::MAX).unwrap();
    assert!(reader.buffer.capacity() < 64);
    // More input than one message is left to the next call.
    let flood = vec![b'a'; 1 << 20];
    let mut input = &flood[..];
    assert_eq!(reader.next(&mut input), Err(Malformed::Report));
    assert_eq!(input.len(), flood.len() - MAX_REPORT);
    assert!(reader.buffer.capacity() <= 2 * (HEADER_SIZE + MAX_REPORT));
}

#[test]
fn a_report_that_is_not_valid_is_refused() {
    let reached = vector("reached");
    for report in [
        &b"\n"[..],
        b"tunnel",
        b"tunnel\n",
        b"other\nA=1\n",
        b"sign-in\n",
        b"sign-in\nhttps://login.example.com/\nmore\n",
        b"tunnel\nINTERNAL_IP4_ADDRESS=198.51.100.7\n",
        b"tunnel\nINTERNAL_IP4_ADDRESS=127.0.0.1\nINTERNAL_IP4_MTU=1400\n",
        b"tunnel\nINTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP4_MTU=1400\nPATH=/\n",
        b"tunnel\nINTERNAL_IP4_ADDRESS=198.51.100.7\nINTERNAL_IP4_MTU=1400\nCISCO_DEF_DOMAIN=\xff\n",
    ] {
        let refused = says(&[&reached, &message(REPORT, report)]);
        assert_eq!(refused, Err(Malformed::Report), "{report:?}");
    }
}

#[test]
fn nothing_is_read_after_an_error() {
    let mut reader = Reader::new(false);
    let mut bad = &header(START, 0)[..];
    assert_eq!(reader.next(&mut bad), Err(Malformed::Header));
    let good = vector("reached");
    let mut input = &good[..];
    assert_eq!(reader.next(&mut input), Err(Malformed::Header));
    assert_eq!(input.len(), good.len());
    assert_eq!(reader.finish(), Err(Malformed::Header));
}

#[test]
fn every_status_has_the_failure_the_specification_names() {
    use FailureCode::*;
    // What it means before a server was reached, and during the sign-in.
    let table = [
        (Status::Stopped, EngineFailed, EngineFailed),
        (Status::BadMessage, EngineFailed, EngineFailed),
        (Status::BadVersion, EngineFailed, EngineFailed),
        (Status::NotConfined, EngineFailed, EngineFailed),
        (Status::Internal, EngineFailed, EngineFailed),
        // Tried again only while nothing was sent.
        (Status::Unreachable, PeerUnreachable, AuthenticationRejected),
        (Status::TlsFailed, Transport, AuthenticationRejected),
        (
            Status::CertificateRejected,
            CertificateRejected,
            CertificateRejected,
        ),
        (
            Status::SignInRefused,
            AuthenticationRejected,
            AuthenticationRejected,
        ),
        (
            Status::FieldRefused,
            AuthenticationRejected,
            AuthenticationRejected,
        ),
        (
            Status::GroupRefused,
            AuthenticationRejected,
            AuthenticationRejected,
        ),
        (
            Status::SignInEnded,
            AuthenticationRejected,
            AuthenticationRejected,
        ),
        (
            Status::WebSignInUnsupported,
            SignInUnsupported,
            SignInUnsupported,
        ),
        (Status::SignInPortBusy, SignInUnsupported, SignInUnsupported),
        (
            Status::HostScan,
            UnsupportedConfiguration,
            UnsupportedConfiguration,
        ),
        (
            Status::Redirected,
            UnsupportedConfiguration,
            UnsupportedConfiguration,
        ),
        (Status::SettingsRefused, EngineFailed, EngineFailed),
        (
            Status::CredentialsUnusable,
            UnsupportedConfiguration,
            UnsupportedConfiguration,
        ),
        (Status::SessionEnded, EngineFailed, EngineFailed),
        (
            Status::CompressionForced,
            UnsupportedConfiguration,
            UnsupportedConfiguration,
        ),
    ];
    let (reached, tunnel) = (vector("reached"), vector("report-tunnel"));
    for (number, (status, unreached, signing_in)) in (0u16..).zip(table) {
        assert_eq!(status as u16, number);
        // Once a tunnel was up, all but one are a lost connection.
        let carrying = match status {
            Status::CompressionForced => UnsupportedConfiguration,
            _ => Transport,
        };
        for (before, failure) in [
            (vec![], unreached),
            (vec![&reached[..]], signing_in),
            (vec![&reached[..], &tunnel[..]], carrying),
        ] {
            let end = ended(number);
            let messages = [&before[..], &[&end[..]]].concat();
            assert_eq!(
                says(&messages).unwrap().pop(),
                Some(Message::Ended { status, failure })
            );
        }
    }
    for number in [table.len() as u16, 0x0100, u16::MAX] {
        assert_eq!(says(&[&ended(number)]), Err(Malformed::Status));
    }
}
