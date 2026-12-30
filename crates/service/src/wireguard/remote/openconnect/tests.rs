use super::*;
use crate::remote_access::RequestError;
use crate::wireguard::journal::tests::Directory;
use mastervpn_core::remote_access::Platform;
use mastervpn_ipc::RemoteAccessInput;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// The request the desktop sends for this profile, with the credentials its
/// sign-in takes, as the controller reads it.
fn request(
    protocol: &str,
    server: &str,
    section: serde_json::Value,
    allow_legacy_crypto: bool,
) -> Result<Configuration, RequestError> {
    let (user, password, code) = match section["signIn"].as_str() {
        Some("password") => ("alice", "secret", ""),
        Some("passwordAndCode") => ("alice", "secret", "123456"),
        _ => ("", "", ""),
    };
    let secret = |text: &str| Zeroizing::new(text.to_owned());
    let source = json!({
        "format": "mastervpn-remote-access",
        "version": 1,
        "protocol": protocol,
        "server": server,
        "openconnect": section,
    });
    let input = RemoteAccessInput {
        source: Zeroizing::new(source.to_string()),
        allow_bootstrap_dns: true,
        allow_legacy_crypto,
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
    Configuration::parse(input, &[], Platform::Linux)
}

fn attempt(protocol: &str, server: &str, section: serde_json::Value) -> Attempt {
    Attempt::new(&request(protocol, server, section, true).unwrap())
}

fn options(attempt: &Attempt) -> Vec<String> {
    let mut files = Files::default();
    let text = attempt
        .options("192.0.2.1".parse().unwrap(), &mut files)
        .unwrap();
    text.lines().map(str::to_owned).collect()
}

#[test]
fn openconnect_never_asks_trusts_or_configures_by_itself() {
    let plain = attempt(
        "AnyConnect",
        "vpn.example.com",
        json!({ "port": 8443, "path": "staff", "authGroup": "Remote users", "signIn": "passwordAndCode" }),
    );
    assert_eq!(plain.address(), "https://vpn.example.com:8443/staff");
    let lines = options(&plain);
    for line in [
        "protocol=anyconnect",
        "non-inter",
        "verbose",
        "no-proxy",
        "compression=none",
        "http-auth=,",
        "local-hostname=localhost",
        "script-tun",
        "script=exec /usr/lib/mastervpn/openconnect-report",
        "resolve=vpn.example.com:192.0.2.1",
        "user=alice",
        "authgroup=Remote users",
        "no-external-auth",
        "passwd-on-stdin",
        "no-dtls",
    ] {
        assert!(lines.iter().any(|known| known == line), "{line}: {lines:?}");
    }
    let has = |lines: &[String], name: &str| {
        lines
            .iter()
            .any(|line| line.split('=').next() == Some(name))
    };
    for absent in [
        "servercert",
        "no-system-trust",
        "quiet",
        "external-browser",
        "csd-wrapper",
        "interface",
    ] {
        assert!(!has(&lines, absent), "{absent}");
    }
    // Secrets are neither options nor arguments.
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("secret") || line.contains("123456"))
    );

    let pinned = attempt(
        "AnyConnect",
        "192.0.2.1",
        json!({ "port": 443, "signIn": "browser", "publicKeyPin": PIN, "dtls": true }),
    );
    let lines = options(&pinned);
    assert!(lines.contains(&format!("servercert={PIN}")));
    assert!(!has(&lines, "no-dtls") && has(&lines, "external-browser"));
    assert!(!has(&lines, "no-external-auth") && !has(&lines, "passwd-on-stdin"));
    assert!(!has(&lines, "resolve"));
    assert!(lines.contains(&"compression=none".to_owned()));
    assert!(lines.contains(&"http-auth=,".to_owned()));

    // Neither uses UDP.
    for (protocol, name, address) in [
        ("GlobalProtect", "gp", "https://192.0.2.1/gateway"),
        ("Fortinet", "fortinet", "https://192.0.2.1/"),
    ] {
        let other = attempt(
            protocol,
            "192.0.2.1",
            json!({ "port": 443, "signIn": "password" }),
        );
        assert_eq!(other.address(), address);
        let lines = options(&other);
        assert!(lines.contains(&format!("protocol={name}")) && has(&lines, "no-dtls"));
        assert!(lines.contains(&"local-hostname=localhost".to_owned()));
        assert!(lines.contains(&"compression=none".to_owned()));
        assert!(lines.contains(&"http-auth=,".to_owned()));
    }
}

#[test]
fn the_consent_to_dtls_reaches_every_attempt_of_a_connection() {
    let section = json!({ "port": 443, "signIn": "password", "dtls": true });
    assert_eq!(
        request("AnyConnect", "192.0.2.1", section.clone(), false).err(),
        Some(RequestError::Profile)
    );
    let config = request("AnyConnect", "192.0.2.1", section, true).unwrap();
    // The first attempt, and one after a lost connection.
    for _ in 0..2 {
        let lines = options(&Attempt::new(&config));
        assert!(!lines.contains(&"no-dtls".to_owned()), "{lines:?}");
    }
}

#[test]
fn the_tls_settings_leave_out_sha1_and_the_exchange_without_forward_secrecy() {
    let mut parts = PRIORITY.split(':');
    // The base set comes first; each part after it changes the set.
    assert_eq!(parts.next(), Some("NORMAL"));
    let parts: Vec<_> = parts.collect();
    assert!(parts.iter().all(|part| part.starts_with(['-', '+', '%'])));
    assert!(!PRIORITY.contains(char::is_whitespace));
    // RSA keys and DH primes of 2048 bits or more.
    assert!(parts.contains(&"%PROFILE_MEDIUM"));
    let added: Vec<_> = parts.iter().filter(|part| part.starts_with('+')).collect();
    assert_eq!(added, [&"+VERS-TLS1.3", &"+VERS-TLS1.2"]);
    for removed in [
        "-VERS-TLS-ALL",
        "-SHA1",
        "-RSA",
        "-SIGN-RSA-SHA1",
        "-SIGN-ECDSA-SHA1",
    ] {
        assert!(parts.contains(&removed), "{removed}");
    }
}

#[test]
fn only_a_new_enough_gnutls_build_is_used() {
    let text = |version: &str, library: &str| {
        format!("OpenConnect version {version}\nUsing {library}. Features present: TPM, DTLS\n")
    };
    assert!(supported(&text("v9.12-3.3", "GnuTLS 3.8.3")));
    assert!(supported(&text("v10.0", "GnuTLS 3.8.3")));
    assert!(supported(&text("v9.01", "GnuTLS 3.7.1")));
    assert!(!supported(&text("v8.20-1", "GnuTLS 3.7.1")));
    assert!(!supported(&text("v9.12", "OpenSSL 3.0.13 30 Jan 2024")));
    assert!(!supported(""));
}

/// What openconnect reports up to the TLS handshake.
const CONNECTING: &str = "POST https://vpn.example.com/\n\
                          Attempting to connect to server 192.0.2.1:443\n\
                          Connected to 192.0.2.1:443\n\
                          SSL negotiation with vpn.example.com\n";
/// The same, and that the server proved itself.
const REACHED: &str = "POST https://vpn.example.com/\n\
                       Connected to 192.0.2.1:443\n\
                       SSL negotiation with vpn.example.com\n\
                       Connected to HTTPS on vpn.example.com with ciphersuite (TLS1.3)\n";

fn output(stdout: io::PipeReader, stderr: io::PipeReader, protocol: RemoteProtocol) -> Output {
    Output::new(stdout, stderr, "192.0.2.1".parse().unwrap(), protocol).unwrap()
}

/// What follows from openconnect's `progress`.
fn said(progress: &str, protocol: RemoteProtocol) -> Output {
    let (stdout, mut writer) = io::pipe().unwrap();
    let (stderr, _) = io::pipe().unwrap();
    let mut output = output(stdout, stderr, protocol);
    writer.write_all(progress.as_bytes()).unwrap();
    output.drain(false);
    output
}

fn cause(progress: &str, errors: &[u8]) -> FailureCode {
    let (stdout, mut progress_writer) = io::pipe().unwrap();
    let (stderr, mut errors_writer) = io::pipe().unwrap();
    let mut output = output(stdout, stderr, RemoteProtocol::AnyConnect);
    progress_writer.write_all(progress.as_bytes()).unwrap();
    errors_writer.write_all(errors).unwrap();
    output.failure().0
}

#[test]
fn a_server_that_was_not_reached_is_tried_again() {
    for (progress, errors, expected) in [
        (
            "POST https://vpn.example.com/\nFailed to connect to 192.0.2.1:443: refused\n",
            "Failed to connect to host vpn.example.com\n\
             Failed to open HTTPS connection to vpn.example.com\n\
             Failed to complete authentication\n",
            FailureCode::PeerUnreachable,
        ),
        (
            CONNECTING,
            "SSL connection failure: Error in the pull function.\n\
             Failed to open HTTPS connection to vpn.example.com\n",
            FailureCode::Transport,
        ),
        (
            CONNECTING,
            "\nCertificate from VPN server \"vpn.example.com\" failed verification.\n\
             SSL connection failure: Error in the certificate.\n\
             Failed to open HTTPS connection to vpn.example.com\n",
            FailureCode::CertificateRejected,
        ),
        (
            CONNECTING,
            "None of the 1 fingerprint(s) specified via --servercert match server's \
             certificate: pin-sha256:AAAA\nSSL connection failure: Error in the certificate.\n",
            FailureCode::CertificateRejected,
        ),
        (CONNECTING, "", FailureCode::EngineFailed),
        ("", "", FailureCode::EngineFailed),
    ] {
        assert_eq!(cause(progress, errors.as_bytes()), expected, "{errors}");
    }
}

#[test]
fn nothing_a_reached_server_says_is_tried_again() {
    let imitated = [
        "Cookie was rejected by server; exiting.",
        "Session terminated by server; exiting.",
        "Failed to connect to host vpn.example.com",
        "SSL connection failure: Error in the pull function.",
        "Failed to open HTTPS connection to vpn.example.com",
        "Login failed.",
    ];
    for text in imitated {
        for end in [
            "",
            "Password:***\nUser input required in non-interactive mode\n\
             Failed to complete authentication\n",
        ] {
            let errors = format!("{text}\n{end}");
            assert_eq!(
                cause(REACHED, errors.as_bytes()),
                FailureCode::AuthenticationRejected,
                "{errors}"
            );
        }
        // Its words name another cause at most, none of which is retried.
        for (phrase, code, _) in REFUSALS {
            let errors = format!("{text}\n{phrase}\n");
            assert_eq!(cause(REACHED, errors.as_bytes()), code);
        }
    }
    for (_, code, _) in REFUSALS {
        assert!(!matches!(
            code,
            FailureCode::Transport | FailureCode::PeerUnreachable
        ));
    }
    // So does progress this program does not know.
    let unknown = format!("{CONNECTING}Connected to TLS on vpn.example.com\n");
    assert_eq!(
        cause(&unknown, b"SSL connection failure: x\n"),
        FailureCode::AuthenticationRejected
    );
}

/// openconnect 9.12 and 9.21 with `verbose`, as they connect the tunnel.
const TUNNEL: &str = "Got CONNECT response: HTTP/1.1 200 CONNECTED\n\
                      X-CSTP-Address: 10.77.0.2\n\
                      X-CSTP-MTU: 1390\n\
                      CSTP connected. DPD 30, Keepalive 20\n";

#[test]
fn a_compressed_channel_is_seen_however_it_is_said() {
    let plain = format!(
        "{REACHED}Content-Encoding: identity\n{TUNNEL}\
         Configured as 192.0.2.10, with SSL connected and DTLS disabled\n\
         Configured as 10.77.0.2 + fd77::2/64, with SSL connected and DTLS in progress\n\
         Established DTLS connection (using GnuTLS). Ciphersuite \
         (DTLS1.2)-(ECDHE-RSA)-(AES-256-GCM).\n"
    );
    let compressed = |text: &str| said(text, RemoteProtocol::AnyConnect).compressed;
    assert!(!compressed(&plain));
    for line in [
        "X-CSTP-Content-Encoding: lzs",
        "X-CSTP-Content-Encoding: oc-lz4",
        "X-CSTP-Content-Encoding: deflate",
        "X-DTLS-Content-Encoding: lzs",
        "X-DTLS12-Content-Encoding: oc-lz4",
        "Configured as 192.0.2.10, with SSL + LZS connected and DTLS disabled",
        "Configured as 192.0.2.10, with SSL + LZ4 connected and DTLS disabled",
        "Configured as 192.0.2.10, with SSL + Deflate connected and DTLS disabled",
        "Configured as 192.0.2.10, with SSL connected and DTLS + LZS disabled",
        "Configured as 10.77.0.2 + fd77::2/64, with SSL + LZS connected and DTLS + LZS disabled",
        "DTLS connection compression using LZS.",
    ] {
        assert!(compressed(&format!("{plain}{line}\n")), "{line}");
    }
}

#[test]
fn a_connection_whose_terms_were_not_shown_is_not_taken() {
    const ANSWER: &str = "Got CONNECT response: HTTP/1.1 200 OK\n";
    const HEADER: &str = "X-CSTP-Address: 10.77.0.2\n";
    const CONNECTED: &str = "CSTP connected. DPD 30, Keepalive 0\n";
    let broken = |lines: &[&str], protocol, up| {
        said(&[REACHED, &lines.concat()].concat(), protocol)
            .broken_terms(up)
            .is_some()
    };
    let any_connect = |lines: &[&str], up| broken(lines, RemoteProtocol::AnyConnect, up);
    let first = [ANSWER, HEADER, CONNECTED];
    // Nothing is missing while there is no connection.
    assert!(!any_connect(&[], false) && !any_connect(&[ANSWER], false));
    assert!(!any_connect(&first, false) && !any_connect(&first, true));
    assert!(any_connect(&[ANSWER, CONNECTED], false));
    // Shown too late, or in the answer to something else.
    assert!(any_connect(&[ANSWER, CONNECTED, HEADER], false));
    assert!(any_connect(&[HEADER, ANSWER, CONNECTED], false));
    // A tunnel whose connection was never announced.
    assert!(any_connect(&[], true) && any_connect(&[ANSWER, HEADER], true));
    // Each connection shows its own.
    let again = |more: &[&str]| any_connect(&[&first[..], more].concat(), true);
    assert!(!again(&first));
    assert!(again(&[ANSWER, CONNECTED]) && again(&[CONNECTED]));
    for other in [RemoteProtocol::GlobalProtect, RemoteProtocol::Fortinet] {
        assert!(!broken(&[], other, true));
    }
}

#[test]
fn a_lost_server_is_known_until_openconnect_is_back() {
    const UP: &str = "CSTP connected. DPD 30, Keepalive 0\n";
    const TLS: &str = "Connected to HTTPS on vpn.example.com with ciphersuite (TLS1.3)\n";
    const REFUSED: &str = "Failed to reconnect to host vpn.example.com: Connection timed out\n";
    let dead = |name: &str| format!("{name}etected dead peer!\n");
    for (protocol, dead, back) in [
        (
            RemoteProtocol::AnyConnect,
            dead("CSTP Dead Peer Detection d"),
            UP,
        ),
        (
            RemoteProtocol::GlobalProtect,
            dead("GPST Dead Peer Detection d"),
            TLS,
        ),
        (RemoteProtocol::Fortinet, dead("D"), TLS),
    ] {
        let (stdout, mut progress) = io::pipe().unwrap();
        let (stderr, mut errors) = io::pipe().unwrap();
        let mut output = output(stdout, stderr, protocol);
        let mut after = |says: &str, complains: &str| {
            progress.write_all(says.as_bytes()).unwrap();
            errors.write_all(complains.as_bytes()).unwrap();
            output.drain(false);
            output.reconnecting
        };
        // An idle tunnel's probes are answered; DTLS gives way to TLS.
        assert!(!after(&format!("{TLS}{UP}"), ""));
        assert!(!after("Send CSTP DPD\nGot CSTP DPD response\n", ""));
        assert!(!after("", "DTLS Dead Peer Detection detected dead peer!\n"));
        // Either way of losing it, also when the other follows.
        for lost in [dead.as_str(), REFUSED] {
            assert!(after("", lost));
            assert!(after("sleep 10s, remaining timeout 30s\n", REFUSED));
            assert!(!after(back, ""));
        }
        // Lost and back between two looks.
        assert!(!after(back, &dead));
        assert!(!after("", ""));
        // TLS alone is no AnyConnect tunnel.
        assert!(after("", &dead));
        assert_eq!(
            after(TLS, ""),
            protocol == RemoteProtocol::AnyConnect,
            "{protocol:?}"
        );
    }
}

#[test]
fn any_bytes_are_accepted_and_a_long_line_stays_one() {
    let mut long = vec![0xff; 600];
    long.extend_from_slice(b"No SSO handler\n");
    assert_eq!(cause(CONNECTING, &long), FailureCode::EngineFailed);
    // The last line may lack its end.
    assert_eq!(
        cause(CONNECTING, b"No SSO handler"),
        FailureCode::SignInUnsupported
    );
}

#[test]
fn a_family_without_a_route_or_room_is_not_carried() {
    let tunnel = |included, mtu| TunnelReport {
        addresses: vec![
            "10.77.0.2/32".parse().unwrap(),
            "fd77::2/128".parse().unwrap(),
        ],
        included,
        mtu,
        ..TunnelReport::default()
    };
    let families = |tunnel: TunnelReport, limit| {
        report(&tunnel, limit)
            .addresses
            .iter()
            .map(IpAddr::is_ipv4)
            .collect::<Vec<_>>()
    };
    assert_eq!(families(tunnel([0, 0], 1400), None), [true, false]);
    assert_eq!(families(tunnel([3, 0], 1400), None), [true]);
    assert_eq!(families(tunnel([0, 1], 1400), None), [false]);
    assert_eq!(families(tunnel([0, 0], 1400), Some(1200)), [true]);
}

/// Stands in for openconnect, started as its user is, which also shows that
/// the ids are set before the filter that would refuse them: copies what it was given and answers on the
/// channel as the report program does.
const STAND_IN: &str = r#"#!/bin/bash
here=${0%/*}
cat "${1#--config=}" > "$here/options"
printf '%s\n' "$2" > "$here/address"
cat > "$here/answers"
env > "$here/environment"
grep -E '^(NoNewPrivs|CapEff):' /proc/self/status > "$here/status"
# One message, however many lines.
tell() { cat > "$here/message"; cat "$here/message" >&$MASTERVPN_CHANNEL; }
connected() {
  echo 'Got CONNECT response: HTTP/1.1 200 CONNECTED'
  printf 'X-CSTP-%s\n' 'Address: 10.77.0.2' "$@"
  echo 'CSTP connected. DPD 30, Keepalive 0'
}
"#;

fn engine(directory: &Directory, then: &str, attempt: Attempt) -> OpenConnect {
    let program = directory.path.join("openconnect");
    // Written by a program of its own: a child another test forks would hold a
    // descriptor of ours open, and the file could not be executed meanwhile.
    let written = std::process::Command::new("/bin/sh")
        .args(["-c", "printf %s \"$2\" > \"$1\"", "sh"])
        .arg(&program)
        .arg(format!("{STAND_IN}{then}"))
        .status()
        .unwrap();
    assert!(written.success());
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    // SAFETY: neither has arguments.
    let user = unsafe { (libc::getuid(), libc::getgid()) };
    OpenConnect {
        program,
        user,
        attempt: Some(attempt),
        mtu: Some(1300),
        running: None,
    }
}

async fn finished(engine: &mut OpenConnect) -> Result<Report, EngineError> {
    for _ in 0..500 {
        if let Some(report) = engine.poll().await? {
            return Ok(report);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("openconnect's stand-in did not answer");
}

fn password() -> Attempt {
    attempt(
        "AnyConnect",
        "192.0.2.1",
        json!({ "port": 443, "signIn": "passwordAndCode" }),
    )
}

#[tokio::test]
async fn an_attempt_reports_the_tunnel_carries_packets_and_ends_with_its_program() {
    let directory = Directory::new();
    let mut engine = engine(
        &directory,
        "connected\nprintf 'tunnel\\nINTERNAL_IP4_ADDRESS=10.77.0.2\\nINTERNAL_IP4_MTU=1390\\n\
         CISCO_DEF_DOMAIN=corp.example\\n' | tell\n\
         printf 'a packet' | tell\n\
         exec sleep 60\n",
        password(),
    );
    let (network, device) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
    device.set_nonblocking(true).unwrap();
    network
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let session = Session {
        dir: &directory.path,
        link: "mvpp0123456789a",
        server: "192.0.2.1".parse().unwrap(),
        mark: 1,
        device: Some(device.into()),
    };
    let children = engine.start(&session).await.unwrap();
    assert_eq!(children.len(), 1);
    let report = finished(&mut engine).await.unwrap();
    assert_eq!(report.addresses, ["10.77.0.2".parse::<IpAddr>().unwrap()]);
    assert_eq!(report.mtu, Some(1300));
    assert_eq!(report.domains, ["corp.example"]);
    let mut packet = [0; 64];
    let length = read(network.as_raw_fd(), &mut packet).unwrap();
    assert_eq!(&packet[..length], b"a packet");

    let given = |name: &str| std::fs::read_to_string(directory.path.join(name)).unwrap();
    assert_eq!(given("answers"), "secret\n123456\n");
    assert_eq!(given("address"), "https://192.0.2.1/\n");
    assert!(given("options").contains("\nnon-inter\n"));
    assert!(!given("environment").contains("secret"));
    assert!(given("status").contains("NoNewPrivs:\t1"));
    // The code is spent.
    assert!(engine.start(&session).await.is_err());
    engine.stop().await;
    assert_eq!(helpers::start_time(children[0].pid), None);
}

#[tokio::test]
async fn compression_the_server_switches_on_ends_the_attempt_and_the_session() {
    let report = "connected\nprintf 'tunnel\\nINTERNAL_IP4_ADDRESS=10.77.0.2\\nINTERNAL_IP4_MTU=1390\\n' | tell\n";
    let header = "connected 'Content-Encoding: lzs'\n";
    let reconnect = "while [ ! -e \"$here/reconnect\" ]; do sleep 0.01; done\n";
    for (then, connects) in [
        (format!("{header}{report}exec sleep 60\n"), false),
        // Not taken for a lost connection, which would be tried again.
        (format!("{header}{report}"), false),
        (format!("{report}{reconnect}{header}exec sleep 60\n"), true),
    ] {
        let directory = Directory::new();
        let mut engine = engine(&directory, &then, password());
        let (_network, device) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
        device.set_nonblocking(true).unwrap();
        let session = Session {
            dir: &directory.path,
            link: "mvpp0123456789a",
            server: "192.0.2.1".parse().unwrap(),
            mark: 1,
            device: Some(device.into()),
        };
        engine.start(&session).await.unwrap();
        if connects {
            finished(&mut engine).await.unwrap();
            std::fs::write(directory.path.join("reconnect"), "").unwrap();
        }
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Err(error) = finished(&mut engine).await {
                    return error;
                }
                assert!(connects, "the tunnel was reported");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        assert_eq!(
            ended.await.unwrap(),
            EngineError::RemoteFailure(FailureCode::UnsupportedConfiguration)
        );
        engine.stop().await;
    }
}

#[tokio::test]
async fn the_link_outlives_a_program_that_ended_until_the_attempt_is_stopped() {
    let directory = Directory::new();
    let mut engine = engine(
        &directory,
        "connected\nprintf 'tunnel\\nINTERNAL_IP4_ADDRESS=10.77.0.2\\nINTERNAL_IP4_MTU=1390\\n' | tell\n\
         while [ ! -e \"$here/end\" ]; do sleep 0.01; done\n",
        password(),
    );
    // Reads as closed once the last descriptor of the device is.
    let (network, device) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
    network.set_nonblocking(true).unwrap();
    device.set_nonblocking(true).unwrap();
    let session = Session {
        dir: &directory.path,
        link: "mvpp0123456789a",
        server: "192.0.2.1".parse().unwrap(),
        mark: 1,
        device: Some(device.into()),
    };
    engine.start(&session).await.unwrap();
    drop(session);
    finished(&mut engine).await.unwrap();
    std::fs::write(directory.path.join("end"), "").unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Err(error) = finished(&mut engine).await {
                return error;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    assert_eq!(
        ended.await.unwrap(),
        EngineError::RemoteFailure(FailureCode::Transport)
    );
    // The carrier has seen it too.
    while !lock(&engine.running.as_ref().unwrap().told).ended {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut packet = [0; 64];
    assert_eq!(
        read(network.as_raw_fd(), &mut packet).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    engine.stop().await;
    // A child that another test starts just now holds a copy until it runs.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match read(network.as_raw_fd(), &mut packet) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => return result,
            }
        }
    });
    assert_eq!(closed.await.unwrap().unwrap(), 0);
}

#[tokio::test]
async fn an_attempt_that_ends_or_lies_fails() {
    for (then, expected) in [
        (
            "echo 'Failed to connect to host 192.0.2.1' >&2\nexit 1\n",
            FailureCode::PeerUnreachable,
        ),
        (
            "echo 'Connected to HTTPS on 192.0.2.1'\n\
             echo 'Session terminated by server' >&2\nexit 1\n",
            FailureCode::AuthenticationRejected,
        ),
        (
            "printf 'tunnel\\nINTERNAL_IP4_ADDRESS=127.0.0.1\\nINTERNAL_IP4_MTU=1390\\n' \
             | tell\nexec sleep 60\n",
            FailureCode::EngineFailed,
        ),
    ] {
        let directory = Directory::new();
        let mut engine = engine(&directory, then, password());
        let session = Session {
            dir: &directory.path,
            link: "mvpp0123456789a",
            server: "192.0.2.1".parse().unwrap(),
            mark: 1,
            device: Some(File::open("/dev/null").unwrap().into()),
        };
        engine.start(&session).await.unwrap();
        assert_eq!(
            finished(&mut engine).await,
            Err(EngineError::RemoteFailure(expected))
        );
        engine.stop().await;
    }
}

#[tokio::test]
async fn a_server_that_falls_silent_is_tried_again_only_if_it_was_not_reached() {
    for (then, expected) in [
        (
            "echo 'Connected to 192.0.2.1:443'\n",
            FailureCode::PeerUnreachable,
        ),
        (
            "echo 'Connected to HTTPS on 192.0.2.1'\n",
            FailureCode::AuthenticationRejected,
        ),
    ] {
        let directory = Directory::new();
        let then = format!("{then}: > \"$here/said\"\nexec sleep 60\n");
        let mut engine = engine(&directory, &then, password());
        assert_eq!(engine.too_late(), FailureCode::PeerUnreachable);
        let session = Session {
            dir: &directory.path,
            link: "mvpp0123456789a",
            server: "192.0.2.1".parse().unwrap(),
            mark: 1,
            device: Some(File::open("/dev/null").unwrap().into()),
        };
        engine.start(&session).await.unwrap();
        while !directory.path.join("said").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(engine.poll().await, Ok(None));
        assert_eq!(engine.too_late(), expected);
        engine.stop().await;
    }
}
