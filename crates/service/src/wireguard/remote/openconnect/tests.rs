use super::*;
use crate::wireguard::journal::tests::Directory;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn attempt(protocol: &str, server: &str, section: serde_json::Value) -> Attempt {
    let document = json!({
        "format": "mastervpn-remote-access",
        "version": 1,
        "protocol": protocol,
        "server": server,
        "openconnect": section,
    });
    Attempt {
        profile: RemoteAccessProfile::parse(Zeroizing::new(document.to_string())).unwrap(),
        username: Zeroizing::new("alice".into()),
        password: Zeroizing::new("secret".into()),
        code: Zeroizing::new("123456".into()),
    }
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
        "no-proxy",
        "script-tun",
        "script=exec /usr/lib/mastervpn/openconnect-report",
        "resolve=vpn.example.com:192.0.2.1",
        "user=alice",
        "authgroup=Remote users",
        "no-external-auth",
        "passwd-on-stdin",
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
        "no-dtls",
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
        json!({ "port": 443, "signIn": "browser", "publicKeyPin": PIN, "tlsOnly": true }),
    );
    let lines = options(&pinned);
    assert!(lines.contains(&format!("servercert={PIN}")));
    assert!(has(&lines, "no-dtls") && has(&lines, "external-browser"));
    assert!(!has(&lines, "no-external-auth") && !has(&lines, "passwd-on-stdin"));
    assert!(!has(&lines, "resolve"));

    // Neither uses UDP, whatever the profile says.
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

fn cause(output: &[u8]) -> FailureCode {
    let (pipe, mut writer) = io::pipe().unwrap();
    let mut errors = Errors::new(pipe).unwrap();
    writer.write_all(output).unwrap();
    errors.failure()
}

#[test]
fn the_first_known_phrase_is_the_cause_and_any_bytes_are_accepted() {
    assert_eq!(
        cause(
            b"\nCertificate from VPN server \"vpn.example.com\" failed verification.\n\
              SSL connection failure: Error in the certificate.\n\
              Failed to open HTTPS connection to vpn.example.com\n\
              Failed to complete authentication\n"
        ),
        FailureCode::CertificateRejected
    );
    assert_eq!(
        cause(b"Login failed.\nUser input required in non-interactive mode\n"),
        FailureCode::AuthenticationRejected
    );
    assert_eq!(
        cause(b"getaddrinfo failed for host 'other.example.com': no\n"),
        FailureCode::UnsupportedConfiguration
    );
    // A line past the limit is read to its end, not split into two.
    let mut long = vec![0xff; 600];
    long.extend_from_slice(b"No SSO handler\n");
    assert_eq!(cause(&long), FailureCode::EngineFailed);
    assert_eq!(cause(b""), FailureCode::EngineFailed);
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
        "printf 'tunnel\\nINTERNAL_IP4_ADDRESS=10.77.0.2\\nINTERNAL_IP4_MTU=1390\\n\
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
async fn an_attempt_that_ends_or_lies_fails() {
    for (then, expected) in [
        (
            "echo 'Failed to connect to host 192.0.2.1' >&2\nexit 1\n",
            FailureCode::PeerUnreachable,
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
