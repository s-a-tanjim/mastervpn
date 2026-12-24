use super::*;
use mastervpn_core::remote_access::Platform;
use mastervpn_ipc::RemoteAccessInput;
use serde_json::json;
use std::io::{Read, Write};

const VECTORS: &str = include_str!("../../../../../tests/fixtures/openconnect-channel.txt");
const OWN: [&str; 2] = ["198.51.100.7", "2001:db8:1::7"];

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

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn request(protocol: &str, section: serde_json::Value) -> Request {
    let (username, password, code) = match section["signIn"].as_str() {
        Some("password") => ("alice", "secret", ""),
        Some("passwordAndCode") => ("alice", "secret", "123456"),
        _ => ("", "", ""),
    };
    let secret = |text: &str| Zeroizing::new(text.to_owned());
    let source = json!({
        "format": "mastervpn-remote-access", "version": 1,
        "protocol": protocol, "server": "vpn.example.com", "openconnect": section,
    });
    let input = RemoteAccessInput {
        source: secret(&source.to_string()),
        allow_bootstrap_dns: true,
        allow_legacy_crypto: false,
        allow_lan: false,
        other_vpns: Vec::new(),
        app_rules: None,
        destinations: vec!["0.0.0.0/0".into()],
        domains: None,
        dns: None,
        username: secret(username),
        password: secret(password),
        code: secret(code),
    };
    // Refused for macOS until the engine is switched on.
    Request::parse(input, &[], Platform::Linux).unwrap()
}

#[test]
fn only_an_unprivileged_user_of_the_packages_own_runs_the_helper() {
    let check = |uid, gid, named_group, groups: &[u32]| {
        Account::check(&Found {
            uid,
            gid,
            named_group,
            groups: groups.to_vec(),
        })
    };
    let account = check(401, 499, Some(499), &[499, 12, 61]).unwrap();
    assert_eq!((account.uid, account.gid), (401, 499));
    for (uid, gid) in [(0, 450), (450, 0), (400, 450), (500, 450), (450, 501)] {
        assert_eq!(
            check(uid, gid, Some(gid), &[gid]),
            Err(AccountError::Number)
        );
    }
    for named in [None, Some(451)] {
        assert_eq!(check(450, 450, named, &[450]), Err(AccountError::Group));
    }
    for privileged in [0, 80] {
        assert_eq!(
            check(450, 450, Some(450), &[450, privileged]),
            Err(AccountError::Privileged)
        );
    }
}

#[test]
fn the_start_says_what_the_profile_does() {
    let start = |request: &Request| {
        let interface = NonZeroU32::new(4).unwrap();
        start_message(request, ip("192.0.2.1"), interface).unwrap()
    };
    let expected = |protocol, sign_in, trust, path, group| {
        Start {
            protocol,
            host: "vpn.example.com",
            port: NonZeroU16::new(8443).unwrap(),
            path,
            address: ip("192.0.2.1"),
            interface: NonZeroU32::new(4).unwrap(),
            mtu: MTU,
            sign_in,
            group,
            trust,
        }
        .encode()
        .unwrap()
    };
    let password = |code| SignIn::Password {
        username: "alice",
        password: "secret",
        code,
        identity: None,
    };
    use mastervpn_core::remote_access::RemoteProtocol::*;
    assert_eq!(
        start(&request(
            "AnyConnect",
            json!({ "port": 8443, "path": "staff", "authGroup": "Remote users",
                    "signIn": "passwordAndCode", "dtls": false }),
        )),
        expected(
            AnyConnect,
            password(Some("123456")),
            Trust::System,
            Some("staff"),
            Some("Remote users"),
        )
    );
    let pin = format!("pin-sha256:{}", STANDARD.encode([7; 32]));
    assert_eq!(
        start(&request(
            "Fortinet",
            json!({ "port": 8443, "signIn": "password", "publicKeyPin": pin }),
        )),
        expected(Fortinet, password(None), Trust::Pin(&[7; 32]), None, None,)
    );
    assert_eq!(
        start(&request(
            "AnyConnect",
            json!({ "port": 8443, "signIn": "browser" }),
        )),
        expected(AnyConnect, SignIn::Browser, Trust::System, None, None)
    );
}

/// The tunnel of the shared vector.
fn report() -> TunnelReport {
    let whole = [vector("reached"), vector("report-tunnel")].concat();
    let mut input = &whole[..];
    let mut reader = Reader::new(false);
    assert_eq!(reader.next(&mut input).unwrap(), Some(Message::Reached));
    match reader.next(&mut input).unwrap() {
        Some(Message::Tunnel(tunnel)) => tunnel,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_link_is_no_larger_than_any_of_the_three_say() {
    let own = OWN.map(ip).to_vec();
    let link = Link::new(report(), MTU);
    assert_eq!((link.mtu, &link.addresses), (1400, &own));
    assert_eq!(link.dns, [ip("192.0.2.53"), ip("2001:db8::53")]);
    assert_eq!(link.domains, report().domains);
    // Too small for IPv6.
    let link = Link::new(report(), 1279);
    assert_eq!((link.mtu, &link.addresses[..]), (1279, &own[..1]));
    let small = TunnelReport {
        mtu: 1300,
        ..report()
    };
    assert_eq!(Link::new(small, MTU).mtu, 1300);
}

/// As a utun gives it: the family's number, then the packet.
fn packet(source: &str, destination: &str, length: usize) -> Vec<u8> {
    let mut packet = vec![0; length];
    match (ip(source), ip(destination)) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            packet[0] = 0x45;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            [&IPV4[..], &packet].concat()
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet[0] = 0x60;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            [&IPV6[..], &packet].concat()
        }
        _ => unreachable!(),
    }
}

#[test]
fn only_the_tunnels_own_packets_cross() {
    let relay = Relay::of(&Link::new(report(), MTU));
    let peers = ["203.0.113.9", "2001:db8:2::9"];
    for (own, peer) in OWN.into_iter().zip(peers) {
        let out = packet(own, peer, 100);
        let back = packet(peer, own, 100);
        assert!(relay.leaves(&out) && !relay.enters(&out), "{own}");
        assert!(relay.enters(&back) && !relay.leaves(&back), "{own}");
        // Neither side may speak for others, nor the server for this Mac.
        let foreign = packet(peer, peer, 100);
        assert!(!relay.leaves(&foreign) && !relay.enters(&foreign));
        assert!(!relay.enters(&packet(own, own, 100)));

        let largest = packet(own, peer, 1400);
        assert!(relay.leaves(&largest));
        assert!(!relay.leaves(&packet(own, peer, 1401)));
        assert!(!relay.enters(&packet(peer, own, 1401)));

        // A family that differs from the packet's version, or none.
        for family in [[0; 4], [0, 0, 0, 24], [30, 0, 0, 0], [1, 0, 0, 2]] {
            let mut wrong = back.clone();
            wrong[..4].copy_from_slice(&family);
            assert!(!relay.enters(&wrong), "{family:?}");
        }
        let mut wrong = back.clone();
        wrong[4] ^= 0x20;
        assert!(!relay.enters(&wrong));
        let header = if own.contains(':') { 44 } else { 24 };
        for length in 0..header {
            assert!(!relay.enters(&back[..length]), "{length}");
        }
        assert!(relay.enters(&back[..header]));
    }
    // A family the link does not carry.
    let ipv4 = Relay::of(&Link::new(report(), 1279));
    assert!(!ipv4.enters(&packet(peers[1], OWN[1], 100)));
}

#[tokio::test]
async fn the_helper_starts_with_the_channel_and_nothing_else() {
    let directory = std::env::temp_dir().join(format!("mvoc-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let program = directory.join("helper");
    std::fs::write(
        &program,
        "#!/bin/sh\n\
         for fd in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do\n\
           if (: <&$fd) 2>/dev/null; then printf '%s ' $fd >&3; fi\n\
         done\n\
         printf '/ %s / %s / %s\\n' \"$(pwd)\" \"$HOME$USER$LANG\" \"$(ps -o pgid= -p $$ | tr -d ' ')\" >&3\n\
         printf packet >&4\n\
         cat <&3 >&3\n",
    )
    .unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&program, mode).unwrap();
    // Without close-on-exec, as a library may have left it.
    let stray = File::open("/dev/null").unwrap();
    // SAFETY: a live descriptor and scalar arguments.
    assert_eq!(
        unsafe { libc::fcntl(stray.as_raw_fd(), libc::F_SETFD, 0) },
        0
    );

    let (channel, ends) = channel().unwrap();
    let mut child = start(command(&program, ends).unwrap()).unwrap();
    let pid = child.id().unwrap();
    let mut control = UnixStream::from(channel.control);
    control.set_nonblocking(false).unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut said = Vec::new();
    while !said.ends_with(b"\n") {
        let mut byte = [0];
        control.read_exact(&mut byte).unwrap();
        said.push(byte[0]);
    }
    // The shell itself holds its script at one more.
    let said = String::from_utf8(said).unwrap();
    let (descriptors, rest) = said.split_once("/ ").unwrap();
    assert!(descriptors.starts_with("0 1 2 3 4 "), "{said}");
    assert!(
        descriptors.split_whitespace().count() <= 6,
        "{said} with {}",
        stray.as_raw_fd()
    );
    assert_eq!(rest, format!("/ /  / {pid}\n"));
    let mut packet = [0; 16];
    let length = read(&channel.packets, &mut packet).unwrap();
    assert_eq!(&packet[..length], b"packet");
    // The parent kept no end of the helper's, so both sides see a close.
    control.shutdown(Shutdown::Write).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), child.wait());
    assert!(ended.await.unwrap().unwrap().success());
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn a_helper_that_cannot_start_is_an_error() {
    let (_channel, ends) = channel().unwrap();
    let command = command(Path::new("/nonexistent/helper"), ends).unwrap();
    assert_eq!(start(command).unwrap_err().kind(), io::ErrorKind::NotFound);
}

/// A client, the helper's ends, and the far side of its device.
struct Session {
    client: Client,
    control: UnixStream,
    packets: OwnedFd,
    network: OwnedFd,
}

const START: &[u8] = b"the start";

fn session(sign_in: &str) -> Session {
    let (channel, ends) = channel().unwrap();
    let (device, network) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
    for socket in [&device, &network] {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let request = request("AnyConnect", json!({ "port": 443, "signIn": sign_in }));
    let message = Zeroizing::new(START.to_vec());
    let client = Client::start(channel, message, &request.profile, device.into()).unwrap();
    let control = UnixStream::from(ends.control);
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    Session {
        client,
        control,
        packets: ends.packets,
        network: network.into(),
    }
}

impl Session {
    fn tell(&mut self, names: &[&str]) {
        for name in names {
            self.control.write_all(&vector(name)).unwrap();
        }
    }

    fn hears(&mut self, expected: &[u8]) {
        let mut heard = vec![0; expected.len()];
        self.control.read_exact(&mut heard).unwrap();
        assert_eq!(heard, expected);
    }

    async fn until<T>(&self, found: impl Fn(&Client) -> Option<T>) -> T {
        for _ in 0..500 {
            if let Some(found) = found(&self.client) {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the session's thread did not answer");
    }

    async fn failure(&self) -> FailureCode {
        self.until(|client| client.link().err()).await
    }
}

fn put(to: &OwnedFd, packet: &[u8]) {
    // SAFETY: the pointer and length are of the live slice.
    let sent = unsafe { libc::write(to.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
    assert_eq!(sent, packet.len() as isize);
}

fn take(from: &OwnedFd) -> Vec<u8> {
    let mut buffer = [0; PACKET_BUFFER];
    let length = read(from, &mut buffer).unwrap();
    buffer[..length].to_vec()
}

#[tokio::test]
async fn a_session_carries_its_packets_until_it_is_stopped() {
    let mut session = session("password");
    session.hears(START);
    assert_eq!(session.client.too_late(), FailureCode::PeerUnreachable);
    session.tell(&["reached"]);
    session
        .until(|client| (client.too_late() == FailureCode::AuthenticationRejected).then_some(()))
        .await;
    assert_eq!(session.client.link(), Ok(None));
    session.tell(&["report-tunnel"]);
    let link = session.until(|client| client.link().unwrap()).await;
    assert_eq!(link, Link::new(report(), MTU));

    let out = packet(OWN[0], "203.0.113.9", 100);
    put(&session.network, &packet("203.0.113.9", "203.0.113.9", 100));
    put(&session.network, &out);
    assert_eq!(take(&session.packets), out);
    let back = packet("203.0.113.9", OWN[0], 60);
    put(&session.packets, &packet(OWN[0], OWN[0], 60));
    put(&session.packets, &[0]);
    put(&session.packets, &back);
    assert_eq!(take(&session.network), back);
    session
        .until(|client| (client.counters() == (60, 100)).then_some(()))
        .await;

    session.client.ask_to_stop();
    session.hears(&STOP);
    // Nothing crosses while the helper logs out.
    put(&session.packets, &back);
    session.tell(&["ended-session-ended"]);
    session.client.join().await;
    assert_eq!(session.client.counters(), (60, 100));
    assert!(session.client.link().is_err());
}

#[tokio::test]
async fn how_a_session_ends_decides_what_follows() {
    use FailureCode::*;
    for (said, expected) in [
        (
            &["reached", "ended-sign-in-refused"][..],
            AuthenticationRejected,
        ),
        (
            &["reached", "report-tunnel", "ended-session-ended"],
            Transport,
        ),
        (
            &["reached", "report-tunnel", "ended-compression-forced"],
            UnsupportedConfiguration,
        ),
        // Gone without a word, before and after the tunnel.
        (&["reached"], EngineFailed),
        (&["reached", "report-tunnel"], Transport),
        // A second tunnel, and a page in a session without a browser.
        (&["reached", "report-tunnel", "report-tunnel"], Transport),
        (&["reached", "report-sign-in"], EngineFailed),
    ] {
        let mut session = session("password");
        session.hears(START);
        session.tell(said);
        session.control.shutdown(Shutdown::Both).unwrap();
        assert_eq!(session.failure().await, expected, "{said:?}");
    }
}

#[tokio::test]
async fn the_page_of_a_browser_sign_in_is_told() {
    let mut session = session("browser");
    assert_eq!(session.client.page(), None);
    session.tell(&["reached", "report-sign-in"]);
    let page = session.until(Client::page).await.unwrap();
    assert_eq!(page.host(), "login.example.com");
    assert_eq!(session.client.link(), Ok(None));
}

#[tokio::test]
async fn a_helper_that_does_not_stop_is_not_waited_for() {
    let mut session = session("password");
    session.hears(START);
    let asked = Instant::now();
    session.client.ask_to_stop();
    session.hears(&STOP);
    session.client.join().await;
    let waited = asked.elapsed();
    assert!(waited >= STOP_WAIT && waited < STOP_WAIT + Duration::from_secs(2));
    assert_eq!(session.client.link(), Err(FailureCode::ControllerStopped));
}

#[test]
fn every_switch_agrees_on_whether_macos_has_openconnect() {
    for protocol in ["AnyConnect", "GlobalProtect", "Fortinet"] {
        let request = request(protocol, json!({ "port": 443, "signIn": "password" }));
        let refused = request.profile.unsupported_on(Platform::MacOs).is_some();
        assert_eq!(refused, !crate::remote_access_macos::OPENCONNECT);
    }
}
