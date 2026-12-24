use super::*;
use crate::{
    openconnect_channel::tests::vector,
    openconnect_session::{
        self,
        tests::{ipv4, ipv6},
    },
    remote_access::Request,
};
use mastervpn_core::remote_access::{Platform, openconnect::TunnelReport};
use serde_json::json;
use std::io::{Read, Write};

const OWN: [&str; 2] = ["198.51.100.7", "2001:db8:1::7"];

fn request(protocol: &str, section: serde_json::Value) -> Request {
    // Refused for macOS until the engine is switched on.
    openconnect_session::tests::request(protocol, section, None)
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

/// As a utun gives it: the family's number, then the packet.
fn packet(source: &str, destination: &str, length: usize) -> Vec<u8> {
    if source.contains(':') {
        [&IPV6[..], &ipv6(source, destination, length)].concat()
    } else {
        [&IPV4[..], &ipv4(source, destination, length)].concat()
    }
}

#[test]
fn a_packet_crosses_only_behind_its_own_family() {
    for (own, peer) in OWN.into_iter().zip(["203.0.113.9", "2001:db8:2::9"]) {
        let framed = packet(own, peer, 100);
        assert_eq!(unframed(&framed), Some(&framed[FAMILY_SIZE..]));
        // A family that differs from the packet's version, or none.
        for family in [[0; 4], [0, 0, 0, 24], [30, 0, 0, 0], [1, 0, 0, 2]] {
            let mut wrong = framed.clone();
            wrong[..4].copy_from_slice(&family);
            assert_eq!(unframed(&wrong), None, "{family:?}");
        }
        let mut wrong = framed.clone();
        wrong[4] ^= 0x20;
        assert_eq!(unframed(&wrong), None);
        for length in 0..=FAMILY_SIZE {
            assert_eq!(unframed(&framed[..length]), None, "{length}");
        }
    }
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
         printf packet >&4\n\
         printf '/ %s / %s / %s\\n' \"$(pwd)\" \"$HOME$USER$LANG\" \"$(ps -o pgid= -p $$ | tr -d ' ')\" >&3\n\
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
    assert_eq!(
        session.client.settled(FailureCode::PeerUnreachable),
        FailureCode::PeerUnreachable
    );
    session.tell(&["reached"]);
    session
        .until(|client| {
            let code = client.settled(FailureCode::PeerUnreachable);
            (code == FailureCode::AuthenticationRejected).then_some(())
        })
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
