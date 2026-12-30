//! The whole client on loopback: real TCP and TLS against the test peer, with
//! a socket pair in place of the tunnel device. No privileges are needed.
use super::*;
use mastervpn_core::remote_access::{Platform, pem};
use mastervpn_pptp::link::ServerConfig;
use mastervpn_sstp::peer::{Peer, PeerConfig, PeerOutput};
use rustls::{
    ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{net::TcpListener, os::unix::net::UnixDatagram};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../../tests/fixtures/sstp/", $name))
    };
}
pub(crate) const CA: &str = fixture!("ca.crt");
const SERVER: &str = fixture!("server.crt");
/// As this system's controller has it.
#[cfg(target_os = "linux")]
const FRAMING: Framing = Framing::Bare;
#[cfg(target_os = "macos")]
const FRAMING: Framing = Framing::Utun;
const PACKET: &[u8] = b"\x45an IPv4 packet";

pub(crate) fn der(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .to_vec()
}

#[derive(Clone, Copy)]
pub(crate) struct Server {
    pub(crate) certificate: &'static str,
    /// The certificate the server believes it presented, when a relay
    /// presented another one.
    pub(crate) behind_relay: bool,
    pub(crate) hashes: u8,
    pub(crate) dns: Ipv4Addr,
    /// Drops the connection at the first packet from the tunnel.
    pub(crate) hangs_up: bool,
}

pub(crate) const HONEST: Server = Server {
    certificate: SERVER,
    behind_relay: false,
    hashes: 3,
    dns: Ipv4Addr::new(192, 0, 2, 53),
    hangs_up: false,
};

impl Server {
    /// Serves one connection, echoing each packet that comes through the
    /// tunnel; returns whether the crypto binding was ever accepted.
    fn listen(self) -> (SocketAddrV4, JoinHandle<bool>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        (
            address,
            std::thread::spawn(move || self.serve(&listener, |packet| vec![packet])),
        )
    }

    /// One connection, and what the network behind the server sends back for
    /// each packet.
    pub(crate) fn serve(
        self,
        listener: &TcpListener,
        mut network: impl FnMut(Vec<u8>) -> Vec<Vec<u8>>,
    ) -> bool {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der(self.certificate).into()],
                PrivateKeyDer::from_pem_slice(fixture!("server.key").as_bytes()).unwrap(),
            )
            .unwrap();
        let mut tls = ServerConnection::new(Arc::new(config)).unwrap();
        let mut peer = Peer::new(PeerConfig {
            identity: Identity {
                username: "alice".into(),
                password: Zeroizing::new("secret".into()),
                magic: 0xbbbb_0002,
                challenge: [0x5b; 16],
            },
            assign: ServerConfig {
                local: Ipv4Addr::new(198, 51, 100, 1),
                address: Ipv4Addr::new(198, 51, 100, 10),
                dns: [self.dns; 2],
            },
            certificate: if self.behind_relay {
                [0xaa; 32]
            } else {
                certificate_hash(&der(self.certificate))
            },
            hashes: self.hashes,
            nonce: [0x4e; 32],
        });
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let started = Instant::now();
        let mut connected = false;
        while started.elapsed() < Duration::from_secs(30) {
            while tls.wants_write() {
                if tls.write_tls(&mut stream).is_err() {
                    return connected;
                }
            }
            match tls.read_tls(&mut stream) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if retry(&error) => {}
                Err(_) => break,
            }
            let Ok(state) = tls.process_new_packets() else {
                break;
            };
            let mut plain = vec![0; state.plaintext_bytes_to_read()];
            tls.reader().read_exact(&mut plain).unwrap();
            peer.received(&plain, started.elapsed());
            peer.tick(started.elapsed());
            connected |= peer.connected();
            let mut echoes = Vec::new();
            while let Some(output) = peer.poll() {
                match output {
                    PeerOutput::Stream(bytes) => tls.writer().write_all(&bytes).unwrap(),
                    PeerOutput::Ip(packet) => echoes.push(packet),
                }
            }
            if self.hangs_up && !echoes.is_empty() {
                return connected;
            }
            for packet in echoes.into_iter().flat_map(&mut network) {
                peer.send_ip(&packet);
            }
        }
        connected
    }
}

fn settings(port: u16, trust: Trust, password: &str) -> Settings {
    Settings {
        host: "vpn.example.com".into(),
        authority: format!("vpn.example.com:{port}"),
        port,
        trust,
        username: "alice".into(),
        password: Zeroizing::new(password.into()),
    }
}

fn call(address: SocketAddrV4, trust: Trust, password: &str) -> (Client, UnixDatagram) {
    let (device, tunnel) = UnixDatagram::pair().unwrap();
    tunnel
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let settings = settings(address.port(), trust, password);
    let device = Device {
        descriptor: device.into(),
        framing: FRAMING,
    };
    let client = Client::start(settings, *address.ip(), socket().unwrap(), device).unwrap();
    (client, tunnel)
}

/// Waits for the link, or why there is none.
fn outcome(client: &Client) -> Result<Link, FailureCode> {
    let started = Instant::now();
    loop {
        if let Some(link) = client.poll()? {
            return Ok(link);
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no outcome");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn authority() -> Trust {
    Trust::Authorities(vec![der(CA)])
}

#[tokio::test]
async fn a_call_comes_up_over_tls_carries_packets_and_ends() {
    for trust in [
        authority(),
        Trust::Certificate(certificate_hash(&der(SERVER))),
    ] {
        let (address, server) = HONEST.listen();
        let (mut client, tunnel) = call(address, trust, "secret");
        let link = outcome(&client).unwrap();
        assert_eq!(link.address, Ipv4Addr::new(198, 51, 100, 10));
        assert_eq!(link.dns, [Ipv4Addr::new(192, 0, 2, 53)]);
        assert_eq!(link.mtu, 1400);

        // IPv6 stays behind; IPv4 makes the round trip.
        tunnel
            .send(&[FRAMING.header(), b"\x60an IPv6 packet"].concat())
            .unwrap();
        let mut buffer = [0; 2048];
        for size in [PACKET.len(), 1400] {
            let mut packet = PACKET.to_vec();
            packet.resize(size, 7);
            tunnel.send(&[FRAMING.header(), &packet].concat()).unwrap();
            let read = tunnel.recv(&mut buffer).unwrap();
            assert_eq!(buffer[..read], [FRAMING.header(), &packet].concat());
        }
        let bytes = (PACKET.len() + 1400) as u64;
        // A packet is counted just after the device has it.
        let waiting = Instant::now();
        while client.counters() != (bytes, bytes) && waiting.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(client.counters(), (bytes, bytes));

        client.stop().await.unwrap();
        assert_eq!(client.poll(), Err(FailureCode::ControllerStopped));
        assert_closed(&tunnel);
        assert!(server.join().unwrap());
    }
}

/// The thread held this process's last descriptor of the device. A program
/// another test is starting has a copy until it runs, so this fills the
/// queue: that send waits until the last copy is closed.
fn assert_closed(tunnel: &UnixDatagram) {
    tunnel
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let closed = loop {
        if let Err(error) = tunnel.send(PACKET) {
            break error;
        }
    };
    assert!(!retry(&closed), "the device is still open");
}

#[tokio::test]
async fn the_link_outlives_a_lost_call_until_it_is_stopped() {
    let server = Server {
        hangs_up: true,
        ..HONEST
    };
    let (address, server) = server.listen();
    let (mut client, tunnel) = call(address, authority(), "secret");
    outcome(&client).unwrap();
    tunnel.send(&[FRAMING.header(), PACKET].concat()).unwrap();
    assert!(server.join().unwrap());
    let waiting = Instant::now();
    let ended = loop {
        if let Err(ended) = client.poll() {
            break ended;
        }
        assert!(waiting.elapsed() < Duration::from_secs(5), "not noticed");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(ended, FailureCode::Transport);
    // Also once the thread is over.
    while !client.thread.as_ref().unwrap().is_finished() {
        std::thread::sleep(Duration::from_millis(1));
    }
    tunnel.send(PACKET).unwrap();
    client.stop().await.unwrap();
    assert_closed(&tunnel);
}

#[tokio::test]
async fn an_untrusted_or_misnamed_certificate_ends_the_call_before_sign_in() {
    let refused = [
        (
            HONEST,
            Trust::Authorities(vec![der(fixture!("other-ca.crt"))]),
        ),
        (HONEST, Trust::Certificate([0x11; 32])),
        (
            Server {
                certificate: fixture!("other-name.crt"),
                ..HONEST
            },
            authority(),
        ),
        (
            Server {
                certificate: fixture!("expired.crt"),
                ..HONEST
            },
            authority(),
        ),
    ];
    for (server, trust) in refused {
        let (address, server) = server.listen();
        let (client, _tunnel) = call(address, trust, "secret");
        assert_eq!(outcome(&client), Err(FailureCode::CertificateRejected));
        assert!(!server.join().unwrap());
    }
}

#[tokio::test]
async fn a_relay_or_a_weak_binding_never_brings_the_link_up() {
    for (server, code) in [
        (
            Server {
                behind_relay: true,
                ..HONEST
            },
            FailureCode::CertificateRejected,
        ),
        (
            Server {
                hashes: 1,
                ..HONEST
            },
            FailureCode::UnsupportedConfiguration,
        ),
    ] {
        let (address, server) = server.listen();
        let (client, _tunnel) = call(address, authority(), "secret");
        assert_eq!(outcome(&client), Err(code));
        assert!(!server.join().unwrap());
    }
}

#[tokio::test]
async fn a_wrong_password_and_an_unusable_address_are_told_apart() {
    let (address, server) = HONEST.listen();
    let (client, _tunnel) = call(address, authority(), "wrong");
    assert_eq!(outcome(&client), Err(FailureCode::AuthenticationRejected));
    assert!(!server.join().unwrap());

    let server = Server {
        dns: Ipv4Addr::LOCALHOST,
        ..HONEST
    };
    let (address, _server) = server.listen();
    let (client, _tunnel) = call(address, authority(), "secret");
    assert_eq!(outcome(&client), Err(FailureCode::UnsupportedConfiguration));
}

#[tokio::test]
async fn no_server_or_one_that_speaks_no_tls_ends_the_call() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let _ = stream.read(&mut [0; 1024]);
        // Dropping it would leave the port open while a child another test
        // forked still holds a copy.
        // SAFETY: the descriptor is the listener's own.
        unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
    });
    let (client, _tunnel) = call(address, authority(), "secret");
    assert_eq!(outcome(&client), Err(FailureCode::Transport));
    server.join().unwrap();
    let (client, _tunnel) = call(address, authority(), "secret");
    assert_eq!(outcome(&client), Err(FailureCode::PeerUnreachable));
}

#[tokio::test]
async fn a_silent_server_does_not_hold_up_a_stop() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let (mut client, _tunnel) = call(address, authority(), "secret");
    let (_silent, _) = listener.accept().unwrap();
    let started = Instant::now();
    client.stop().await.unwrap();
    // The TLS handshake alone may take 15 s.
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn a_session_past_its_age_ends_as_a_lost_connection() {
    let (address, server) = HONEST.listen();
    let mut call = Call {
        stream: Socket::from(std::net::TcpStream::connect(address).unwrap()),
        tls: ClientConnection::new(
            tls::config(authority()).unwrap(),
            tls::server_name("vpn.example.com").unwrap(),
        )
        .unwrap(),
        pending: Vec::new(),
        device: &File::open("/dev/null").unwrap(),
        header: FRAMING.header(),
        session: None,
        config: None,
        started: Instant::now(),
        age: SessionAge::past(),
    };
    let end = call.turn(&Mutex::default(), None).unwrap_err();
    assert!(matches!(end, End::Aged));
    assert_eq!(end.code(), FailureCode::Transport);
    drop(call);
    assert!(!server.join().unwrap());
}

#[test]
fn settings_follow_the_profile_and_ask_for_the_systems_roots_only_when_needed() {
    let request = |sstp: serde_json::Value| {
        let document = serde_json::json!({
            "format": "mastervpn-remote-access", "version": 1, "protocol": "SSTP",
            "server": "vpn.example.com", "sstp": sstp,
        });
        let input = mastervpn_ipc::RemoteAccessInput {
            source: Zeroizing::new(document.to_string()),
            allow_bootstrap_dns: true,
            allow_legacy_crypto: false,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            destinations: vec!["0.0.0.0/0".into()],
            domains: None,
            dns: None,
            username: Zeroizing::new("alice".into()),
            password: Zeroizing::new("secret".into()),
            code: Zeroizing::default(),
        };
        Request::parse(input, &[], Platform::Linux).unwrap()
    };
    let own = |sstp| {
        Settings::new::<()>(&request(sstp), || panic!("not needed"))
            .unwrap()
            .unwrap()
    };
    let system = Settings::new::<()>(&request(serde_json::json!({ "port": 8443 })), || {
        Ok(Trust::Authorities(pem::bundle(CA)))
    })
    .unwrap()
    .unwrap();
    assert_eq!(system.host, "vpn.example.com");
    assert_eq!(system.authority, "vpn.example.com:8443");
    assert_eq!(system.port, 8443);
    assert!(matches!(system.trust, Trust::Authorities(roots) if roots == [der(CA)]));
    // Without the system's roots nothing is trusted, so nothing starts.
    let missing = Settings::new(&request(serde_json::json!({ "port": 443 })), || Err("gone"));
    assert_eq!(missing.err(), Some("gone"));

    let ca = own(serde_json::json!({ "port": 443, "caCertificates": [CA] }));
    assert_eq!(ca.authority, "vpn.example.com");
    assert!(matches!(ca.trust, Trust::Authorities(roots) if roots == [der(CA)]));
    let pin = own(serde_json::json!({ "port": 443, "certificateSha256": "0a".repeat(32) }));
    assert!(matches!(pin.trust, Trust::Certificate(hash) if hash == [0x0a; 32]));
}
