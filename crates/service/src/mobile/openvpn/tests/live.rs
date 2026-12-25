//! The engine that the phone apps are linked with, built for this computer,
//! against a real `openvpn` server. `scripts/linux/openvpn-phone-smoke.sh`
//! prepares the server and runs this as root in a network of its own; only the
//! server needs that. The phone has no TUN and no route: its only way to the
//! server's tunnel address is the engine.
use super::*;
use std::{path::PathBuf, process::Child};
use tokio::net::UnixDatagram;

/// The server's tunnel address, and one nobody has.
const SERVER: &str = "10.200.0.1";
const NOWHERE: &str = "203.0.113.9";
const EVERYTHING: &[&str] = &["0.0.0.0/0"];

/// `udp` and `tcp` in the directory hold `server.conf` and `client.ovpn` each.
fn prepared(transport: &str) -> PathBuf {
    let directory = std::env::var_os("MASTERVPN_LIVE_OPENVPN");
    PathBuf::from(directory.expect("run scripts/linux/openvpn-phone-smoke.sh")).join(transport)
}

struct Server(Child);

impl Server {
    fn start(transport: &str) -> Self {
        let mut openvpn = std::process::Command::new("openvpn");
        openvpn.current_dir(prepared(transport));
        Self(openvpn.args(["--config", "server.conf"]).spawn().unwrap())
    }

    /// It tells its clients, or closes their connections.
    fn stop(mut self) {
        let process = self.0.id().try_into().unwrap();
        // SAFETY: a child that was not waited for yet.
        assert_eq!(unsafe { libc::kill(process, libc::SIGTERM) }, 0);
        self.0.wait().unwrap();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn phone() -> (Arc<FakeHost>, Controller) {
    let host = FakeHost::new();
    let engine = crate::mobile::openvpn_library::linked();
    let controller = Controller::in_app_with(host.clone(), OWNER, engine).unwrap();
    (host, controller)
}

async fn sign_in(controller: &Controller, transport: &str, username: &str) {
    let source = std::fs::read_to_string(prepared(transport).join("client.ovpn")).unwrap();
    let mut input = input(&source, EVERYTHING);
    input.username = username.to_owned().into();
    ask(controller, command(input)).await.unwrap();
}

fn checksum(bytes: &[u8]) -> [u8; 2] {
    let words = bytes.chunks(2).map(|pair| {
        let low = pair.get(1).copied().unwrap_or(0);
        u32::from(u16::from_be_bytes([pair[0], low]))
    });
    let mut sum: u32 = words.sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// An ICMP echo request.
fn echo(source: &IpAddr, destination: &str, sequence: u8) -> Vec<u8> {
    let mut message = vec![8, 0, 0, 0, 0, 1, 0, sequence];
    message.extend([sequence; 56]);
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum);
    let mut packet = packet(&source.to_string(), destination, &message);
    packet[9] = 1;
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum);
    packet
}

/// Whether `packet` is the answer to the echo request: from where that went, with
/// what it sent.
fn is_reply(packet: &[u8], request: &[u8]) -> bool {
    packet.len() == request.len()
        // ICMP: an echo reply.
        && (packet[9], packet[20], packet[21]) == (1, 0, 0)
        && packet[12..16] == request[16..20]
        && packet[16..20] == request[12..16]
        // The identifier, the sequence number and the data.
        && packet[24..] == request[24..]
}

/// Asks the server's tunnel address for an answer until it gives one.
async fn reaches_server(host: &FakeHost, apps: &UnixDatagram) {
    let own = host.system().applied.clone().unwrap().addresses[0].addr();
    let answered = async {
        for sequence in 1.. {
            // One to nowhere goes ahead and must not disturb the other. A server
            // that forwards says that it is unreachable, one that does not is silent.
            apps.send(&echo(&own, NOWHERE, sequence)).await.unwrap();
            let request = echo(&own, SERVER, sequence);
            apps.send(&request).await.unwrap();
            let reply = async { while !is_reply(&receive(apps).await, &request) {} };
            if tokio::time::timeout(Duration::from_secs(1), reply)
                .await
                .is_ok()
            {
                return;
            }
        }
    };
    tokio::time::timeout(SOON, answered)
        .await
        .expect("the server answers");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real server: scripts/linux/openvpn-phone-smoke.sh"]
async fn packets_reach_a_real_server_also_after_it_was_gone() {
    for transport in ["udp", "tcp"] {
        let server = Server::start(transport);
        let (host, controller) = phone();
        sign_in(&controller, transport, "alice").await;
        let snapshot = wait_for(&controller, connected).await;
        assert_eq!(snapshot.protection, ProtectionState::Enforcing);
        let settings = host.system().applied.clone().unwrap();
        assert!(!is_placeholder(&settings));
        assert_eq!(settings.dns_servers, [SERVER.parse::<IpAddr>().unwrap()]);
        assert_eq!(settings.search_domains, ["corp.example"]);
        let apps = host.apps();
        reaches_server(&host, &apps).await;

        server.stop();
        wait_for(&controller, |snapshot| {
            assert_ne!(snapshot.protection, ProtectionState::Off);
            snapshot.retry_count > 0 && snapshot.protection == ProtectionState::Blocking
        })
        .await;
        // Still taken from the apps, and still in force.
        apps.send(b"held").await.unwrap();
        let _server = Server::start(transport);
        wait_for(&controller, |snapshot| {
            assert_ne!(snapshot.protection, ProtectionState::Off);
            connected(snapshot)
        })
        .await;
        reaches_server(&host, &host.apps()).await;
        {
            let system = host.system();
            assert_eq!(system.released, 0);
            // Every connection had a socket of its own, protected unconnected.
            assert!(system.at_protect.len() >= 2);
            assert!(system.at_protect.iter().all(|(connected, _)| !connected));
        }
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
        assert_eq!(host.system().released, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real server: scripts/linux/openvpn-phone-smoke.sh"]
async fn a_real_server_asks_for_a_code() {
    let _server = Server::start("udp");
    let (host, controller) = phone();
    // `carol` is asked; see the script.
    sign_in(&controller, "udp", "carol").await;
    let waiting = wait_for(&controller, |snapshot| {
        snapshot.phase == ConnectionPhase::AwaitingAuthentication
    })
    .await;
    assert_eq!(waiting.protection, ProtectionState::Blocking);
    let session_id = waiting.session.unwrap().id;
    let asked = prompt(&controller, &session_id).await;
    assert_eq!(asked.prompt.as_str(), "Code");
    let answer = Command::AnswerAuthentication {
        session_id,
        challenge_id: asked.challenge_id,
        response: "123456".to_owned().into(),
    };
    ask(&controller, answer).await.unwrap();
    wait_for(&controller, connected).await;
    reaches_server(&host, &host.apps()).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real server: scripts/linux/openvpn-phone-smoke.sh"]
async fn a_socket_the_system_does_not_protect_sends_a_real_server_nothing() {
    let server = std::net::UdpSocket::bind("0.0.0.0:1194").unwrap();
    server.set_nonblocking(true).unwrap();
    let (host, controller) = phone();
    host.system().protects = false;
    sign_in(&controller, "udp", "alice").await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::EngineFailed));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(server.recv(&mut [0; 2048]).is_err(), "nothing was sent");
}
