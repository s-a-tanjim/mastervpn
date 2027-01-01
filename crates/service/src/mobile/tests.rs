//! The whole phone controller on this computer: a fake system hands it one end
//! of a socket pair as its TUN, and a second gotatun on loopback is the server.
use super::{
    ikev2::tests::FakeClient,
    tun::{OpenTun, TunReader, TunWriter},
    *,
};
use crate::{Controller, session_config::Session};
use base64::Engine as _;
use gotatun::{
    device::{Device, Peer},
    udp::socket::UdpSocketFactory,
    x25519::{PublicKey, StaticSecret},
};
use ipnet::IpNet;
use pyxis_core::{
    app_rules::PackageRules,
    connection::model::{ConnectionPhase, ConnectionSnapshot, FailureCode, ProtectionState},
    model::{DnsChoice, Protocol, UnavailableProtocol, UnavailableReason},
    remote_access::Platform,
};
use pyxis_ipc::{
    AppMode, Command, ControllerFeature, ControllerStatus, DomainSelection, ErrorCode,
    HostNetworkRequest, PROTOCOL_VERSION, Reply, Request, Response,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    os::fd::{BorrowedFd, OwnedFd, RawFd},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::net::UnixDatagram;

/// The server of `scripts/android/smoke.py`, which no emulator is needed for.
#[path = "../../examples/smoke_peer/peer.rs"]
mod smoke_peer;

pub(super) const OWNER: u32 = 1000;
pub(super) const PROFILE: &str = "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17";
const OWN_PACKAGE: &str = "org.example.vpn";
const OTHER_PROFILE: &str = "0b1a5a0e-3f0c-4c6e-9f0b-6f9d8c1f2a11";
const CLIENT_KEY: [u8; 32] = [1; 32];
const SERVER_KEY: [u8; 32] = [2; 32];
/// Longer than anything here takes but a handshake that never comes.
pub(super) const SOON: Duration = Duration::from_secs(20);

pub(super) struct System {
    pub(super) permitted: bool,
    pub(super) protects: bool,
    /// The system goes on reporting the VPN after `release`.
    pub(super) keeps_vpn: bool,
    /// The system refuses the next settings.
    pub(super) refuses: bool,
    /// Blocking IPv6 takes an address of it, as on iOS.
    pub(super) blocks_ipv6_itself: bool,
    /// Apps can have their own exit, as on Android.
    pub(super) sets_apps_apart: bool,
    /// None of the apps that alone would use the VPN is installed.
    pub(super) apps_missing: bool,
    pub(super) applied: Option<TunnelSettings>,
    pub(super) established: Vec<TunnelSettings>,
    /// The apps' end of the last TUN.
    pub(super) apps: Option<std::os::unix::net::UnixDatagram>,
    /// The local port of each protected socket.
    pub(super) protected: Vec<u16>,
    /// The server, read at each `protect`, and whether it had got anything.
    pub(super) silent_server: Option<UdpSocket>,
    pub(super) sent_before_protect: bool,
    pub(super) released: u32,
    pub(super) underlying: Underlying,
    /// Chosen apps that the system does not find.
    pub(super) apps_left_out: usize,
    /// A call for the networks fails.
    pub(super) tells_no_networks: bool,
    /// The local port of each socket tied to a network, and that one.
    pub(super) bound: Vec<(u16, i64)>,
    /// The system refuses every settings after this many.
    pub(super) refuses_after: Option<usize>,
    /// Refusing settings ends the VPN that was up, as on iOS.
    pub(super) refusal_ends_vpn: bool,
    /// The system says that the first settings are in force, whatever it was
    /// told since.
    pub(super) reports_first: bool,
    /// For each protected socket: whether it was connected already, and the
    /// settings then in force.
    pub(super) at_protect: Vec<(bool, Option<TunnelSettings>)>,
    /// The one authority the system trusts.
    pub(super) authority: Option<Vec<u8>>,
    /// DNS servers outside the tunnel, and where they really listen.
    pub(super) whereabouts: Vec<(IpAddr, SocketAddr)>,
    /// Why the system runs no IKEv2 by itself.
    pub(super) no_ikev2: Option<UnavailableReason>,
}

pub(super) struct FakeHost(Mutex<System>, pub(super) FakeClient);

impl FakeHost {
    pub(super) fn new() -> Arc<Self> {
        let system = Mutex::new(System {
            permitted: true,
            protects: true,
            keeps_vpn: false,
            refuses: false,
            blocks_ipv6_itself: true,
            sets_apps_apart: false,
            apps_missing: false,
            applied: None,
            established: Vec::new(),
            apps: None,
            protected: Vec::new(),
            silent_server: None,
            sent_before_protect: false,
            released: 0,
            underlying: Underlying {
                addresses: vec!["192.168.7.20/24".parse().unwrap()],
                online: true,
                ..Default::default()
            },
            apps_left_out: 0,
            tells_no_networks: false,
            bound: Vec::new(),
            refuses_after: None,
            refusal_ends_vpn: false,
            reports_first: false,
            at_protect: Vec::new(),
            authority: None,
            whereabouts: Vec::new(),
            no_ikev2: Some(UnavailableReason::NotOnThisDevice),
        });
        Arc::new(Self(system, FakeClient::default()))
    }

    pub(super) fn system(&self) -> MutexGuard<'_, System> {
        self.0.lock().unwrap()
    }

    /// The apps' end of the TUN, for the test to be the apps.
    pub(super) fn apps(&self) -> UnixDatagram {
        let system = self.system();
        let apps = system.apps.as_ref().unwrap().try_clone().unwrap();
        UnixDatagram::from_std(apps).unwrap()
    }
}

impl TunnelHost for FakeHost {
    fn permitted(&self) -> bool {
        self.system().permitted
    }
    fn sets_apps_apart(&self) -> bool {
        self.system().sets_apps_apart
    }
    fn own_package(&self) -> Option<String> {
        Some(OWN_PACKAGE.into())
    }
    fn apps_left_out(&self) -> usize {
        self.system().apps_left_out
    }
    fn configures_ipv6(&self, settings: &TunnelSettings) -> bool {
        settings.carries_ipv6() || (settings.blocks_ipv6() && !self.system().blocks_ipv6_itself)
    }
    fn establish(&self, settings: &TunnelSettings) -> Result<Tun, HostFailure> {
        let mut system = self.system();
        let refused = system.refuses_after;
        if system.refuses || refused.is_some_and(|after| system.established.len() >= after) {
            if system.refusal_ends_vpn {
                system.applied = None;
            }
            return Err(HostFailure::System("refused".into()));
        }
        if system.apps_missing {
            return Err(HostFailure::AppsMissing);
        }
        let (apps, controller) = std::os::unix::net::UnixDatagram::pair().unwrap();
        apps.set_nonblocking(true).unwrap();
        system.established.push(settings.clone());
        system.applied = Some(settings.clone());
        system.apps = Some(apps);
        Ok(Tun {
            descriptor: TunDescriptor::Owned(OwnedFd::from(controller)),
            family_header: false,
        })
    }
    fn protect(&self, socket: RawFd) -> bool {
        let mut system = self.system();
        if let Some(server) = &system.silent_server {
            // Time for a datagram that was wrongly sent already.
            std::thread::sleep(Duration::from_millis(100));
            let arrived = server.recv(&mut [0; 2048]).is_ok();
            system.sent_before_protect |= arrived;
        }
        // SAFETY: the controller keeps the socket open during this call.
        let socket = unsafe { BorrowedFd::borrow_raw(socket) };
        let socket = socket2::SockRef::from(&socket);
        let address = socket.local_addr().unwrap();
        let at = (socket.peer_addr().is_ok(), system.applied.clone());
        system.at_protect.push(at);
        system.protected.push(address.as_socket().unwrap().port());
        system.protects
    }
    fn applied(&self) -> Option<TunnelSettings> {
        let system = self.system();
        if system.reports_first && system.applied.is_some() {
            return system.established.first().cloned();
        }
        system.applied.clone()
    }
    fn underlying(&self) -> Result<Underlying, HostFailure> {
        let system = self.system();
        if system.tells_no_networks {
            return Err(HostFailure::System("no answer".into()));
        }
        Ok(system.underlying.clone())
    }
    fn bind(&self, socket: RawFd, network: i64) -> bool {
        // SAFETY: the controller keeps the socket open during this call.
        let socket = unsafe { BorrowedFd::borrow_raw(socket) };
        let address = socket2::SockRef::from(&socket).local_addr().unwrap();
        let port = address.as_socket().unwrap().port();
        let mut system = self.system();
        system.bound.push((port, network));
        system.underlying.handle == Some(network)
    }
    fn whereabouts(&self, server: SocketAddr) -> SocketAddr {
        let system = self.system();
        let mut known = system.whereabouts.iter();
        let found = known.find(|(address, _)| *address == server.ip());
        found.expect("a server the test knows").1
    }
    fn system_trust(&self) -> Result<Trust, HostFailure> {
        self.system()
            .authority
            .clone()
            .map(|authority| Trust::Authorities(vec![authority]))
            .ok_or_else(|| HostFailure::System("no store".into()))
    }
    fn release(&self) {
        let mut system = self.system();
        system.released += 1;
        if !system.keeps_vpn {
            system.applied = None;
        }
    }
    fn profile_platform(&self) -> Platform {
        if self.system().sets_apps_apart {
            Platform::Android
        } else {
            Platform::Ios
        }
    }
    fn system_ikev2(&self) -> Result<&dyn SystemIkev2, UnavailableReason> {
        match &self.system().no_ikev2 {
            Some(reason) => Err(reason.clone()),
            None => Ok(&self.1),
        }
    }
}

fn public(private: [u8; 32]) -> PublicKey {
    PublicKey::from(&StaticSecret::from(private))
}

fn text(key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

pub(super) fn profile(addresses: &str, port: u16) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {addresses}\nDNS = 10.8.0.1, corp.example\n\n\
         [Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 0.0.0.0/0, ::/0\n",
        text(&CLIENT_KEY),
        text(public(SERVER_KEY).as_bytes()),
    )
}

pub(super) const BOTH_FAMILIES: &str = "10.8.0.2/32, fd00::2/128";

pub(super) fn connect(source: String, destinations: Option<&[&str]>, allow_lan: bool) -> Command {
    Command::Connect {
        profile_id: PROFILE.into(),
        profile_revision: 1,
        source: source.into(),
        allow_bootstrap_dns: false,
        destinations: destinations.map(|all| all.iter().map(|one| (*one).into()).collect()),
        allow_lan,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        domains: None,
        dns: None,
    }
}

/// The server's end: another gotatun, with a TUN of its own.
pub(super) struct Server {
    device: Device<(UdpSocketFactory, TunWriter, TunReader)>,
    pub(super) network: UnixDatagram,
}

impl Server {
    pub(super) async fn start() -> Self {
        let (network, tun) = std::os::unix::net::UnixDatagram::pair().unwrap();
        network.set_nonblocking(true).unwrap();
        let tun = Arc::new(
            OpenTun::new(Tun {
                descriptor: TunDescriptor::Owned(OwnedFd::from(tun)),
                family_header: false,
            })
            .unwrap(),
        );
        let everything = networks(&["0.0.0.0/0", "::/0"]);
        let client = Peer::new(public(CLIENT_KEY)).with_allowed_ips([
            "10.8.0.2/32".parse::<ipnetwork::IpNetwork>().unwrap(),
            "fd00::2/128".parse().unwrap(),
        ]);
        let device = gotatun::device::build()
            .with_default_udp()
            .with_ip_pair(
                TunWriter(tun.clone(), None),
                TunReader::new(tun, everything, 1420, None),
            )
            .with_private_key(StaticSecret::from(SERVER_KEY))
            .with_peer(client)
            .build()
            .await
            .unwrap();
        Self {
            device,
            network: UnixDatagram::from_std(network).unwrap(),
        }
    }

    pub(super) async fn port(&self) -> u16 {
        self.device.read(async |device| device.listen_port()).await
    }
}

pub(super) fn networks(all: &[&str]) -> Vec<IpNet> {
    all.iter().map(|one| one.parse().unwrap()).collect()
}

pub(super) fn packet(source: &str, destination: &str, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u16;
    match (source.parse().unwrap(), destination.parse().unwrap()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 253, 0, 0];
            packet[2..4].copy_from_slice(&(20 + length).to_be_bytes());
            packet.extend(source.octets());
            packet.extend(destination.octets());
            packet.extend(payload);
            packet
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut packet = vec![0x60, 0, 0, 0, 0, 0, 253, 64];
            packet[4..6].copy_from_slice(&length.to_be_bytes());
            packet.extend(source.octets());
            packet.extend(destination.octets());
            packet.extend(payload);
            packet
        }
        _ => panic!("one family per packet"),
    }
}

pub(super) async fn receive(socket: &UnixDatagram) -> Vec<u8> {
    let mut packet = vec![0; 2048];
    let length = tokio::time::timeout(SOON, socket.recv(&mut packet))
        .await
        .expect("a packet arrives")
        .unwrap();
    packet.truncate(length);
    packet
}

pub(super) fn controller(host: &Arc<FakeHost>) -> Controller {
    Controller::in_app_with(host.clone(), OWNER, Err(UnavailableReason::NotInBuild)).unwrap()
}

pub(super) async fn ask(
    controller: &Controller,
    command: Command,
) -> Result<ControllerStatus, ErrorCode> {
    let reply = controller.handle_in_app(command).await?;
    Ok(reply.into_status().expect("a status"))
}

pub(super) async fn snapshot(controller: &Controller) -> ConnectionSnapshot {
    ask(controller, Command::Status {})
        .await
        .unwrap()
        .connection
}

pub(super) async fn wait_for(
    controller: &Controller,
    wanted: impl Fn(&ConnectionSnapshot) -> bool,
) -> ConnectionSnapshot {
    let waiting = async {
        loop {
            let snapshot = snapshot(controller).await;
            if wanted(&snapshot) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    match tokio::time::timeout(SOON, waiting).await {
        Ok(snapshot) => snapshot,
        Err(_) => panic!("still {:?}", snapshot(controller).await),
    }
}

pub(super) fn connected(snapshot: &ConnectionSnapshot) -> bool {
    snapshot.phase == ConnectionPhase::Connected
}

pub(super) fn idle(snapshot: &ConnectionSnapshot) -> bool {
    snapshot.session.is_none()
        && snapshot.phase == ConnectionPhase::Disconnected
        && snapshot.protection == ProtectionState::Off
}

pub(super) async fn disconnect(controller: &Controller) {
    let session_id = snapshot(controller).await.session.unwrap().id;
    ask(controller, Command::Disconnect { session_id })
        .await
        .unwrap();
}

#[tokio::test]
async fn packets_cross_both_ways_until_disconnect_closes_the_tun() {
    let host = FakeHost::new();
    let server = Server::start().await;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source, None, false))
        .await
        .unwrap();
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);
    let handshake = snapshot.statistics.unwrap().handshake.unwrap();
    assert_eq!((handshake.handshaken_peers, handshake.peer_count), (1, 1));

    let apps = host.apps();
    let request = packet("10.8.0.2", "198.51.100.7", b"request");
    apps.send(&request).await.unwrap();
    assert_eq!(receive(&server.network).await, request);
    let reply = packet("198.51.100.7", "10.8.0.2", b"reply");
    server.network.send(&reply).await.unwrap();
    assert_eq!(receive(&apps).await, reply);

    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert!(apps.send(&request).await.is_err(), "the TUN is closed");
    let system = host.system();
    assert_eq!((system.released, system.established.len()), (1, 1));
}

#[tokio::test]
async fn a_blocked_destination_never_reaches_a_peer_that_would_take_it() {
    let host = FakeHost::new();
    let server = Server::start().await;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source, Some(&["0.0.0.0/0"]), false))
        .await
        .unwrap();
    wait_for(&controller, connected).await;
    let blocked = host.system().established[0].blocked.clone();
    let destination: IpAddr = "2001:db8::7".parse().unwrap();
    assert!(blocked.iter().any(|network| network.contains(&destination)));

    let apps = host.apps();
    apps.send(&packet("fd00::2", "2001:db8::7", b"blocked"))
        .await
        .unwrap();
    let allowed = packet("10.8.0.2", "198.51.100.7", b"allowed");
    apps.send(&allowed).await.unwrap();
    // In order, so the blocked one would have come first.
    assert_eq!(receive(&server.network).await, allowed);
}

fn silent_server() -> (UdpSocket, u16) {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    (server, port)
}

#[tokio::test]
async fn the_socket_is_protected_before_its_first_datagram() {
    let host = FakeHost::new();
    let (server, port) = silent_server();
    host.system().silent_server = Some(server.try_clone().unwrap());
    let controller = controller(&host);
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, port), None, false),
    )
    .await
    .unwrap();
    let server = tokio::net::UdpSocket::from_std(server).unwrap();
    let (_, sender) = tokio::time::timeout(SOON, server.recv_from(&mut [0; 2048]))
        .await
        .expect("a handshake arrives")
        .unwrap();
    let system = host.system();
    assert!(!system.sent_before_protect);
    assert_eq!(system.protected, [sender.port()]);
}

#[tokio::test]
async fn an_unprotected_socket_fails_the_attempt_and_sends_nothing() {
    let host = FakeHost::new();
    let (server, port) = silent_server();
    host.system().protects = false;
    let controller = controller(&host);
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, port), None, false),
    )
    .await
    .unwrap();
    let failed = wait_for(&controller, |s| s.phase == ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::EngineFailed));
    // The TUN is still there, and still takes its networks.
    assert_eq!(failed.protection, ProtectionState::Blocking);
    host.apps().send(b"swallowed").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(server.recv(&mut [0; 2048]).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_retried_behind_the_open_tun() {
    let host = FakeHost::new();
    let (_server, port) = silent_server();
    let controller = controller(&host);
    let phone = controller.phone.as_ref().unwrap();
    let mut snapshots = phone.snapshots();
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, port), None, false),
    )
    .await
    .unwrap();
    let mut armed = false;
    let mut waited_blocking = false;
    loop {
        snapshots.changed().await.unwrap();
        let snapshot = snapshots.borrow_and_update().clone();
        armed |= snapshot.protection == ProtectionState::Blocking;
        assert!(
            !armed || snapshot.protection != ProtectionState::Off,
            "{snapshot:?}"
        );
        waited_blocking |= snapshot.phase == ConnectionPhase::Reconnecting
            && !snapshot.cleanup_required
            && snapshot.protection == ProtectionState::Blocking;
        // The second attempt is over too.
        if snapshot.retry_count == 2 {
            assert_eq!(snapshot.failure, Some(FailureCode::PeerUnreachable));
            break;
        }
    }
    assert!(armed && waited_blocking);
    host.apps().send(b"swallowed").await.unwrap();
    let system = host.system();
    assert_eq!((system.established.len(), system.released), (1, 0));
    assert_eq!(system.protected.len(), 2);
}

#[tokio::test]
async fn a_revoked_vpn_ends_the_session() {
    // With the system's notice, and by the periodic check without one.
    for notice in [true, false] {
        let host = FakeHost::new();
        let server = Server::start().await;
        let controller = controller(&host);
        let source = profile(BOTH_FAMILIES, server.port().await);
        ask(&controller, connect(source, None, false))
            .await
            .unwrap();
        wait_for(&controller, connected).await;
        // A notice alone ends nothing: the host is asked.
        controller.vpn_revoked();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(connected(&snapshot(&controller).await));

        let apps = host.apps();
        host.system().applied = None;
        if notice {
            controller.vpn_revoked();
        }
        let started = std::time::Instant::now();
        wait_for(&controller, idle).await;
        assert!(!notice || started.elapsed() < Duration::from_secs(3));
        assert!(apps.send(b"closed").await.is_err());
        assert!(host.system().released >= 1);
    }
}

/// An ICMP echo request, or with `kind` 0 the reply, whose checksum is not set.
fn echo(source: &str, destination: &str, kind: u8) -> Vec<u8> {
    let mut packet = packet(source, destination, &[kind, 0, 0, 0, 0, 7, 0, 1, b'p']);
    packet[9] = 1;
    packet
}

/// The Android smoke test relies on each of these answers and counts.
#[tokio::test]
async fn the_smoke_tests_server_answers_and_counts() {
    const NAME: &str = "peer.smoke.example";
    let full: Option<&[&str]> = None;
    for (destinations, names) in [
        (full, None),
        (Some(&[]), names::tests::tunnel_names(&[NAME])),
    ] {
        let host = android();
        let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr();
        let port = port.unwrap().port();
        let client = *public(CLIENT_KEY).as_bytes();
        let server = smoke_peer::Peer::start(SERVER_KEY, client, port);
        let server = server.await.unwrap();
        let endpoint = SocketAddr::from(([127, 0, 0, 1], port));
        let keys = (text(&CLIENT_KEY), text(public(SERVER_KEY).as_bytes()));
        let source = smoke_peer::profile(&keys.0, &keys.1, endpoint);
        let named = names.is_some();
        let mut command = connect(source, destinations, false);
        if let Command::Connect { domains, .. } = &mut command {
            *domains = names;
        }
        let controller = controller(&host);
        ask(&controller, command).await.unwrap();
        wait_for(&controller, connected).await;
        let settings = host.system().established[0].clone();
        assert_eq!(settings.addresses, networks(&["198.51.100.2/32"]));
        assert_eq!(settings.mtu, 1380);

        let apps = host.apps();
        let mut target = "198.51.100.1".to_owned();
        if named {
            let app = "198.51.100.2:40000".parse().unwrap();
            let lookup = names::tests::lookup(app, NAME, 1);
            apps.send(&lookup).await.unwrap();
            let (code, told) = names::tests::answered(&apps, app, NAME, 1).await;
            assert_eq!((code, told.len()), (0, 1));
            target = told[0].to_string();
        } else {
            assert_eq!(settings.routes, networks(&["0.0.0.0/0"]));
            let elsewhere = packet("198.51.100.2", "203.0.113.7", b"dropped");
            apps.send(&elsewhere).await.unwrap();
            let blocked = packet("2001:db8::2", "2001:db8::7", b"blocked");
            apps.send(&blocked).await.unwrap();
        }
        let request = echo("198.51.100.2", &target, 8);
        apps.send(&request).await.unwrap();
        let reply = receive(&apps).await;
        let sent = echo(&target, "198.51.100.2", 0);
        assert_eq!(reply[9], 1);
        assert_eq!((&reply[12..22], &reply[24..]), (&sent[12..22], &sent[24..]));

        let arrived = server.arrived().into_iter();
        let arrived: Vec<_> = arrived
            .map(|one| (one.to.to_string(), one.protocol, one.packets))
            .collect();
        let expected = if named {
            [("198.51.100.1", 17, 1), ("198.51.100.9", 1, 1)]
        } else {
            [("198.51.100.1", 1, 1), ("203.0.113.7", 253, 1)]
        };
        assert_eq!(arrived, expected.map(|(to, p, n)| (to.to_owned(), p, n)));
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
    }
}

#[tokio::test]
async fn a_changed_network_gets_a_new_protected_socket_and_the_tunnel_goes_on() {
    let host = FakeHost::new();
    let server = Server::start().await;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source, None, false))
        .await
        .unwrap();
    wait_for(&controller, connected).await;
    let before = ask(&controller, Command::Status {}).await.unwrap();
    controller.network_changed();
    tokio::time::timeout(SOON, async {
        while host.system().protected.len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let request = packet("10.8.0.2", "198.51.100.7", b"after");
    host.apps().send(&request).await.unwrap();
    assert_eq!(receive(&server.network).await, request);
    let after = ask(&controller, Command::Status {}).await.unwrap();
    assert!(connected(&after.connection));
    assert_eq!(after.network_changes, before.network_changes + 1);
    assert_eq!(host.system().established.len(), 1);
}

#[tokio::test]
async fn without_permission_no_vpn_is_established() {
    let host = FakeHost::new();
    host.system().permitted = false;
    let controller = controller(&host);
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, 51820), None, false),
    )
    .await
    .unwrap();
    let failed = wait_for(&controller, |s| s.phase == ConnectionPhase::Failed).await;
    assert_eq!(failed.failure, Some(FailureCode::ProtectionLost));
    assert_eq!(failed.protection, ProtectionState::Off);
    assert!(!failed.cleanup_required);
    assert!(host.system().established.is_empty());
}

/// An attempt that ended before anything was in force: the user reads why, and
/// has nothing to restore.
pub(super) fn assert_failed_cleanly(failed: &ConnectionSnapshot, reason: FailureCode) {
    assert_eq!(failed.phase, ConnectionPhase::Failed);
    assert_eq!(failed.failure, Some(reason));
    assert_eq!(failed.protection, ProtectionState::Off);
    assert!(!failed.cleanup_required);
}

pub(super) fn failed(snapshot: &ConnectionSnapshot) -> bool {
    snapshot.phase == ConnectionPhase::Failed
}

/// Connects are spaced out.
pub(super) async fn pause_between_connects() {
    tokio::time::sleep(Duration::from_millis(510)).await;
}

#[tokio::test]
async fn settings_the_system_refuses_fail_the_attempt_and_the_next_one_can_succeed() {
    let host = FakeHost::new();
    host.system().refuses = true;
    let server = Server::start().await;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source.clone(), None, false))
        .await
        .unwrap();
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::ProtectionLost);

    // Refused until the user clears the failed attempt, as on a desktop.
    host.system().refuses = false;
    pause_between_connects().await;
    assert!(matches!(
        ask(&controller, connect(source.clone(), None, false)).await,
        Err(ErrorCode::RecoveryRequired)
    ));
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    pause_between_connects().await;
    ask(&controller, connect(source.clone(), None, false))
        .await
        .unwrap();
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.failure, None);
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);

    // And refused again after a session that worked.
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    host.system().refuses = true;
    pause_between_connects().await;
    ask(&controller, connect(source, None, false))
        .await
        .unwrap();
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::ProtectionLost);
    assert_eq!(host.system().established.len(), 1);
}

#[tokio::test]
async fn a_refusal_that_leaves_settings_in_force_still_demands_a_cleanup() {
    let host = FakeHost::new();
    {
        let mut system = host.system();
        system.refuses = true;
        system.keeps_vpn = true;
        system.applied = Some(settings(profile(BOTH_FAMILIES, 51820), None, &[]));
    }
    let controller = controller(&host);
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, 51820), None, false),
    )
    .await
    .unwrap();
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::CleanupIncomplete));
    assert_eq!(snapshot.protection, ProtectionState::Degraded);
    assert!(snapshot.cleanup_required);
}

#[tokio::test]
async fn ipv6_on_a_small_mtu_is_refused_before_the_system_is_asked() {
    let small =
        |addresses| profile(addresses, 51820).replace("[Interface]", "[Interface]\nMTU = 1279");
    let ipv4: Option<&[&str]> = Some(&["0.0.0.0/0"]);
    // Carried, on every system; blocked, where that takes an address of it.
    for (source, destinations, blocks_ipv6_itself) in [
        (small(BOTH_FAMILIES), None, true),
        (small("10.8.0.2/32"), ipv4, false),
    ] {
        let host = FakeHost::new();
        host.system().blocks_ipv6_itself = blocks_ipv6_itself;
        let controller = controller(&host);
        ask(&controller, connect(source, destinations, false))
            .await
            .unwrap();
        let snapshot = wait_for(&controller, failed).await;
        assert_failed_cleanly(&snapshot, FailureCode::UnsupportedConfiguration);
        assert!(host.system().established.is_empty());
    }
    // Blocked by the system itself: no address, and no limit.
    let host = FakeHost::new();
    let controller = controller(&host);
    ask(&controller, connect(small("10.8.0.2/32"), ipv4, false))
        .await
        .unwrap();
    wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
    assert_eq!(host.system().established[0].mtu, 1279);
}

#[tokio::test]
async fn a_vpn_the_system_keeps_is_not_reported_off() {
    let host = FakeHost::new();
    host.system().keeps_vpn = true;
    let server = Server::start().await;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source, None, false))
        .await
        .unwrap();
    wait_for(&controller, connected).await;
    disconnect(&controller).await;
    let failed = wait_for(&controller, |s| s.phase == ConnectionPhase::Failed).await;
    assert_eq!(failed.protection, ProtectionState::Degraded);
    assert!(failed.cleanup_required);
    host.system().keeps_vpn = false;
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
}

fn settings(source: String, destinations: Option<&[&str]>, local: &[&str]) -> TunnelSettings {
    let destinations = destinations.map(|all| all.iter().map(|one| (*one).into()).collect());
    let session = Session::parse_supported(
        &[],
        source.into(),
        false,
        destinations,
        &networks(local),
        None,
        None,
    )
    .unwrap();
    TunnelSettings::of(&session)
}

#[test]
fn a_session_becomes_exactly_these_settings() {
    let full = TunnelSettings {
        addresses: networks(&["10.8.0.2/32", "fd00::2/128"]),
        routes: networks(&["0.0.0.0/0", "::/0"]),
        blocked: Vec::new(),
        dns_servers: vec!["10.8.0.1".parse().unwrap()],
        search_domains: vec!["corp.example".into()],
        mtu: 1420,
        apps: None,
    };
    assert_eq!(settings(profile(BOTH_FAMILIES, 51820), None, &[]), full);

    // The profile's DNS server stays in the tunnel, whatever is selected.
    let office: Option<&[&str]> = Some(&["192.168.0.0/21"]);
    assert_eq!(
        settings(profile(BOTH_FAMILIES, 51820), office, &[]),
        TunnelSettings {
            routes: networks(&["10.8.0.1/32", "192.168.0.0/21"]),
            ..full.clone()
        }
    );
    assert_eq!(
        settings(profile(BOTH_FAMILIES, 51820), office, &["192.168.7.0/24"]),
        TunnelSettings {
            routes: networks(&[
                "10.8.0.1/32",
                "192.168.0.0/22",
                "192.168.4.0/23",
                "192.168.6.0/24",
            ]),
            ..full.clone()
        }
    );

    // IPv4 alone: all IPv6 but the link's own scope is blocked.
    let ipv4_only = settings(profile("10.8.0.2/32", 51820), Some(&["0.0.0.0/0"]), &[]);
    let blocked = networks(&[
        "::/1",
        "8000::/2",
        "c000::/3",
        "e000::/4",
        "f000::/5",
        "f800::/6",
        "fc00::/7",
        "fe00::/9",
        "fec0::/10",
    ]);
    assert_eq!(
        ipv4_only,
        TunnelSettings {
            addresses: networks(&["10.8.0.2/32"]),
            routes: networks(&["0.0.0.0/0"]),
            blocked,
            ..full
        }
    );
}

#[test]
fn settings_cross_to_the_app_as_strict_json() {
    let sent = settings(
        profile(BOTH_FAMILIES, 51820),
        Some(&["198.51.100.0/24"]),
        &[],
    );
    let json = serde_json::to_value(&sent).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "addresses": ["10.8.0.2/32", "fd00::2/128"],
            "routes": ["10.8.0.1/32", "198.51.100.0/24"],
            "blocked": [],
            "dnsServers": ["10.8.0.1"],
            "searchDomains": ["corp.example"],
            "mtu": 1420,
        })
    );
    let mut more = json.clone();
    more["more"] = true.into();
    assert_eq!(
        serde_json::from_value::<TunnelSettings>(json).unwrap(),
        sent
    );
    assert!(serde_json::from_value::<TunnelSettings>(more).is_err());
}

#[tokio::test]
async fn local_networks_come_from_the_host() {
    let host = FakeHost::new();
    let (_server, port) = silent_server();
    let controller = controller(&host);
    let office: Option<&[&str]> = Some(&["192.168.6.0/23"]);
    ask(
        &controller,
        connect(profile(BOTH_FAMILIES, port), office, true),
    )
    .await
    .unwrap();
    wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
    assert_eq!(
        host.system().established[0].routes,
        networks(&["10.8.0.1/32", "192.168.6.0/24"])
    );
}

/// With one peer, whose server is at `server`.
fn served_at(server: &str) -> String {
    profile(BOTH_FAMILIES, 51820).replace("127.0.0.1:", &format!("{server}:"))
}

#[tokio::test]
async fn a_server_in_a_denied_local_network_is_refused_before_anything_starts() {
    let host = FakeHost::new();
    host.system().underlying.local_network_denied = true;
    let controller = controller(&host);
    ask(&controller, connect(served_at("192.168.7.50"), None, false))
        .await
        .unwrap();
    let refused = wait_for(&controller, |s| s.phase == ConnectionPhase::Failed).await;
    assert_eq!(refused.failure, Some(FailureCode::LocalNetworkDenied));
    assert_eq!(refused.protection, ProtectionState::Off);
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn only_a_denied_server_in_the_local_network_is_refused() {
    for (denied, server) in [(true, "192.0.2.1"), (false, "192.168.7.50")] {
        let host = FakeHost::new();
        host.system().underlying.local_network_denied = denied;
        let controller = controller(&host);
        ask(&controller, connect(served_at(server), None, false))
            .await
            .unwrap();
        let armed = wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
        assert_ne!(armed.failure, Some(FailureCode::LocalNetworkDenied));
    }
}

/// No phone's guard decides about what comes in, so none may be told that it does.
#[tokio::test]
async fn incoming_connections_are_refused_before_anything_starts() {
    let host = FakeHost::new();
    let controller = controller(&host);
    let mut command = connect(profile(BOTH_FAMILIES, 51820), None, false);
    if let Command::Connect { allow_incoming, .. } = &mut command {
        *allow_incoming = true;
    }
    assert!(ask(&controller, command).await.is_err());
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(
        !status
            .supported_features
            .contains(&ControllerFeature::IncomingConnections)
    );
    assert!(host.system().established.is_empty());
}

const BROWSER: &str = "org.example.browser";
const MAPS: &str = "org.example.maps";

/// Android, with `apps` set apart from everything else.
fn connect_apart(source: String, mode: AppMode, apps: &[&str], lan: bool) -> Command {
    let mut command = connect(source, None, lan);
    if let Command::Connect {
        app_rules,
        apps: sent,
        ..
    } = &mut command
    {
        *app_rules = Some(mode);
        *sent = apps.iter().map(|app| (*app).into()).collect();
    }
    command
}

pub(super) fn android() -> Arc<FakeHost> {
    let host = FakeHost::new();
    host.system().sets_apps_apart = true;
    host
}

#[tokio::test]
async fn chosen_apps_go_to_the_system_with_the_rest_of_the_settings() {
    for mode in [AppMode::Direct, AppMode::TunnelOnly] {
        let host = android();
        let server = Server::start().await;
        let controller = controller(&host);
        let source = profile(BOTH_FAMILIES, server.port().await);
        let whole = settings(source.clone(), None, &[]);
        let status = ask(
            &controller,
            connect_apart(source, mode, &[MAPS, BROWSER], false),
        )
        .await
        .unwrap();
        assert_eq!(
            status.supported_features,
            [
                ControllerFeature::AppRules,
                ControllerFeature::NameRules,
                ControllerFeature::SplitDns,
                ControllerFeature::BlockAppDns,
                ControllerFeature::DnsRoutes,
            ]
        );
        wait_for(&controller, connected).await;
        let status = ask(&controller, Command::Status {}).await.unwrap();
        let rules = status.app_rules.unwrap();
        assert!(rules.mode == mode && rules.attached);
        // A full tunnel leaves nothing to block for either kind.
        let apps = PackageRules::new(mode, vec![BROWSER.into(), MAPS.into()]);
        assert!(apps.is_some());
        assert_eq!(
            host.system().established,
            [TunnelSettings { apps, ..whole }]
        );

        disconnect(&controller).await;
        wait_for(&controller, idle).await;
        let status = ask(&controller, Command::Status {}).await.unwrap();
        assert!(status.app_rules.is_none());
    }
}

/// The host's local networks are cut out of what is blocked too.
#[tokio::test]
async fn an_app_that_uses_only_the_tunnel_is_kept_from_what_that_does_not_carry() {
    let split = |port| {
        profile("10.8.0.2/32", port)
            .replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.0.0.0/8")
    };
    for (mode, allow_lan) in [
        (AppMode::Direct, false),
        (AppMode::TunnelOnly, false),
        (AppMode::TunnelOnly, true),
    ] {
        let host = android();
        let (_server, port) = silent_server();
        let controller = controller(&host);
        ask(
            &controller,
            connect_apart(split(port), mode, &[BROWSER], allow_lan),
        )
        .await
        .unwrap();
        wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
        let settings = host.system().established[0].clone();
        assert_eq!(settings.routes, networks(&["10.0.0.0/8"]));
        let blocks = |address: &str| {
            let address: IpAddr = address.parse().unwrap();
            settings.blocked.iter().any(|one| one.contains(&address))
        };
        if mode == AppMode::Direct {
            assert!(settings.blocked.is_empty());
            continue;
        }
        assert!(blocks("198.51.100.7") && blocks("192.168.8.1"));
        // Of a family the tunnel does not carry; Android blocks it itself.
        assert!(blocks("2001:db8::7") && !settings.carries_ipv6());
        assert_eq!(blocks("192.168.7.1"), !allow_lan);
    }
}

#[tokio::test]
async fn without_any_of_the_apps_that_alone_use_the_vpn_nothing_is_established() {
    let host = android();
    host.system().apps_missing = true;
    let controller = controller(&host);
    ask(
        &controller,
        connect_apart(
            profile(BOTH_FAMILIES, 51820),
            AppMode::TunnelOnly,
            &[BROWSER],
            false,
        ),
    )
    .await
    .unwrap();
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::AppsMissing);
    let system = host.system();
    assert!(system.established.is_empty() && system.applied.is_none());
}

#[tokio::test]
async fn how_many_chosen_apps_were_left_out_is_logged() {
    let host = android();
    host.system().apps_left_out = 3;
    let controller = controller(&host);
    let source = profile(BOTH_FAMILIES, 51820);
    let command = connect_apart(source, AppMode::Direct, &[BROWSER], false);
    ask(&controller, command).await.unwrap();
    wait_for(&controller, |snapshot| {
        snapshot.protection == ProtectionState::Blocking
    })
    .await;
    let mut lines = Vec::new();
    let mut after = None;
    loop {
        let batch = crate::logging::read(after);
        after = Some(batch.next.parse().unwrap());
        lines.extend(batch.records.into_iter().map(|record| record.message));
        if !batch.more {
            break;
        }
    }
    assert!(lines.iter().any(|line| line.starts_with("3 of the chosen")));
    assert!(!lines.iter().any(|line| line.contains(BROWSER)));
}

#[tokio::test]
async fn app_rules_that_cannot_hold_are_refused() {
    let source = || profile(BOTH_FAMILIES, 51820);
    let apart = |mode, apps: &[&str]| connect_apart(source(), mode, apps, false);
    let mut without_mode = apart(AppMode::Direct, &[BROWSER]);
    if let Command::Connect { app_rules, .. } = &mut without_mode {
        *app_rules = None;
    }
    // Everything else would need these destinations, and has no VPN.
    let mut with_destinations = apart(AppMode::TunnelOnly, &[BROWSER]);
    if let Command::Connect { destinations, .. } = &mut with_destinations {
        *destinations = Some(vec!["198.51.100.0/24".into()]);
    }
    let android = android();
    let ios = FakeHost::new();
    for (host, command) in [
        (&ios, apart(AppMode::Direct, &[BROWSER])),
        (&android, apart(AppMode::Direct, &[])),
        (&android, apart(AppMode::TunnelOnly, &[])),
        (&android, apart(AppMode::TunnelOnly, &["not a package"])),
        // Pyxis alone would leave the VPN to nobody.
        (&android, apart(AppMode::TunnelOnly, &[OWN_PACKAGE])),
        (&android, apart(AppMode::Direct, &[BROWSER, OWN_PACKAGE])),
        (&android, without_mode),
        (&android, with_destinations),
    ] {
        let controller = controller(host);
        assert_eq!(
            ask(&controller, command).await.unwrap_err(),
            ErrorCode::AppRulesUnavailable
        );
        assert!(idle(&snapshot(&controller).await));
    }
    assert!(android.system().established.is_empty());
    assert!(ios.system().established.is_empty());
}

#[tokio::test]
async fn status_and_the_one_session_rule_are_the_desktops() {
    let host = FakeHost::new();
    let server = Server::start().await;
    let controller = controller(&host);
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(status.tunnel_available && idle(&status.connection));
    assert_eq!(
        status.supported_protocols,
        [Protocol::WireGuard, Protocol::SSTP]
    );
    assert_eq!(
        status.unavailable_protocols,
        [
            UnavailableProtocol {
                protocol: Protocol::OpenVPN,
                reason: UnavailableReason::NotInBuild,
            },
            UnavailableProtocol {
                protocol: Protocol::IKEv2,
                reason: UnavailableReason::NotOnThisDevice,
            },
        ]
    );
    assert!(status.supported_features.is_empty());
    assert!(status.lockdown.is_none() && status.app_rules.is_none());

    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source.clone(), None, false))
        .await
        .unwrap();
    assert!(matches!(
        ask(&controller, connect(source.clone(), None, false)).await,
        Err(ErrorCode::RateLimited)
    ));
    wait_for(&controller, connected).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut other = connect(source, None, false);
    if let Command::Connect { profile_id, .. } = &mut other {
        *profile_id = OTHER_PROFILE.into();
    }
    assert!(matches!(
        ask(&controller, other).await,
        Err(ErrorCode::Busy)
    ));
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
}

#[tokio::test]
async fn a_listener_hears_what_a_session_comes_to_and_no_traffic() {
    let host = FakeHost::new();
    let server = Server::start().await;
    let controller = controller(&host);
    let changed = Arc::new(tokio::sync::Notify::new());
    let heard = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.on_session_change({
        let (changed, heard) = (changed.clone(), heard.clone());
        move || {
            heard.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            changed.notify_one();
        }
    });
    let until = async |wanted: fn(&ConnectionSnapshot) -> bool| {
        let waiting = async {
            while !wanted(&snapshot(&controller).await) {
                changed.notified().await;
            }
        };
        tokio::time::timeout(SOON, waiting)
            .await
            .expect("it is heard");
    };
    let source = profile(BOTH_FAMILIES, server.port().await);
    ask(&controller, connect(source, None, false))
        .await
        .unwrap();
    until(connected).await;

    // The statistics of the session change on.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = heard.load(std::sync::atomic::Ordering::Relaxed);
    let statistics = snapshot(&controller).await.statistics;
    wait_for(&controller, |now| now.statistics != statistics).await;
    assert_eq!(heard.load(std::sync::atomic::Ordering::Relaxed), before);

    disconnect(&controller).await;
    until(idle).await;
}

#[tokio::test]
async fn what_a_phone_cannot_do_is_refused() {
    let host = FakeHost::new();
    let controller = controller(&host);
    let session_id = || PROFILE.to_owned();
    for (command, expected) in [
        (
            Command::SetLockdown {
                enabled: true,
                allow_lan: false,
            },
            ErrorCode::NetworkingUnavailable,
        ),
        (
            Command::PauseLockdown { seconds: 5 },
            ErrorCode::NetworkingUnavailable,
        ),
        (
            Command::HostNetwork {
                request: HostNetworkRequest::State {},
            },
            ErrorCode::NetworkingUnavailable,
        ),
        (Command::EnsureAppRules {}, ErrorCode::AppRulesUnavailable),
        (
            Command::Authentication {
                session_id: session_id(),
            },
            ErrorCode::NetworkingUnavailable,
        ),
        (
            Command::OpenSignIn {
                session_id: session_id(),
                host: "sso.example.com".into(),
                approve: true,
            },
            ErrorCode::NetworkingUnavailable,
        ),
    ] {
        assert_eq!(ask(&controller, command).await.unwrap_err(), expected);
    }

    type Change = fn(&mut Command);
    let changes: [(Change, ErrorCode); 4] = [
        (
            |command| {
                if let Command::Connect { app_rules, .. } = command {
                    *app_rules = Some(AppMode::Direct);
                }
            },
            ErrorCode::AppRulesUnavailable,
        ),
        (
            |command| {
                if let Command::Connect { other_vpns, .. } = command {
                    other_vpns.push("tun9".into());
                }
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |command| {
                if let Command::Connect { domains, .. } = command {
                    *domains = Some(DomainSelection {
                        tunnel: vec!["example.com".into()],
                        ..Default::default()
                    });
                }
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |command| {
                if let Command::Connect { dns, .. } = command {
                    *dns = Some(DnsChoice {
                        split: true,
                        ..Default::default()
                    });
                }
            },
            ErrorCode::InvalidProfile,
        ),
    ];
    for (change, expected) in changes {
        let mut command = connect(profile(BOTH_FAMILIES, 51820), None, false);
        change(&mut command);
        assert_eq!(ask(&controller, command).await.unwrap_err(), expected);
        // Connects are spaced out.
        tokio::time::sleep(Duration::from_millis(510)).await;
    }
    assert!(idle(&snapshot(&controller).await));
    assert!(host.system().established.is_empty());
}

#[cfg(desktop)]
#[tokio::test]
async fn no_socket_leads_to_an_apps_controller_and_no_call_to_a_services() {
    let app = controller(&FakeHost::new());
    for uid in [0, OWNER, crate::SHARED_OWNER] {
        assert!(!app.permits(uid));
        let answer = app.handle(uid, pyxis_ipc::Request::status(1)).await;
        assert!(matches!(answer.result, Err(ErrorCode::PermissionDenied)));
    }
    let service = Controller::new(OWNER).unwrap();
    assert!(matches!(
        service.handle_in_app(Command::Status {}).await,
        Err(ErrorCode::PermissionDenied)
    ));
    for owner in [0, u32::MAX] {
        assert!(
            Controller::in_app_with(FakeHost::new(), owner, Err(UnavailableReason::NotInBuild))
                .is_err()
        );
    }
}

/// The app on iOS stands in for a controller that is not running.
#[tokio::test]
async fn without_a_controller_the_answers_are_those_of_an_idle_one() {
    let controller = controller(&FakeHost::new());
    let session_id = || uuid::Uuid::new_v4().to_string();
    for command in [
        Command::Status {},
        Command::Disconnect {
            session_id: session_id(),
        },
        Command::Authentication {
            session_id: session_id(),
        },
        Command::EnsureAppRules {},
        Command::PauseLockdown { seconds: 1 },
    ] {
        let without = answer_without_controller(&command);
        let idle = controller.handle_in_app(command).await;
        assert_eq!(
            serde_json::to_value(without).unwrap(),
            serde_json::to_value(idle).unwrap()
        );
    }
    let Ok(Reply::Logs(batch)) = answer_without_controller(&Command::Logs { after: Some(3) })
    else {
        panic!("expected a log");
    };
    assert!(batch.records.is_empty());
}

#[tokio::test]
async fn a_request_in_an_envelope_is_checked_as_on_a_socket() {
    let controller = controller(&FakeHost::new());
    let mut request = Request::status(7);
    let answer = controller.answer_in_app(request).await;
    assert_eq!(answer.request_id, 7);
    assert_eq!(answer.protocol_version, PROTOCOL_VERSION);
    assert!(matches!(answer.result, Ok(Reply::Status(_))));

    request = Request::status(8);
    request.protocol_version += 1;
    let answer = controller.answer_in_app(request).await;
    assert_eq!(answer.request_id, 8);
    assert!(matches!(answer.result, Err(ErrorCode::UnsupportedVersion)));
}

#[tokio::test]
async fn the_log_is_the_shared_one_and_holds_no_key() {
    let controller = controller(&FakeHost::new());
    let bad = profile(BOTH_FAMILIES, 51820).replace("[Peer]", "[Peer]\nPostUp = id");
    assert!(ask(&controller, connect(bad, None, false)).await.is_err());
    let Ok(Reply::Logs(batch)) = controller
        .handle_in_app(Command::Logs { after: None })
        .await
    else {
        panic!("expected log records");
    };
    assert!(!batch.records.is_empty());
    assert!(
        batch
            .records
            .iter()
            .all(|record| !record.message.contains(&text(&CLIENT_KEY)))
    );
}

/// Kotlin and Swift read and write the same files (`TunnelPlanTest.kt`,
/// `TunnelPlanTests.swift`).
#[test]
fn the_host_speaks_the_json_that_the_apps_do() {
    let same_text = |text: &str, value: serde_json::Value| {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(text).unwrap(),
            value
        );
    };
    for text in [
        include_str!("../../../../tests/fixtures/mobile/tunnel-settings.json"),
        include_str!("../../../../tests/fixtures/mobile/tunnel-settings-apps.json"),
    ] {
        let settings: TunnelSettings = serde_json::from_str(text).unwrap();
        same_text(text, serde_json::to_value(settings).unwrap());
    }
    for text in [
        include_str!("../../../../tests/fixtures/mobile/underlying.json"),
        include_str!("../../../../tests/fixtures/mobile/underlying-android.json"),
    ] {
        let underlying: Underlying = serde_json::from_str(text).unwrap();
        same_text(text, serde_json::to_value(underlying).unwrap());
    }
    for text in [
        include_str!("../../../../tests/fixtures/mobile/ikev2-connected.json"),
        include_str!("../../../../tests/fixtures/mobile/ikev2-failed.json"),
    ] {
        let state: SystemVpn = serde_json::from_str(text).unwrap();
        same_text(text, serde_json::to_value(state).unwrap());
    }
    let text = include_str!("../../../../tests/fixtures/mobile/ikev2-session.json");
    let session: SystemSession = serde_json::from_str(text).unwrap();
    same_text(text, serde_json::to_value(session).unwrap());
    for text in [
        include_str!("../../../../tests/fixtures/mobile/ikev2-settings-password.json"),
        include_str!("../../../../tests/fixtures/mobile/ikev2-settings-key.json"),
    ] {
        let settings: Ikev2Settings = serde_json::from_str(text).unwrap();
        let written = settings.to_json().unwrap();
        same_text(text, serde_json::from_str(&written).unwrap());
    }
    // The extension of iOS reads only these two from a reply.
    let text = include_str!("../../../../tests/fixtures/mobile/start-accepted.json");
    let accepted: Response = serde_json::from_str(text).unwrap();
    let Ok(Reply::Status(status)) = accepted.result else {
        panic!("a Connect is answered with a status");
    };
    assert!(status.connection.session.is_some());
    let text = include_str!("../../../../tests/fixtures/mobile/start-refused.json");
    let refused: Response = serde_json::from_str(text).unwrap();
    assert!(matches!(
        refused.result,
        Err(ErrorCode::NetworkingUnavailable)
    ));
    same_text(text, serde_json::to_value(refused).unwrap());
}
