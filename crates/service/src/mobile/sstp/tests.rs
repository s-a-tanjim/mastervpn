//! SSTP through the whole phone controller, against a real server side on
//! loopback: TCP, TLS and the test peer.
use super::*;
use crate::{
    Controller,
    mobile::{
        names::tests::{lookup_from, tunnel_names, vpn_answer},
        packets::udp,
        tests::{ask, *},
    },
    sstp::tests::{CA, HONEST, Server, der},
};
use ipnet::IpNet;
use pyxis_core::{
    app_rules::PackageRules,
    connection::{
        ProfileRef,
        model::{ConnectionPhase, ConnectionSnapshot},
    },
    model::{DnsChoice, Protocol},
    remote_access::Platform,
};
use pyxis_ipc::{AppMode, Command, DomainSelection, ErrorCode, RemoteAccessInput};
use serde_json::{Value, json};
use std::net::TcpListener;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// What the test peer assigns.
const ADDRESS: &str = "198.51.100.10";
const DNS: &str = "192.0.2.53";
/// Behind the server.
const HOST: &str = "10.1.2.3";
const EVERYTHING: &[&str] = &["0.0.0.0/0"];

/// A listener for `servers`, one connection each, the last one for all later
/// ones too. Everything that the server gets is answered with a packet to
/// somebody else and then one to its sender.
fn office(servers: Vec<Server>) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (packets, arrived) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let last = *servers.last().unwrap();
        for server in servers.into_iter().chain(std::iter::repeat(last)) {
            server.serve(&listener, |sent| {
                let _ = packets.send(sent);
                vec![
                    packet(HOST, "198.51.100.11", b"foreign"),
                    packet(HOST, ADDRESS, b"answer"),
                ]
            });
        }
    });
    (port, arrived)
}

fn document(sstp: Value) -> Value {
    json!({
        "format": "pyxis-remote-access", "version": 1, "protocol": "SSTP",
        "server": "vpn.example.com", "sstp": sstp,
    })
}

fn input(document: &Value, destinations: &[&str]) -> RemoteAccessInput {
    RemoteAccessInput {
        source: Zeroizing::new(document.to_string()),
        allow_bootstrap_dns: true,
        allow_legacy_crypto: false,
        allow_lan: false,
        allow_incoming: false,
        other_vpns: Vec::new(),
        app_rules: None,
        apps: Vec::new(),
        destinations: destinations.iter().map(|one| (*one).into()).collect(),
        domains: None,
        dns: None,
        username: Zeroizing::new("alice".into()),
        password: Zeroizing::new("secret".into()),
        code: Zeroizing::default(),
    }
}

/// A checked request whose server's name was looked up as this computer.
fn on_loopback(input: RemoteAccessInput) -> Request {
    let request = Request::parse(input, &[], Platform::Android).unwrap();
    request.server.set(Ipv4Addr::LOCALHOST.into()).unwrap();
    request
}

fn request(port: u16, destinations: &[&str]) -> Request {
    on_loopback(input(&document(json!({ "port": port })), destinations))
}

async fn start(controller: &Controller, request: Request) -> ConnectionSnapshot {
    let phone = controller.phone.as_ref().unwrap();
    let profile = ProfileRef::new(PROFILE, 1).unwrap();
    phone.connect_remote(profile, request).await
}

/// A phone that trusts the tests' authority.
fn phone() -> Arc<FakeHost> {
    let host = FakeHost::new();
    host.system().authority = Some(der(CA));
    host
}

async fn arrival(packets: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
    let packet = tokio::time::timeout(SOON, packets.recv()).await;
    packet.expect("a packet arrives").unwrap()
}

fn negotiated(routes: &[&str]) -> TunnelSettings {
    TunnelSettings {
        addresses: networks(&["198.51.100.10/32"]),
        routes: networks(routes),
        blocked: Vec::new(),
        dns_servers: vec![DNS.parse().unwrap()],
        search_domains: Vec::new(),
        mtu: 1400,
        apps: None,
    }
}

fn is_placeholder(settings: &TunnelSettings) -> bool {
    settings.addresses == networks(&["192.0.0.8/32"])
        && settings.dns_servers == ["192.0.0.8".parse::<IpAddr>().unwrap()]
        && settings.mtu == 1280
}

#[tokio::test]
async fn a_session_blocks_from_a_placeholder_then_carries_only_what_it_may() {
    let host = phone();
    let (port, mut packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, &["10.0.0.0/8"])).await;
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);
    {
        let system = host.system();
        let [first, second] = &system.established[..] else {
            panic!("{:?}", system.established);
        };
        assert!(is_placeholder(first));
        assert_eq!(first.routes, networks(&["10.0.0.0/8"]));
        // The server's DNS server goes through the tunnel too.
        assert_eq!(*second, negotiated(&["10.0.0.0/8", "192.0.2.53/32"]));
        // The placeholder was in force before the socket was even protected.
        assert_eq!(system.at_protect, [(false, Some(first.clone()))]);
    }

    let apps = host.apps();
    for destination in ["203.0.113.7", "2001:db8::7", HOST] {
        let source = if destination.contains(':') {
            "fd00::2"
        } else {
            ADDRESS
        };
        apps.send(&packet(source, destination, b"question"))
            .await
            .unwrap();
    }
    // In order: the other two would have come first.
    assert_eq!(
        arrival(&mut packets).await,
        packet(ADDRESS, HOST, b"question")
    );
    // As here the packet to another address.
    assert_eq!(receive(&apps).await, packet(HOST, ADDRESS, b"answer"));

    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert!(apps.send(b"closed").await.is_err(), "the TUN is closed");
    assert!(packets.try_recv().is_err());
    let system = host.system();
    assert_eq!((system.released, system.established.len()), (1, 2));
}

#[tokio::test]
async fn a_tunnel_name_works_after_a_call_that_took_a_lookup_with_it() {
    let host = phone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (packets, mut arrived) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let lost = Server {
            hangs_up: true,
            ..HONEST
        };
        for server in [lost, HONEST] {
            server.serve(&listener, |sent| {
                let reply = vpn_answer(&sent, "192.0.2.53:53".parse().unwrap(), &["203.0.113.5"]);
                let _ = packets.send(sent);
                reply.into_iter().collect()
            });
        }
    });
    let mut named = input(&document(json!({ "port": port })), &["10.0.0.0/8"]);
    named.domains = tunnel_names(&["example.com"]);
    let controller = controller(&host);
    start(&controller, on_loopback(named)).await;
    wait_for(&controller, connected).await;
    let range: IpNet = "198.18.0.0/15".parse().unwrap();
    {
        let system = host.system();
        assert!(
            system
                .established
                .iter()
                .all(|one| one.routes.contains(&range))
        );
        let told = &system.established[1].dns_servers;
        assert_eq!(*told, ["198.18.0.1".parse::<IpAddr>().unwrap()]);
    }
    let apps = host.apps();
    let question = lookup_from(ADDRESS);
    let service = |address: &str| {
        let (own, there) = (format!("{ADDRESS}:40000"), format!("{address}:443"));
        udp(own.parse().unwrap(), there.parse().unwrap(), b"service").unwrap()
    };

    apps.send(&question).await.unwrap();
    // The server ends this call instead of passing the lookup on.
    wait_for(&controller, |snapshot| {
        connected(snapshot) && snapshot.retry_count == 1
    })
    .await;
    for _ in 0..2 {
        apps.send(&question).await.unwrap();
        arrival(&mut arrived).await;
        let told = receive(&apps).await;
        assert!(told.ends_with(&[198, 18, 0, 2]), "{told:?}");
    }
    apps.send(&service("198.18.0.2")).await.unwrap();
    assert_eq!(arrival(&mut arrived).await, service("203.0.113.5"));
    assert_eq!(host.system().established.len(), 2);
}

#[tokio::test]
async fn a_family_the_tunnel_cannot_carry_is_blocked_from_the_start() {
    let host = phone();
    let (port, _packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, &["0.0.0.0/0", "::/0"])).await;
    wait_for(&controller, connected).await;
    let system = host.system();
    let outside: IpAddr = "2001:db8::7".parse().unwrap();
    for settings in &system.established {
        assert_eq!(settings.routes, networks(EVERYTHING));
        assert!(settings.blocked.iter().any(|one| one.contains(&outside)));
        assert!(!settings.carries_ipv6());
    }
    assert_eq!(system.established.len(), 2);
}

/// The phase a session has while its server is silent.
#[tokio::test]
async fn before_ppp_is_up_the_placeholder_blocks_and_is_never_enforcing() {
    let host = phone();
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = silent.local_addr().unwrap().port();
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    let (_server, _) = tokio::task::spawn_blocking(move || silent.accept())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..20 {
        let snapshot = snapshot(&controller).await;
        assert_eq!(snapshot.protection, ProtectionState::Blocking);
        assert!(!connected(&snapshot));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // It takes packets and gives them to nobody.
    let swallowed = packet("192.0.0.8", HOST, b"swallowed");
    host.apps().send(&swallowed).await.unwrap();
    assert!(is_placeholder(&host.system().established[0]));
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert!(host.system().applied.is_none());
}

#[tokio::test]
async fn an_unprotected_socket_never_connects() {
    let host = phone();
    host.system().protects = false;
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(snapshot.failure, Some(FailureCode::EngineFailed));
    assert_eq!(snapshot.protection, ProtectionState::Blocking);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(server.accept().is_err());
}

#[tokio::test]
async fn no_packet_passes_under_settings_the_system_does_not_report() {
    let host = phone();
    host.system().reports_first = true;
    let (port, mut packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_eq!(host.system().established.len(), 2);
    // Something is in force that is not the session's: nothing says it blocks.
    assert_eq!(snapshot.protection, ProtectionState::Degraded);
    assert!(snapshot.cleanup_required);
    let _ = host.apps().send(&packet(ADDRESS, HOST, b"early")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(packets.try_recv().is_err());
    host.system().reports_first = false;
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
}

#[tokio::test]
async fn negotiated_settings_that_are_refused_leave_what_the_system_says() {
    for (ends_vpn, protection) in [
        (false, ProtectionState::Blocking),
        (true, ProtectionState::Off),
    ] {
        let host = phone();
        host.system().refuses_after = Some(1);
        host.system().refusal_ends_vpn = ends_vpn;
        let (port, mut packets) = office(vec![HONEST]);
        let controller = controller(&host);
        start(&controller, request(port, EVERYTHING)).await;
        let snapshot = wait_for(&controller, failed).await;
        assert_eq!(snapshot.protection, protection);
        // Where nothing blocks any more, the user has to act.
        assert_eq!(snapshot.cleanup_required, ends_vpn);
        if !ends_vpn {
            assert_eq!(snapshot.failure, Some(FailureCode::ProtectionLost));
            let apps = host.apps();
            apps.send(&packet(ADDRESS, HOST, b"early")).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(packets.try_recv().is_err());
        assert_eq!(host.system().established.len(), 1);
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
        assert!(host.system().applied.is_none());
    }
}

/// Until the session is connected again the VPN blocks, and the server's same
/// answer needs no other settings.
#[tokio::test]
async fn a_lost_call_is_retried_behind_the_vpn_that_is_up() {
    let host = phone();
    let lost = Server {
        hangs_up: true,
        ..HONEST
    };
    let (port, mut packets) = office(vec![lost, HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    wait_for(&controller, connected).await;
    let apps = host.apps();
    let question = packet(ADDRESS, HOST, b"question");
    apps.send(&question).await.unwrap();
    let snapshot = wait_for(&controller, |snapshot| !connected(snapshot)).await;
    assert_eq!(snapshot.failure, Some(FailureCode::Transport));
    // Degraded only until the cleanup asked the system.
    let snapshot = wait_for(&controller, |snapshot| {
        assert_ne!(snapshot.protection, ProtectionState::Off);
        assert_ne!(snapshot.protection, ProtectionState::Enforcing);
        snapshot.protection == ProtectionState::Blocking
    })
    .await;
    assert_eq!(snapshot.phase, ConnectionPhase::Reconnecting);
    wait_for(&controller, connected).await;
    apps.send(&question).await.unwrap();
    assert_eq!(arrival(&mut packets).await, question);
    assert_eq!(receive(&apps).await, packet(HOST, ADDRESS, b"answer"));
    let system = host.system();
    assert_eq!((system.established.len(), system.released), (2, 0));
    // Every attempt's socket is protected while it is not connected.
    assert_eq!(system.at_protect.len(), 2);
    assert!(system.at_protect.iter().all(|(connected, _)| !connected));
    assert_eq!(
        system.at_protect[1].1.as_ref(),
        Some(&system.established[1])
    );
}

#[tokio::test]
async fn a_server_in_a_denied_local_network_is_refused_before_anything_starts() {
    let host = phone();
    host.system().underlying.local_network_denied = true;
    let input = input(&document(json!({ "port": 443 })), EVERYTHING);
    let request = Request::parse(input, &[], Platform::Android).unwrap();
    let server = "192.168.7.50".parse().unwrap();
    request.server.set(server).unwrap();
    let controller = controller(&host);
    start(&controller, request).await;
    let refused = wait_for(&controller, failed).await;
    assert_eq!(refused.failure, Some(FailureCode::LocalNetworkDenied));
    assert_eq!(refused.protection, ProtectionState::Off);
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn a_refused_sign_in_and_an_unproven_server_are_told_apart() {
    let other = der(include_str!(
        "../../../../../tests/fixtures/sstp/other-ca.crt"
    ));
    type Case = (Option<Vec<u8>>, Value, &'static str, FailureCode);
    let cases: [Case; 5] = [
        (
            Some(der(CA)),
            json!({}),
            "wrong",
            FailureCode::AuthenticationRejected,
        ),
        (
            Some(other.clone()),
            json!({}),
            "secret",
            FailureCode::CertificateRejected,
        ),
        // The system's word is not asked for where the profile has its own.
        (
            Some(der(CA)),
            json!({ "certificateSha256": "0a".repeat(32) }),
            "secret",
            FailureCode::CertificateRejected,
        ),
        // Without any authority nothing is trusted, and nothing is sent.
        (None, json!({}), "secret", FailureCode::EngineFailed),
        (
            Some(other),
            json!({ "caCertificates": [CA] }),
            "wrong",
            FailureCode::AuthenticationRejected,
        ),
    ];
    for (authority, mut sstp, password, expected) in cases {
        let host = phone();
        host.system().authority = authority.clone();
        let (port, _packets) = office(vec![HONEST]);
        sstp["port"] = port.into();
        let mut input = input(&document(sstp), EVERYTHING);
        input.password = Zeroizing::new(password.into());
        let controller = controller(&host);
        start(&controller, on_loopback(input)).await;
        let snapshot = wait_for(&controller, failed).await;
        assert_eq!(snapshot.failure, Some(expected));
        assert_eq!(snapshot.protection, ProtectionState::Blocking);
        assert_eq!(host.system().at_protect.is_empty(), authority.is_none());
    }
}

#[tokio::test]
async fn a_vpn_that_the_system_ended_ends_the_session() {
    let host = phone();
    let (port, _packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    wait_for(&controller, connected).await;
    let apps = host.apps();
    host.system().applied = None;
    controller.vpn_revoked();
    wait_for(&controller, idle).await;
    assert!(apps.send(b"closed").await.is_err());
    assert!(host.system().released >= 1);
}

#[tokio::test]
async fn offline_the_session_blocks_and_tries_nothing_until_there_is_a_network() {
    let host = phone();
    host.system().underlying.online = false;
    let (port, _packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    wait_for(&controller, |s| s.protection == ProtectionState::Blocking).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(host.system().at_protect.is_empty());
    host.system().underlying.online = true;
    controller.network_changed();
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.retry_count, 0);
}

#[tokio::test]
async fn another_network_gets_another_connection_and_the_same_one_does_not() {
    let host = phone();
    let (port, _packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    wait_for(&controller, connected).await;
    controller.network_changed();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(connected(&snapshot(&controller).await));
    assert_eq!(host.system().at_protect.len(), 1);

    host.system().underlying.addresses = networks(&["203.0.113.20/24"]);
    controller.network_changed();
    wait_for(&controller, |snapshot| {
        assert_ne!(snapshot.protection, ProtectionState::Off);
        connected(snapshot) && host.system().at_protect.len() == 2
    })
    .await;
    assert_eq!(host.system().established.len(), 2);
}

#[tokio::test]
async fn a_small_mtu_is_refused_only_where_the_system_needs_ipv6_for_it() {
    let mut document = document(json!({ "port": 443 }));
    document["mtu"] = 1279.into();
    let host = phone();
    host.system().blocks_ipv6_itself = false;
    let blocks_ipv6 = on_loopback(input(&document, EVERYTHING));
    let controller = controller(&host);
    start(&controller, blocks_ipv6).await;
    let snapshot = wait_for(&controller, failed).await;
    assert_failed_cleanly(&snapshot, FailureCode::UnsupportedConfiguration);
    assert!(host.system().established.is_empty());

    let host = phone();
    let (port, _packets) = office(vec![HONEST]);
    document["sstp"]["port"] = port.into();
    let controller = super::super::tests::controller(&host);
    start(&controller, on_loopback(input(&document, EVERYTHING))).await;
    wait_for(&controller, connected).await;
    assert_eq!(host.system().established[1].mtu, 1279);
}

fn command(input: RemoteAccessInput) -> Command {
    Command::ConnectRemoteAccess {
        profile_id: PROFILE.into(),
        profile_revision: 1,
        configuration: input,
    }
}

/// With an address, so that nothing is looked up, and a system that lets no
/// socket out, so that nothing is sent to it.
fn unreachable_server() -> (Arc<FakeHost>, Value) {
    let host = android();
    host.system().protects = false;
    host.system().authority = Some(der(CA));
    let mut document = document(json!({ "port": 443 }));
    document["server"] = "192.0.2.10".into();
    (host, document)
}

#[tokio::test]
async fn the_command_takes_sstp_and_hands_its_apps_to_the_system() {
    for mode in [AppMode::Direct, AppMode::TunnelOnly] {
        let (host, document) = unreachable_server();
        let controller = controller(&host);
        let mut input = input(&document, EVERYTHING);
        input.app_rules = Some(mode);
        input.apps = vec!["org.example.maps".into()];
        ask(&controller, command(input)).await.unwrap();
        let snapshot = wait_for(&controller, failed).await;
        assert_eq!(snapshot.failure, Some(FailureCode::EngineFailed));
        let apps = PackageRules::new(mode, vec!["org.example.maps".into()]);
        let settings = host.system().established[0].clone();
        assert!(apps.is_some() && settings.apps == apps);
        let outside: IpAddr = "2001:db8::7".parse().unwrap();
        assert!(settings.blocked.iter().any(|one| one.contains(&outside)));
        disconnect(&controller).await;
        wait_for(&controller, idle).await;
    }
}

#[tokio::test]
async fn what_the_command_cannot_hold_is_refused() {
    type Change = fn(&mut RemoteAccessInput);
    let changes: [(Change, ErrorCode); 9] = [
        (
            |input| input.apps = vec!["org.example.maps".into()],
            ErrorCode::AppRulesUnavailable,
        ),
        (
            |input| input.app_rules = Some(AppMode::Direct),
            ErrorCode::AppRulesUnavailable,
        ),
        // Everything else would need these destinations, and has no VPN.
        (
            |input| {
                input.app_rules = Some(AppMode::TunnelOnly);
                input.apps = vec!["org.example.maps".into()];
                input.destinations = vec!["10.0.0.0/8".into()];
            },
            ErrorCode::AppRulesUnavailable,
        ),
        (
            |input| input.other_vpns = vec!["tun9".into()],
            ErrorCode::InvalidProfile,
        ),
        // It would have to leave a tunnel that takes everything.
        (
            |input| {
                input.domains = Some(DomainSelection {
                    direct: vec!["example.com".into()],
                    ..Default::default()
                });
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |input| {
                input.dns = Some(DnsChoice {
                    servers: vec!["10.0.0.53".into()],
                    ..Default::default()
                });
            },
            ErrorCode::InvalidProfile,
        ),
        (
            |input| input.password = Zeroizing::default(),
            ErrorCode::InvalidProfile,
        ),
        (
            |input| {
                let mut other: Value = serde_json::from_str(&input.source).unwrap();
                other["protocol"] = "IKEv2".into();
                other["ikev2"] = json!({ "auth": "eapMschapv2" });
                other.as_object_mut().unwrap().remove("sstp");
                input.source = Zeroizing::new(other.to_string());
            },
            ErrorCode::NetworkingUnavailable,
        ),
        (
            |input| {
                let mut other: Value = serde_json::from_str(&input.source).unwrap();
                other["protocol"] = "AnyConnect".into();
                other["openconnect"] = json!({ "port": 443, "signIn": "password" });
                other.as_object_mut().unwrap().remove("sstp");
                input.source = Zeroizing::new(other.to_string());
            },
            ErrorCode::NetworkingUnavailable,
        ),
    ];
    let (host, document) = unreachable_server();
    let controller = controller(&host);
    for (index, (change, expected)) in changes.into_iter().enumerate() {
        let mut input = input(&document, EVERYTHING);
        change(&mut input);
        assert_eq!(
            ask(&controller, command(input)).await.unwrap_err(),
            expected,
            "case {index}"
        );
        pause_between_connects().await;
    }
    assert!(idle(&snapshot(&controller).await));
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn one_engine_at_a_time_holds_the_vpn() {
    let host = phone();
    let (port, _packets) = office(vec![HONEST]);
    let controller = controller(&host);
    start(&controller, request(port, EVERYTHING)).await;
    wait_for(&controller, connected).await;
    let wireguard = connect(profile("10.8.0.2/32", 51820), Some(EVERYTHING), false);
    assert_eq!(
        ask(&controller, wireguard).await.unwrap_err(),
        ErrorCode::Busy
    );
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(status.supported_protocols.contains(&Protocol::SSTP));
    assert!(connected(&status.connection));
    assert_eq!(host.system().established.len(), 2);
}

#[test]
fn the_settings_follow_the_profile_and_the_server() {
    let link = |dns: Vec<Ipv4Addr>| Link {
        address: ADDRESS.parse().unwrap(),
        peer: None,
        dns,
        mtu: 1400,
    };
    let mut own = document(json!({ "port": 443 }));
    own["dnsServers"] = json!(["10.0.0.53"]);
    own["mtu"] = 1300.into();
    let own = on_loopback(input(&own, &["10.0.0.0/8"]));
    let (settings, _) = negotiated_settings(&own, &link(vec![DNS.parse().unwrap()])).unwrap();
    assert_eq!(
        settings.dns_servers,
        ["10.0.0.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        (settings.mtu, settings.routes),
        (1300, networks(&["10.0.0.0/8"]))
    );

    let none = request(443, EVERYTHING);
    assert_eq!(
        negotiated_settings(&none, &link(Vec::new())),
        Err(FailureCode::DnsMissing)
    );
    let ipv6 = request(443, &["2001:db8::/32"]);
    assert_eq!(
        first_settings(&ipv6),
        Err(FailureCode::UnsupportedConfiguration)
    );
}
