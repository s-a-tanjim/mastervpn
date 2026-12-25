//! Names through the whole phone controller: the test is an app at one end of
//! the TUN and the VPN's DNS server at the other. The engines' own tests run
//! [`a_tunnel_name_works`] too.
use super::*;
use crate::mobile::{
    packets::udp,
    tests::{ask, *},
};
use mastervpn_core::{
    connection::model::{ConnectionPhase, ProtectionState},
    domain::message::{TYPE_A, TYPE_AAAA, address_query, address_reply, parse_query as read_query},
    model::{DnsAssignment, DnsChoice, DnsResolver},
};
use mastervpn_ipc::{Command, DomainSelection, ErrorCode};
use std::time::Duration;
use tokio::net::UnixDatagram;

const NAME: &str = "host.example.com";
const RESOLVER: &str = "198.18.0.1:53";
/// The profile's (`profile` of the controller's tests).
const VPN_DNS: &str = "10.8.0.1:53";
const APP: &str = "10.8.0.2:40000";
/// The network's own DNS server, and an address on the Internet.
const NETWORK_DNS: &str = "192.0.2.53";
/// That network's handle.
const NETWORK: i64 = 7;
const REAL: &str = "203.0.113.5";
const REAL_V6: &str = "2001:db8:5::5";
const SPLIT: &[&str] = &["10.8.0.0/24"];

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub(in crate::mobile) fn tunnel_names(names: &[&str]) -> Option<DomainSelection> {
    Some(DomainSelection {
        tunnel: names.iter().map(|name| (*name).into()).collect(),
        ..Default::default()
    })
}

/// WireGuard for these names and lookups.
fn connect_named(
    port: u16,
    destinations: Option<&[&str]>,
    names: Option<DomainSelection>,
    choice: Option<DnsChoice>,
) -> Command {
    let mut command = connect(profile(BOTH_FAMILIES, port), destinations, false);
    if let Command::Connect { domains, dns, .. } = &mut command {
        (*domains, *dns) = (names, choice);
    }
    command
}

fn split() -> Option<DnsChoice> {
    Some(DnsChoice {
        split: true,
        ..Default::default()
    })
}

fn question(name: &str, qtype: u16) -> Vec<u8> {
    address_query(0x4d56, name, qtype).unwrap().1
}

pub(in crate::mobile) fn lookup(app: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    udp(app, at(RESOLVER), &question(name, qtype)).unwrap()
}

/// A device at `own` asks for [`NAME`].
pub(in crate::mobile) fn lookup_from(own: &str) -> Vec<u8> {
    lookup(SocketAddr::new(ip(own), 40_000), NAME, TYPE_A)
}

/// What the VPN's DNS server at `server` says to a packet, if that is a
/// question for it.
pub(in crate::mobile) fn vpn_answer(
    packet: &[u8],
    server: SocketAddr,
    addresses: &[&str],
) -> Option<Vec<u8>> {
    let asked = parse_udp(packet).filter(|asked| asked.destination == server)?;
    let query = read_query(asked.payload).unwrap();
    let addresses: Vec<_> = addresses.iter().map(|text| ip(text)).collect();
    let reply = address_reply(&query, asked.payload, &addresses, 3600);
    udp(server, asked.source, &reply)
}

/// The code and addresses of the resolver's next answer.
pub(in crate::mobile) async fn answered(
    apps: &UnixDatagram,
    app: SocketAddr,
    name: &str,
    qtype: u16,
) -> (u8, Vec<IpAddr>) {
    let packet = receive(apps).await;
    let datagram = parse_udp(&packet).expect("a whole datagram");
    assert_eq!((datagram.source, datagram.destination), (at(RESOLVER), app));
    let query = read_query(&question(name, qtype)).unwrap();
    let answer = inspect_answer(&query, datagram.payload).unwrap();
    let addresses: Vec<_> = answer.addresses.iter().map(|found| found.address).collect();
    for found in &answer.addresses {
        assert!(!in_range(found.address) || answer.ttl(found.record) <= Some(LONGEST_TTL));
    }
    (answer.rcode, addresses)
}

/// An app looks up [`NAME`], which only the tunnel leads to, and talks to it.
/// `network` is the other end of the engine, `own` the device's address there.
/// Returns the address the app was told.
pub(in crate::mobile) async fn a_tunnel_name_works(
    apps: &UnixDatagram,
    network: &UnixDatagram,
    own: &str,
    dns: &str,
) -> IpAddr {
    let app = SocketAddr::new(ip(own), 40_000);
    apps.send(&lookup(app, NAME, TYPE_A)).await.unwrap();
    let asked = receive(network).await;
    let datagram = parse_udp(&asked).expect("a whole datagram");
    assert_eq!(datagram.source.ip(), app.ip());
    assert_eq!(datagram.destination, at(dns));
    assert_eq!(read_query(datagram.payload).unwrap().name().unwrap(), NAME);
    let reply = vpn_answer(&asked, at(dns), &[REAL]).unwrap();
    network.send(&reply).await.unwrap();
    let (code, told) = answered(apps, app, NAME, TYPE_A).await;
    assert_eq!((code, told.len()), (0, 1));
    assert!(in_range(told[0]));

    let service = |address| SocketAddr::new(address, 4433);
    let request = udp(app, service(told[0]), b"request").unwrap();
    apps.send(&request).await.unwrap();
    let real = service(ip(REAL));
    assert_eq!(receive(network).await, udp(app, real, b"request").unwrap());
    network
        .send(&udp(real, app, b"reply").unwrap())
        .await
        .unwrap();
    let reply = udp(service(told[0]), app, b"reply").unwrap();
    assert_eq!(receive(apps).await, reply);
    told[0]
}

/// What an app is told when the VPN's DNS server says that [`NAME`] is at
/// [`REAL_V6`].
pub(in crate::mobile) async fn a_tunnel_names_ipv6(
    apps: &UnixDatagram,
    network: &UnixDatagram,
    own: &str,
    dns: &str,
) -> Vec<IpAddr> {
    let app = SocketAddr::new(ip(own), 40_000);
    apps.send(&lookup(app, NAME, TYPE_AAAA)).await.unwrap();
    let asked = receive(network).await;
    let reply = vpn_answer(&asked, at(dns), &[REAL_V6]).expect("a lookup");
    network.send(&reply).await.unwrap();
    let (code, told) = answered(apps, app, NAME, TYPE_AAAA).await;
    assert_eq!(code, 0);
    told
}

/// A phone, its server and the controller, connected.
async fn connected_to(
    host: &Arc<FakeHost>,
    destinations: Option<&[&str]>,
    names: Option<DomainSelection>,
    choice: Option<DnsChoice>,
) -> (Server, crate::Controller) {
    let server = Server::start().await;
    let controller = controller(host);
    let command = connect_named(server.port().await, destinations, names, choice);
    ask(&controller, command).await.unwrap();
    let snapshot = wait_for(&controller, connected).await;
    assert_eq!(snapshot.protection, ProtectionState::Enforcing);
    (server, controller)
}

/// The network's DNS server, on a port the test may open.
async fn network_dns(host: &FakeHost) -> UdpSocket {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut system = host.system();
    system
        .whereabouts
        .push((ip(NETWORK_DNS), server.local_addr().unwrap()));
    system.underlying.dns_servers = vec![ip(NETWORK_DNS)];
    system.underlying.interface = Some("lo".into());
    system.underlying.handle = Some(NETWORK);
    server
}

/// Answers one question with `addresses`, and says who asked.
async fn answer_once(server: &UdpSocket, addresses: &[&str]) -> SocketAddr {
    let mut message = vec![0; 2048];
    let (length, client) = tokio::time::timeout(SOON, server.recv_from(&mut message))
        .await
        .expect("a question arrives")
        .unwrap();
    let query = read_query(&message[..length]).unwrap();
    let addresses: Vec<_> = addresses.iter().map(|text| ip(text)).collect();
    let reply = address_reply(&query, &message[..length], &addresses, 3600);
    server.send_to(&reply, client).await.unwrap();
    client
}

#[tokio::test]
async fn a_tunnel_name_leads_through_the_tunnel_without_another_declaration() {
    let host = android();
    let names = tunnel_names(&["example.com"]);
    let (server, controller) = connected_to(&host, Some(SPLIT), names, None).await;
    {
        let system = host.system();
        let [settings] = &system.established[..] else {
            panic!("{:?}", system.established);
        };
        // The range is routed before anybody can be told an address of it.
        assert_eq!(settings.dns_servers, [ip("198.18.0.1")]);
        assert_eq!(
            settings.routes,
            networks(&["10.8.0.0/24", "198.18.0.0/15", "fdb3:5c1e:9a47:1::/64"])
        );
    }
    let apps = host.apps();
    let told = a_tunnel_name_works(&apps, &server.network, "10.8.0.2", VPN_DNS).await;
    assert_eq!(told, ip("198.18.0.2"));

    // Another name at the same address, which no rule covers, and IPv6.
    apps.send(&lookup(at(APP), "www.example.com", TYPE_AAAA))
        .await
        .unwrap();
    let asked = receive(&server.network).await;
    let reply = vpn_answer(&asked, at(VPN_DNS), &[REAL_V6]).unwrap();
    server.network.send(&reply).await.unwrap();
    let (_, told) = answered(&apps, at(APP), "www.example.com", TYPE_AAAA).await;
    assert_eq!(told, [ip("fdb3:5c1e:9a47:1::2")]);
    let app = "[fd00::2]:40000";
    let request = udp(at(app), at("[fdb3:5c1e:9a47:1::2]:443"), b"v6").unwrap();
    apps.send(&request).await.unwrap();
    let real = SocketAddr::new(ip(REAL_V6), 443);
    assert_eq!(
        receive(&server.network).await,
        udp(at(app), real, b"v6").unwrap()
    );

    {
        let system = host.system();
        assert_eq!(system.established.len(), 1);
        // WireGuard's socket; no lookup had one.
        assert_eq!(system.protected.len(), 1);
    }
    disconnect(&controller).await;
    wait_for(&controller, idle).await;
    assert!(apps.send(b"closed").await.is_err(), "the TUN is closed");
}

#[tokio::test]
async fn an_answer_of_any_resolver_is_told_with_the_translated_address() {
    let host = android();
    let dns = network_dns(&host).await;
    let names = tunnel_names(&["example.com"]);
    let (server, _controller) = connected_to(&host, Some(SPLIT), names, split()).await;
    let apps = host.apps();
    let told = a_tunnel_name_works(&apps, &server.network, "10.8.0.2", VPN_DNS).await;

    let other = "www.example.org";
    apps.send(&lookup(at(APP), other, TYPE_A)).await.unwrap();
    answer_once(&dns, &[REAL, "203.0.113.6"]).await;
    let (_, addresses) = answered(&apps, at(APP), other, TYPE_A).await;
    assert_eq!(addresses, [told, ip("203.0.113.6")]);

    // Nor can one from outside name an address of the range.
    apps.send(&lookup(at(APP), other, TYPE_A)).await.unwrap();
    answer_once(&dns, &["198.18.0.2", "203.0.113.6"]).await;
    let (_, addresses) = answered(&apps, at(APP), other, TYPE_A).await;
    assert_eq!(addresses, [ip("203.0.113.6")]);
}

#[tokio::test]
async fn the_resolver_answers_only_the_device_and_hands_nothing_on() {
    let host = android();
    let names = tunnel_names(&["example.com"]);
    let (server, _controller) = connected_to(&host, None, names, Some(DnsChoice::default())).await;
    let apps = host.apps();
    let foreign = lookup(at("10.8.0.3:40000"), NAME, TYPE_A);
    let mut fragment = lookup(at(APP), NAME, TYPE_A);
    fragment[6] |= 0x20;
    let quic = udp(at(APP), at("198.18.0.1:853"), b"quic").unwrap();
    let unmapped = udp(at(APP), at("198.18.0.9:443"), b"lost").unwrap();
    let v6 = udp(
        at("[fd00::2]:1"),
        at("[fdb3:5c1e:9a47:1::1]:53"),
        &question(NAME, TYPE_A),
    );
    let ping = packet("10.8.0.2", "198.18.0.1", b"other protocol");
    for silent in [foreign, fragment, quic, unmapped, v6.unwrap(), ping] {
        apps.send(&silent).await.unwrap();
    }
    // Android tries encrypted DNS first; a reset sends it to port 53.
    let mut syn = vec![0xc0, 0, 3, 85, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02];
    syn.extend([0; 6]);
    let mut connection = packet("10.8.0.2", "198.18.0.1", &syn);
    connection[9] = 6;
    apps.send(&connection).await.unwrap();
    let allowed = packet("10.8.0.2", "198.51.100.7", b"allowed");
    apps.send(&allowed).await.unwrap();
    // In order, so anything of the above would have come first.
    assert_eq!(receive(&server.network).await, allowed);
    let reset = receive(&apps).await;
    assert_eq!(addresses(&reset), Some((ip("198.18.0.1"), ip("10.8.0.2"))));
    assert_eq!((reset[9], reset[33]), (6, 0x14));
}

#[tokio::test]
async fn only_the_reply_that_was_asked_for_is_taken() {
    let host = android();
    let names = tunnel_names(&["example.com"]);
    let (server, _controller) = connected_to(&host, Some(SPLIT), names, None).await;
    let apps = host.apps();
    apps.send(&lookup(at(APP), NAME, TYPE_A)).await.unwrap();
    let asked = receive(&server.network).await;
    let datagram = parse_udp(&asked).unwrap();
    let good = vpn_answer(&asked, at(VPN_DNS), &["203.0.113.66"]).unwrap();
    let good = parse_udp(&good).unwrap().payload.to_vec();
    let mut other_id = good.clone();
    other_id[1] ^= 1;
    let mut other_name = good.clone();
    other_name[13] ^= 1;
    let mut not_a_reply = good.clone();
    not_a_reply[2] &= 0x7f;
    let client = datagram.source;
    let port = SocketAddr::new(client.ip(), client.port() ^ 1);
    let ordinary = [
        udp(at(VPN_DNS), client, &other_id).unwrap(),
        udp(at(VPN_DNS), client, &other_name).unwrap(),
        udp(at(VPN_DNS), client, &not_a_reply).unwrap(),
        udp(at("10.8.0.9:53"), client, &good).unwrap(),
        udp(at("10.8.0.1:54"), client, &good).unwrap(),
        udp(at(VPN_DNS), port, &good).unwrap(),
    ];
    // They are packets like any other.
    for forged in ordinary {
        server.network.send(&forged).await.unwrap();
        assert_eq!(receive(&apps).await, forged);
    }
    // Nobody in the tunnel speaks for the resolver, or for a name's address.
    for forged in [RESOLVER, "198.18.0.2:443"] {
        let forged = udp(at(forged), at(APP), &good).unwrap();
        server.network.send(&forged).await.unwrap();
    }
    let reply = vpn_answer(&asked, at(VPN_DNS), &[REAL]).unwrap();
    server.network.send(&reply).await.unwrap();
    let (_, told) = answered(&apps, at(APP), NAME, TYPE_A).await;
    assert_eq!(told, [ip("198.18.0.2")]);
    // Once.
    server.network.send(&reply).await.unwrap();
    assert_eq!(receive(&apps).await, reply);
}

#[tokio::test]
async fn other_names_ask_the_network_through_a_protected_socket() {
    let host = android();
    let dns = network_dns(&host).await;
    let names = tunnel_names(&["example.com"]);
    let (server, controller) = connected_to(&host, Some(SPLIT), names, split()).await;
    let apps = host.apps();
    let other = "www.example.org";
    apps.send(&lookup(at(APP), other, TYPE_A)).await.unwrap();
    let client = answer_once(&dns, &["203.0.113.6"]).await;
    let (code, addresses) = answered(&apps, at(APP), other, TYPE_A).await;
    assert_eq!((code, addresses), (0, vec![ip("203.0.113.6")]));
    {
        let system = host.system();
        assert_eq!(system.protected.last(), Some(&client.port()));
        assert_eq!(system.bound, [(client.port(), NETWORK)]);
        // Protected before it was connected.
        assert!(system.at_protect.iter().all(|(connected, _)| !connected));
    }
    // With the session's next sample.
    wait_for(&controller, |snapshot| {
        let dns = snapshot.routing.as_ref().and_then(|all| all.dns.as_ref());
        dns.is_some_and(|dns| dns.tunnel.len() == 1 && dns.direct[0].answered == 1)
    })
    .await;

    // Refused, nothing is sent, and nobody else is asked.
    host.system().protects = false;
    apps.send(&lookup(at(APP), other, TYPE_A)).await.unwrap();
    let (code, addresses) = answered(&apps, at(APP), other, TYPE_A).await;
    assert_eq!((code, addresses), (RCODE_SERVFAIL, Vec::new()));
    // Nor where it cannot be tied to the network whose server it is.
    host.system().protects = true;
    host.system().underlying.handle = Some(8);
    apps.send(&lookup(at(APP), other, TYPE_A)).await.unwrap();
    let (code, _) = answered(&apps, at(APP), other, TYPE_A).await;
    assert_eq!(code, RCODE_SERVFAIL);
    assert!(dns.try_recv(&mut [0; 512]).is_err());
    let allowed = packet("10.8.0.2", "10.8.0.7", b"allowed");
    apps.send(&allowed).await.unwrap();
    assert_eq!(receive(&server.network).await, allowed);
}

/// In a split tunnel a direct name's address needs no route, unless a tunnel
/// name has it too.
#[tokio::test]
async fn a_direct_name_of_a_split_tunnel_keeps_its_real_address() {
    let host = android();
    let dns = network_dns(&host).await;
    let names = Some(DomainSelection {
        tunnel: vec!["example.com".into()],
        direct: vec!["video.test".into()],
        fixed: vec![SPLIT[0].into()],
    });
    let (server, _controller) = connected_to(&host, Some(SPLIT), names, split()).await;
    let apps = host.apps();
    let ask_direct = async || {
        let question = lookup(at(APP), "video.test", TYPE_A);
        apps.send(&question).await.unwrap();
        answer_once(&dns, &[REAL]).await;
        answered(&apps, at(APP), "video.test", TYPE_A).await
    };
    assert_eq!(ask_direct().await, (0, vec![ip(REAL)]));
    let told = a_tunnel_name_works(&apps, &server.network, "10.8.0.2", VPN_DNS).await;
    assert_eq!(ask_direct().await, (0, vec![told]));
}

#[test]
fn an_address_of_the_range_from_the_server_is_refused() {
    let assigned = |address: &str| TunnelSettings {
        addresses: networks(&[address]),
        routes: Vec::new(),
        blocked: Vec::new(),
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        mtu: 1420,
        apps: None,
    };
    let refused = Err(FailureCode::UnsupportedConfiguration);
    let dns = [ip(NETWORK_DNS)];
    assert_eq!(require_apart(&assigned("198.51.100.7/32"), &dns), Ok(()));
    assert_eq!(require_apart(&assigned("198.19.0.7/32"), &dns), refused);
    let inside = [ip("198.18.0.53")];
    assert_eq!(
        require_apart(&assigned("198.51.100.7/32"), &inside),
        refused
    );
}

#[tokio::test]
async fn a_new_network_brings_its_own_dns_servers() {
    let host = android();
    let first = network_dns(&host).await;
    let names = tunnel_names(&["example.com"]);
    let (_server, controller) = connected_to(&host, Some(SPLIT), names, split()).await;
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    {
        let mut system = host.system();
        let there = second.local_addr().unwrap();
        system.whereabouts.push((ip("198.51.100.53"), there));
        system.underlying.dns_servers = vec![ip("198.51.100.53")];
    }
    controller.network_changed();
    wait_for(&controller, |snapshot| {
        let dns = snapshot.routing.as_ref().and_then(|all| all.dns.as_ref());
        dns.is_some_and(|dns| dns.direct[0].address == "198.51.100.53")
    })
    .await;
    let apps = host.apps();
    apps.send(&lookup(at(APP), "www.example.org", TYPE_A))
        .await
        .unwrap();
    answer_once(&second, &["203.0.113.6"]).await;
    let (code, _) = answered(&apps, at(APP), "www.example.org", TYPE_A).await;
    assert_eq!(code, 0);
    assert!(first.try_recv(&mut [0; 512]).is_err());
}

/// Without waiting for the next full look at the session, which takes the new
/// network's.
#[tokio::test]
async fn the_servers_of_a_network_are_forgotten_as_soon_as_it_is_left() {
    let system = android();
    let changes = watch::Sender::new(());
    let host: Arc<dyn TunnelHost> = system.clone();
    let (_apps, _tun, state, names, _path) = alone_on(&host, &changes).await;
    let network = &names.network;
    let servers = || state.direct_addresses().into_iter().collect::<Vec<_>>();
    let server = ip(NETWORK_DNS);
    let mut home = Underlying {
        online: true,
        dns_servers: vec![server],
        handle: Some(NETWORK),
        ..Default::default()
    };
    take_servers(&state, &home);
    *network.held() = home.handle;
    assert_eq!(network.of(server).unwrap(), Some(NETWORK));

    // The other network cannot carry names, so nothing takes their place.
    home.addresses = networks(&["198.18.7.7/24"]);
    system.system().underlying = home;
    changes.send_replace(());
    tokio::time::timeout(SOON, async {
        while !servers().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(network.of(server).is_err());
}

#[tokio::test]
async fn blocked_names_exist_nowhere_and_an_added_resolver_is_asked() {
    let host = android();
    let added = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let there = added.local_addr().unwrap();
    host.system().whereabouts.push((ip("198.51.100.99"), there));
    let choice = DnsChoice {
        block_app_dns: true,
        resolvers: vec![DnsResolver {
            id: "home".into(),
            addresses: vec!["198.51.100.99".into()],
            exit: DomainExit::Direct,
        }],
        assignments: vec![
            DnsAssignment {
                resolver: "blocked".into(),
                patterns: vec!["ads.example.org".into()],
            },
            DnsAssignment {
                resolver: "home".into(),
                patterns: vec!["nas.example.org".into()],
            },
        ],
        ..Default::default()
    };
    // Also in a session that takes everything, which has no name rules.
    let (server, _controller) = connected_to(&host, None, None, Some(choice)).await;
    let apps = host.apps();
    for name in ["dns.google", "ads.example.org"] {
        apps.send(&lookup(at(APP), name, TYPE_A)).await.unwrap();
        let (code, _) = answered(&apps, at(APP), name, TYPE_A).await;
        assert_eq!(code, 3, "{name}");
    }
    let nas = "nas.example.org";
    apps.send(&lookup(at(APP), nas, TYPE_A)).await.unwrap();
    answer_once(&added, &["203.0.113.9"]).await;
    let (_, told) = answered(&apps, at(APP), nas, TYPE_A).await;
    // The tunnel takes that address already.
    assert_eq!(told, [ip("203.0.113.9")]);
    let allowed = packet("10.8.0.2", "198.51.100.7", b"allowed");
    apps.send(&allowed).await.unwrap();
    assert_eq!(receive(&server.network).await, allowed);
}

/// What the tunnel has no address for is kept from the apps, which then use
/// the other family.
#[tokio::test]
async fn an_address_the_tunnel_cannot_carry_is_told_to_nobody() {
    let host = android();
    let server = Server::start().await;
    let controller = controller(&host);
    let mut command = connect(
        profile("10.8.0.2/32", server.port().await),
        Some(SPLIT),
        false,
    );
    if let Command::Connect { domains, .. } = &mut command {
        *domains = tunnel_names(&["example.com"]);
    }
    ask(&controller, command).await.unwrap();
    wait_for(&controller, connected).await;
    assert_eq!(
        host.system().established[0].routes,
        networks(&["10.8.0.0/24", "198.18.0.0/15"])
    );
    let apps = host.apps();
    apps.send(&lookup(at(APP), NAME, TYPE_AAAA)).await.unwrap();
    let asked = receive(&server.network).await;
    let reply = vpn_answer(&asked, at(VPN_DNS), &[REAL_V6]).unwrap();
    server.network.send(&reply).await.unwrap();
    let (code, told) = answered(&apps, at(APP), NAME, TYPE_AAAA).await;
    assert_eq!((code, told), (0, Vec::new()));
}

/// Each leads to the device, its link, or over IPv4 to the real host: nothing
/// that the TUN's routes hold.
#[tokio::test]
async fn an_address_that_no_route_holds_is_not_told_for_a_tunnel_name() {
    let host = android();
    let dns = network_dns(&host).await;
    let names = tunnel_names(&["example.com"]);
    let (server, _controller) = connected_to(&host, Some(SPLIT), names, split()).await;
    let apps = host.apps();
    let around_v4 = ["127.0.0.1", "169.254.7.7", "0.0.0.0"];
    let around_v6 = ["::ffff:203.0.113.5", "::ffff:198.18.0.2", "fe80::1", "::1"];
    let cases = [
        (TYPE_A, &around_v4[..], REAL, "198.18.0.2"),
        (TYPE_AAAA, &around_v6[..], REAL_V6, "fdb3:5c1e:9a47:1::2"),
    ];
    for (qtype, around, real, instead) in cases {
        let all: Vec<&str> = around.iter().copied().chain([real]).collect();
        apps.send(&lookup(at(APP), NAME, qtype)).await.unwrap();
        let asked = receive(&server.network).await;
        let reply = vpn_answer(&asked, at(VPN_DNS), &all).unwrap();
        server.network.send(&reply).await.unwrap();
        let (code, told) = answered(&apps, at(APP), NAME, qtype).await;
        assert_eq!((code, told), (0, vec![ip(instead)]));
    }

    // Of any other name they are what its owner says, but not where the IPv4
    // address has another in its place.
    let other = "www.example.org";
    apps.send(&lookup(at(APP), other, TYPE_AAAA)).await.unwrap();
    answer_once(&dns, &["::ffff:203.0.113.5", "::ffff:203.0.113.6", "::1"]).await;
    let (_, told) = answered(&apps, at(APP), other, TYPE_AAAA).await;
    assert_eq!(told, ["::ffff:203.0.113.6", "::1"].map(ip));
}

#[tokio::test]
async fn private_dns_refuses_a_session_with_names_and_ends_one() {
    let host = android();
    host.system().underlying.private_dns = true;
    let server = Server::start().await;
    let controller = controller(&host);
    let port = server.port().await;
    let named = || connect_named(port, Some(SPLIT), tunnel_names(&["example.com"]), None);
    ask(&controller, named()).await.unwrap();
    let refused = wait_for(&controller, failed).await;
    assert_failed_cleanly(&refused, FailureCode::PrivateDns);
    assert!(host.system().established.is_empty());
    disconnect(&controller).await;
    wait_for(&controller, idle).await;

    // One without names goes on as ever.
    pause_between_connects().await;
    ask(&controller, connect_named(port, Some(SPLIT), None, None))
        .await
        .unwrap();
    wait_for(&controller, connected).await;
    disconnect(&controller).await;
    wait_for(&controller, idle).await;

    pause_between_connects().await;
    host.system().underlying.private_dns = false;
    ask(&controller, named()).await.unwrap();
    wait_for(&controller, connected).await;
    host.system().underlying.private_dns = true;
    controller.network_changed();
    let ended = wait_for(&controller, |snapshot| {
        snapshot.phase == ConnectionPhase::Failed && !snapshot.cleanup_required
    })
    .await;
    assert_eq!(ended.failure, Some(FailureCode::PrivateDns));
    // Lookups fail, rather than leave by another way.
    assert_eq!(ended.protection, ProtectionState::Blocking);
}

#[tokio::test]
async fn a_network_in_the_range_refuses_the_session() {
    let host = android();
    host.system().underlying.addresses = networks(&["198.18.7.7/24"]);
    let controller = controller(&host);
    let names = tunnel_names(&["example.com"]);
    ask(&controller, connect_named(51820, Some(SPLIT), names, None))
        .await
        .unwrap();
    let refused = wait_for(&controller, failed).await;
    assert_failed_cleanly(&refused, FailureCode::UnsupportedConfiguration);
    assert!(host.system().established.is_empty());
}

#[tokio::test]
async fn a_network_in_the_range_blocks_a_session_until_the_device_is_on_another() {
    let host = android();
    let names = tunnel_names(&["example.com"]);
    let (server, controller) = connected_to(&host, Some(SPLIT), names, None).await;
    let home = host.system().underlying.addresses.clone();
    host.system().underlying.addresses = networks(&["198.18.7.7/24"]);
    controller.network_changed();
    wait_for(&controller, |snapshot| snapshot.retry_count == 1).await;
    // Longer than an attempt would take, and none is used up.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let waiting = snapshot(&controller).await;
    assert_eq!(waiting.phase, ConnectionPhase::Preparing);
    assert_eq!(waiting.protection, ProtectionState::Blocking);
    assert_eq!(waiting.retry_count, 1);

    host.system().underlying.addresses = home;
    controller.network_changed();
    let back = wait_for(&controller, connected).await;
    assert_eq!(back.protection, ProtectionState::Enforcing);
    let apps = host.apps();
    a_tunnel_name_works(&apps, &server.network, "10.8.0.2", VPN_DNS).await;
    let system = host.system();
    assert_eq!((system.established.len(), system.released), (1, 0));
}

#[tokio::test]
async fn a_system_that_tells_no_networks_gets_no_names() {
    let host = android();
    host.system().tells_no_networks = true;
    let first = controller(&host);
    let names = || tunnel_names(&["example.com"]);
    ask(&first, connect_named(51820, Some(SPLIT), names(), None))
        .await
        .unwrap();
    let refused = wait_for(&first, failed).await;
    assert_failed_cleanly(&refused, FailureCode::EngineFailed);
    assert!(host.system().established.is_empty());

    let host = android();
    let (_server, controller) = connected_to(&host, Some(SPLIT), names(), None).await;
    host.system().tells_no_networks = true;
    controller.network_changed();
    let ended = wait_for(&controller, |snapshot| {
        snapshot.phase == ConnectionPhase::Failed && !snapshot.cleanup_required
    })
    .await;
    assert_eq!(ended.failure, Some(FailureCode::EngineFailed));
    assert_eq!(ended.protection, ProtectionState::Blocking);
}

#[tokio::test]
async fn what_a_phone_could_only_ignore_is_refused_at_connect() {
    let host = android();
    let controller = controller(&host);
    let direct = |fixed: &[&str]| {
        Some(DomainSelection {
            direct: vec!["example.com".into()],
            fixed: fixed.iter().map(|one| (*one).into()).collect(),
            ..Default::default()
        })
    };
    let tunneled = || tunnel_names(&["example.com"]);
    type Case<'a> = (Option<&'a [&'a str]>, Option<DomainSelection>);
    let refused: [Case; 6] = [
        // Direct names under a tunnel that takes everything else, or some of
        // the Internet for another reason than a wire.
        (None, direct(&[])),
        (Some(&["0.0.0.0/0", "::/0"]), direct(&[])),
        (Some(&["203.0.113.0/24"]), direct(&[])),
        // A part of a range, or something that has all of one.
        (Some(&["198.18.0.0/16"]), tunneled()),
        (Some(&["198.19.4.0/24"]), tunneled()),
        (Some(&["fdb3:5c1e:9a47::/48"]), tunneled()),
    ];
    for (index, (destinations, names)) in refused.into_iter().enumerate() {
        let command = connect_named(51820, destinations, names, None);
        let result = ask(&controller, command).await;
        assert_eq!(result.unwrap_err(), ErrorCode::InvalidProfile, "{index}");
        pause_between_connects().await;
    }
    let resolver = DnsChoice {
        resolvers: vec![DnsResolver {
            id: "inside".into(),
            addresses: vec!["198.18.4.4".into()],
            exit: DomainExit::Tunnel,
        }],
        fallback: Some("inside".into()),
        ..Default::default()
    };
    let command = connect_named(51820, Some(SPLIT), None, Some(resolver));
    let result = ask(&controller, command).await;
    assert_eq!(result.unwrap_err(), ErrorCode::InvalidProfile);
    pause_between_connects().await;
    // Apps that use only the tunnel have nothing outside it.
    let mut command = connect_named(51820, None, None, split());
    if let Command::Connect {
        app_rules, apps, ..
    } = &mut command
    {
        *app_rules = Some(AppMode::TunnelOnly);
        apps.push("org.example.maps".into());
    }
    let result = ask(&controller, command).await;
    assert_eq!(result.unwrap_err(), ErrorCode::InvalidProfile);
    assert!(host.system().established.is_empty());

    // By hand, each stays where it is wired.
    pause_between_connects().await;
    let wired = ["203.0.113.0/25", "203.0.113.128/25"];
    let command = connect_named(51820, Some(&wired), direct(&wired), None);
    ask(&controller, command).await.unwrap();
}

#[tokio::test]
async fn iphones_list_none_of_this_and_refuse_it() {
    let host = FakeHost::new();
    let controller = controller(&host);
    let status = ask(&controller, Command::Status {}).await.unwrap();
    assert!(status.supported_features.is_empty());
    let block = Some(DnsChoice {
        block_app_dns: true,
        ..Default::default()
    });
    for (names, choice) in [
        (tunnel_names(&["example.com"]), None),
        (None, split()),
        (None, block),
    ] {
        let command = connect_named(51820, Some(SPLIT), names, choice);
        let result = ask(&controller, command).await;
        assert_eq!(result.unwrap_err(), ErrorCode::InvalidProfile);
        pause_between_connects().await;
    }
}

async fn alone() -> (
    UnixDatagram,
    Arc<OpenTun>,
    Arc<DomainState>,
    PhoneNames,
    NamesPath,
) {
    let host: Arc<dyn TunnelHost> = android();
    alone_on(&host, &watch::Sender::new(())).await
}

/// The names side alone on a TUN, without an engine.
async fn alone_on(
    host: &Arc<dyn TunnelHost>,
    changes: &watch::Sender<()>,
) -> (
    UnixDatagram,
    Arc<OpenTun>,
    Arc<DomainState>,
    PhoneNames,
    NamesPath,
) {
    use crate::mobile::{Tun, TunDescriptor};
    use mastervpn_core::{
        domain::{Carriable, DomainRules},
        policy::RoutePlan,
    };
    let (apps, tun) = UnixDatagram::pair().unwrap();
    let tun = Tun {
        descriptor: TunDescriptor::Owned(tun.into_std().unwrap().into()),
        family_header: false,
    };
    let tun = Arc::new(OpenTun::new(tun).unwrap());
    let own = networks(&["10.8.0.2/32"]);
    let rules = DomainRules::compile(&["example.com".into()], &[], &[]).unwrap();
    let carriable = Carriable::new(&own, None);
    let state = DomainState::with_lookup(
        rules,
        RoutePlan::names_only(),
        Some(carriable),
        Default::default(),
    );
    let settings = TunnelSettings {
        addresses: own,
        routes: Vec::new(),
        blocked: Vec::new(),
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        mtu: 1420,
        apps: None,
    };
    let settings = with_resolver(settings, &state);
    let dns = [ip("10.8.0.1")];
    let changes = changes.subscribe();
    let (names, path) = PhoneNames::start(&state, host, &tun, &settings, &dns, &changes)
        .await
        .unwrap();
    (apps, tun, state, names, path)
}

#[tokio::test]
async fn a_resolver_that_ended_is_noticed_and_a_stopped_one_lets_the_tun_go() {
    let (_apps, tun, _state, names, _path) = alone().await;
    assert_eq!(names.require_running(), Ok(()));
    names.stop().await;
    assert_eq!(Arc::strong_count(&tun), 1);

    let (_apps, _tun, _state, names, _path) = alone().await;
    names.server.abort();
    tokio::time::timeout(SOON, async {
        while names.require_running().is_ok() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let failed = Err(FailureCode::PolicyVerificationFailed);
    assert_eq!(names.check().await, failed);
}

#[tokio::test]
async fn an_address_that_was_given_up_passes_nothing_either_way() {
    let (_apps, _tun, state, _names, path) = alone().await;
    let real = SocketAddr::new(ip(REAL), 443);
    let told = at("198.18.0.2:443");
    assert!(state.translation().assign(real.ip()));
    let mut out = udp(at(APP), told, b"out").unwrap();
    let mut back = udp(real, at(APP), b"back").unwrap();
    assert_eq!(path.gate.outbound(&mut out.clone()), Way::Tunnel);
    assert!(path.gate.inbound(&mut back.clone()));
    state.translation().hold(real.ip());
    assert_eq!(path.gate.outbound(&mut out), Way::Taken);
    assert!(!path.gate.inbound(&mut back));
}

#[tokio::test]
async fn an_address_learned_but_never_applied_is_translated_by_the_next_attempt() {
    let (_apps, _tun, state, names, _path) = alone().await;
    names.stop().await;
    state.lock().await.record(Placement::Tunnel, ip(REAL));
    state.lock().await.record(Placement::Held, ip(REAL_V6));
    restore(&state).await;
    use mastervpn_core::domain::message::Readdressed;
    let told = |real| state.translation().for_apps(ip(real));
    assert_eq!(told(REAL), Readdressed::Instead(ip("198.18.0.2")));
    assert_eq!(told(REAL_V6), Readdressed::Withheld);
}

#[tokio::test]
async fn waiting_lookups_are_bounded_and_forgotten() {
    let (_apps, _tun, _state, _names, path) = alone().await;
    let gate = &path.gate;
    let query = read_query(&question(NAME, TYPE_A)).unwrap();
    let register = || gate.register(ip("10.8.0.2"), at(VPN_DNS), 7, query.clone());
    let waiting: Vec<_> = std::iter::from_fn(register).take(MAX_WAITING + 1).collect();
    assert_eq!(waiting.len(), MAX_WAITING);
    drop(waiting);
    assert!(gate.waiting().is_empty());
}

#[tokio::test]
async fn a_finished_lookup_does_not_forget_a_later_one_at_its_port() {
    let (_apps, _tun, _state, _names, path) = alone().await;
    let gate = &path.gate;
    let query = read_query(&question(NAME, TYPE_A)).unwrap();
    let register = || {
        gate.register(ip("10.8.0.2"), at(VPN_DNS), 7, query.clone())
            .unwrap()
    };
    let (first, client, _answered) = register();
    // Its reply frees the port, which the next one takes.
    gate.waiting().remove(&client.port()).unwrap();
    let (second, other, _answered) = register();
    let mut moved = gate.waiting().remove(&other.port()).unwrap();
    moved.client = client;
    gate.waiting().insert(client.port(), moved);
    drop(first);
    assert!(gate.waiting().contains_key(&client.port()));
    drop(second);
}

#[tokio::test(start_paused = true)]
async fn a_silent_resolver_fails_the_lookup() {
    let (apps, _tun, _state, _names, mut path) = alone().await;
    // Nobody reads the TUN here.
    let mut question = lookup(at(APP), NAME, TYPE_A);
    assert_eq!(path.gate.outbound(&mut question), Way::Taken);
    let asked = path.made.recv().await.unwrap();
    assert!(vpn_answer(&asked, at(VPN_DNS), &[]).is_some());
    let mut packet = vec![0; 2048];
    let length = apps.recv(&mut packet).await.unwrap();
    let reply = parse_udp(&packet[..length]).unwrap();
    assert_eq!(reply.payload[3] & 0xf, RCODE_SERVFAIL);
    assert!(path.gate.waiting().is_empty());
    assert!(path.made.try_recv().is_err());
}
