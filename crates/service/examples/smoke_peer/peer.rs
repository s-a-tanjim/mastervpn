//! A WireGuard server with one client and a network of two addresses behind it,
//! all of it inside this process. It counts what the client sends into the
//! tunnel, answers ICMP echo requests to both addresses and DNS queries to the
//! first, and drops the rest. The phones' controller is tested against it in
//! `src/mobile/tests.rs`.
use gotatun::{
    device::{self, Device},
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::socket::UdpSocketFactory,
    x25519::{PublicKey, StaticSecret},
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io, iter,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;

// Documentation addresses (RFC 5737).
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
/// The one address that a name leads to, and that name.
const NAMED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const NAME: &str = "peer.smoke.example";
const MTU: u16 = 1380;

const ICMP: u8 = 1;
const UDP: u8 = 17;
const IPV4_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const DNS_HEADER: usize = 12;
const DNS_PORT: u16 = 53;

/// The client's profile. It has no IPv6, which its full tunnel then blocks.
pub fn profile(client_private: &str, server_public: &str, endpoint: SocketAddr) -> String {
    format!(
        "[Interface]\nPrivateKey = {client_private}\nAddress = {CLIENT}/32\nDNS = {SERVER}\n\
         MTU = {MTU}\n\n[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}\n\
         AllowedIPs = 0.0.0.0/0\n"
    )
}

/// How many packets of a protocol came for an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Arrived {
    pub to: IpAddr,
    pub protocol: u8,
    pub packets: u64,
}

type Counts = Arc<Mutex<BTreeMap<(IpAddr, u8), u64>>>;

pub struct Peer {
    counts: Counts,
    /// Runs until it is dropped.
    _device: Device<(UdpSocketFactory, Inbound, Outbound)>,
}

impl Peer {
    /// On every interface of the computer, for a phone in its network.
    pub async fn start(
        server_private: [u8; 32],
        client_public: [u8; 32],
        port: u16,
    ) -> Result<Self, device::Error> {
        let counts = Counts::default();
        let (replies, outbound) = mpsc::unbounded_channel();
        let inbound = Inbound {
            counts: counts.clone(),
            replies,
        };
        let client = device::Peer::new(PublicKey::from(client_public))
            .with_allowed_ip(IpAddr::from(CLIENT).into());
        let device = device::build()
            .with_default_udp()
            .with_ip_pair(inbound, Outbound(outbound))
            .with_private_key(StaticSecret::from(server_private))
            .with_listen_port(port)
            .with_peer(client)
            .build()
            .await?;
        Ok(Self {
            counts,
            _device: device,
        })
    }

    pub fn arrived(&self) -> Vec<Arrived> {
        let counts = self.counts.lock().unwrap();
        let all = counts.iter();
        all.map(|(&(to, protocol), &packets)| Arrived {
            to,
            protocol,
            packets,
        })
        .collect()
    }
}

/// What the client sends into the tunnel.
struct Inbound {
    counts: Counts,
    replies: mpsc::UnboundedSender<Vec<u8>>,
}

impl IpSend for Inbound {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        if let Some(kind) = kind(&packet) {
            *self.counts.lock().unwrap().entry(kind).or_default() += 1;
        }
        if let Some(reply) = answer(&packet) {
            let _ = self.replies.send(reply);
        }
        Ok(())
    }
}

/// The answers on their way to the client.
struct Outbound(mpsc::UnboundedReceiver<Vec<u8>>);

impl IpRecv for Outbound {
    async fn recv<'a>(
        &'a mut self,
        _: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let reply = self.0.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
        let packet = Packet::copy_from(&reply[..])
            .try_into_ip()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(iter::once(packet))
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(MTU)
    }
}

/// A packet's destination and protocol, for IPv6 the first next header.
fn kind(packet: &[u8]) -> Option<(IpAddr, u8)> {
    match packet.first()? >> 4 {
        4 => Some((bytes::<4>(packet, 16)?.into(), *packet.get(9)?)),
        6 => Some((bytes::<16>(packet, 24)?.into(), *packet.get(6)?)),
        _ => None,
    }
}

fn answer(packet: &[u8]) -> Option<Vec<u8>> {
    // Neither ping nor a resolver sends IPv4 options.
    if *packet.first()? != 0x45 {
        return None;
    }
    let destination = Ipv4Addr::from(bytes::<4>(packet, 16)?);
    let body = packet.get(IPV4_HEADER..)?;
    let reply = match (packet[9], destination) {
        (ICMP, SERVER | NAMED) => echo_reply(body)?,
        (UDP, SERVER) => dns_reply(body)?,
        _ => return None,
    };
    let length = (IPV4_HEADER + reply.len()) as u16;
    let mut header = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, packet[9], 0, 0];
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header.extend(destination.octets());
    header.extend(bytes::<4>(packet, 12)?);
    let sum = checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header.extend(reply);
    Some(header)
}

fn echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    if request.len() < 8 || request[..2] != [8, 0] {
        return None;
    }
    let mut reply = request.to_vec();
    reply[0] = 0;
    reply[2..4].fill(0);
    let sum = checksum(&reply);
    reply[2..4].copy_from_slice(&sum.to_be_bytes());
    Some(reply)
}

/// `NAME` has one IPv4 address and nothing else; no other name exists.
fn dns_reply(datagram: &[u8]) -> Option<Vec<u8>> {
    if bytes::<2>(datagram, 2)? != DNS_PORT.to_be_bytes() {
        return None;
    }
    let query = datagram.get(UDP_HEADER..)?;
    let (name, end) = question(query)?;
    let known = name.eq_ignore_ascii_case(NAME);
    let answers = u8::from(known && query[end - 4..end] == [0, 1, 0, 1]);
    let mut reply = datagram[2..4].to_vec();
    reply.extend(&datagram[..2]);
    // The length; IPv4 allows a datagram without a checksum.
    reply.extend([0; 4]);
    reply.extend(&query[..2]);
    // A response, recursion available; without the name NXDOMAIN.
    reply.extend([0x80 | (query[2] & 1), if known { 0x80 } else { 0x83 }]);
    reply.extend([0, 1, 0, answers, 0, 0, 0, 0]);
    reply.extend(&query[DNS_HEADER..end]);
    if answers > 0 {
        // A pointer to the question's name, A, IN, for 60 s, 4 bytes.
        reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend(NAMED.octets());
    }
    let length = reply.len() as u16;
    reply[4..6].copy_from_slice(&length.to_be_bytes());
    Some(reply)
}

/// The name of a query's one question, and where the question ends.
fn question(query: &[u8]) -> Option<(String, usize)> {
    if query.len() < DNS_HEADER || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut labels = Vec::new();
    let mut at = DNS_HEADER;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(query.get(at..at + length)?).into_owned());
        at += length;
    }
    let end = at + 4;
    (query.len() >= end).then(|| (labels.join("."), end))
}

fn checksum(data: &[u8]) -> u16 {
    let words = data.chunks(2);
    let mut sum: u32 = words
        .map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn bytes<const LENGTH: usize>(packet: &[u8], at: usize) -> Option<[u8; LENGTH]> {
    packet.get(at..at + LENGTH)?.try_into().ok()
}
