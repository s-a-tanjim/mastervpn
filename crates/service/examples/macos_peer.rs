//! A WireGuard peer for the macOS smoke test (`scripts/macos/smoke.py`).
//!
//! Listens on the given UDP port and answers handshakes from one client. Its
//! DNS server, 198.51.100.1 inside the tunnel, answers every A query with
//! 198.18.77.1 and every other query with no records, and appends each name
//! it is asked to `dns-log`. Every other packet is dropped. It generates both
//! key pairs, writes the client's profile to the given path, and prints
//! nothing secret. Not shipped.
//!
//!     macos_peer <udp-port> <client-profile-path> <dns-log>
#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use gotatun::{
        device::{Peer, build},
        packet::{Ip, Packet, PacketBufPool},
        tun::{IpRecv, IpSend, MtuWatcher},
        x25519::{PublicKey, StaticSecret},
    };
    use std::{io, io::Read, iter, path::PathBuf};
    use tokio::sync::mpsc;

    /// Packets the client sends into the tunnel: DNS queries are answered.
    struct Inbound {
        replies: mpsc::UnboundedSender<Vec<u8>>,
        log: PathBuf,
    }
    impl IpSend for Inbound {
        async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
            let bytes = packet.into_bytes();
            if let Some((name, reply)) = answer(bytes.as_ref()) {
                use std::io::Write;
                let mut log = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&self.log)?;
                writeln!(log, "{name}")?;
                let _ = self.replies.send(reply);
            }
            Ok(())
        }
    }
    /// Replies going back to the client.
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
            MtuWatcher::new(1420)
        }
    }

    /// The queried name and an IPv4/UDP reply, for a DNS query to the
    /// peer's server.
    fn answer(packet: &[u8]) -> Option<(String, Vec<u8>)> {
        let header = usize::from(packet.first()? & 0x0f) * 4;
        if packet[0] >> 4 != 4
            || packet.get(9) != Some(&17)
            || packet.get(16..20)? != [198, 51, 100, 1]
        {
            return None;
        }
        let udp = packet.get(header..)?;
        if udp.get(2..4)? != [0, 53] {
            return None;
        }
        let query = udp.get(8..)?;
        if query.len() < 12 || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
            return None;
        }
        // The question: labels, then type and class.
        let mut at = 12;
        let mut labels = Vec::new();
        loop {
            let length = usize::from(*query.get(at)?);
            at += 1;
            if length == 0 {
                break;
            }
            if length > 63 {
                return None;
            }
            labels.push(String::from_utf8_lossy(query.get(at..at + length)?).to_ascii_lowercase());
            at += length;
        }
        let question = query.get(12..at + 4)?;
        let a_record = query.get(at..at + 2)? == [0, 1];
        let mut dns = Vec::with_capacity(64);
        dns.extend_from_slice(&query[0..2]);
        // A response, recursion desired and available, no error.
        dns.extend_from_slice(&[
            0x80 | (query[2] & 0x01),
            0x80,
            0,
            1,
            0,
            u8::from(a_record),
            0,
            0,
            0,
            0,
        ]);
        dns.extend_from_slice(question);
        if a_record {
            // Name pointer, A, IN, TTL 60, 198.18.77.1 (RFC 2544 benchmarking).
            dns.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 77, 1]);
        }
        let udp_length = 8 + dns.len();
        let total = 20 + udp_length;
        let mut reply = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0x40,
            0,
            64,
            17,
            0,
            0,
        ];
        reply.extend_from_slice(&packet[16..20]);
        reply.extend_from_slice(&packet[12..16]);
        let mut sum: u32 = reply
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        reply[10..12].copy_from_slice(&checksum.to_be_bytes());
        // Ports swapped; no UDP checksum, which IPv4 allows.
        reply.extend_from_slice(&udp[2..4]);
        reply.extend_from_slice(&udp[0..2]);
        reply.extend_from_slice(&[(udp_length >> 8) as u8, udp_length as u8, 0, 0]);
        reply.extend_from_slice(&dns);
        Some((labels.join("."), reply))
    }

    fn random_key() -> io::Result<[u8; 32]> {
        let mut key = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
        Ok(key)
    }

    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().ok_or("missing port")?.parse()?;
    let path = args.next().ok_or("missing profile path")?;
    let log = PathBuf::from(args.next().ok_or("missing DNS log path")?);

    let server = StaticSecret::from(random_key()?);
    let client = StaticSecret::from(random_key()?);
    let server_public = PublicKey::from(&server);
    let client_public = PublicKey::from(&client);

    // Documentation ranges only (RFC 5737, RFC 3849).
    let profile = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 198.51.100.2/32, 2001:db8::2/128\nDNS = 198.51.100.1, corp.example\nMTU = 1380\n\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 5\n",
        STANDARD.encode(client.to_bytes()),
        STANDARD.encode(server_public.as_bytes()),
    );
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?
            .write_all(profile.as_bytes())?;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (replies, outbound) = mpsc::unbounded_channel();
        let mut device = build()
            .with_default_udp()
            .with_ip_pair(Inbound { replies, log }, Outbound(outbound))
            .with_private_key(server)
            .with_listen_port(port)
            .with_peer(
                Peer::new(client_public)
                    .with_allowed_ip(ipnetwork::IpNetwork::new("198.51.100.2".parse()?, 32)?),
            )
            .build()
            .await?;
        println!("ready");
        device.wait().await;
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("This test peer is built for macOS only.");
}
