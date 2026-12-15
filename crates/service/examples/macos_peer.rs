//! A WireGuard peer for the macOS smoke test (`scripts/macos/smoke.py`).
//!
//! Listens on the given UDP port, answers handshakes from one client, and
//! drops every packet it is sent. It generates both key pairs, writes the
//! client's profile to the given path, and prints nothing secret. Not shipped.
//!
//!     macos_peer <udp-port> <client-profile-path>
#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use gotatun::{
        device::{Peer, build},
        packet::{Ip, Packet, PacketBufPool},
        tun::{IpRecv, IpSend, MtuWatcher},
        x25519::{PublicKey, StaticSecret},
    };
    use std::{io, io::Read, iter};

    #[derive(Clone)]
    struct Sink;
    impl IpSend for Sink {
        async fn send(&mut self, _: Packet<Ip>) -> io::Result<()> {
            Ok(())
        }
    }
    impl IpRecv for Sink {
        async fn recv<'a>(
            &'a mut self,
            _: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            std::future::pending::<()>().await;
            Ok(iter::empty())
        }
        fn mtu(&self) -> MtuWatcher {
            MtuWatcher::new(1420)
        }
    }

    fn random_key() -> io::Result<[u8; 32]> {
        let mut key = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
        Ok(key)
    }

    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().ok_or("missing port")?.parse()?;
    let path = args.next().ok_or("missing profile path")?;

    let server = StaticSecret::from(random_key()?);
    let client = StaticSecret::from(random_key()?);
    let server_public = PublicKey::from(&server);
    let client_public = PublicKey::from(&client);

    // Documentation ranges only (RFC 5737, RFC 3849).
    let profile = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 198.51.100.2/32, 2001:db8::2/128\nDNS = 198.51.100.1\nMTU = 1380\n\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 5\n",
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
        let mut device = build()
            .with_default_udp()
            .with_ip(Sink)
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
