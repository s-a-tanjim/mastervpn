//! Carries packets between the system's TUN and an engine that takes them
//! from a socket, and filters them both ways. The engine never holds the TUN:
//! Android gives another one with every change of settings, and iOS only lends
//! its own.
use super::{
    Tun, TunDescriptor,
    names::{Gate, NamesPath, Way, made},
    tun::OpenTun,
};
use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::OwnedFd,
    sync::Arc,
};
use tokio::task::JoinHandle;

/// The longest IP packet.
const LONGEST: usize = 65_535;
/// What may wait in each direction, for a burst of a fast server. Apple's
/// systems take no packet longer than the buffer it is sent from.
const BUFFER: usize = 1024 * 1024;

/// A pair of connected sockets that keep packets apart: the pump's end and the
/// engine's.
pub(super) fn link() -> io::Result<(OwnedFd, OwnedFd)> {
    // socket2 also keeps a write to a closed end from raising SIGPIPE, which
    // would end the extension of iOS.
    let (pump, engine) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
    for end in [&pump, &engine] {
        end.set_send_buffer_size(BUFFER)?;
        end.set_recv_buffer_size(BUFFER)?;
        end.set_nonblocking(true)?;
    }
    Ok((pump.into(), engine.into()))
}

/// Which packets pass.
pub(super) struct Filter {
    /// Towards the server: only to these networks, never to a blocked one.
    pub carried: Vec<IpNet>,
    /// From the server: only to these, the session's own addresses.
    pub own: Vec<IpAddr>,
}

impl Filter {
    fn leaves(&self, packet: &[u8]) -> bool {
        destination(packet).is_some_and(|address| {
            self.carried
                .iter()
                .any(|network| network.contains(&address))
        })
    }

    fn enters(&self, packet: &[u8]) -> bool {
        destination(packet).is_some_and(|address| self.own.contains(&address))
    }
}

/// `None` for what is no IP packet.
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let address: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(Ipv4Addr::from(address).into())
        }
        6 if packet.len() >= 40 => {
            let address: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(Ipv6Addr::from(address).into())
        }
        _ => None,
    }
}

/// Running from [`Pump::start`] to [`Pump::stop`], or until it is dropped.
pub(super) struct Pump {
    outbound: JoinHandle<()>,
    inbound: JoinHandle<()>,
}

impl Pump {
    /// `link` is the pump's end; the engine has the other. `family_header` says
    /// whether that engine has packets behind the address family of a `utun`.
    pub(super) fn start(
        tun: Arc<OpenTun>,
        link: OwnedFd,
        family_header: bool,
        filter: Filter,
        names: Option<NamesPath>,
    ) -> io::Result<Self> {
        let link = Arc::new(OpenTun::new(Tun {
            descriptor: TunDescriptor::Owned(link),
            family_header,
        })?);
        let filter = Arc::new(filter);
        let gate = names.as_ref().map(|names| names.gate.clone());
        Ok(Self {
            outbound: tokio::spawn(outbound(tun.clone(), link.clone(), filter.clone(), names)),
            inbound: tokio::spawn(inbound(tun, link, filter, gate)),
        })
    }

    /// When this returns, no packet passes and the TUN is let go.
    pub(super) async fn stop(mut self) {
        for task in [&mut self.outbound, &mut self.inbound] {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.outbound.abort();
        self.inbound.abort();
    }
}

async fn outbound(
    tun: Arc<OpenTun>,
    link: Arc<OpenTun>,
    filter: Arc<Filter>,
    mut names: Option<NamesPath>,
) {
    let mut packet = vec![0; LONGEST];
    loop {
        let read = tokio::select! {
            read = tun.read(&mut packet) => read,
            made = made(&mut names) => {
                let _ = link.write(&made).await;
                continue;
            }
        };
        match read {
            Ok(length) => {
                let way = names.as_ref().map_or(Way::Ordinary, |names| {
                    names.gate.outbound(&mut packet[..length])
                });
                if way == Way::Tunnel || way == Way::Ordinary && filter.leaves(&packet[..length]) {
                    // Where a full socket is an error (Apple's), the packet is
                    // dropped, as on any link.
                    let _ = link.write(&packet[..length]).await;
                }
            }
            Err(error) => return tun.end(&error),
        }
    }
}

async fn inbound(
    tun: Arc<OpenTun>,
    link: Arc<OpenTun>,
    filter: Arc<Filter>,
    gate: Option<Arc<Gate>>,
) {
    let mut packet = vec![0; LONGEST];
    // The engine's end is closed when the engine stops; the platform sees why.
    while let Ok(length) = link.read(&mut packet).await {
        let packet = &mut packet[..length];
        if filter.enters(packet) && gate.as_ref().is_none_or(|gate| gate.inbound(packet)) {
            // A TUN that takes no more drops it; one that is gone ends the
            // other direction.
            let _ = tun.write(packet).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::{
        Tun, TunDescriptor,
        tests::{networks, packet, receive},
    };
    use std::time::Duration;
    use tokio::net::UnixDatagram;

    struct Ends {
        apps: UnixDatagram,
        engine: UnixDatagram,
        tun: Arc<OpenTun>,
        pump: Pump,
    }

    /// Whether packets have a header on the TUN, and at the engine.
    fn start(family_header: bool, engine_header: bool) -> Ends {
        let (apps, tun) = UnixDatagram::pair().unwrap();
        let tun = Tun {
            descriptor: TunDescriptor::Owned(tun.into_std().unwrap().into()),
            family_header,
        };
        let tun = Arc::new(OpenTun::new(tun).unwrap());
        let (link, engine) = link().unwrap();
        let filter = Filter {
            carried: networks(&["10.0.0.0/8", "2001:db8:7::/48"]),
            own: vec!["10.9.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
        };
        Ends {
            apps,
            engine: UnixDatagram::from_std(engine.into()).unwrap(),
            pump: Pump::start(tun.clone(), link, engine_header, filter, None).unwrap(),
            tun,
        }
    }

    /// What a `utun` has before each packet.
    fn framed(family_header: bool, packet: &[u8]) -> Vec<u8> {
        let family = if packet[0] >> 4 == 4 {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let mut framed = Vec::new();
        if family_header {
            framed.extend((family as u32).to_be_bytes());
        }
        framed.extend(packet);
        framed
    }

    #[tokio::test]
    async fn only_carried_networks_go_out_and_only_own_addresses_come_in() {
        for (family_header, engine_header) in
            [(false, false), (true, false), (true, true), (false, true)]
        {
            let ends = start(family_header, engine_header);
            // In order: whatever wrongly passed would come first.
            for destination in ["198.51.100.7", "2001:db8:8::1", "10.1.2.3"] {
                let source = if destination.contains(':') {
                    "fd00::2"
                } else {
                    "10.9.0.2"
                };
                let sent = packet(source, destination, b"out");
                ends.apps.send(&framed(family_header, &sent)).await.unwrap();
            }
            let allowed = packet("10.9.0.2", "10.1.2.3", b"out");
            let at_engine = |packet: &[u8]| framed(engine_header, packet);
            assert_eq!(receive(&ends.engine).await, at_engine(&allowed));
            let ipv6 = packet("fd00::2", "2001:db8:7::1", b"out");
            ends.apps.send(&framed(family_header, &ipv6)).await.unwrap();
            assert_eq!(receive(&ends.engine).await, at_engine(&ipv6));

            for destination in ["10.9.0.3", "255.255.255.255", "10.9.0.2"] {
                let sent = packet("10.1.2.3", destination, b"in");
                ends.engine.send(&at_engine(&sent)).await.unwrap();
            }
            let mine = packet("10.1.2.3", "10.9.0.2", b"in");
            assert_eq!(receive(&ends.apps).await, framed(family_header, &mine));
        }
    }

    #[tokio::test]
    async fn what_is_no_packet_passes_neither_way() {
        let ends = start(false, false);
        for bad in [
            &b"\x45 too short"[..],
            b"\x60 too short for an address",
            &[0; 60],
        ] {
            ends.apps.send(bad).await.unwrap();
            ends.engine.send(bad).await.unwrap();
        }
        let out = packet("10.9.0.2", "10.1.2.3", &[7; 1400]);
        ends.apps.send(&out).await.unwrap();
        assert_eq!(receive(&ends.engine).await, out);
        let back = packet("10.1.2.3", "10.9.0.2", &[7; 1400]);
        ends.engine.send(&back).await.unwrap();
        assert_eq!(receive(&ends.apps).await, back);
    }

    #[tokio::test]
    async fn a_stopped_pump_lets_the_tun_go_and_leaves_it_open() {
        let ends = start(false, false);
        ends.pump.stop().await;
        assert_eq!(Arc::strong_count(&ends.tun), 1);
        ends.apps
            .send(&packet("10.9.0.2", "10.1.2.3", b"held"))
            .await
            .unwrap();
        let passed = tokio::time::timeout(Duration::from_millis(100), ends.engine.readable());
        // Its other end is closed, so it reads as ended rather than as a packet.
        if passed.await.is_ok() {
            assert!(!matches!(ends.engine.try_recv(&mut [0; 64]), Ok(1..)));
        }
        assert!(OpenTun::close(ends.tun).await.is_ok());
        assert!(ends.apps.send(b"closed").await.is_err());
    }

    /// Only this kind of socket tells its other end that it is gone.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_tun_that_the_system_took_is_noticed() {
        let (apps, tun) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        let tun = Tun {
            descriptor: TunDescriptor::Owned(tun.into()),
            family_header: false,
        };
        let tun = Arc::new(OpenTun::new(tun).unwrap());
        let (link, _engine) = link().unwrap();
        let filter = Filter {
            carried: Vec::new(),
            own: Vec::new(),
        };
        let _pump = Pump::start(tun.clone(), link, false, filter, None).unwrap();
        assert!(!tun.ended());
        drop(apps);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !tun.ended() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the end is noticed");
    }
}
