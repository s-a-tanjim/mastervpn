//! A PPTP server for smoke tests on one disposable host, run as root (raw
//! GRE). It serves one call at a time on TCP 1723, assigns fixed addresses,
//! and answers ICMP echo requests sent through the tunnel to its own address
//! itself, so a ping makes a real round trip without touching the host's
//! routing. Never part of a product: the server role needs `test-peer`.
//!
//! pptp_peer LISTEN USERNAME PASSWORD LOCAL ASSIGNED DNS
use mastervpn_pptp::{Config, Output, ServerConfig, Session, gre};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(100);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [listen, username, password, local, assigned, dns] = args.as_slice() else {
        return Err("usage: pptp_peer LISTEN USERNAME PASSWORD LOCAL ASSIGNED DNS".into());
    };
    let listen: Ipv4Addr = listen.parse()?;
    let local: Ipv4Addr = local.parse()?;
    let assigned: Ipv4Addr = assigned.parse()?;
    let dns: Ipv4Addr = dns.parse()?;
    let listener = TcpListener::bind((listen, 1723))?;
    println!("listening on {listen}:1723");
    for (call, stream) in listener.incoming().enumerate() {
        let stream = stream?;
        let IpAddr::V4(client) = stream.peer_addr()?.ip() else {
            continue;
        };
        let config = Config {
            username: username.clone(),
            password: Zeroizing::new(password.clone()),
            call_id: 0x5000 + call as u16,
            magic: 0x6d76_7000 + call as u32,
            challenge: [0x5b ^ call as u8; 16],
        };
        let assign = ServerConfig {
            local,
            address: assigned,
            dns: [dns, dns],
        };
        match serve(stream, client, config, assign) {
            Ok(echoes) => println!("call {call} ended; answered {echoes} echo requests"),
            Err(error) => println!("call {call} ended: {error}"),
        }
    }
    Ok(())
}

fn serve(
    mut control: TcpStream,
    client: Ipv4Addr,
    config: Config,
    assign: ServerConfig,
) -> Result<u64, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let gre_socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(47)))?;
    gre_socket.connect(&SocketAddrV4::new(client, 0).into())?;
    gre_socket.set_nonblocking(true)?;
    control.set_nonblocking(true)?;
    let mut session = Session::server(config, assign, started.elapsed());
    let mut buffer = [0u8; 65_536];
    let mut echoes = 0;
    let mut announced = false;
    // A failed session still sends what it queued (a CHAP Failure), so
    // the client hears why before the call ends.
    macro_rules! checked {
        ($result:expr) => {
            if let Err(failure) = $result {
                send(&mut session, &mut control, &gre_socket, &mut echoes)?;
                return Err(failure.into());
            }
        };
    }
    loop {
        send(&mut session, &mut control, &gre_socket, &mut echoes)?;
        if !announced && let Some(link) = session.link() {
            println!("up: client {:?}", link.peer);
            announced = true;
        }
        let mut fds = [control.as_raw_fd(), gre_socket.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: valid entries for the call's duration; the result only wakes us.
        unsafe { libc::poll(fds.as_mut_ptr(), 2, POLL.as_millis() as libc::c_int) };
        match control.read(&mut buffer) {
            Ok(0) => return Ok(echoes),
            Ok(read) => checked!(session.control_received(&buffer[..read], started.elapsed())),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        loop {
            match (&gre_socket).read(&mut buffer) {
                Ok(read) => {
                    if let Some(packet) = gre::from_ipv4(&buffer[..read], client.octets()) {
                        checked!(session.gre_received(packet, started.elapsed()));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        checked!(session.tick(started.elapsed()));
    }
}

/// Sends what the session queued; answers echo requests to its address.
fn send(
    session: &mut Session,
    control: &mut TcpStream,
    gre_socket: &Socket,
    echoes: &mut u64,
) -> std::io::Result<()> {
    while let Some(output) = session.poll() {
        match output {
            Output::Control(bytes) => {
                control.set_nonblocking(false)?;
                control.write_all(&bytes)?;
                control.set_nonblocking(true)?;
            }
            Output::Gre(bytes) => {
                let _ = (&*gre_socket).write(&bytes);
            }
            Output::Ip(packet) => {
                if let Some(reply) = echo_reply(&packet, assign_local(session)) {
                    session.send_ip(&reply);
                    *echoes += 1;
                }
            }
        }
    }
    Ok(())
}

fn assign_local(session: &Session) -> Option<Ipv4Addr> {
    session.link().map(|link| link.address)
}

/// The reply to an ICMP echo request addressed to `local`.
fn echo_reply(packet: &[u8], local: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    let header = usize::from(packet.first()? & 0x0f) * 4;
    if packet.len() < header + 8 || packet[9] != 1 || packet[header] != 8 {
        return None;
    }
    if Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    )) != local
    {
        return None;
    }
    let mut reply = packet.to_vec();
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);
    reply[header] = 0;
    reply[header + 2..header + 4].fill(0);
    let sum = checksum(&reply[header..]);
    reply[header + 2..header + 4].copy_from_slice(&sum.to_be_bytes());
    Some(reply)
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
