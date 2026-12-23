//! PPTP for the macOS controller: the sans-IO client in `mastervpn-pptp`
//! driven by one thread that owns the TCP control connection to port 1723, a
//! raw GRE socket and a utun. UNVERIFIED on a real Mac; CI's smoke runs it
//! against the crate's own test peer on an lo0 alias only.
//!
//! Nothing outlives the controller: the utun goes with its descriptor, and
//! the thread's sockets with the process. The endpoint route, the guard and
//! the DNS entry are [`super::MacRemote`]'s, as for the other protocols.
use crate::macos::utun::Utun;
use mastervpn_core::connection::model::FailureCode;
use mastervpn_pptp::{Config, Failure, Link, Output, Session, gre};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CONTROL_PORT: u16 = 1723;
const GRE: i32 = 47;
const CONNECT: Duration = Duration::from_secs(10);
/// The session's timers want a turn at least this often.
const TURN: Duration = Duration::from_millis(100);
/// How long the last GRE packets may trail the end of the call.
const GRACE: Duration = Duration::from_millis(200);
/// The utun's 4-byte address-family header for IPv4.
const AF_INET_HEADER: [u8; 4] = [0, 0, 0, libc::AF_INET as u8];
/// Packets read from the utun per turn, so control traffic is never starved.
const BURST: usize = 64;

#[derive(Default)]
struct Shared {
    link: Option<Link>,
    ended: Option<FailureCode>,
    received: u64,
    sent: u64,
}

pub(in crate::macos) struct Up {
    pub interface: String,
    pub link: Link,
}

pub(in crate::macos) struct Pptp {
    interface: String,
    /// The profile's MTU, when lower than what PPP agreed.
    mtu: Option<u16>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    /// Gives the utun back when it is joined, so the link outlives the call
    /// until the controller stops it: one that went by itself would fail a
    /// check before the end is seen.
    thread: Option<JoinHandle<Utun>>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

impl Pptp {
    /// Creates the utun and starts the call. The server must already be
    /// routed around the tunnel and passed by the guard.
    pub fn start(
        server: Ipv4Addr,
        username: &str,
        password: &str,
        mtu: Option<u16>,
    ) -> io::Result<Self> {
        let utun = Utun::create()?;
        let interface = utun.name().to_owned();
        let [call_a, call_b, magic @ ..] = random::<6>()?;
        let config = Config {
            username: username.to_owned(),
            password: Zeroizing::new(password.to_owned()),
            call_id: u16::from_be_bytes([call_a, call_b]),
            magic: u32::from_be_bytes(magic),
            challenge: random()?,
        };
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::Builder::new().name("pptp".into()).spawn({
            let (shared, stop) = (shared.clone(), stop.clone());
            move || {
                let ended = match run(server, config, &utun, &shared, &stop) {
                    Ok(()) => FailureCode::ControllerStopped,
                    Err(Stop::Failure(failure)) => {
                        crate::log_error!("engine", "PPTP: {failure}.");
                        crate::remote_access::ppp_failure(failure)
                    }
                    Err(Stop::Connect(error)) => {
                        crate::log_error!(
                            "engine",
                            "PPTP: connecting to the server failed: {error}"
                        );
                        FailureCode::PeerUnreachable
                    }
                    Err(Stop::Io(error)) => {
                        crate::log_error!("engine", "PPTP: {error}");
                        FailureCode::Transport
                    }
                };
                let mut shared = lock(&shared);
                shared.link = None;
                shared.ended = Some(ended);
                utun
            }
        })?;
        Ok(Self {
            interface,
            mtu,
            shared,
            stop,
            thread: Some(thread),
        })
    }

    /// The link once PPP is up on the utun; `None` while negotiating.
    pub fn poll(&self) -> Result<Option<Up>, FailureCode> {
        let shared = lock(&self.shared);
        if let Some(ended) = shared.ended {
            return Err(ended);
        }
        Ok(shared.link.clone().map(|mut link| {
            link.mtu = self.mtu.map_or(link.mtu, |mtu| mtu.min(link.mtu));
            Up {
                interface: self.interface.clone(),
                link,
            }
        }))
    }

    /// Bytes received and sent through the tunnel.
    pub fn counters(&self) -> Option<(u64, u64)> {
        let shared = lock(&self.shared);
        Some((shared.received, shared.sent))
    }

    /// Ends the call politely, waits for the thread and closes the utun, with
    /// which its addresses and routes go.
    pub async fn stop(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || thread.join())
            .await
            .map_err(io::Error::other)?
            .map(drop)
            .map_err(|_| io::Error::other("the PPTP thread panicked"))
    }
}

impl Drop for Pptp {
    fn drop(&mut self) {
        // Never left running without an owner; the thread exits within a turn.
        self.stop.store(true, Ordering::Release);
    }
}

enum Stop {
    Failure(Failure),
    Connect(io::Error),
    Io(io::Error),
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Stop::Failure(failure)
    }
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Stop::Io(error)
    }
}

struct Sockets {
    control: TcpStream,
    gre: Socket,
    device: File,
}

fn run(
    server: Ipv4Addr,
    config: Config,
    utun: &Utun,
    shared: &Mutex<Shared>,
    stop: &AtomicBool,
) -> Result<(), Stop> {
    let started = Instant::now();
    let control = TcpStream::connect_timeout(
        &SocketAddr::V4(SocketAddrV4::new(server, CONTROL_PORT)),
        CONNECT,
    )
    .map_err(Stop::Connect)?;
    control.set_nodelay(true)?;
    control.set_write_timeout(Some(Duration::from_secs(5)))?;
    let gre = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(GRE)))?;
    // Only the server's GRE reaches this socket.
    gre.connect(&SocketAddrV4::new(server, 0).into())?;
    gre.set_nonblocking(true)?;
    SockRef::from(utun.fd()).set_nonblocking(true)?;
    let mut sockets = Sockets {
        control,
        gre,
        device: File::from(utun.fd().try_clone()?),
    };
    let mut session = Session::client(config, started.elapsed())?;
    let result = loop {
        if stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if let Err(stop) = turn(&mut session, &mut sockets, server, started, shared) {
            break Err(stop);
        }
    };
    // Best effort: tell the server, whatever ended the call.
    session.close();
    let _ = flush(&mut session, &mut sockets, shared);
    result
}

/// One round: send what is queued, wait for input or the next tick, take it.
fn turn(
    session: &mut Session,
    sockets: &mut Sockets,
    server: Ipv4Addr,
    started: Instant,
    shared: &Mutex<Shared>,
) -> Result<(), Stop> {
    flush(session, sockets, shared)?;
    {
        let mut shared = lock(shared);
        if shared.link.as_ref() != session.link() {
            shared.link = session.link().cloned();
        }
    }
    let mut fds = [
        sockets.control.as_raw_fd(),
        sockets.gre.as_raw_fd(),
        sockets.device.as_raw_fd(),
    ]
    .map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: three valid pollfd entries that outlive the call.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), 3, TURN.as_millis() as libc::c_int) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
    let readable =
        |index: usize| fds[index].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
    let mut buffer = [0u8; 65_536];
    // GRE first: a server that rejects the credentials sends its CHAP
    // Failure there just before it ends the call on the control channel.
    if readable(1) {
        take_gre(session, sockets, server, started, &mut buffer)?;
    }
    if readable(0) {
        let ended = match sockets.control.read(&mut buffer) {
            Ok(0) => Err(Stop::from(Failure::PeerClosed)),
            Ok(read) => session
                .control_received(&buffer[..read], started.elapsed())
                .map_err(Stop::from),
            Err(error) => Err(error.into()),
        };
        if let Err(stop) = ended {
            // The two channels race: let the server's last GRE packets
            // arrive, so they, not the hang-up, say why the call ended.
            let mut gre = [libc::pollfd {
                fd: sockets.gre.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            // SAFETY: one valid pollfd entry that outlives the call.
            unsafe { libc::poll(gre.as_mut_ptr(), 1, GRACE.as_millis() as libc::c_int) };
            take_gre(session, sockets, server, started, &mut buffer)?;
            return Err(stop);
        }
    }
    if readable(2) {
        for _ in 0..BURST {
            match sockets.device.read(&mut buffer) {
                Ok(read) if read > 4 && buffer[..4] == AF_INET_HEADER => {
                    if session.send_ip(&buffer[4..read]) {
                        lock(shared).sent += (read - 4) as u64;
                    }
                }
                // IPv6 and anything else: PPTP carries IPv4 only; the guard
                // blocks IPv6 for the session.
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
    }
    session.tick(started.elapsed())?;
    Ok(())
}

/// Every GRE packet waiting, from the server only.
fn take_gre(
    session: &mut Session,
    sockets: &Sockets,
    server: Ipv4Addr,
    started: Instant,
    buffer: &mut [u8],
) -> Result<(), Stop> {
    loop {
        match (&sockets.gre).read(buffer) {
            Ok(read) => {
                if let Some(packet) = gre::from_ipv4(&buffer[..read], server.octets()) {
                    session.gre_received(packet, started.elapsed())?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

fn flush(session: &mut Session, sockets: &mut Sockets, shared: &Mutex<Shared>) -> io::Result<()> {
    while let Some(output) = session.poll() {
        match output {
            Output::Control(bytes) => sockets.control.write_all(&bytes)?,
            Output::Gre(bytes) => {
                // A full send buffer drops the packet, as on any datagram link.
                if let Err(error) = (&sockets.gre).write(&bytes)
                    && !matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS))
                {
                    return Err(error);
                }
            }
            Output::Ip(packet) => {
                let mut framed = Vec::with_capacity(packet.len() + 4);
                framed.extend_from_slice(&AF_INET_HEADER);
                framed.extend_from_slice(&packet);
                match sockets.device.write(&framed) {
                    Ok(_) => lock(shared).received += packet.len() as u64,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}
