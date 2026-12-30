//! SSTP for the Linux, macOS and phone controllers: the sans-IO client in
//! `mastervpn-sstp` driven by one thread that owns the TLS connection and the
//! tunnel device. UNVERIFIED on a real Mac and on a phone.
//!
//! Nothing outlives the controller: the device goes with its last descriptor
//! and the socket with the process. Addresses, routes, DNS and the guard are
//! the platform's, as for the other protocols, and so is what keeps the
//! connection out of the tunnel.
use crate::{
    remote_access::{Request, ppp_failure},
    session_age::{RENEWAL, SessionAge},
    stop_signal::{StopSignal, Stopper, poll_for, stop_signal, wait},
};
use mastervpn_core::connection::model::FailureCode;
use mastervpn_sstp::{
    Config, Failure, Identity, Link, Output, Session,
    binding::certificate_hash,
    tls::{self, TlsFailure, Trust},
};
use rustls::{ClientConnection, pki_types::ServerName};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, OwnedFd},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CONNECT: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(15);
/// How long ending the call may take, the server's acknowledgment included.
const CLOSE: Duration = Duration::from_millis(1500);
/// Packets read from the device per turn, so the server is never starved.
const BURST: usize = 64;
/// Encrypted bytes waiting for the server above which the tunnel waits too.
const FULL: usize = 256 * 1024;
/// Above this the server's own input waits: only a server that makes this
/// side answer without ever reading gets here.
const FLOODED: usize = 1024 * 1024;

/// The tunnel device's end that the client reads and writes.
pub(crate) struct Device {
    pub descriptor: OwnedFd,
    pub framing: Framing,
}

/// What packets on the device begin with.
#[derive(Clone, Copy)]
pub(crate) enum Framing {
    /// Nothing: Linux, and the phones' packet pump.
    #[cfg(any(target_os = "linux", mobile))]
    Bare,
    /// The address family: a utun of macOS.
    #[cfg(target_os = "macos")]
    Utun,
}

impl Framing {
    fn header(self) -> &'static [u8] {
        match self {
            #[cfg(any(target_os = "linux", mobile))]
            Self::Bare => &[],
            #[cfg(target_os = "macos")]
            Self::Utun => &[0, 0, 0, libc::AF_INET as u8],
        }
    }
}

/// The connection's socket. Whatever keeps it out of the tunnel is the
/// caller's to do before [`Client::start`], which connects it.
pub(crate) fn socket() -> io::Result<Socket> {
    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
}

/// Everything one call needs, taken from a checked request.
pub(crate) struct Settings {
    host: String,
    /// The server with its port, for the HTTPS request.
    authority: String,
    port: u16,
    trust: Trust,
    username: String,
    password: Zeroizing<String>,
}

impl Settings {
    /// `system_trust` gives what the system trusts; it is asked only when the
    /// profile names no authority and no certificate of its own.
    pub fn new<E>(
        request: &Request,
        system_trust: impl FnOnce() -> Result<Trust, E>,
    ) -> Result<Option<Self>, E> {
        let profile = &request.profile;
        let Some(port) = profile.tls_port() else {
            return Ok(None);
        };
        let trust = match (profile.certificate_pin(), profile.ca_certificates()) {
            (Some(hash), _) => Trust::Certificate(*hash),
            (None, []) => system_trust()?,
            (None, own) => Trust::Authorities(own.to_vec()),
        };
        Ok(Some(Self {
            host: profile.server().host(),
            authority: profile.host_and_port(),
            port,
            trust,
            username: request.username.to_string(),
            password: request.password.clone(),
        }))
    }
}

#[derive(Default)]
struct Shared {
    link: Option<Link>,
    ended: Option<FailureCode>,
    received: u64,
    sent: u64,
}

/// One running call.
pub(crate) struct Client {
    shared: Arc<Mutex<Shared>>,
    /// Dropped to stop the thread, which then ends by itself.
    stop: Option<Stopper>,
    /// Gives the device back when it is joined. The link lasts as long as its
    /// device is open, so it outlives the call until the controller stops it:
    /// a link that went by itself would fail a check before the end is seen.
    thread: Option<JoinHandle<File>>,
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

impl Client {
    /// Starts the call to `server`, which the guard must already pass, for
    /// the tunnel `device`. `socket` is already kept out of the tunnel.
    pub fn start(
        settings: Settings,
        server: Ipv4Addr,
        socket: Socket,
        device: Device,
    ) -> io::Result<Self> {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (stopper, stop) = stop_signal()?;
        let thread = std::thread::Builder::new().name("sstp".into()).spawn({
            let shared = shared.clone();
            move || {
                let header = device.framing.header();
                let device = File::from(device.descriptor);
                let server = SocketAddrV4::new(server, settings.port);
                let ended = match run(settings, server, socket, (&device, header), &shared, &stop) {
                    Ok(()) => FailureCode::ControllerStopped,
                    Err(end) => {
                        crate::log_error!("engine", "SSTP: {end}.");
                        end.code()
                    }
                };
                let mut shared = lock(&shared);
                shared.link = None;
                shared.ended = Some(ended);
                device
            }
        })?;
        Ok(Self {
            shared,
            stop: Some(stopper),
            thread: Some(thread),
        })
    }

    /// The link once PPP is up; `None` while negotiating.
    pub fn poll(&self) -> Result<Option<Link>, FailureCode> {
        let shared = lock(&self.shared);
        match shared.ended {
            Some(ended) => Err(ended),
            None => Ok(shared.link.clone()),
        }
    }

    /// Bytes received and sent through the tunnel.
    #[cfg(any(target_os = "macos", mobile, test))]
    pub fn counters(&self) -> (u64, u64) {
        let shared = lock(&self.shared);
        (shared.received, shared.sent)
    }

    /// Ends the call politely, waits for the thread and closes its descriptor
    /// of the device.
    pub async fn stop(&mut self) -> io::Result<()> {
        self.stop = None;
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || thread.join())
            .await
            .map_err(io::Error::other)?
            .map(drop)
            .map_err(|_| io::Error::other("the SSTP thread panicked"))
    }
}

/// Why a call ended, without any text the server chose.
#[derive(Debug)]
enum End {
    Session(Failure),
    Tls(TlsFailure),
    Connect(io::Error),
    Handshake,
    Name,
    Address,
    Aged,
    Io(io::Error),
}

impl End {
    fn code(&self) -> FailureCode {
        match self {
            Self::Session(Failure::Ppp(failure)) => ppp_failure(*failure),
            // Someone between this computer and the server signed in with it.
            Self::Session(Failure::BindingRefused) | Self::Tls(TlsFailure::Certificate(_)) => {
                FailureCode::CertificateRejected
            }
            Self::Session(Failure::HttpStatus(500..=599) | Failure::PeerUnreachable)
            | Self::Connect(_)
            | Self::Handshake => FailureCode::PeerUnreachable,
            Self::Session(Failure::HttpStatus(_) | Failure::Refused | Failure::BindingHash)
            | Self::Tls(TlsFailure::Incompatible)
            | Self::Name
            | Self::Address => FailureCode::UnsupportedConfiguration,
            Self::Session(Failure::Protocol | Failure::PeerClosed)
            | Self::Tls(TlsFailure::Broken)
            | Self::Aged
            | Self::Io(_) => FailureCode::Transport,
        }
    }
}

impl std::fmt::Display for End {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(failure) => failure.fmt(formatter),
            Self::Tls(failure) => failure.fmt(formatter),
            Self::Connect(error) => write!(formatter, "connecting to the server failed: {error}"),
            Self::Handshake => write!(formatter, "the TLS handshake took too long"),
            Self::Name => write!(formatter, "the server's name cannot be in a certificate"),
            Self::Address => write!(formatter, "the server assigned an unusable address"),
            Self::Aged => formatter.write_str(RENEWAL),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl From<Failure> for End {
    fn from(failure: Failure) -> Self {
        Self::Session(failure)
    }
}

impl From<io::Error> for End {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

struct Call<'a> {
    stream: Socket,
    tls: ClientConnection,
    /// Encrypted bytes the socket has not taken yet.
    pending: Vec<u8>,
    device: &'a File,
    /// What each packet on the device begins with.
    header: &'static [u8],
    session: Option<Session>,
    config: Option<Config>,
    /// The clock of the session's timers, and of its keys.
    started: Instant,
    age: SessionAge,
}

fn run(
    settings: Settings,
    server: SocketAddrV4,
    socket: Socket,
    (device, header): (&File, &'static [u8]),
    shared: &Mutex<Shared>,
    stop: &StopSignal,
) -> Result<(), End> {
    let name: ServerName<'static> = tls::server_name(&settings.host).ok_or(End::Name)?;
    let config = tls::config(settings.trust).map_err(|error| End::Tls(tls::failure(&error)))?;
    let config_session = Config {
        identity: Identity {
            username: settings.username,
            password: settings.password,
            magic: u32::from_be_bytes(random()?),
            challenge: random()?,
        },
        host: settings.authority,
        // Filled in from the handshake.
        certificate: [0; 32],
        correlation: random()?,
    };
    let Some(stream) = connect(socket, server, stop).map_err(End::Connect)? else {
        return Ok(());
    };
    // SAFETY: a live descriptor; F_SETFL takes an int.
    if unsafe { libc::fcntl(device.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut tls =
        ClientConnection::new(config, name).map_err(|error| End::Tls(tls::failure(&error)))?;
    // Bounded here instead, by `FULL` and `FLOODED`.
    tls.set_buffer_limit(None);
    let mut call = Call {
        stream,
        tls,
        pending: Vec::new(),
        device,
        header,
        session: None,
        config: Some(config_session),
        started: Instant::now(),
        age: SessionAge::start(),
    };
    let result = loop {
        if stop.asked() {
            break Ok(());
        }
        if let Err(end) = call.turn(shared, Some(stop)) {
            break Err(end);
        }
    };
    lock(shared).link = None;
    call.close(result.is_ok(), shared);
    result
}

/// Connects without blocking, so a stop is noticed: `None` then.
fn connect(socket: Socket, server: SocketAddrV4, stop: &StopSignal) -> io::Result<Option<Socket>> {
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    match socket.connect(&server.into()) {
        Ok(()) => return Ok(Some(socket)),
        Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(error) => return Err(error),
    }
    let deadline = Instant::now() + CONNECT;
    while Instant::now() < deadline {
        if stop.asked() {
            return Ok(None);
        }
        let mut fds = [
            poll_for(&socket, libc::POLLOUT),
            poll_for(stop, libc::POLLIN),
        ];
        wait(&mut fds, deadline.saturating_duration_since(Instant::now()))?;
        if fds[0].revents != 0 {
            return match socket.take_error()? {
                None => Ok(Some(socket)),
                Some(error) => Err(error),
            };
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

impl Call<'_> {
    /// One round: send what is queued, wait for input, the next tick or
    /// `stop`, take it.
    fn turn(&mut self, shared: &Mutex<Shared>, stop: Option<&StopSignal>) -> Result<(), End> {
        if self.age.expired() {
            return Err(End::Aged);
        }
        self.flush(shared)?;
        if let Some(session) = &self.session {
            let mut shared = lock(shared);
            if shared.link.as_ref() != session.link() {
                if session.link().is_some_and(|link| !usable(link)) {
                    return Err(End::Address);
                }
                shared.link = session.link().cloned();
            }
        }
        let mut stream = 0;
        if self.pending.len() < FLOODED {
            stream |= libc::POLLIN;
        }
        if !self.pending.is_empty() {
            stream |= libc::POLLOUT;
        }
        let tunnel = if self.pending.len() < FULL {
            libc::POLLIN
        } else {
            0
        };
        let mut fds = [
            poll_for(&self.stream, stream),
            poll_for(self.device, tunnel),
            // `poll` ignores a negative descriptor.
            stop.map_or(
                libc::pollfd {
                    fd: -1,
                    events: 0,
                    revents: 0,
                },
                |stop| poll_for(stop, libc::POLLIN),
            ),
        ];
        let next = match &self.session {
            Some(session) => session.next_tick(),
            None => Some(HANDSHAKE),
        };
        let next = next.unwrap_or_default();
        wait(&mut fds, next.saturating_sub(self.started.elapsed()))?;
        let ended = libc::POLLHUP | libc::POLLERR;
        if fds[0].revents & (libc::POLLIN | ended) != 0 {
            self.take_stream()?;
        }
        if fds[1].revents & (libc::POLLIN | ended) != 0 {
            self.take_device(shared)?;
        }
        let now = self.started.elapsed();
        match &mut self.session {
            Some(session) => session.tick(now)?,
            None if now >= HANDSHAKE => return Err(End::Handshake),
            None => {}
        }
        Ok(())
    }

    /// Reads the server's bytes once and handles what they decrypt to.
    fn take_stream(&mut self) -> Result<(), End> {
        let closed = match self.tls.read_tls(&mut &self.stream) {
            Ok(read) => read == 0,
            Err(error) if retry(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let state = self
            .tls
            .process_new_packets()
            .map_err(|error| End::Tls(tls::failure(&error)))?;
        if self.session.is_none()
            && !self.tls.is_handshaking()
            && let Some(mut config) = self.config.take()
        {
            let certificate = self
                .tls
                .peer_certificates()
                .and_then(|chain| chain.first())
                .ok_or(End::Tls(TlsFailure::Broken))?;
            config.certificate = certificate_hash(certificate);
            self.session = Some(Session::client(config, self.started.elapsed())?);
        }
        if state.plaintext_bytes_to_read() > 0 {
            let mut plain = Zeroizing::new(vec![0; state.plaintext_bytes_to_read()]);
            self.tls.reader().read_exact(&mut plain)?;
            if let Some(session) = &mut self.session {
                session.received(&plain, self.started.elapsed())?;
            }
        }
        if closed || state.peer_has_closed() {
            return Err(match &self.session {
                Some(session) if session.closed() => return Ok(()),
                Some(_) => End::Session(Failure::PeerClosed),
                None => End::Tls(TlsFailure::Broken),
            });
        }
        Ok(())
    }

    /// Sends packets from the tunnel to the server.
    fn take_device(&mut self, shared: &Mutex<Shared>) -> Result<(), End> {
        let mut buffer = [0u8; 65_536];
        for _ in 0..BURST {
            let read = match self.device.read(&mut buffer) {
                Ok(0) => return Err(End::Io(io::ErrorKind::UnexpectedEof.into())),
                Ok(read) => read,
                Err(error) if retry(&error) => break,
                Err(error) => return Err(error.into()),
            };
            // IPv6 and anything else is dropped: SSTP carries IPv4 only here,
            // and the guard blocks IPv6 for the session.
            if let Some(packet) = buffer[..read].strip_prefix(self.header)
                && packet.first().is_some_and(|byte| byte >> 4 == 4)
                && let Some(session) = &mut self.session
                && session.send_ip(packet, self.started.elapsed())
            {
                lock(shared).sent += packet.len() as u64;
            }
        }
        Ok(())
    }

    /// Hands on what the session queued, as far as the socket takes it.
    fn flush(&mut self, shared: &Mutex<Shared>) -> Result<(), End> {
        while let Some(output) = self.session.as_mut().and_then(Session::poll) {
            match output {
                Output::Stream(bytes) => self.tls.writer().write_all(&bytes)?,
                Output::Ip(packet) => {
                    // A full or not yet configured device drops the packet,
                    // as any link does; one that is gone fails the next read.
                    if self.device.write(&[self.header, &packet].concat()).is_ok() {
                        lock(shared).received += packet.len() as u64;
                    }
                }
            }
        }
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.pending)?;
        }
        while !self.pending.is_empty() {
            match (&self.stream).write(&self.pending) {
                Ok(written) => drop(self.pending.drain(..written)),
                Err(error) if retry(&error) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Ends the call as well as the connection still allows: a disconnect
    /// and its acknowledgment when this side `asked`, and otherwise only the
    /// abort or TLS alert that is queued.
    fn close(&mut self, asked: bool, shared: &Mutex<Shared>) {
        let deadline = Instant::now() + CLOSE;
        if asked && let Some(session) = &mut self.session {
            session.close(self.started.elapsed());
            while Instant::now() < deadline
                && self.session.as_ref().is_some_and(|open| !open.closed())
                && self.turn(shared, None).is_ok()
            {}
        }
        self.tls.send_close_notify();
        while self.flush(shared).is_ok() && !self.pending.is_empty() && Instant::now() < deadline {
            let _ = wait(
                &mut [poll_for(&self.stream, libc::POLLOUT)],
                deadline.saturating_duration_since(Instant::now()),
            );
        }
    }
}

/// Whether the addresses the server assigned can belong to a tunnel and to
/// servers behind it.
fn usable(link: &Link) -> bool {
    link.dns
        .iter()
        .chain([&link.address])
        .chain(&link.peer)
        .all(|address| {
            !(address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || address.is_broadcast())
        })
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
pub(crate) mod tests;
