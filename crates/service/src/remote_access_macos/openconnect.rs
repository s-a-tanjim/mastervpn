//! The macOS OpenConnect engine without the Mac: the user its helper runs as,
//! how the helper is started, what it is told, and the thread that reads its
//! messages and carries the tunnel's packets. `macos::remote::openconnect`
//! adds the utun and the process list.
//!
//! The helper (`helpers/openconnect`, whose `channel.h` is the specification)
//! parses everything the server sends, as a user of its own. So nothing it
//! says or carries is trusted: [`Reader`] checks its messages, and [`Relay`]
//! every packet, both ways.
use crate::{
    openconnect_channel::{Identity, Message, Reader, STOP, SignIn, Start, Status, Trust},
    remote_access::Request,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use mastervpn_core::{
    connection::model::FailureCode,
    openvpn::web_sign_in::{PageRefusal, SignInPage},
    remote_access::{
        RemoteAccessProfile,
        openconnect::{OpenConnectSignIn, TunnelReport},
        pem,
    },
};
use socket2::{Domain, Socket, Type};
use std::{
    fs::File,
    io,
    net::{IpAddr, Shutdown},
    num::{NonZeroU16, NonZeroU32},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

/// The user, and its group, that the package creates for the helper alone.
pub(crate) const USER: &str = "_mastervpnoc";
/// `STOP_SECONDS` of `channel.h`: how long the helper may take to log out.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(3);
/// The most a link carries, whatever the profile or server says, as on Linux.
const MTU: u16 = 1400;
/// The least a link with IPv6 carries.
const MTU_IPV6: u16 = 1280;

/// Where the package numbers its user.
const NUMBERS: std::ops::RangeInclusive<u32> = 401..=499;
/// The groups `wheel` and `admin`.
const PRIVILEGED: [u32; 2] = [0, 80];

/// What the system says of [`USER`].
pub(crate) struct Found {
    pub uid: u32,
    /// Its own group in the user's record.
    pub gid: u32,
    /// The number of the group named [`USER`].
    pub named_group: Option<u32>,
    /// Every group it is a member of.
    pub groups: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AccountError {
    #[error("the user {USER} does not exist")]
    Missing,
    #[error("the user {USER} or its group has a number outside 401 to 499")]
    Number,
    #[error("the user {USER} is not in a group of its own")]
    Group,
    #[error("the user {USER} is an administrator")]
    Privileged,
    #[error("the user {USER} could not be looked up")]
    Lookup,
}

/// The helper's user, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    uid: u32,
    gid: u32,
}

impl Account {
    pub fn check(found: &Found) -> Result<Self, AccountError> {
        if !NUMBERS.contains(&found.uid) || !NUMBERS.contains(&found.gid) {
            return Err(AccountError::Number);
        }
        if found.named_group != Some(found.gid) {
            return Err(AccountError::Group);
        }
        if found.groups.iter().any(|group| PRIVILEGED.contains(group)) {
            return Err(AccountError::Privileged);
        }
        Ok(Self {
            uid: found.uid,
            gid: found.gid,
        })
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Makes this process the user, for good. For use between fork and exec:
    /// only system calls. `initgroups` would have macOS add the groups it
    /// computes for a user.
    fn assume(self) -> io::Result<()> {
        let Self { uid, gid } = self;
        // SAFETY: scalar arguments, and one live group for a count of one.
        unsafe {
            if libc::setgroups(1, &gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            let regained = libc::setuid(0) == 0
                || libc::seteuid(0) == 0
                || libc::setgid(0) == 0
                || libc::setegid(0) == 0;
            let is_user = libc::getuid() == uid
                && libc::geteuid() == uid
                && libc::getgid() == gid
                && libc::getegid() == gid;
            if regained || !is_user {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
        }
        Ok(())
    }
}

/// Where `channel.h` wants the control stream and the packets.
const CONTROL: RawFd = 3;
const PACKETS: RawFd = 4;
/// Above every number the child assigns.
const SPARE: RawFd = 10;
/// Room for a burst of packets; macOS's default holds one or two.
const PACKET_ROOM: usize = 256 * 1024;

/// The controller's ends of the helper's two connections.
pub(crate) struct Channel {
    control: OwnedFd,
    packets: OwnedFd,
}

/// The helper's ends.
pub(crate) struct Ends {
    control: OwnedFd,
    packets: OwnedFd,
}

/// Both connections. The helper's ends block, as `channel.h` demands.
pub(crate) fn channel() -> io::Result<(Channel, Ends)> {
    let (control, far_control) = Socket::pair(Domain::UNIX, Type::STREAM, None)?;
    let (packets, far_packets) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
    control.set_nonblocking(true)?;
    packets.set_nonblocking(true)?;
    packets.set_recv_buffer_size(PACKET_ROOM)?;
    packets.set_send_buffer_size(PACKET_ROOM)?;
    Ok((
        Channel {
            control: control.into(),
            packets: packets.into(),
        },
        Ends {
            control: far_control.into(),
            packets: far_packets.into(),
        },
    ))
}

/// Starts `program` as `account`, with the channel and nothing else.
pub(crate) fn spawn(program: &Path, account: Account, ends: Ends) -> io::Result<Child> {
    let mut command = command(program, ends)?;
    // SAFETY: `assume` makes only system calls.
    unsafe { command.pre_exec(move || account.assume()) };
    start(command)
}

/// An empty environment, `/` as its directory, a process group of its own,
/// and no descriptor but the channel and `/dev/null`.
fn command(program: &Path, ends: Ends) -> io::Result<Command> {
    let control = duplicate(&ends.control)?;
    let packets = duplicate(&ends.packets)?;
    let last = descriptors();
    let mut command = Command::new(program);
    command
        .env_clear()
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // SAFETY: the closure makes only system calls, on descriptors it owns.
    unsafe {
        command.pre_exec(move || {
            for (from, to) in [(&control, CONTROL), (&packets, PACKETS)] {
                if libc::dup2(from.as_raw_fd(), to) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // Not closed here: one of them tells this service why a start
            // failed. Those that are not open are no error.
            for descriptor in PACKETS + 1..last {
                libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    Ok(command)
}

/// The child puts the channel at [`CONTROL`] and [`PACKETS`], so neither
/// number may be free here: the standard library would use it to report a
/// failed start.
fn start(mut command: Command) -> io::Result<Child> {
    let mut held = Vec::new();
    loop {
        let file = File::open("/dev/null")?;
        if file.as_raw_fd() > PACKETS {
            break;
        }
        held.push(file);
    }
    command.spawn()
}

/// A copy with a number the child does not assign, closed by exec.
fn duplicate(descriptor: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: a live descriptor and scalar arguments.
    let copy = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_DUPFD_CLOEXEC, SPARE) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, with no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// One above the highest descriptor this process can have.
fn descriptors() -> RawFd {
    const MOST: libc::c_long = 65_536;
    // SAFETY: a scalar argument.
    match unsafe { libc::sysconf(libc::_SC_OPEN_MAX) } {
        limit @ 0..MOST => limit as RawFd,
        _ => MOST as RawFd,
    }
}

/// The first message, from a checked request. DTLS is not built here, so a
/// profile that allows it connects over TLS alone.
pub(crate) fn start_message(
    request: &Request,
    server: IpAddr,
    interface: NonZeroU32,
) -> Result<Zeroizing<Vec<u8>>, FailureCode> {
    let profile = &request.profile;
    let refused = FailureCode::UnsupportedConfiguration;
    let section = profile.openconnect().ok_or(refused)?;
    let port = profile.tls_port().and_then(NonZeroU16::new);
    let host = profile.server().host();
    let texts = profile
        .client_certificate()
        .zip(profile.client_key())
        .map(|(certificate, key)| (pem::certificate_text(certificate), key.text()));
    let identity = texts
        .as_ref()
        .map(|(certificate, key)| Identity { certificate, key });
    let authorities: String = profile
        .ca_certificates()
        .iter()
        .map(|der| pem::certificate_text(der).to_string())
        .collect();
    let pin = match &section.public_key_pin {
        Some(text) => Some(pin(text).ok_or(refused)?),
        None => None,
    };
    let password = |code| SignIn::Password {
        username: &request.username,
        password: &request.password,
        code,
        identity,
    };
    Start {
        protocol: profile.protocol(),
        host: &host,
        port: port.ok_or(refused)?,
        path: section.path.as_deref(),
        address: server,
        interface,
        mtu: most(profile),
        sign_in: match section.sign_in {
            OpenConnectSignIn::Password => password(None),
            OpenConnectSignIn::PasswordAndCode => password(Some(&request.code)),
            OpenConnectSignIn::Certificate => SignIn::Certificate(identity.ok_or(refused)?),
            OpenConnectSignIn::Browser => SignIn::Browser,
        },
        group: section.auth_group.as_deref(),
        trust: match &pin {
            Some(pin) => Trust::Pin(pin),
            None if authorities.is_empty() => Trust::System,
            None => Trust::Authorities(&authorities),
        },
    }
    .encode()
    .map_err(|error| {
        crate::log_error!("engine", "{error}");
        refused
    })
}

/// The largest packet the session's link may carry.
fn most(profile: &RemoteAccessProfile) -> u16 {
    profile.mtu().unwrap_or(MTU).min(MTU)
}

/// The hash in a profile's checked `pin-sha256:` text.
fn pin(text: &str) -> Option<[u8; 32]> {
    let encoded = text.strip_prefix("pin-sha256:")?;
    STANDARD.decode(encoded).ok()?.try_into().ok()
}

/// What the utun gets of the server's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    /// At most one per family.
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// Domains the server names as its own, unchecked.
    pub domains: Vec<String>,
    pub mtu: u16,
}

impl Link {
    /// A family the server gave no route for is not carried.
    fn new(tunnel: TunnelReport, most: u16) -> Self {
        let mtu = tunnel.mtu.min(most);
        let addresses = tunnel.addresses.iter().map(|address| address.addr());
        Self {
            addresses: addresses
                .filter(|address| {
                    tunnel.carries(address.is_ipv4()) && (address.is_ipv4() || mtu >= MTU_IPV6)
                })
                .collect(),
            dns: tunnel.dns,
            domains: tunnel.domains,
            mtu,
        }
    }
}

/// Logs what the server asked for that the user's own choices replace.
fn describe(tunnel: &TunnelReport) {
    let [included, excluded] = [tunnel.included, tunnel.excluded].map(|[v4, v6]| v4 + v6);
    if included + excluded > 0 {
        crate::log_info!(
            "engine",
            "The server routes {included} networks and leaves out {excluded}; the connection's own choice applies."
        );
    }
    if tunnel.proxy_script {
        crate::log_warn!(
            "engine",
            "The server's proxy script was ignored: MasterVPN does not change this computer's proxy."
        );
    }
    if tunnel.banner > 0 {
        crate::log_info!(
            "engine",
            "The server sent a banner of {} bytes, which is not shown.",
            tunnel.banner
        );
    }
}

/// Why the helper ended, for the log. None of it is the server's text.
fn reason(status: Status) -> &'static str {
    match status {
        Status::Stopped => "it was stopped",
        Status::BadMessage | Status::BadVersion => "it does not understand this service",
        Status::NotConfined => "it was started with too many privileges",
        Status::Internal => "it failed",
        Status::Unreachable => "the server cannot be reached",
        Status::TlsFailed => "the TLS connection failed",
        Status::CertificateRejected => "the server's certificate is not trusted",
        Status::SignInRefused => "the server refused the sign-in or asked for more",
        Status::FieldRefused => "the server's form has an unknown field",
        Status::GroupRefused => "the server does not offer the profile's group, or wants one",
        Status::SignInEnded => "the server ended the sign-in",
        Status::WebSignInUnsupported => "the server asks for a web sign-in",
        Status::SignInPortBusy => "another program uses the port of the browser sign-in",
        Status::HostScan => "the server wants to run a program that inspects this computer",
        Status::Redirected => "the server sends its users on to another server",
        Status::SettingsRefused => "the server's settings do not fit a report",
        Status::CredentialsUnusable => "the profile's certificates or key cannot be used",
        Status::SessionEnded => "the session is over",
        Status::CompressionForced => "the server switched on compression",
    }
}

/// What a utun puts before each packet: the address family, in network byte
/// order. macOS's numbers, whatever system compiles this.
const FAMILY_SIZE: usize = 4;
const IPV4: [u8; FAMILY_SIZE] = [0, 0, 0, 2];
const IPV6: [u8; FAMILY_SIZE] = [0, 0, 0, 30];

/// The source and destination of a packet and its family, which must agree.
fn addresses(framed: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let (family, packet) = framed.split_first_chunk::<FAMILY_SIZE>()?;
    let version = packet.first()? >> 4;
    match (*family, version) {
        (IPV4, 4) if packet.len() >= 20 => {
            let at = |start| IpAddr::from(*packet[start..].first_chunk::<4>().unwrap());
            Some((at(12), at(16)))
        }
        (IPV6, 6) if packet.len() >= 40 => {
            let at = |start| IpAddr::from(*packet[start..].first_chunk::<16>().unwrap());
            Some((at(8), at(24)))
        }
        _ => None,
    }
}

/// Which packets cross, once the tunnel is up.
struct Relay {
    addresses: Vec<IpAddr>,
    mtu: usize,
}

impl Relay {
    fn of(link: &Link) -> Self {
        Self {
            addresses: link.addresses.clone(),
            mtu: usize::from(link.mtu),
        }
    }

    fn ends(&self, framed: &[u8]) -> Option<(bool, bool)> {
        if framed.len() > FAMILY_SIZE + self.mtu {
            return None;
        }
        let (source, destination) = addresses(framed)?;
        Some((
            self.addresses.contains(&source),
            self.addresses.contains(&destination),
        ))
    }

    /// To the server: from the tunnel's own address only.
    fn leaves(&self, framed: &[u8]) -> bool {
        matches!(self.ends(framed), Some((true, _)))
    }

    /// From the server: for the tunnel's own address, and never from it.
    fn enters(&self, framed: &[u8]) -> bool {
        self.ends(framed) == Some((false, true))
    }
}

/// What the helper has told so far, and what crossed.
#[derive(Default)]
struct Told {
    /// A server proved itself: it may have the credentials.
    reached: bool,
    page: Option<Result<SignInPage, PageRefusal>>,
    link: Option<Link>,
    ended: Option<FailureCode>,
    received: u64,
    sent: u64,
}

fn lock(told: &Mutex<Told>) -> MutexGuard<'_, Told> {
    told.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The helper's messages and packets, on a thread of their own.
pub(crate) struct Client {
    told: Arc<Mutex<Told>>,
    /// Closed to have the thread stop the helper.
    stop: UnixStream,
    thread: Option<JoinHandle<()>>,
}

impl Client {
    /// `message` is the START; `device` a copy of the utun's descriptor.
    pub fn start(
        channel: Channel,
        message: Zeroizing<Vec<u8>>,
        profile: &RemoteAccessProfile,
        device: OwnedFd,
    ) -> io::Result<Self> {
        let browser = profile
            .openconnect()
            .is_some_and(|section| section.sign_in == OpenConnectSignIn::Browser);
        // SAFETY: a live descriptor and scalar arguments.
        if unsafe { libc::fcntl(device.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (stop, stopped) = UnixStream::pair()?;
        let told = Arc::new(Mutex::new(Told::default()));
        let mut carrier = Carrier {
            channel,
            device,
            stopped,
            reader: Reader::new(browser),
            outgoing: message,
            written: 0,
            most: most(profile),
            relay: None,
            packets_open: true,
            stopping: None,
            told: told.clone(),
        };
        let thread = std::thread::Builder::new()
            .name("openconnect".into())
            .spawn(move || {
                let code = carrier.run();
                lock(&carrier.told).ended = Some(code);
            })?;
        Ok(Self {
            told,
            stop,
            thread: Some(thread),
        })
    }

    /// The link once the server assigned it; `None` before.
    pub fn link(&self) -> Result<Option<Link>, FailureCode> {
        let told = lock(&self.told);
        match told.ended {
            Some(code) => Err(code),
            None => Ok(told.link.clone()),
        }
    }

    /// The page the server wants the user to sign in at.
    pub fn page(&self) -> Option<Result<SignInPage, PageRefusal>> {
        lock(&self.told).page.clone()
    }

    /// Why the link was not up in time. A server that takes the password and
    /// then says nothing gets no second one.
    pub fn too_late(&self) -> FailureCode {
        if lock(&self.told).reached {
            FailureCode::AuthenticationRejected
        } else {
            FailureCode::PeerUnreachable
        }
    }

    /// Bytes received and sent.
    pub fn counters(&self) -> (u64, u64) {
        let told = lock(&self.told);
        (told.received, told.sent)
    }

    /// Stops the packets and has the helper log out.
    pub fn ask_to_stop(&self) {
        // Fails only when the thread has ended.
        let _ = self.stop.shutdown(Shutdown::Both);
    }

    /// Waits for the thread, which ends with the helper or [`STOP_WAIT`]
    /// after it was asked.
    pub async fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
    }
}

/// Packets moved one way before the other way, or a message, has a turn.
const BURST: usize = 64;
/// Above every packet that is passed on, so a longer one is seen as such.
const PACKET_BUFFER: usize = 2048;
const _: () = assert!(PACKET_BUFFER > FAMILY_SIZE + MTU as usize);

struct Carrier {
    channel: Channel,
    device: OwnedFd,
    stopped: UnixStream,
    reader: Reader,
    /// What the helper is still to be sent, and how much of it was.
    outgoing: Zeroizing<Vec<u8>>,
    written: usize,
    most: u16,
    /// Set from the tunnel's report until the stop.
    relay: Option<Relay>,
    /// The helper's end of the packets is there.
    packets_open: bool,
    /// When a helper that was asked to stop has had its time.
    stopping: Option<Instant>,
    told: Arc<Mutex<Told>>,
}

impl Carrier {
    /// Runs until the helper has ended, or must be ended; returns why.
    fn run(&mut self) -> FailureCode {
        loop {
            match self.turn() {
                Ok(None) => {}
                Ok(Some(code)) => return code,
                Err(error) => {
                    if self.stopping.is_none() {
                        crate::log_error!("engine", "The OpenConnect helper was lost: {error}");
                    }
                    return self.broken();
                }
            }
        }
    }

    /// What an end without a status stands for.
    fn broken(&self) -> FailureCode {
        if lock(&self.told).link.is_some() {
            FailureCode::Transport
        } else {
            FailureCode::EngineFailed
        }
    }

    fn turn(&mut self) -> io::Result<Option<FailureCode>> {
        let left = match self.stopping {
            Some(end) => match end.saturating_duration_since(Instant::now()) {
                Duration::ZERO => return Ok(Some(FailureCode::ControllerStopped)),
                left => Some(left),
            },
            None => None,
        };
        let wanted = |descriptor: RawFd, events, wanted| libc::pollfd {
            // One that is negative is not looked at.
            fd: if wanted { descriptor } else { -1 },
            events,
            revents: 0,
        };
        let control = if self.outgoing.is_empty() {
            libc::POLLIN
        } else {
            libc::POLLIN | libc::POLLOUT
        };
        let carrying = self.relay.is_some();
        let mut polled = [
            wanted(self.channel.control.as_raw_fd(), control, true),
            wanted(
                self.stopped.as_raw_fd(),
                libc::POLLIN,
                self.stopping.is_none(),
            ),
            wanted(
                self.channel.packets.as_raw_fd(),
                libc::POLLIN,
                carrying && self.packets_open,
            ),
            wanted(self.device.as_raw_fd(), libc::POLLIN, carrying),
        ];
        poll(&mut polled, left)?;
        let [control, stopped, packets, device] = polled.map(|polled| polled.revents);
        if stopped != 0 {
            return Ok(self.begin_stop());
        }
        if control & libc::POLLOUT != 0 {
            self.send()?;
        }
        if control & !libc::POLLOUT != 0
            && let Some(code) = self.receive()?
        {
            return Ok(Some(code));
        }
        let Some(relay) = &self.relay else {
            return Ok(None);
        };
        if device != 0 {
            let (moved, open) = carry(&self.device, &self.channel.packets, |packet| {
                relay.leaves(packet)
            });
            lock(&self.told).sent += moved;
            if !open {
                return Err(io::Error::other("its tunnel device is gone"));
            }
        }
        if packets != 0 {
            let (moved, open) = carry(&self.channel.packets, &self.device, |packet| {
                relay.enters(packet)
            });
            lock(&self.told).received += moved;
            // The control stream tells why.
            self.packets_open = open;
        }
        Ok(None)
    }

    /// Closing the channel is enough for a helper that has no START yet.
    fn begin_stop(&mut self) -> Option<FailureCode> {
        self.relay = None;
        if !self.outgoing.is_empty() {
            return Some(FailureCode::ControllerStopped);
        }
        self.stopping = Some(Instant::now() + STOP_WAIT);
        self.outgoing = Zeroizing::new(STOP.to_vec());
        self.written = 0;
        None
    }

    fn send(&mut self) -> io::Result<()> {
        let rest = &self.outgoing[self.written..];
        // SAFETY: the pointer and length are of the live slice.
        let sent = unsafe {
            libc::write(
                self.channel.control.as_raw_fd(),
                rest.as_ptr().cast(),
                rest.len(),
            )
        };
        match usize::try_from(sent) {
            Ok(sent) => self.written += sent,
            Err(_) => {
                let error = io::Error::last_os_error();
                // The helper may have said why before it went.
                let gone = matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                );
                if !gone {
                    return if again(&error) { Ok(()) } else { Err(error) };
                }
                self.written = self.outgoing.len();
            }
        }
        if self.written == self.outgoing.len() {
            // Wipes the secrets.
            self.outgoing = Zeroizing::default();
            self.written = 0;
        }
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Option<FailureCode>> {
        let mut buffer = [0; 4096];
        let length = match read(&self.channel.control, &mut buffer) {
            Ok(length) => length,
            Err(error) if again(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        if length == 0 {
            return self
                .reader
                .finish()
                .map(|()| Some(self.broken()))
                .map_err(io::Error::other);
        }
        let mut input = &buffer[..length];
        while let Some(message) = self.reader.next(&mut input).map_err(io::Error::other)? {
            match message {
                Message::Reached => lock(&self.told).reached = true,
                Message::SignIn(page) => lock(&self.told).page = Some(page),
                Message::Tunnel(tunnel) => {
                    describe(&tunnel);
                    let link = Link::new(tunnel, self.most);
                    if self.stopping.is_none() {
                        self.relay = Some(Relay::of(&link));
                    }
                    lock(&self.told).link = Some(link);
                }
                Message::Ended { status, failure } => {
                    if self.stopping.is_none() {
                        crate::log_error!(
                            "engine",
                            "The OpenConnect helper ended: {}.",
                            reason(status)
                        );
                    }
                    return Ok(Some(failure));
                }
            }
        }
        Ok(None)
    }
}

/// Whether the call that failed may simply be made again.
fn again(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn read(from: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the pointer and length are of the live buffer.
    let read = unsafe { libc::read(from.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
    usize::try_from(read).map_err(|_| io::Error::last_os_error())
}

/// Passes on the packets that are there and may cross; returns their bytes,
/// and whether `from` can still be read. One that `to` does not take now is
/// dropped, as a full link drops it: macOS does not tell when it has room.
fn carry(from: &OwnedFd, to: &OwnedFd, crosses: impl Fn(&[u8]) -> bool) -> (u64, bool) {
    let mut moved = 0;
    let mut buffer = [0; PACKET_BUFFER];
    for _ in 0..BURST {
        let packet = match read(from, &mut buffer) {
            // Closed; no side sends an empty one.
            Ok(0) => return (moved, false),
            Ok(length) => &buffer[..length],
            Err(error) => return (moved, again(&error)),
        };
        if !crosses(packet) {
            continue;
        }
        // SAFETY: the pointer and length are of the live slice.
        let sent = unsafe { libc::write(to.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        if usize::try_from(sent) == Ok(packet.len()) {
            moved += (packet.len() - FAMILY_SIZE) as u64;
        }
    }
    (moved, true)
}

/// Waits for one of the events, or until `limit` has passed.
fn poll(polled: &mut [libc::pollfd], limit: Option<Duration>) -> io::Result<()> {
    // Rounded up, so the last wait is not a busy one.
    let limit = limit.map_or(-1, |limit| limit.as_millis() as libc::c_int + 1);
    // SAFETY: the entries outlive the call, and this is their count.
    let ready = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, limit) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        polled.iter_mut().for_each(|polled| polled.revents = 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
