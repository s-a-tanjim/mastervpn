//! AnyConnect, GlobalProtect and Fortinet: the `openconnect` program, which
//! parses everything these servers send, as a user of its own without any
//! capability. It never holds the tunnel device: what it decrypts reaches
//! this service as packets on a channel ([`crate::openconnect_report`]), and
//! what the server assigns as one bounded report. It configures nothing.
use super::{
    Configuration, EngineError, FailureCode, Report, Session,
    helpers::{self, Helper, Launch},
};
use crate::{
    openconnect_report::{CHANNEL, PROGRAM, read, shuttle, wait},
    session_age::{RENEWAL, SessionAge},
    wireguard::{
        backend::trusted_program, journal::ChildRecord, lockdown::system_user, process::Role,
    },
};
use mastervpn_core::{
    openvpn::web_sign_in::{PageRefusal, SignInPage},
    remote_access::{
        RemoteAccessProfile, RemoteProtocol,
        openconnect::{
            MAX_REPORT, OpenConnectSignIn, Report as ToolReport, TunnelReport, username_ok,
        },
        pem,
    },
};
use socket2::{Domain, Socket, Type};
use std::{
    ffi::OsStr,
    fmt::Write as _,
    fs::File,
    io::{self, Read, Write},
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(super) const OPENCONNECT: &[&str] = &["/usr/sbin/openconnect", "/usr/bin/openconnect"];
/// The user the package creates for openconnect alone.
const USER: &str = "mastervpn-openconnect";
/// The first release with the browser sign-in that ties the answer to the
/// session that asked for it.
const MIN_VERSION: (u32, u32) = (9, 1);
/// TLS 1.2 or newer with AEAD ciphers and forward secrecy, no signature over
/// SHA-1, and no RSA key or DH prime below 2048 bits (`%PROFILE_MEDIUM`).
/// DTLS follows it only where the server negotiates; one that names a cipher
/// gets that one (`OpenConnectDocument::dtls`).
const PRIORITY: &str = "NORMAL:-VERS-TLS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-SHA1:-RSA:\
                        -SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:%PROFILE_MEDIUM:%COMPAT";
/// The name servers are told for this computer, in place of its own. It is also
/// what openconnect's library says when it has none.
const LOCAL_NAME: &str = "localhost";
/// How long openconnect may take to log out.
const LOGOUT: Duration = Duration::from_secs(3);

/// openconnect's user and group, never root's.
pub(super) fn user() -> Option<(u32, u32)> {
    system_user(USER).filter(|(uid, gid)| *uid != 0 && *gid != 0)
}

pub(super) fn openconnect() -> Result<PathBuf, EngineError> {
    trusted_program(OPENCONNECT)
}

/// Whether the installed openconnect can be used: its user exists, and it is
/// a GnuTLS build new enough. It is asked once for each installed file.
pub(super) fn usable() -> bool {
    use std::os::unix::fs::MetadataExt;
    type Known = Option<((u64, u64, i64), bool)>;
    static KNOWN: Mutex<Known> = Mutex::new(None);
    let (Ok(program), Some(user)) = (openconnect(), user()) else {
        return false;
    };
    let Ok(metadata) = std::fs::metadata(&program) else {
        return false;
    };
    let file = (metadata.dev(), metadata.ino(), metadata.ctime());
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    match *known {
        Some((asked, usable)) if asked == file => usable,
        _ => {
            let usable = version_text(&program, user).is_ok_and(|text| supported(&text));
            *known = Some((file, usable));
            usable
        }
    }
}

/// The first bytes `openconnect --version` prints, within two seconds.
fn version_text(program: &Path, user: (u32, u32)) -> io::Result<String> {
    const MAX: usize = 4096;
    let (mut output, stdout) = io::pipe()?;
    let mut child = helpers::command(
        program,
        &[OsStr::new("--version")],
        &[],
        Launch {
            stdout: Some(stdout.into()),
            ..Launch::new(Role::User(user.0, user.1))
        },
    )
    .into_std()
    .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut text = Vec::new();
    let mut buffer = [0; 1024];
    while text.len() < MAX {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut polled = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd; the timeout is at most two seconds.
        if unsafe { libc::poll(&mut polled, 1, left.as_millis() as i32) } <= 0 {
            break;
        }
        match output.read(&mut buffer)? {
            0 => break,
            length => text.extend_from_slice(&buffer[..length]),
        }
    }
    let _ = child.kill();
    child.wait()?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// `OpenConnect version v9.12-1build1`, then `Using GnuTLS 3.8.3. …`: the
/// options for TLS below are GnuTLS's.
fn supported(text: &str) -> bool {
    let version = text.lines().find_map(|line| {
        let number = line.strip_prefix("OpenConnect version v")?;
        let (major, rest) = number.split_once('.')?;
        let minor = rest.split(|c: char| !c.is_ascii_digit()).next()?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    });
    version.is_some_and(|version: (u32, u32)| version >= MIN_VERSION)
        && text.lines().any(|line| line.starts_with("Using GnuTLS "))
}

/// Files openconnect reads by path. They exist in memory only, and only
/// openconnect inherits them.
#[derive(Default)]
struct Files(Vec<OwnedFd>);

impl Files {
    fn add(&mut self, contents: &[u8]) -> io::Result<String> {
        // SAFETY: a constant name and valid flags; the result is checked.
        let fd = unsafe {
            libc::memfd_create(
                c"openconnect".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor was just created and has no other owner.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(contents)?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        // SAFETY: a live descriptor and scalar arguments.
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.0.push(file.into());
        Ok(format!("/proc/self/fd/{fd}"))
    }
}

/// What one attempt starts openconnect with.
struct Attempt {
    profile: Arc<RemoteAccessProfile>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    code: Zeroizing<String>,
}

impl Attempt {
    fn new(config: &Configuration) -> Self {
        Self {
            profile: config.profile.clone(),
            username: config.username.clone(),
            password: config.password.clone(),
            code: config.code.clone(),
        }
    }

    /// The address on the command line, which every local user can read: the
    /// server, and the path its administrator gave out.
    fn address(&self) -> String {
        let path = self.profile.openconnect().and_then(|section| {
            // GlobalProtect's portal only lists gateways, on other servers.
            if self.profile.protocol() == RemoteProtocol::GlobalProtect {
                Some("gateway")
            } else {
                section.path.as_deref()
            }
        });
        format!(
            "https://{}/{}",
            self.profile.host_and_port(),
            path.unwrap_or_default()
        )
    }

    /// The options, a line each. Everything that is a choice of the profile's
    /// or the user's has been checked to be one line.
    /// `http-auth` lists no method: a server signs its users in with forms, and
    /// no HTTP challenge of its is answered. `verbose` makes openconnect say
    /// what the server set for the tunnel ([`COMPRESSED`]).
    fn options(&self, server: IpAddr, files: &mut Files) -> io::Result<Zeroizing<String>> {
        let section = self
            .profile
            .openconnect()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let protocol = match self.profile.protocol() {
            RemoteProtocol::GlobalProtect => "gp",
            RemoteProtocol::Fortinet => "fortinet",
            _ => "anyconnect",
        };
        let mut text = Zeroizing::new(format!(
            "protocol={protocol}\n\
             non-inter\n\
             verbose\n\
             no-proxy\n\
             compression=none\n\
             http-auth=,\n\
             local-hostname={LOCAL_NAME}\n\
             gnutls-priority={PRIORITY}\n\
             force-dpd=30\n\
             reconnect-timeout=30\n\
             mtu={mtu}\n\
             script-tun\n\
             script=exec {PROGRAM}\n",
            mtu = self.profile.mtu().unwrap_or(super::MTU).min(super::MTU),
        ));
        let mut option = |name: &str, value: &str| {
            let _ = writeln!(text, "{name}={value}");
        };
        if self.profile.server().address().is_none() {
            option(
                "resolve",
                &format!("{}:{server}", self.profile.server().host()),
            );
        }
        if !self.username.is_empty() {
            option("user", &self.username);
        }
        if let Some(group) = &section.auth_group {
            option("authgroup", group);
        }
        if let Some(pin) = &section.public_key_pin {
            // Turns the system's authorities off by itself.
            option("servercert", pin);
        }
        if let (Some(certificate), Some(key)) =
            (self.profile.client_certificate(), self.profile.client_key())
        {
            let certificate = files.add(pem::certificate_text(certificate).as_bytes())?;
            option("certificate", &certificate);
            option("sslkey", &files.add(key.text().as_bytes())?);
        }
        let authorities: String = self
            .profile
            .ca_certificates()
            .iter()
            .map(|der| pem::certificate_text(der).to_string())
            .collect();
        if !authorities.is_empty() {
            option("cafile", &files.add(authorities.as_bytes())?);
            text.push_str("no-system-trust\n");
        }
        if !section.dtls {
            text.push_str("no-dtls\n");
        }
        text.push_str(&match section.sign_in {
            OpenConnectSignIn::Browser => format!("external-browser={PROGRAM}\n"),
            OpenConnectSignIn::Certificate => "no-external-auth\n".into(),
            _ => "no-external-auth\npasswd-on-stdin\n".into(),
        });
        Ok(text)
    }

    /// What openconnect reads when a form asks: the password for the first
    /// secret, the code for the second, and then the end of its input, which
    /// ends the attempt.
    fn answers(&self) -> io::Result<OwnedFd> {
        let (input, mut answers) = io::pipe()?;
        for answer in [&self.password, &self.code] {
            if !answer.is_empty() {
                // Far below what a pipe holds, so this never waits.
                answers.write_all(answer.as_bytes())?;
                answers.write_all(b"\n")?;
            }
        }
        Ok(input.into())
    }
}

/// What the channel has told so far.
#[derive(Default)]
struct Told {
    page: Option<Result<SignInPage, PageRefusal>>,
    tunnel: Option<TunnelReport>,
    /// It sent something else than its reports.
    malformed: bool,
    ended: bool,
}

fn lock(told: &Mutex<Told>) -> MutexGuard<'_, Told> {
    told.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads the reports, then carries the tunnel's packets until either end is
/// closed.
fn carry(channel: &OwnedFd, device: &OwnedFd, told: &Mutex<Told>) {
    // A longer message arrives cut to this, one byte over what is accepted.
    let mut buffer = vec![0; MAX_REPORT + 1];
    loop {
        let fd = channel.as_raw_fd();
        let length = match read(fd, &mut buffer) {
            Ok(0) => return,
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !wait([libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                }]) {
                    return;
                }
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        match ToolReport::parse(&buffer[..length]) {
            Ok(ToolReport::SignIn(page)) if lock(told).page.is_none() => {
                lock(told).page = Some(page);
            }
            Ok(ToolReport::Tunnel(tunnel)) => {
                lock(told).tunnel = Some(tunnel);
                return shuttle(device, channel);
            }
            _ => {
                lock(told).malformed = true;
                return;
            }
        }
    }
}

type Cause = (FailureCode, &'static str);

/// Why openconnect gave up, by a phrase of its own messages. They also hold
/// text of the server's, which can imitate any of them, so no message is ever
/// logged or shown, and none of these causes is tried again.
const REFUSALS: [(&str, FailureCode, &str); 11] = [
    (
        "failed verification",
        FailureCode::CertificateRejected,
        "The server's certificate is not trusted.",
    ),
    (
        "specified via --servercert match",
        FailureCode::CertificateRejected,
        "The server's key is not the pinned one.",
    ),
    (
        "User input required in non-interactive mode",
        FailureCode::AuthenticationRejected,
        "The server refused the sign-in or asked for more.",
    ),
    (
        "asked us to run CSD hostscan",
        FailureCode::UnsupportedConfiguration,
        HOST_SCAN,
    ),
    (
        "Cisco Secure Desktop",
        FailureCode::UnsupportedConfiguration,
        HOST_SCAN,
    ),
    (
        "No SSO handler",
        FailureCode::SignInUnsupported,
        "The server asks for a web sign-in.",
    ),
    (
        "When SAML authentication is complete",
        FailureCode::SignInUnsupported,
        "The server asks for a web sign-in.",
    ),
    (
        "Unknown SAML method",
        FailureCode::SignInUnsupported,
        "The server asks for a web sign-in.",
    ),
    (
        "Failed to listen on local port",
        FailureCode::SignInUnsupported,
        "Another program uses the port of the browser sign-in.",
    ),
    (
        "getaddrinfo failed",
        FailureCode::UnsupportedConfiguration,
        "The server sends its users on to another server.",
    ),
    (
        "Failed to set GnuTLS priority string",
        FailureCode::EngineFailed,
        "The installed GnuTLS does not know the TLS settings.",
    ),
];
const HOST_SCAN: &str = "The server wants to run a program that inspects this computer.";

/// Causes that are tried again. They count only while no server was reached:
/// until then the messages hold nothing of its, and no password was sent.
const UNREACHED: [(&str, FailureCode, &str); 3] = [
    (
        "Failed to connect to host",
        FailureCode::PeerUnreachable,
        "The server cannot be reached.",
    ),
    (
        "SSL connection failure",
        FailureCode::Transport,
        "The TLS connection failed.",
    ),
    (
        "Failed to open HTTPS connection",
        FailureCode::PeerUnreachable,
        "The server cannot be reached.",
    ),
];
/// A reached server that brought no tunnel up, for whatever reason: another
/// attempt would send it the password again.
const ENDED: Cause = (
    FailureCode::AuthenticationRejected,
    "The server ended the sign-in.",
);

/// How openconnect says that a channel is compressed: the server's headers,
/// which it repeats each time it connects the tunnel, and its own summaries.
/// It takes compression from a server that was asked for none.
const COMPRESSED: [&str; 6] = [
    "X-CSTP-Content-Encoding: ",
    "X-DTLS-Content-Encoding: ",
    "X-DTLS12-Content-Encoding: ",
    ", with SSL + ",
    " and DTLS + ",
    "DTLS connection compression using ",
];

/// How openconnect says that its server is lost: its dead peer detection found
/// it silent (AnyConnect, GlobalProtect, Fortinet), or a new connection to it
/// failed. It then reconnects by itself, with the session's cookie. DTLS alone
/// going dead is none of these: the data goes on over TLS.
const LOST: [&str; 4] = [
    "CSTP Dead Peer Detection detected dead peer!",
    "GPST Dead Peer Detection detected dead peer!",
    "Detected dead peer!",
    "Failed to reconnect to host ",
];

/// Whether openconnect has shown what an AnyConnect server set, without which
/// [`COMPRESSED`] would miss a server that breaks the terms: one that says
/// nothing of them any more is not trusted to have kept them.
#[derive(Default)]
struct Terms {
    /// A header of the answer to the CONNECT being made.
    shown: bool,
    /// A connection was made and its headers were shown.
    read: bool,
    /// A connection was made and they were not.
    missed: bool,
}

impl Terms {
    /// openconnect takes no answer without an address, so each has a header
    /// with this start.
    const HEADER: &str = "X-CSTP-";

    fn see(&mut self, line: &str) {
        if line.starts_with("Got CONNECT response: ") {
            self.shown = false;
        } else if line.starts_with(Self::HEADER) {
            self.shown = true;
        } else if line.starts_with("CSTP connected.") {
            if std::mem::take(&mut self.shown) {
                self.read = true;
            } else {
                self.missed = true;
            }
        }
    }
}

fn find(causes: &[(&str, FailureCode, &'static str)], line: &str) -> Option<Cause> {
    causes
        .iter()
        .find(|(phrase, _, _)| line.contains(phrase))
        .map(|(_, code, message)| (*code, *message))
}

/// One of openconnect's outputs, read as it arrives.
struct Lines {
    pipe: io::PipeReader,
    /// The start of the line being read.
    line: Vec<u8>,
}

impl Lines {
    const MAX_LINE: usize = 512;

    fn new(pipe: io::PipeReader) -> io::Result<Self> {
        // SAFETY: a live descriptor and scalar arguments.
        let set = unsafe {
            let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
        };
        if set != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pipe,
            line: Vec::new(),
        })
    }

    /// Passes on each line that is there. With `last`, the end of the output
    /// ends its last line.
    fn drain(&mut self, last: bool, mut each: impl FnMut(&str)) {
        let mut buffer = [0; 4096];
        // A helper that never stops writing waits for the next look.
        for _ in 0..16 {
            let length = match self.pipe.read(&mut buffer) {
                Ok(length) if length > 0 => length,
                _ => break,
            };
            for byte in &buffer[..length] {
                if *byte == b'\n' {
                    self.end_line(&mut each);
                } else if self.line.len() < Self::MAX_LINE {
                    self.line.push(*byte);
                }
            }
        }
        if last {
            self.end_line(&mut each);
        }
    }

    fn end_line(&mut self, each: &mut impl FnMut(&str)) {
        if !self.line.is_empty() {
            each(&String::from_utf8_lossy(&self.line));
            self.line.clear();
        }
    }
}

/// What openconnect says, kept only as what follows from it.
struct Output {
    /// Its standard output: its own account of what it does. A server can add
    /// lines here but take none away.
    progress: Lines,
    /// Its standard error, where a form's text appears too.
    errors: Lines,
    /// How it names the connection to the server's address.
    connected: String,
    /// A TLS server proved itself, so what follows may be its words.
    reached: bool,
    /// The server switched compression on, now or at a reconnect.
    compressed: bool,
    /// For AnyConnect; the others' data is never compressed.
    terms: Option<Terms>,
    /// openconnect lost its server and has not said that it is back.
    reconnecting: bool,
    /// The first of each stands: what follows it is its consequence.
    refusal: Option<Cause>,
    unreached: Option<Cause>,
}

impl Output {
    /// What openconnect may report before it has reached a server. Anything
    /// else counts as reached, so a message this program does not know can
    /// only prevent another attempt.
    const BEFORE: [&str; 12] = [
        "Attempting to connect to server ",
        "Using certificate file ",
        "Using private key file ",
        "Adding supporting CA ",
        "GnuTLS non-fatal return during handshake: ",
        "POST https://",
        "GET https://",
        "SSL negotiation with ",
        "Failed to connect to ",
        "Server certificate verify failed: ",
        "Using client certificate ",
        "Private key appears not to support RSA-PSS",
    ];

    fn new(
        progress: io::PipeReader,
        errors: io::PipeReader,
        server: IpAddr,
        protocol: RemoteProtocol,
    ) -> io::Result<Self> {
        Ok(Self {
            progress: Lines::new(progress)?,
            errors: Lines::new(errors)?,
            connected: format!("Connected to {server}:"),
            reached: false,
            compressed: false,
            terms: (protocol == RemoteProtocol::AnyConnect).then(Terms::default),
            reconnecting: false,
            refusal: None,
            unreached: None,
        })
    }

    fn drain(&mut self, last: bool) {
        // The others do not say when their tunnel is back, only that TLS is.
        let back = match self.terms {
            Some(_) => "CSTP connected.",
            None => "Connected to HTTPS on ",
        };
        let (mut returned, mut lost) = (false, false);
        self.progress.drain(last, |line| {
            self.reached |= !line.starts_with(&self.connected)
                && !Self::BEFORE.iter().any(|known| line.starts_with(known));
            self.compressed |= COMPRESSED.iter().any(|phrase| line.contains(phrase));
            if let Some(terms) = &mut self.terms {
                terms.see(line);
            }
            returned |= line.starts_with(back);
        });
        self.errors.drain(last, |line| {
            self.refusal = self.refusal.or_else(|| find(&REFUSALS, line));
            self.unreached = self.unreached.or_else(|| find(&UNREACHED, line));
            lost |= LOST.iter().any(|start| line.starts_with(start));
        });
        // The outputs have no common order, but openconnect says that it is
        // back only after the loss, which has then been read here or before.
        self.reconnecting = !returned && (self.reconnecting || lost);
    }

    /// What is wrong with the terms of the connection, `up` once its tunnel is
    /// reported.
    fn broken_terms(&self, up: bool) -> Option<&'static str> {
        if self.compressed {
            return Some("The server switched on compression.");
        }
        let terms = self.terms.as_ref()?;
        (terms.missed || up && !terms.read)
            .then_some("openconnect did not show the server's terms, so they could not be read.")
    }

    /// Why no tunnel came up, once openconnect has ended.
    fn failure(&mut self) -> Cause {
        self.drain(true);
        match (self.refusal, self.unreached) {
            (Some(refusal), _) => refusal,
            _ if self.reached => ENDED,
            (None, Some(unreached)) => unreached,
            (None, None) => (FailureCode::EngineFailed, "It gave no known reason."),
        }
    }
}

struct Running {
    helper: Helper,
    age: SessionAge,
    output: Output,
    channel: Arc<OwnedFd>,
    told: Arc<Mutex<Told>>,
    /// Gives the device back when it is joined. The link lasts as long as its
    /// device is open, so it outlives openconnect until the attempt is stopped:
    /// a link that went by itself would fail the guard's check first.
    carrier: Option<JoinHandle<OwnedFd>>,
    up: bool,
}

impl Drop for Running {
    /// Closing the channel ends the program at its other end and the thread
    /// at this one.
    fn drop(&mut self) {
        // SAFETY: a live socket and a valid constant.
        unsafe { libc::shutdown(self.channel.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(carrier) = self.carrier.take() {
            let _ = carrier.join();
        }
    }
}

pub(in crate::wireguard) struct OpenConnect {
    program: PathBuf,
    user: (u32, u32),
    attempt: Option<Attempt>,
    /// The profile's MTU, a limit on what the server says.
    mtu: Option<u16>,
    running: Option<Running>,
}

impl OpenConnect {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        trusted_program(&[PROGRAM])?;
        if !usable() || !(config.username.is_empty() || username_ok(&config.username)) {
            return Err(EngineError::HelperUnavailable);
        }
        Ok(Self {
            program: openconnect()?,
            user: user().ok_or(EngineError::HelperUnavailable)?,
            attempt: Some(Attempt::new(config)),
            mtu: config.profile.mtu(),
            running: None,
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        // Taken: an attempt's code is never sent twice.
        let (Some(attempt), Some(device)) = (self.attempt.take(), &session.device) else {
            return Err(EngineError::InvalidConfiguration);
        };
        let running = self
            .launch(&attempt, session.server, device)
            .map_err(|error| {
                crate::log_error!("engine", "openconnect could not be started: {error}");
                EngineError::HelperUnavailable
            })?;
        let record = running.helper.record;
        self.running = Some(running);
        Ok(vec![record])
    }

    fn launch(&self, attempt: &Attempt, server: IpAddr, device: &OwnedFd) -> io::Result<Running> {
        let mut files = Files::default();
        let options = attempt.options(server, &mut files)?;
        let options = format!("--config={}", files.add(options.as_bytes())?);
        let (channel, far) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None)?;
        channel.set_nonblocking(true)?;
        let channel = Arc::new(OwnedFd::from(channel));
        let far = OwnedFd::from(far);
        let number = far.as_raw_fd().to_string();
        let mut inherited = files.0;
        inherited.push(far);
        let (progress, stdout) = io::pipe()?;
        let (errors, stderr) = io::pipe()?;
        let output = Output::new(progress, errors, server, attempt.profile.protocol())?;
        let device = device.try_clone()?;
        let helper = helpers::spawn(
            &self.program,
            &[OsStr::new(&options), OsStr::new(&attempt.address())],
            &[
                (CHANNEL, OsStr::new(&number)),
                ("LC_ALL", OsStr::new("C.UTF-8")),
            ],
            Launch {
                stdin: Some(attempt.answers()?),
                stdout: Some(stdout.into()),
                stderr: Some(stderr.into()),
                inherited,
                ..Launch::new(Role::User(self.user.0, self.user.1))
            },
        )
        .map_err(io::Error::other)?;
        let told = Arc::new(Mutex::new(Told::default()));
        let carrier = std::thread::Builder::new()
            .name("openconnect".into())
            .spawn({
                let (channel, told) = (channel.clone(), told.clone());
                move || {
                    carry(&channel, &device, &told);
                    lock(&told).ended = true;
                    device
                }
            })?;
        Ok(Running {
            helper,
            age: SessionAge::start(),
            output,
            channel,
            told,
            carrier: Some(carrier),
            up: false,
        })
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        let mtu = self.mtu;
        let running = self.running.as_mut().ok_or(EngineError::NotRunning)?;
        let failed = |code| Err(EngineError::RemoteFailure(code));
        // In this order: what openconnect said before it reported the tunnel,
        // or ended, has been read when either is seen.
        let told = lock(&running.told);
        let exited = running.helper.exited().is_some();
        running.output.drain(exited);
        if let Some(message) = running.output.broken_terms(told.tunnel.is_some()) {
            crate::log_error!("engine", "{message}");
            return failed(FailureCode::UnsupportedConfiguration);
        }
        if exited {
            if told.tunnel.is_some() {
                crate::log_error!("engine", "openconnect ended: The session is over.");
                return failed(FailureCode::Transport);
            }
            let (code, message) = running.output.failure();
            crate::log_error!("engine", "openconnect ended: {message}");
            return failed(code);
        }
        if told.malformed {
            crate::log_error!("engine", "openconnect sent a report that is not valid.");
            return failed(FailureCode::EngineFailed);
        }
        let Some(tunnel) = &told.tunnel else {
            // A channel that closed early is openconnect's exit, seen next.
            return Ok(None);
        };
        if told.ended {
            return failed(FailureCode::Transport);
        }
        // openconnect renews the keys only as often as its server asks.
        if running.age.expired() {
            crate::log_error!("engine", "OpenConnect: {RENEWAL}.");
            return failed(FailureCode::Transport);
        }
        if !running.up {
            running.up = true;
            describe(tunnel);
        }
        Ok(Some(report(tunnel, mtu)))
    }

    /// A server that takes the password and then says nothing gets no second
    /// one either.
    pub fn too_late(&self) -> FailureCode {
        match &self.running {
            Some(running) if running.output.reached => ENDED.0,
            _ => FailureCode::PeerUnreachable,
        }
    }

    pub fn reconnecting(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| running.output.reconnecting)
    }

    pub fn page(&mut self) -> Option<Result<SignInPage, PageRefusal>> {
        lock(&self.running.as_ref()?.told).page.clone()
    }

    pub async fn stop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.helper.stop(LOGOUT).await;
        }
    }
}

/// The link's settings. A family the server gave no route for is not carried.
fn report(tunnel: &TunnelReport, limit: Option<u16>) -> Report {
    let mtu = limit.map_or(tunnel.mtu, |limit| limit.min(tunnel.mtu));
    Report {
        link: None,
        addresses: tunnel
            .addresses
            .iter()
            .map(|address| address.addr())
            .filter(|address| {
                tunnel.carries(address.is_ipv4()) && (address.is_ipv4() || mtu >= 1280)
            })
            .collect(),
        dns: tunnel.dns.clone(),
        mtu: Some(mtu),
        domains: tunnel.domains.clone(),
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

#[cfg(test)]
mod tests;
