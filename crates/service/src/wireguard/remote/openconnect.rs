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
    wireguard::{backend::trusted_program, journal::ChildRecord, lockdown::system_user},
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
/// TLS 1.2 or newer with AEAD ciphers. DTLS starts from the same string.
const PRIORITY: &str = "NORMAL:-VERS-TLS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-SHA1:%COMPAT";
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
            user: Some(user),
            stdout: Some(stdout.into()),
            ..Launch::default()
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
    profile: RemoteAccessProfile,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    code: Zeroizing<String>,
}

impl Attempt {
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
             quiet\n\
             non-inter\n\
             no-proxy\n\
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
        if section.tls_only {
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

/// Why openconnect gave up, by a phrase of its own messages. They also hold
/// text of the server's, so no message is ever logged or shown.
const CAUSES: [(&str, FailureCode, &str); 13] = [
    (
        "failed verification",
        FailureCode::CertificateRejected,
        "The server's certificate is not trusted.",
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
        "SAML",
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
    (
        "Cookie was rejected",
        FailureCode::Transport,
        "The server ended the session.",
    ),
    (
        "Session terminated by server",
        FailureCode::Transport,
        "The server ended the session.",
    ),
];
const HOST_SCAN: &str = "The server wants to run a program that inspects this computer.";

/// openconnect's error output, read as it arrives and kept only as a cause.
struct Errors {
    pipe: io::PipeReader,
    /// The start of the line being read.
    line: Vec<u8>,
    cause: Option<(FailureCode, &'static str)>,
}

impl Errors {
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
            cause: None,
        })
    }

    fn drain(&mut self) {
        let mut buffer = [0; 4096];
        // A helper that never stops writing waits for the next look.
        for _ in 0..16 {
            match self.pipe.read(&mut buffer) {
                Ok(length) if length > 0 => self.take(&buffer[..length]),
                _ => return,
            }
        }
    }

    fn take(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if *byte == b'\n' {
                self.end_line();
            } else if self.line.len() < Self::MAX_LINE {
                self.line.push(*byte);
            }
        }
    }

    /// The first cause stands: what follows it is its consequence.
    fn end_line(&mut self) {
        let line = String::from_utf8_lossy(&self.line);
        if self.cause.is_none() {
            self.cause = CAUSES
                .iter()
                .find(|(phrase, _, _)| line.contains(phrase))
                .map(|(_, code, message)| (*code, *message));
        }
        self.line.clear();
    }

    fn failure(&mut self) -> FailureCode {
        self.drain();
        self.end_line();
        let (code, message) = self
            .cause
            .unwrap_or((FailureCode::EngineFailed, "It gave no known reason."));
        crate::log_error!("engine", "openconnect ended: {message}");
        code
    }
}

struct Running {
    helper: Helper,
    errors: Errors,
    channel: Arc<OwnedFd>,
    told: Arc<Mutex<Told>>,
    carrier: Option<JoinHandle<()>>,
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
            attempt: Some(Attempt {
                profile: RemoteAccessProfile::parse(config.profile.source().clone())
                    .map_err(|_| EngineError::InvalidConfiguration)?,
                username: config.username.clone(),
                password: config.password.clone(),
                code: config.code.clone(),
            }),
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
        let (errors, stderr) = io::pipe()?;
        let errors = Errors::new(errors)?;
        let device = device.try_clone()?;
        let helper = helpers::spawn(
            &self.program,
            &[OsStr::new(&options), OsStr::new(&attempt.address())],
            &[
                (CHANNEL, OsStr::new(&number)),
                ("LC_ALL", OsStr::new("C.UTF-8")),
            ],
            Launch {
                user: Some(self.user),
                stdin: Some(attempt.answers()?),
                stderr: Some(stderr.into()),
                inherited,
                ..Launch::default()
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
                }
            })?;
        Ok(Running {
            helper,
            errors,
            channel,
            told,
            carrier: Some(carrier),
            up: false,
        })
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        let mtu = self.mtu;
        let running = self.running.as_mut().ok_or(EngineError::NotRunning)?;
        running.errors.drain();
        let failed = |code| Err(EngineError::RemoteFailure(code));
        if running.helper.exited().is_some() {
            let code = running.errors.failure();
            return failed(if running.up {
                FailureCode::Transport
            } else {
                code
            });
        }
        let told = lock(&running.told);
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
        if !running.up {
            running.up = true;
            describe(tunnel);
        }
        Ok(Some(report(tunnel, mtu)))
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
