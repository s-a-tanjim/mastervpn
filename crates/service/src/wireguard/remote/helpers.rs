//! Helper processes, the session directory and the hook's reports.
use super::{Configuration, Engine, EngineError, FailureCode, Session, ppp, sstp, strongswan};
use crate::wireguard::journal::ChildRecord;
use mastervpn_core::remote_access::RemoteProtocol;
use std::{
    ffi::OsStr,
    fs,
    io::Read,
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::process::{Child, Command};

/// Where the report hook is installed. charon runs it as an updown script
/// with the session directory as its argument; pppd runs it as ip-up and
/// ip-down through the two links, with the directory as `ipparam`.
pub(super) const HOOK: &str = "/usr/lib/mastervpn/remote-hook";
pub(super) const IP_UP: &str = "/usr/lib/mastervpn/remote-ip-up";
pub(super) const IP_DOWN: &str = "/usr/lib/mastervpn/remote-ip-down";

const MAX_REPORT: u64 = 4096;

/// The hook's description of the link: written once it is up, and again,
/// as `report-down`, when it goes down.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::wireguard) struct Report {
    /// The link pppd brought up; charon's link is the session's own xfrm link.
    pub link: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// The largest packet the link takes, when the engine agreed on it.
    pub mtu: Option<u16>,
}

impl Report {
    /// `verb=…`, `link=…`, `address=…` and `dns=…` lines; anything else, or
    /// more than 16 values, is refused.
    pub fn parse(text: &str, verb: &str) -> Result<Self, EngineError> {
        let mut report = Self::default();
        let mut seen_verb = false;
        for line in text.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or(EngineError::InvalidConfiguration)?;
            match key {
                "verb" if value == verb && !seen_verb => seen_verb = true,
                "link" if report.link.is_none() => {
                    if !value.is_empty() {
                        report.link = Some(value.to_owned());
                    }
                }
                "address" | "dns" => {
                    if value.is_empty() {
                        continue;
                    }
                    let address: IpAddr = value
                        .parse()
                        .map_err(|_| EngineError::InvalidConfiguration)?;
                    if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
                        return Err(EngineError::InvalidConfiguration);
                    }
                    let list = if key == "address" {
                        &mut report.addresses
                    } else {
                        &mut report.dns
                    };
                    if !list.contains(&address) {
                        list.push(address);
                    }
                }
                _ => return Err(EngineError::InvalidConfiguration),
            }
        }
        if !seen_verb || report.addresses.len() > 16 || report.dns.len() > 16 {
            return Err(EngineError::InvalidConfiguration);
        }
        Ok(report)
    }

    /// Host addresses on the link: one per family at most.
    pub fn addresses(&self) -> Result<Vec<ipnet::IpNet>, EngineError> {
        let mut addresses = Vec::new();
        for ipv4 in [true, false] {
            if let Some(address) = self.addresses.iter().find(|a| a.is_ipv4() == ipv4) {
                addresses.push(ipnet::IpNet::from(*address));
            }
        }
        if addresses.is_empty() {
            return Err(EngineError::RemoteFailure(
                FailureCode::UnsupportedConfiguration,
            ));
        }
        Ok(addresses)
    }
}

/// Reads `report-<verb>` from the session directory: a private regular file
/// of this user, never through a link.
pub(super) fn read_report(dir: &Path, verb: &str) -> Result<Option<Report>, EngineError> {
    let path = dir.join(format!("report-{verb}"));
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(EngineError::InvalidConfiguration),
    };
    let metadata = file
        .metadata()
        .map_err(|_| EngineError::InvalidConfiguration)?;
    // SAFETY: geteuid has no arguments.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
        || metadata.len() > MAX_REPORT
    {
        return Err(EngineError::InvalidConfiguration);
    }
    let mut text = String::new();
    file.take(MAX_REPORT)
        .read_to_string(&mut text)
        .map_err(|_| EngineError::InvalidConfiguration)?;
    Report::parse(&text, verb).map(Some)
}

/// A fresh private session directory; an old one from a failed attempt goes.
pub(super) fn create_dir(dir: &Path) -> Result<(), EngineError> {
    remove_dir(dir)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|_| EngineError::JournalIo)
}

pub(super) fn remove_dir(dir: &Path) -> Result<(), EngineError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => {
            fs::remove_dir_all(dir).map_err(|_| EngineError::CleanupIncomplete)
        }
        Ok(_) => Err(EngineError::OwnershipChanged),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(EngineError::CleanupIncomplete),
    }
}

/// Writes a private file into the session directory.
pub(super) fn write_private(
    dir: &Path,
    name: &str,
    contents: &[u8],
) -> Result<PathBuf, EngineError> {
    use std::io::Write;
    let path = dir.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| EngineError::JournalIo)?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|_| EngineError::JournalIo)?;
    Ok(path)
}

/// The process's start time in clock ticks after boot: with the PID, what
/// identifies it across PID reuse.
pub(super) fn start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold spaces: start after it.
    let rest = &stat[stat.rfind(')')? + 2..];
    // Fields from 3 (state) on; the start time is field 22.
    rest.split(' ').nth(19)?.parse().ok()
}

/// One running helper.
pub(super) struct Helper {
    child: Child,
    pub record: ChildRecord,
    status: Option<ExitStatus>,
}

/// Starts `program` with a clean environment. `unconfined` asks AppArmor to
/// run it without the package's profile, whose paths exclude the session
/// directory; a system without AppArmor ignores the request.
pub(super) fn spawn(
    program: &Path,
    args: &[&OsStr],
    env: &[(&str, &OsStr)],
    unconfined: bool,
) -> Result<Helper, EngineError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (key, value) in env {
        command.env(key, value);
    }
    if unconfined {
        // SAFETY: the closure makes only open/write/close syscalls on
        // constant buffers after fork, without allocation or locks.
        unsafe {
            command.pre_exec(|| {
                for path in [
                    c"/proc/thread-self/attr/apparmor/exec",
                    c"/proc/thread-self/attr/exec",
                ] {
                    let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    if fd < 0 {
                        continue;
                    }
                    let request = b"exec unconfined";
                    let written = libc::write(fd, request.as_ptr().cast(), request.len());
                    libc::close(fd);
                    if written == request.len() as isize {
                        break;
                    }
                }
                Ok(())
            });
        }
    }
    let child = command
        .spawn()
        .map_err(|_| EngineError::HelperUnavailable)?;
    let pid = child.id().ok_or(EngineError::NotRunning)?;
    let record = ChildRecord {
        pid,
        start_time: start_time(pid).ok_or(EngineError::NotRunning)?,
    };
    Ok(Helper {
        child,
        record,
        status: None,
    })
}

impl Helper {
    /// The exit status, once the helper has exited.
    pub fn exited(&mut self) -> Option<ExitStatus> {
        if self.status.is_none() {
            self.status = self.child.try_wait().ok().flatten();
        }
        self.status
    }

    /// SIGTERM, then SIGKILL after `grace`; returns once the helper is reaped.
    pub async fn stop(&mut self, grace: Duration) {
        if self.exited().is_some() {
            return;
        }
        if let Ok(pid) = i32::try_from(self.record.pid) {
            // SAFETY: the PID is this unreaped child's: it cannot be reused.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        if let Ok(Ok(status)) = tokio::time::timeout(grace, self.child.wait()).await {
            self.status = Some(status);
            return;
        }
        let _ = self.child.start_kill();
        if let Ok(status) = self.child.wait().await {
            self.status = Some(status);
        }
    }
}

/// Ends a recorded helper of an earlier service run, if it still runs with
/// the recorded start time; a reused PID is left alone.
pub(super) async fn terminate(record: ChildRecord) -> Result<(), EngineError> {
    let Ok(pid) = i32::try_from(record.pid) else {
        return Err(EngineError::JournalInvalid);
    };
    let alive = || start_time(record.pid) == Some(record.start_time);
    for (signal, wait) in [(libc::SIGTERM, 50), (libc::SIGKILL, 20)] {
        if !alive() {
            return Ok(());
        }
        // SAFETY: kill has no pointer arguments; the start time was checked.
        unsafe { libc::kill(pid, signal) };
        for _ in 0..wait {
            if !alive() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    if alive() {
        Err(EngineError::CleanupIncomplete)
    } else {
        Ok(())
    }
}

/// The engine for a request's protocol.
pub(in crate::wireguard) enum Any {
    Ikev2(Box<strongswan::Ikev2>),
    L2tp(Box<ppp::L2tp>),
    Pptp(Box<ppp::Pptp>),
    Sstp(Box<sstp::Sstp>),
}

impl Any {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        Ok(match config.protocol() {
            RemoteProtocol::Ikev2 => Self::Ikev2(Box::new(strongswan::Ikev2::new(config)?)),
            RemoteProtocol::L2tp => Self::L2tp(Box::new(ppp::L2tp::new(config)?)),
            RemoteProtocol::Pptp => Self::Pptp(Box::new(ppp::Pptp::new(config)?)),
            RemoteProtocol::Sstp => Self::Sstp(Box::new(sstp::Sstp::new(config)?)),
        })
    }
}

impl Engine for Any {
    async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        match self {
            Self::Ikev2(engine) => engine.start(session).await,
            Self::L2tp(engine) => engine.start(session).await,
            Self::Pptp(engine) => engine.start(session).await,
            Self::Sstp(engine) => engine.start(session).await,
        }
    }
    async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        match self {
            Self::Ikev2(engine) => engine.poll().await,
            Self::L2tp(engine) => engine.poll().await,
            Self::Pptp(engine) => engine.poll().await,
            Self::Sstp(engine) => engine.poll().await,
        }
    }
    async fn stop(&mut self) {
        match self {
            Self::Ikev2(engine) => engine.stop().await,
            Self::L2tp(engine) => engine.stop().await,
            Self::Pptp(engine) => engine.stop().await,
            Self::Sstp(engine) => engine.stop().await,
        }
    }
}
