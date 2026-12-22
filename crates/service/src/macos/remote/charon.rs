//! The bundled charon for one IKEv2 session, driven over VICI. UNVERIFIED on
//! a real Mac: see the module root.
//!
//! kernel-libipsec carries ESP in userspace; kernel-pfroute puts each
//! virtual address on a utun of its own, which kernel-libipsec then reads.
//! kernel-libipsec routes the negotiated remote selectors into that utun
//! whatever `install_routes` says (strongSwan 5.9.14 source), with a host
//! route keeping the server off it. So the CHILD_SA proposes the selection,
//! not everything, and the controller finds the utun by its virtual address
//! and checks those routes rather than adding its own.
use crate::{
    remote_access::Request,
    remote_access_macos::{
        self as plan, CHARON, CONNECTION, HOOK, Leftovers, PID_FILE, ProcessRecord, RUN_ROOT,
        Report,
    },
    strongswan_vici::{Vici, classify},
};
use mastervpn_core::{connection::model::FailureCode, remote_access::vici::Message};
use std::{
    fs,
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Child, sync::oneshot};

/// How long charon is given to open its VICI socket.
const SOCKET_WAIT: Duration = Duration::from_secs(10);
/// SIGTERM lets charon delete its SAs; then SIGKILL.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Root's, and writable by no one else, like the Linux helper checks; its
/// directory too, so it cannot be swapped.
fn trusted(path: &Path) -> bool {
    let owned = |path: &Path| {
        fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
    };
    let program = fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0);
    program && owned(path) && path.parent().is_some_and(owned)
}

/// Whether the bundled charon and its hook are installed.
pub(in crate::macos) fn available() -> bool {
    trusted(Path::new(CHARON)) && trusted(Path::new(HOOK))
}

/// Whether the package put charon in place at all, trusted or not.
pub(in crate::macos) fn installed() -> bool {
    Path::new(CHARON).exists() || Path::new(HOOK).exists()
}

/// The PID's start time, from the kernel.
fn start_time(pid: u32) -> Option<(u64, u64)> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: an all-zero proc_bsdinfo is a valid value of the plain C struct.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let read =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (read == size).then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

/// The PID's executable.
fn program(pid: u32) -> Option<PathBuf> {
    let pid = i32::try_from(pid).ok()?;
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer holds `buffer.len()` writable bytes.
    let length =
        unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    let length = usize::try_from(length).ok().filter(|&length| length > 0)?;
    buffer.truncate(length);
    Some(PathBuf::from(String::from_utf8(buffer).ok()?))
}

fn record(pid: u32) -> Option<ProcessRecord> {
    let (start_seconds, start_microseconds) = start_time(pid)?;
    Some(ProcessRecord {
        pid,
        start_seconds,
        start_microseconds,
    })
}

/// Ends a recorded charon of an earlier run if that PID is still our charon
/// with the recorded start time; a reused PID is left alone.
pub(super) async fn terminate(record: ProcessRecord) -> std::io::Result<()> {
    let Ok(pid) = i32::try_from(record.pid) else {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    };
    let alive = || {
        start_time(record.pid) == Some((record.start_seconds, record.start_microseconds))
            && program(record.pid).is_some_and(|path| path == Path::new(CHARON))
    };
    for (signal, wait) in [(libc::SIGTERM, 50), (libc::SIGKILL, 20)] {
        if !alive() {
            return Ok(());
        }
        // SAFETY: kill has no pointer arguments; identity was checked above.
        unsafe { libc::kill(pid, signal) };
        for _ in 0..wait {
            if !alive() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    if alive() {
        Err(std::io::Error::other("charon did not stop"))
    } else {
        Ok(())
    }
}

/// The parent of every session directory: root's, 0700.
fn run_root() -> std::io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(RUN_ROOT) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(RUN_ROOT)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(std::io::Error::other(
            "The remote-access run directory must be root's alone.",
        ));
    }
    Ok(())
}

/// Removes a session directory this controller named; others are refused.
pub(super) fn remove_dir(dir: &str) -> std::io::Result<()> {
    if !plan::is_session_dir(dir) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(dir),
        Ok(_) => fs::remove_file(dir),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// The trusted authorities when a profile names none.
pub(super) fn system_authorities() -> Result<Vec<Vec<u8>>, FailureCode> {
    let text = fs::read_to_string(plan::SYSTEM_CAS).map_err(|_| FailureCode::EngineFailed)?;
    let found = mastervpn_core::remote_access::pem::bundle(&text);
    if found.is_empty() {
        return Err(FailureCode::EngineFailed);
    }
    Ok(found)
}

/// charon for one session.
pub(super) struct Charon {
    child: Child,
    pub record: ProcessRecord,
    pub dir: PathBuf,
    initiated: Option<oneshot::Receiver<Result<(), FailureCode>>>,
    established: bool,
    up: bool,
    /// A second VICI connection for `list-sas`, opened on first use.
    queries: Option<Vici>,
}

impl Charon {
    /// Creates the session directory and starts charon. Both are written to
    /// `leftovers` (and the record saved) before they exist.
    pub async fn spawn(
        data: &Path,
        leftovers: &mut Leftovers,
        mtu: Option<u16>,
    ) -> Result<Self, FailureCode> {
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "charon could not be started: {error}");
            FailureCode::EngineFailed
        };
        run_root().map_err(failed)?;
        let dir = plan::session_dir(uuid::Uuid::new_v4());
        leftovers.run_directory = Some(dir.to_string_lossy().into_owned());
        leftovers.write(data).map_err(failed)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(failed)?;
        let conf = dir.join("strongswan.conf");
        write_private(&conf, &plan::charon_configuration(&dir, mtu)).map_err(failed)?;
        // A pid file a killed charon left would stop this one starting.
        match fs::remove_file(PID_FILE) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed(error));
            }
            _ => {}
        }
        let mut command = tokio::process::Command::new(CHARON);
        command
            .env_clear()
            .env("LANG", "C")
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("STRONGSWAN_CONF", &conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(failed)?;
        let Some(record) = child.id().and_then(record) else {
            let _ = child.start_kill();
            return Err(FailureCode::EngineFailed);
        };
        leftovers.charon = Some(record);
        if let Err(error) = leftovers.write(data) {
            let _ = child.start_kill();
            return Err(failed(error));
        }
        Ok(Self {
            child,
            record,
            dir,
            initiated: None,
            established: false,
            up: false,
            queries: None,
        })
    }

    /// Loads credentials and the connection, then initiates in the background.
    pub async fn load(&mut self, config: &Request, server: IpAddr) -> Result<(), FailureCode> {
        let mut vici = Vici::connect(&self.dir.join("charon.vici"), SOCKET_WAIT)
            .await
            .map_err(|_| FailureCode::EngineFailed)?;
        let requests = plan::credentials(
            &config.profile,
            &config.username,
            &config.password,
            system_authorities,
        )?;
        for (command, message) in requests {
            let answer = vici
                .request(command, &message, |_, _| {})
                .await
                .map_err(|_| FailureCode::EngineFailed)?;
            if !answer.succeeded() {
                crate::log_error!("engine", "charon refused the session's credentials.");
                return Err(FailureCode::UnsupportedConfiguration);
            }
        }
        let selectors = plan::proposed(config);
        if selectors.is_empty() {
            crate::log_error!("engine", "Another VPN takes every selected destination.");
            return Err(FailureCode::UnsupportedConfiguration);
        }
        let connection = plan::connection(
            &config.profile,
            server,
            &self.dir,
            &config.username,
            &selectors,
        )?;
        let answer = vici
            .request("load-conn", &connection, |_, _| {})
            .await
            .map_err(|_| FailureCode::EngineFailed)?;
        if !answer.succeeded() {
            crate::log_error!(
                "engine",
                "charon refused the connection: {}",
                answer.str("errmsg").unwrap_or_default()
            );
            return Err(FailureCode::UnsupportedConfiguration);
        }
        vici.register("control-log")
            .await
            .map_err(|_| FailureCode::EngineFailed)?;
        let (sender, receiver) = oneshot::channel();
        self.initiated = Some(receiver);
        tokio::spawn(async move {
            let mut log = Vec::new();
            let request = Message::new()
                .text("child", CONNECTION)
                .text("ike", CONNECTION)
                .text("timeout", "40000")
                .text("loglevel", "1");
            let answer = vici
                .request("initiate", &request, |name, event| {
                    if name == "control-log"
                        && let Some(line) = event.str("msg")
                        && log.len() < 256
                    {
                        log.push(line.to_owned());
                    }
                })
                .await;
            let result = match answer {
                Ok(answer) if answer.succeeded() => Ok(()),
                Ok(_) => {
                    for line in log.iter().rev().take(4) {
                        crate::log_warn!("engine", "charon: {line}");
                    }
                    Err(classify(&log))
                }
                Err(_) => Err(FailureCode::EngineFailed),
            };
            let _ = sender.send(result);
        });
        Ok(())
    }

    /// The hook's report once the CHILD_SA is up; `None` while negotiating.
    /// charon's exit, a failed initiate or a `report-down` is the end of it.
    pub fn poll(&mut self) -> Result<Option<Report>, FailureCode> {
        if self.child.try_wait().ok().flatten().is_some() {
            return Err(if self.established {
                FailureCode::Transport
            } else {
                FailureCode::EngineFailed
            });
        }
        if !self.established {
            let receiver = self.initiated.as_mut().ok_or(FailureCode::EngineFailed)?;
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    self.established = true;
                    self.initiated = None;
                }
                Ok(Err(code)) => return Err(code),
                Err(oneshot::error::TryRecvError::Empty) => return Ok(None),
                Err(oneshot::error::TryRecvError::Closed) => return Err(FailureCode::EngineFailed),
            }
        }
        if plan::read_report(&self.dir, "down")
            .map_err(|()| FailureCode::EngineFailed)?
            .is_some()
        {
            return Err(FailureCode::Transport);
        }
        let report = plan::read_report(&self.dir, "up").map_err(|()| FailureCode::EngineFailed)?;
        if report.is_none() && self.up {
            return Err(FailureCode::Transport);
        }
        self.up |= report.is_some();
        Ok(report)
    }

    /// Bytes through the session's CHILD_SAs (received, sent), from
    /// `list-sas`; `None` when charon does not answer.
    pub async fn counters(&mut self) -> Option<(u64, u64)> {
        if self.queries.is_none() {
            self.queries = Vici::connect(&self.dir.join("charon.vici"), Duration::from_secs(1))
                .await
                .ok();
        }
        let vici = self.queries.as_mut()?;
        let mut total = None;
        let request = Message::new()
            .text("ike", CONNECTION)
            .text("noblock", "yes");
        let answer = tokio::time::timeout(
            Duration::from_secs(2),
            vici.request("list-sas", &request, |name, event| {
                if name == "list-sa"
                    && let Some(counters) = plan::child_counters(event)
                {
                    total = Some(counters);
                }
            }),
        )
        .await;
        if !matches!(answer, Ok(Ok(_))) {
            self.queries = None;
            return None;
        }
        total
    }

    /// SIGTERM (charon deletes its SAs and the utun goes with them), then
    /// SIGKILL; then the session directory goes.
    pub async fn stop(&mut self) -> std::io::Result<()> {
        self.initiated = None;
        self.queries = None;
        if self.child.try_wait().ok().flatten().is_none() {
            if let Ok(pid) = i32::try_from(self.record.pid) {
                // SAFETY: the PID is this unreaped child's: it cannot be reused.
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
            if tokio::time::timeout(STOP_GRACE, self.child.wait())
                .await
                .is_err()
            {
                let _ = self.child.start_kill();
                self.child.wait().await?;
            }
        }
        remove_dir(&self.dir.to_string_lossy())
    }
}
