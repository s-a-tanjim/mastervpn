//! The LaunchDaemon: serves the controller on a Unix socket and drives the
//! shared executor with the [`MacTunnel`] adapter. UNVERIFIED on a real Mac.
use super::{authorization, guard, store, tunnel::MacTunnel};
use crate::{
    Controller, SHARED_OWNER,
    executor::Executor,
    session_journal::{Journal, Record, Startup},
};
use mastervpn_core::connection::ConnectionManager;
use mastervpn_ipc::{SOCKET_PATH, frame};
use std::{
    error::Error,
    fs, io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

const RUN_DIRECTORY: &str = "/var/run/mastervpn";
const MAX_CLIENTS: usize = 16;

fn require_root() -> io::Result<()> {
    // SAFETY: geteuid has no arguments or pointer access.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Only an administrator can start the system controller. The desktop must run as an ordinary user.",
        ));
    }
    Ok(())
}

/// Root-owned, searchable by desktop users, writable by no one else.
fn validate_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o001 == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The controller runtime directory must be root-owned, searchable by desktop users, and have no group/other write access or symlink. Use mode 0755.",
        ));
    }
    Ok(())
}

/// The parent of the runtime directory. macOS's `/var/run` is owned by root
/// and group-writable by the `daemon` group, whose members are system accounts
/// rather than people. Anyone else able to rename entries there could swap our
/// directory, so refuse a parent that is not root-owned, is world-writable
/// without the sticky bit, or is writable by any other group.
fn validate_parent(path: &Path) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let mode = metadata.mode();
    let sticky = mode & 0o1000 != 0;
    let system_group = matches!(metadata.gid(), 0 | 1);
    if !metadata.is_dir()
        || metadata.uid() != 0
        || (mode & 0o002 != 0 && !sticky)
        || (mode & 0o020 != 0 && !sticky && !system_group)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a root-owned directory that only root and system groups can rename entries in (found owner {}, group {}, mode {:o}).",
                path.display(),
                metadata.uid(),
                metadata.gid(),
                mode & 0o7777
            ),
        ));
    }
    Ok(())
}

/// One controller per machine: a second start must not replace the live socket.
fn lock_instance() -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode_private()
        .open(Path::new(RUN_DIRECTORY).join("controller.lock"))?;
    // SAFETY: flock takes a valid descriptor owned by `file` and an operation flag.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "Another MasterVPN controller is already running.",
        ));
    }
    Ok(file)
}

trait PrivateMode {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateMode for fs::OpenOptions {
    fn mode_private(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
    }
}

struct SocketFile {
    device: u64,
    inode: u64,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(SOCKET_PATH)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(SOCKET_PATH);
        }
    }
}

fn bind() -> io::Result<(UnixListener, SocketFile)> {
    match fs::symlink_metadata(SOCKET_PATH) {
        // The instance lock proves no live controller owns it.
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(SOCKET_PATH)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "The controller socket path is occupied by something other than a socket.",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(SOCKET_PATH)?;
    let metadata = fs::symlink_metadata(SOCKET_PATH)?;
    // Traversal is public, authorization is by kernel peer UID before any reads.
    // The root-owned parent prevents a desktop user replacing the listener.
    fs::set_permissions(SOCKET_PATH, fs::Permissions::from_mode(0o666))?;
    Ok((
        listener,
        SocketFile {
            device: metadata.dev(),
            inode: metadata.ino(),
        },
    ))
}

async fn serve(controller: Controller, listener: UnixListener) -> io::Result<()> {
    let controller = Arc::new(controller);
    let mut tasks = JoinSet::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    loop {
        tokio::select! {
            _ = terminate.recv() => { crate::log_info!("controller", "Stopping: terminate signal."); break }
            _ = interrupt.recv() => { crate::log_info!("controller", "Stopping: interrupt signal."); break }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let Ok(credentials) = stream.peer_cred() else { continue };
                let peer = crate::Peer {
                    uid: credentials.uid(),
                    pid: credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
                };
                if !controller.permits(peer.uid) || tasks.len() >= MAX_CLIENTS { continue; }
                let controller = controller.clone();
                tasks.spawn(async move {
                    // One bounded request per connection. No request bodies enter logs.
                    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
                        let request = frame::read_bounded(&mut stream, controller.request_limit()).await?;
                        frame::write(&mut stream, &controller.handle_peer(peer, request).await).await
                    }).await;
                    match outcome {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => crate::log_warn!(
                            "request", "A request from UID {} was not answered: {error}", peer.uid),
                        Err(_) => crate::log_warn!(
                            "request", "A request from UID {} timed out after 5 s.", peer.uid),
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn recover(journal: &Journal) -> Result<ConnectionManager, Box<dyn Error>> {
    let retained = guard::retained().await?;
    match Startup::decide(retained, journal.read()) {
        Startup::Idle => {
            journal.clear()?;
            Ok(ConnectionManager::default())
        }
        startup => {
            let record = match startup {
                Startup::Recover(record) => record,
                _ => {
                    let record = Record::orphan()?;
                    journal.write(&record)?;
                    record
                }
            };
            crate::log_warn!(
                "service",
                "MasterVPN traffic protection from an earlier run is still active (session {}). Disconnect to release it.",
                record.session_id()
            );
            Ok(record.manager(SHARED_OWNER)?)
        }
    }
}

/// `mastervpn-service macos-service`, started by launchd.
pub fn run() -> Result<(), Box<dyn Error>> {
    require_root()?;
    let directory = store::ensure_directory()?;
    if let Err(error) = crate::logging::log_to_file(&directory.join("service.log")) {
        crate::log_warn!("service", "The log file is unavailable: {error}");
    }
    crate::log_info!(
        "service",
        "Starting version {}, IPC protocol {}.",
        env!("CARGO_PKG_VERSION"),
        mastervpn_ipc::PROTOCOL_VERSION
    );
    match fs::DirBuilder::new().mode(0o755).create(RUN_DIRECTORY) {
        Ok(()) => fs::set_permissions(RUN_DIRECTORY, fs::Permissions::from_mode(0o755))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    validate_parent(Path::new("/var/run"))?;
    validate_directory(Path::new(RUN_DIRECTORY))?;
    let _instance = lock_instance()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let journal = Journal::in_directory(&directory);
        let manager = recover(&journal).await?;
        let (handle, executor) = Executor::with_manager(
            SHARED_OWNER,
            MacTunnel::new(directory.clone(), Some(journal)),
            manager,
        )
        .map_err(|_| "The connection executor could not start.")?;
        let mut controller = Controller::shared(authorization::authorize);
        controller.networks.wireguard = Some(handle);
        let (listener, _socket) = bind()?;
        // Serving ends the controller (its last handle to the executor), which
        // then cancels and reconciles before returning.
        let (served, stopped) = tokio::join!(serve(controller, listener), executor.run_with_network_changes());
        if stopped.cleanup_required {
            crate::log_warn!(
                "service",
                "Stopping with traffic protection retained; Disconnect after the service starts again."
            );
        }
        served?;
        Ok::<_, Box<dyn Error>>(())
    })
}

/// "Restore networking": removes the MasterVPN pf anchor, our DNS entry and
/// the journal. For administrators and the uninstaller; touches nothing else.
pub fn restore_networking() -> io::Result<()> {
    require_root()?;
    let directory = store::ensure_directory()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        guard::remove_owned(&directory).await?;
        super::net::remove_dns().await
    })?;
    Journal::in_directory(&directory).clear()
}
