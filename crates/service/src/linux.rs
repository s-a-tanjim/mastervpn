//! Authenticated Linux transport. Networking is restricted to the isolated lab.
use crate::Controller;
use mastervpn_ipc::{SOCKET_PATH, frame};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

const RUN_DIRECTORY: &str = "/run/mastervpn";
const MAX_CLIENTS: usize = 16;
mod startup;
pub const MAINTENANCE_PROTOCOL: u32 = startup::MAINTENANCE_PROTOCOL;

pub fn require_root() -> io::Result<()> {
    // SAFETY: geteuid has no arguments or pointer access.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Only an administrator can start the system controller. The desktop must run as an ordinary user.",
        ));
    }
    Ok(())
}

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

pub async fn serve(controller: Controller) -> io::Result<()> {
    Runtime::new()?.serve(controller).await
}

/// The caller retains this lease until transport AND executor cleanup have joined.
pub(crate) struct Runtime {
    _startup: fs::File,
}

impl Runtime {
    pub(crate) fn new() -> io::Result<Self> {
        require_root()?;
        validate_directory(Path::new("/run"))?;
        match fs::DirBuilder::new().mode(0o755).create(RUN_DIRECTORY) {
            Ok(()) => fs::set_permissions(RUN_DIRECTORY, fs::Permissions::from_mode(0o755))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        validate_directory(Path::new(RUN_DIRECTORY))?;
        Ok(Self {
            _startup: startup::acquire(Path::new(RUN_DIRECTORY), 0)?,
        })
    }

    pub(crate) async fn serve(&self, controller: Controller) -> io::Result<()> {
        serve_locked(controller).await
    }
}

async fn serve_locked(controller: Controller) -> io::Result<()> {
    // Never unlink an existing path: it may belong to another running controller.
    let listener = UnixListener::bind(SOCKET_PATH)?;
    let metadata = fs::symlink_metadata(SOCKET_PATH)?;
    let _socket_file = SocketFile {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    // Traversal is public, authorization is by kernel peer UID before any reads.
    // The root-owned parent prevents a desktop user replacing the listener.
    fs::set_permissions(SOCKET_PATH, fs::Permissions::from_mode(0o666))?;
    let controller = Arc::new(controller);
    let mut tasks = JoinSet::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let Ok(credentials) = stream.peer_cred() else { continue };
                let uid = credentials.uid();
                if !controller.permits(uid) || tasks.len() >= MAX_CLIENTS { continue; }
                let controller = controller.clone();
                tasks.spawn(async move {
                    // One bounded request per connection. No request bodies enter logs.
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        let request = frame::read_bounded(&mut stream, controller.request_limit()).await?;
                        frame::write(&mut stream, &controller.handle(uid, request).await).await
                    }).await;
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// The normal system service remains read-only until native qualification passes.
pub async fn serve_lab(uid: u32) -> Result<(), Box<dyn std::error::Error>> {
    crate::wireguard::require_isolation()?;
    let mut controller = Controller::new(uid)?;
    let runtime = Runtime::new()?;
    let (handle, worker) = crate::wireguard::controller(uid)?;
    controller.network = Some(crate::Network::WireGuard(handle));
    let result = runtime.serve(controller).await;
    // All transport handles have dropped. Join cancellation/reconciliation even
    // after a listener failure; never abandon an in-flight network operation.
    let stopped = worker
        .await
        .map_err(|_| "The executor stopped unexpectedly; journaled recovery is required.")?;
    result?;
    if stopped.cleanup_required {
        return Err(
            "The saved session still requires explicit recovery; its journal was preserved.".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_writable_runtime_parent() {
        // /tmp is writable even in a root-run test; the controller must reject it.
        assert!(validate_directory(Path::new("/tmp")).is_err());
    }
}
