//! What the Linux and macOS controllers share about serving on a Unix socket:
//! running as root, a root-owned runtime directory, and the socket file itself.
use mastervpn_ipc::SOCKET_PATH;
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
};
use tokio::net::UnixListener;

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

/// Root-owned, searchable by desktop users, writable by no one else.
pub(crate) fn validate_directory(path: &Path) -> io::Result<()> {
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

/// Removes the socket on drop, but only the one this controller bound.
pub(crate) struct SocketFile {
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

/// Binds the control socket. The caller must hold the controller's instance
/// lock, which proves no live controller owns an existing socket: one left by
/// a crashed or killed controller is replaced, anything else refused.
pub(crate) fn bind() -> io::Result<(UnixListener, SocketFile)> {
    match fs::symlink_metadata(SOCKET_PATH) {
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
    let file = SocketFile {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    // Traversal is public, authorization is by kernel peer credentials before
    // any reads. The root-owned parent prevents a desktop user replacing the listener.
    fs::set_permissions(SOCKET_PATH, fs::Permissions::from_mode(0o666))?;
    Ok((listener, file))
}
