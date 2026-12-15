//! What the Linux and macOS controllers share about serving on a Unix socket:
//! running as root, a root-owned runtime directory, and the socket file itself.
use mastervpn_ipc::SOCKET_PATH;
use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::net::UnixListener;

/// Connections served at once; more are dropped until one finishes.
const MAX_CLIENTS: usize = 16;
/// Connections one ordinary user may hold, so no local user can take every
/// slot and keep others (or root) from disconnecting. Room for the desktop's
/// polls plus a Disconnect while a slow authorization check is running.
const PER_USER: usize = 8;
/// Slots only root may use.
const ROOT_ONLY: usize = 4;

/// Connection slots by peer UID. A [`Slot`] gives its place back on drop.
#[derive(Clone, Default)]
pub(crate) struct Slots(Arc<Mutex<HashMap<u32, usize>>>);

pub(crate) struct Slot {
    slots: Slots,
    uid: u32,
}

impl Slots {
    /// A slot for `uid`, or `None` (logged) when it must wait.
    pub(crate) fn take(&self, uid: u32) -> Option<Slot> {
        let slot = self.try_take(uid);
        if slot.is_none() {
            crate::log_warn!(
                "request",
                "A connection from UID {uid} was closed: too many are open."
            );
        }
        slot
    }

    fn try_take(&self, uid: u32) -> Option<Slot> {
        let mut held = self.0.lock().ok()?;
        let total: usize = held.values().sum();
        let ordinary = total - held.get(&0).copied().unwrap_or(0);
        let mine = held.get(&uid).copied().unwrap_or(0);
        let allowed = total < MAX_CLIENTS
            && (uid == 0 || (ordinary < MAX_CLIENTS - ROOT_ONLY && mine < PER_USER));
        if !allowed {
            return None;
        }
        *held.entry(uid).or_default() += 1;
        Some(Slot {
            slots: self.clone(),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut held) = self.slots.0.lock()
            && let Some(count) = held.get_mut(&self.uid)
        {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.uid);
            }
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_user_cannot_take_every_slot_and_root_keeps_its_own() {
        let slots = Slots::default();
        let first: Vec<_> = (0..PER_USER).map(|_| slots.take(1000).unwrap()).collect();
        assert!(slots.take(1000).is_none());
        let others: Vec<_> = (0..MAX_CLIENTS - ROOT_ONLY - PER_USER)
            .map(|n| slots.take(2000 + n as u32).unwrap())
            .collect();
        assert!(slots.take(3000).is_none());
        let root: Vec<_> = (0..ROOT_ONLY).map(|_| slots.take(0).unwrap()).collect();
        assert!(slots.take(0).is_none());
        drop(first);
        assert!(slots.take(1000).is_some());
        drop((others, root));
        assert!(slots.0.lock().unwrap().is_empty());
    }
}
