//! A live controller and package maintenance cannot own the startup path together.
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(crate) const MAINTENANCE_PROTOCOL: u32 = 1;
const LOCK: &str = "startup.lock";
const LISTENER: &str = "control.lock";
const MARKER: &str = "package-maintenance";

/// Exclusive for the listener's lifetime. The kernel releases it when its owner
/// exits, even after SIGKILL, so its holder knows any existing socket is stale.
/// `AddrInUse` while another process holds it.
pub(super) fn acquire_listener(directory: &Path, owner: u32) -> io::Result<File> {
    let path = directory.join(LISTENER);
    let lock = open_lock(&path, owner)?;
    lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::AddrInUse,
            "Another MasterVPN controller is already running.",
        ),
        fs::TryLockError::Error(error) => error,
    })?;
    unchanged(&path, &lock)?;
    Ok(lock)
}

fn open_lock(lock_path: &Path, owner: u32) -> io::Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(lock_path)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() != 0
    {
        return Err(io::Error::other("Unsafe controller startup lock."));
    }
    Ok(lock)
}

/// Checked after locking: every contender must lock the same inode, so a
/// coordination file is never unlinked or replaced.
fn unchanged(lock_path: &Path, lock: &File) -> io::Result<()> {
    let (current, locked) = (fs::symlink_metadata(lock_path)?, lock.metadata()?);
    if current.dev() != locked.dev() || current.ino() != locked.ino() {
        return Err(io::Error::other("The controller startup lock changed."));
    }
    Ok(())
}

pub(super) fn acquire(directory: &Path, owner: u32) -> io::Result<File> {
    let path = directory.join(LOCK);
    let lock = open_lock(&path, owner)?;
    lock.try_lock_shared().map_err(|_| {
        io::Error::other(
            "Controller package maintenance is in progress; finish it before starting.",
        )
    })?;
    unchanged(&path, &lock)?;
    match fs::symlink_metadata(directory.join(MARKER)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(lock),
        _ => Err(io::Error::other(
            "Controller package maintenance is pending; repair or finish the package operation before starting.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    struct Directory(std::path::PathBuf);
    impl Directory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mastervpn-startup-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn acquire(&self) -> io::Result<File> {
            acquire(&self.0, fs::metadata(&self.0).unwrap().uid())
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn eventually(mut condition: impl FnMut() -> bool) {
        // Parallel helper tests fork this process. A child may briefly retain
        // an inherited lock until exec closes its CLOEXEC descriptor.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "Startup lock did not become available"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn one_listener_at_a_time_and_a_dead_owner_releases_it() {
        let directory = Directory::new();
        let owner = fs::metadata(&directory.0).unwrap().uid();
        let first = acquire_listener(&directory.0, owner).unwrap();
        let refused = acquire_listener(&directory.0, owner).unwrap_err();
        assert!(refused.to_string().contains("already running"));
        assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
        // Listening does not hold the shared startup lease exclusively.
        let lease = directory.acquire().unwrap();
        drop(first);
        eventually(|| acquire_listener(&directory.0, owner).is_ok());
        drop(lease);
        let path = directory.0.join(LISTENER);
        fs::remove_file(&path).unwrap();
        symlink("elsewhere", &path).unwrap();
        let unsafe_path = acquire_listener(&directory.0, owner).unwrap_err();
        assert_ne!(unsafe_path.kind(), io::ErrorKind::AddrInUse);
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn controller_lease_blocks_maintenance_until_every_holder_leaves() {
        let directory = Directory::new();
        let first = directory.acquire().unwrap();
        let second = directory.acquire().unwrap();
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(directory.0.join(LOCK))
            .unwrap();
        assert!(writer.try_lock().is_err());
        drop(first);
        assert!(writer.try_lock().is_err());
        drop(second);
        eventually(|| writer.try_lock().is_ok());
        assert!(directory.acquire().is_err());
        drop(writer);
        eventually(|| directory.acquire().is_ok());
    }

    #[test]
    fn marker_keeps_startup_closed_between_scripts_and_after_interruption() {
        let directory = Directory::new();
        drop(directory.acquire().unwrap());
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(directory.0.join(LOCK))
            .unwrap();
        eventually(|| writer.try_lock().is_ok());
        fs::create_dir(directory.0.join(MARKER)).unwrap();
        drop(writer);
        for _ in 0..3 {
            assert!(directory.acquire().is_err());
            assert!(directory.0.join(MARKER).is_dir());
        }
        fs::remove_dir(directory.0.join(MARKER)).unwrap();
        eventually(|| directory.acquire().is_ok());
        symlink("absent", directory.0.join(MARKER)).unwrap();
        assert!(directory.acquire().is_err());
        assert!(
            fs::symlink_metadata(directory.0.join(MARKER))
                .unwrap()
                .is_symlink()
        );
    }

    #[test]
    fn refuses_unsafe_lock_files_without_changing_or_following_them() {
        let directory = Directory::new();
        let target = directory.0.join("unrelated");
        fs::write(&target, "preserve unrelated contents").unwrap();
        symlink(&target, directory.0.join(LOCK)).unwrap();
        assert!(directory.acquire().is_err());
        fs::remove_file(directory.0.join(LOCK)).unwrap();
        fs::hard_link(&target, directory.0.join(LOCK)).unwrap();
        assert!(directory.acquire().is_err());
        fs::remove_file(directory.0.join(LOCK)).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "preserve unrelated contents"
        );
        drop(directory.acquire().unwrap());
        fs::set_permissions(directory.0.join(LOCK), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(directory.acquire().is_err());
        fs::set_permissions(directory.0.join(LOCK), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(acquire(&directory.0, u32::MAX).is_err());
        fs::write(directory.0.join(LOCK), "unexpected contents").unwrap();
        assert!(directory.acquire().is_err());
        assert_eq!(
            fs::read_to_string(directory.0.join(LOCK)).unwrap(),
            "unexpected contents"
        );
    }

    #[test]
    fn package_scripts_accept_an_idle_remote_access_journal_only() {
        let directory = Directory::new();
        let journal = directory.0.join("mastervpn/remote-access");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&journal)
            .unwrap();
        fs::write(journal.join("device.lock"), "").unwrap();
        // Named as remote.rs names each session's private directory.
        let session = journal.join(format!("s{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&session).unwrap();
        let require_idle = || {
            std::process::Command::new("sh")
                .args(["-eu", "-c"])
                .arg(format!(
                    "{}\nrequire_idle \"$1\"",
                    include_str!("../../../../packaging/linux/maintenance.sh")
                ))
                .arg("maintenance-test")
                .arg(&directory.0)
                .output()
                .unwrap()
        };
        assert!(require_idle().status.success());
        for evidence in ["device.json", "device.pending"] {
            fs::write(journal.join(evidence), "owned").unwrap();
            let refused = require_idle();
            assert!(!refused.status.success());
            assert!(String::from_utf8_lossy(&refused.stderr).contains("still owns networking"));
            fs::remove_file(journal.join(evidence)).unwrap();
        }
        fs::remove_dir(&session).unwrap();
        symlink(".", &session).unwrap();
        assert!(!require_idle().status.success());
        fs::remove_file(&session).unwrap();
        assert!(require_idle().status.success());
    }

    #[test]
    fn actual_package_scripts_and_controller_share_one_lock_across_interruption() {
        use std::os::unix::process::ExitStatusExt;
        let directory = Directory::new();
        let runtime = directory.0.join("mastervpn");
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        let owner = fs::metadata(&directory.0).unwrap().uid();
        let script = |action: &str| {
            std::process::Command::new("sh")
                .args(["-eu", "-c"])
                .arg(format!(
                    "{}\n{action}",
                    include_str!("../../../../packaging/linux/maintenance.sh")
                ))
                .arg("maintenance-test")
                .arg(&directory.0)
                .arg(owner.to_string())
                .output()
                .unwrap()
        };
        let lease = acquire(&runtime, owner).unwrap();
        let inode = lease.metadata().unwrap().ino();
        assert!(!script("begin_maintenance \"$1\" \"$2\"").status.success());
        assert!(!runtime.join(MARKER).exists());
        drop(lease);
        eventually(|| script("begin_maintenance \"$1\" \"$2\"").status.success());
        assert!(acquire(&runtime, owner).is_err());
        let interrupted = script("begin_maintenance \"$1\" \"$2\"; kill -KILL $$");
        assert_eq!(interrupted.status.signal(), Some(libc::SIGKILL));
        assert!(acquire(&runtime, owner).is_err());
        eventually(|| script("finish_maintenance \"$1\" \"$2\"").status.success());
        let mut lease = None;
        eventually(|| {
            lease = acquire(&runtime, owner).ok();
            lease.is_some()
        });
        let lease = lease.unwrap();
        assert_eq!(lease.metadata().unwrap().ino(), inode);
        assert!(!runtime.join(MARKER).exists());
    }
}
