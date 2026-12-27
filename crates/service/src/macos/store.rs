//! The controller's data directory. UNVERIFIED on a real Mac.
use std::{
    fs,
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(super) fn directory_path() -> PathBuf {
    PathBuf::from("/Library/Application Support/MasterVPN")
}

/// Creates the directory (root only, mode 0700) or refuses one that someone
/// else owns or can write: the journal and guard files inside steer recovery.
pub(super) fn ensure_directory() -> io::Result<PathBuf> {
    let path = directory_path();
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The MasterVPN data directory must be a real directory owned by root.",
        ));
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

/// Where the daemon writes `service.log`. Root-owned and readable by
/// administrators only (group `admin`), like the Windows log's protected DACL.
pub(super) fn log_directory() -> io::Result<PathBuf> {
    const ADMIN_GROUP: u32 = 80;
    let path = PathBuf::from("/Library/Logs/MasterVPN");
    match fs::DirBuilder::new().mode(0o750).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The MasterVPN log directory must be a real directory owned by root.",
        ));
    }
    std::os::unix::fs::chown(&path, Some(0), Some(ADMIN_GROUP))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
    Ok(path)
}

/// Replaces `path` with `text`, readable by root only, whole or not at all: a
/// daemon that starts may read what a killed one wrote. Not synced to the disk:
/// what is written here describes pf and routes, which a power loss ends too.
pub(super) fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let new = path.with_extension("new");
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(text.as_bytes())?;
        drop(file);
        fs::rename(&new, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

/// Removes `path`. What is already gone is success.
pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_replaced_whole_and_kept_when_the_new_one_cannot_be_written() {
        let directory = std::env::temp_dir().join(format!("mvpn-store-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("guard.rules");
        write_private(&path, "first").unwrap();
        write_private(&path, "second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        // Something in the way of the new file.
        fs::create_dir(path.with_extension("new")).unwrap();
        assert!(write_private(&path, "third").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        remove_file(&path).unwrap();
        remove_file(&path).unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(directory).unwrap();
    }
}
