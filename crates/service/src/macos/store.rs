//! The controller's data directory. UNVERIFIED on a real Mac.
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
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
