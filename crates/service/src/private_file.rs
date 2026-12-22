//! Small state files that only the controller's user may read or replace.
//! `owner` is that user: root, except in tests.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

/// The contents of `name`, `None` when there is no such file. A link, another
/// user's file, or one that others may read or that exceeds `limit` is an
/// error.
pub(crate) fn read(
    directory: &Path,
    name: &str,
    owner: u32,
    limit: u64,
) -> io::Result<Option<Vec<u8>>> {
    require_private_directory(directory, owner)?;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    let mut contents = Vec::new();
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || file.take(limit + 1).read_to_end(&mut contents)? as u64 > limit
    {
        return Err(invalid(
            "A controller state file has unsafe ownership, mode or size.",
        ));
    }
    Ok(Some(contents))
}

/// Writes `name` in one rename, and returns once it would survive a crash.
pub(crate) fn replace(directory: &Path, name: &str, owner: u32, contents: &[u8]) -> io::Result<()> {
    require_private_directory(directory, owner)?;
    let temporary = directory.join(format!("{name}.new"));
    remove_if_present(&temporary)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, directory.join(name))?;
    File::open(directory)?.sync_all()
}

pub(crate) fn remove(directory: &Path, name: &str, owner: u32) -> io::Result<()> {
    require_private_directory(directory, owner)?;
    remove_if_present(&directory.join(name))?;
    File::open(directory)?.sync_all()
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Owned by `owner` and closed to everyone else, so no other user can plant
/// or replace a file.
pub(crate) fn require_private_directory(directory: &Path, owner: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(invalid(
            "The controller state directory must be a directory owned by root with mode 0700.",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
