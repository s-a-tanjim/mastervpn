//! "Block traffic without VPN": the setting the controller keeps across
//! restarts and reboots. Each platform's standing guard enforces it
//! (Linux: `wireguard::lockdown`, Windows: `windows::lockdown`).
//!
//! The setting file exists only while lockdown is on, so removing it (or the
//! whole state directory, as a package purge does) turns lockdown off at the
//! next start. A file that cannot be read safely counts as lockdown on without
//! local networks: an error never opens traffic.
//!
//! Linux keeps it in a root-only directory and checks ownership and mode
//! itself. Windows keeps it in the service's data directory, which the
//! service opens and protects before reading (`windows::store`).
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

/// Root-only state that must survive reboots (`StateDirectory=` in the unit).
#[cfg(target_os = "linux")]
pub const STATE_DIRECTORY: &str = "/var/lib/mastervpn";
const FILE: &str = "lockdown.json";
const TEMPORARY: &str = "lockdown.json.new";
const MAX_BYTES: u64 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The networks this computer is attached to stay reachable.
    pub allow_lan: bool,
}

impl Settings {
    /// What an unreadable setting file means: blocking, local networks too.
    pub const FAIL_CLOSED: Self = Self { allow_lan: false };
}

/// The saved setting, `None` when lockdown is off. `owner` is the user the
/// directory and file must belong to: root, except in tests.
#[cfg(unix)]
pub fn load(directory: &Path, owner: u32) -> io::Result<Option<Settings>> {
    require_private_directory(directory, owner)?;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_BYTES
    {
        return Err(invalid(
            "The lockdown setting file has unsafe ownership, mode or size.",
        ));
    }
    parse(&mut file)
}

/// The saved setting in the service's data directory, `None` when lockdown
/// is off. The directory admits only LocalSystem and Administrators; a link
/// in place of the file is refused all the same.
#[cfg(windows)]
pub fn load(directory: &Path) -> io::Result<Option<Settings>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(directory.join(FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.is_symlink() || metadata.len() > MAX_BYTES {
        return Err(invalid(
            "The lockdown setting file is not a plain file of a sensible size.",
        ));
    }
    parse(&mut file)
}

fn parse(file: &mut File) -> io::Result<Option<Settings>> {
    let mut text = String::new();
    Read::take(file, MAX_BYTES + 1).read_to_string(&mut text)?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|_| invalid("The lockdown setting file is not valid."))
}

/// Saves `settings`, replacing the file in one rename.
#[cfg(unix)]
pub fn save(directory: &Path, owner: u32, settings: Settings) -> io::Result<()> {
    require_private_directory(directory, owner)?;
    let mut options = OpenOptions::new();
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    write_and_rename(directory, &options, settings)?;
    File::open(directory)?.sync_all()
}

/// Saves `settings` in the service's data directory, replacing the file in
/// one rename. The file inherits the directory's protected access list.
#[cfg(windows)]
pub fn save(directory: &Path, settings: Settings) -> io::Result<()> {
    write_and_rename(directory, &OpenOptions::new(), settings)
}

fn write_and_rename(directory: &Path, options: &OpenOptions, settings: Settings) -> io::Result<()> {
    let temporary = directory.join(TEMPORARY);
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file: File = options
        .clone()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let text = serde_json::to_vec(&settings).map_err(io::Error::other)?;
    file.write_all(&text)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, directory.join(FILE))
}

/// Turns lockdown off for the next start: removes the setting file.
#[cfg(unix)]
pub fn clear(directory: &Path, owner: u32) -> io::Result<()> {
    require_private_directory(directory, owner)?;
    remove_file(directory)?;
    File::open(directory)?.sync_all()
}

/// Turns lockdown off for the next start: removes the setting file.
#[cfg(windows)]
pub fn clear(directory: &Path) -> io::Result<()> {
    remove_file(directory)
}

fn remove_file(directory: &Path) -> io::Result<()> {
    match fs::remove_file(directory.join(FILE)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Owned by `owner` and closed to everyone else, so no other user can plant
/// or replace the file.
#[cfg(unix)]
fn require_private_directory(directory: &Path, owner: u32) -> io::Result<()> {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    struct Directory(std::path::PathBuf, u32);
    impl Directory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mastervpn-lockdown-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let owner = fs::metadata(&path).unwrap().uid();
            Self(path, owner)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn the_file_exists_only_while_lockdown_is_on() {
        let directory = Directory::new();
        let (path, owner) = (&directory.0, directory.1);
        assert_eq!(load(path, owner).unwrap(), None);
        let settings = Settings { allow_lan: true };
        save(path, owner, settings).unwrap();
        assert_eq!(load(path, owner).unwrap(), Some(settings));
        assert_eq!(fs::metadata(path.join(FILE)).unwrap().mode() & 0o777, 0o600);
        save(path, owner, Settings::FAIL_CLOSED).unwrap();
        assert_eq!(load(path, owner).unwrap(), Some(Settings::FAIL_CLOSED));
        assert!(!path.join(TEMPORARY).exists());
        clear(path, owner).unwrap();
        assert_eq!(load(path, owner).unwrap(), None);
        clear(path, owner).unwrap();
    }

    #[test]
    fn unsafe_or_unreadable_files_are_errors_not_off() {
        let directory = Directory::new();
        let (path, owner) = (&directory.0, directory.1);
        let file = path.join(FILE);
        for text in ["{}", "{\"allowLan\":true,\"extra\":1}", "not json"] {
            fs::write(&file, text).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load(path, owner).is_err(), "{text}");
        }
        fs::write(&file, "{\"allowLan\":false}").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(path, owner).is_err());
        fs::remove_file(&file).unwrap();
        fs::write(path.join("elsewhere"), "{\"allowLan\":false}").unwrap();
        symlink(path.join("elsewhere"), &file).unwrap();
        assert!(load(path, owner).is_err());
        assert!(load(path, owner.wrapping_add(1)).is_err());
        fs::remove_file(&file).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load(path, owner).is_err());
        assert!(save(path, owner, Settings::FAIL_CLOSED).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn the_file_exists_only_while_lockdown_is_on_and_rejects_garbage() {
        let path =
            std::env::temp_dir().join(format!("mastervpn-lockdown-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        assert_eq!(load(&path).unwrap(), None);
        let settings = Settings { allow_lan: true };
        save(&path, settings).unwrap();
        assert_eq!(load(&path).unwrap(), Some(settings));
        save(&path, Settings::FAIL_CLOSED).unwrap();
        assert_eq!(load(&path).unwrap(), Some(Settings::FAIL_CLOSED));
        assert!(!path.join(TEMPORARY).exists());
        fs::write(path.join(FILE), "not json").unwrap();
        assert!(load(&path).is_err());
        fs::write(path.join(FILE), vec![b' '; MAX_BYTES as usize + 1]).unwrap();
        assert!(load(&path).is_err());
        clear(&path).unwrap();
        assert_eq!(load(&path).unwrap(), None);
        clear(&path).unwrap();
        fs::remove_dir(&path).unwrap();
    }
}
