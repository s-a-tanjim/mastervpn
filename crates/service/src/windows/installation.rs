//! Whether the service runs from where the installer puts it, and only
//! administrators can change what it loads and starts there.
//!
//! The installer takes the place from nobody (`packaging/windows/service-fragment.wxs`).
//! This finds an administrator who moved the service or opened its directory
//! to others, and an install by a release that let a user choose the place.
//!
//! Each file is judged with every directory from Program Files down to it,
//! none of which may be a link. What is above Program Files is Windows' own.
use super::{
    public_files::{held, open_now},
    registry::Key,
    store::describe,
};
use crate::{hosts_windows::patiently, store_windows::installed_fault};
use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT,
    },
    Win32::Storage::FileSystem::READ_CONTROL,
};

/// The service's directory below Program Files.
const DIRECTORY: &str = r"MasterVPN\service";
/// More than the attempts of [`patiently`] need.
const OPEN_LIMIT: Duration = Duration::from_secs(5);

/// Whether the service itself may be trusted with a session.
pub(super) fn check_service() -> io::Result<()> {
    let program = std::env::current_exe()?;
    let name = program
        .file_name()
        .ok_or_else(|| io::Error::other("the service's program has no name"))?;
    verified(name).map(drop)
}

/// The path of an installed file, from the service's directory, once nobody
/// but an administrator can have changed it.
pub(super) fn verified(file: impl AsRef<Path>) -> io::Result<PathBuf> {
    let programs = program_files()?;
    let directory = programs.join(DIRECTORY);
    let program = std::env::current_exe()?;
    if !program
        .parent()
        .is_some_and(|found| found.as_os_str().eq_ignore_ascii_case(&directory))
    {
        return Err(refused(
            &program,
            "is not in its directory in Program Files",
        ));
    }
    let path = directory.join(file);
    for place in path
        .ancestors()
        .take_while(|place| place.starts_with(&programs))
    {
        judge(place, place != path)?;
    }
    Ok(path)
}

fn judge(path: &Path, directory: bool) -> io::Result<()> {
    let kind = if directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let object = patiently(Instant::now() + OPEN_LIMIT, held, || {
        open_now(path, READ_CONTROL, kind | FILE_OPEN_REPARSE_POINT)
    })
    .and_then(|object| describe(&object))
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{} could not be checked: {error}", path.display()),
        )
    })?;
    match installed_fault(&object) {
        Some(fault) => Err(refused(path, fault)),
        None => Ok(()),
    }
}

fn refused(path: &Path, fault: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {fault}", path.display()),
    )
}

/// From the registry, where only administrators write, and not from the
/// environment.
fn program_files() -> io::Result<PathBuf> {
    Key::open(r"SOFTWARE\Microsoft\Windows\CurrentVersion")?
        .map(|key| key.text("", "ProgramFilesDir"))
        .transpose()?
        .flatten()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("Windows does not say where Program Files is"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_own_files_pass_and_a_users_do_not() {
        let system = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32");
        judge(&system, true).unwrap();
        judge(&system.join("kernel32.dll"), false).unwrap();
        assert!(program_files().unwrap().is_dir());

        let denied = |result: io::Result<()>| {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        };
        // The tests run from a build directory.
        denied(check_service());
        let file = std::env::temp_dir().join(format!("mastervpn-place-{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, "").unwrap();
        denied(judge(&file, false));
        std::fs::remove_file(&file).unwrap();
        assert!(judge(&file, false).is_err());
    }
}
