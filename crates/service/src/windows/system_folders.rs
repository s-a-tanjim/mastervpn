//! Where Windows keeps its own files, everybody's data and programs. From the
//! registry, where only administrators write, and not from the environment: an
//! administrator's elevated programs start with one that any program of theirs
//! may have set.
use super::registry::Key;
use std::{
    io,
    path::{Path, PathBuf},
};

const WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const PROGRAMS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";

/// `%SystemRoot%`.
pub(super) fn windows() -> io::Result<PathBuf> {
    absolute("Windows", value(WINDOWS, "SystemRoot")?)
}

/// `%ProgramData%`.
pub(super) fn program_data() -> io::Result<PathBuf> {
    let stored = value(PROFILES, "ProgramData")?;
    let windows = windows()?;
    absolute(
        "ProgramData",
        stored.and_then(|stored| expanded(&stored, &windows)),
    )
}

/// `%ProgramFiles%`, of 64-bit programs.
pub(super) fn program_files() -> io::Result<PathBuf> {
    absolute("Program Files", value(PROGRAMS, "ProgramFilesDir")?)
}

fn value(key: &str, name: &str) -> io::Result<Option<String>> {
    Ok(Key::open(key)?
        .map(|key| key.unexpanded("", name))
        .transpose()?
        .flatten())
}

/// Puts the drive of `windows` in for a leading `%SystemDrive%`, the only name
/// Windows writes here. `None` with any other.
fn expanded(stored: &str, windows: &Path) -> Option<String> {
    const DRIVE: &str = "%SystemDrive%";
    let path = match stored.get(..DRIVE.len()) {
        Some(start) if start.eq_ignore_ascii_case(DRIVE) => {
            let drive = windows.to_str()?.get(..2)?;
            format!("{drive}{}", &stored[DRIVE.len()..])
        }
        _ => stored.to_owned(),
    };
    (!path.contains('%')).then_some(path)
}

fn absolute(name: &str, path: Option<String>) -> io::Result<PathBuf> {
    path.map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other(format!("Windows does not say where {name} is")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_names_the_folders_that_an_untouched_environment_does() {
        for (found, name) in [
            (windows(), "SystemRoot"),
            (program_data(), "ProgramData"),
            (program_files(), "ProgramFiles"),
        ] {
            let found = found.unwrap();
            assert!(found.is_dir());
            let expected = std::env::var_os(name).unwrap();
            assert!(found.as_os_str().eq_ignore_ascii_case(&expected), "{name}");
        }
    }

    #[test]
    fn only_the_drive_of_windows_is_put_in() {
        let windows = Path::new(r"D:\Windows");
        for (stored, path) in [
            (r"%SystemDrive%\ProgramData", Some(r"D:\ProgramData")),
            (r"%systemdrive%\ProgramData", Some(r"D:\ProgramData")),
            (r"E:\Data", Some(r"E:\Data")),
            (r"%USERPROFILE%\Data", None),
            (r"%SystemDrive%\%USERNAME%", None),
        ] {
            assert_eq!(expanded(stored, windows).as_deref(), path);
        }
        assert!(absolute("it", Some(r"\Data".into())).is_err());
        assert!(absolute("it", None).is_err());
    }
}
