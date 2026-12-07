//! Metadata-only observation; the controller's startup lease remains authoritative.
use super::{CheckState, ReadinessCheck};
use std::{
    fs::{self, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::Path,
};

const CLEAR: &str = "No unfinished controller maintenance was detected. Controller availability is checked separately.";
const PENDING: &str = "Controller startup is paused for maintenance. Wait for the package manager to finish. If installation was interrupted, ask an administrator to repair or reinstall the controller package.";
const UNSAFE: &str = "Controller startup files need administrator attention. Ask an administrator to repair the controller installation and its runtime permissions.";
const UNKNOWN: &str = "Controller startup files could not be inspected. Maintenance status is unverified; controller availability is checked separately.";

pub(super) fn check() -> ReadinessCheck {
    inspect(Path::new("/run"), 0, &|path| fs::symlink_metadata(path))
}

fn inspect(
    run: &Path,
    owner: u32,
    metadata: &impl Fn(&Path) -> io::Result<Metadata>,
) -> ReadinessCheck {
    let result =
        |state, detail| super::check("controller-startup", "Controller startup", state, detail);
    let directory = run.join("mastervpn");
    for path in [run, directory.as_path()] {
        match metadata(path) {
            Ok(m)
                if m.is_dir()
                    && m.uid() == owner
                    && m.mode() & 0o022 == 0
                    && m.mode() & 0o001 != 0 => {}
            Ok(_) => return result(CheckState::Blocked, UNSAFE),
            Err(error) if path == directory && error.kind() == io::ErrorKind::NotFound => {
                return result(CheckState::Detected, CLEAR);
            }
            Err(_) => return result(CheckState::Unverified, UNKNOWN),
        }
    }
    // Match service/linux/startup.rs without opening or locking the coordination file.
    match metadata(&directory.join("startup.lock")) {
        Ok(m)
            if m.is_file()
                && m.uid() == owner
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && m.len() == 0 => {}
        Ok(_) => return result(CheckState::Blocked, UNSAFE),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return result(CheckState::Unverified, UNKNOWN),
    }
    match metadata(&directory.join("package-maintenance")) {
        Ok(m) if m.is_dir() && m.uid() == owner && m.mode() & 0o7777 == 0o700 => {
            result(CheckState::Blocked, PENDING)
        }
        Ok(_) => result(CheckState::Blocked, UNSAFE),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            result(CheckState::Detected, CLEAR)
        }
        Err(_) => result(CheckState::Unverified, UNKNOWN),
    }
}

#[cfg(test)]
mod tests;
