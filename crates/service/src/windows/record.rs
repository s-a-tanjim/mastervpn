//! What the service remembers outside its data directory: in the registry,
//! where the access list of `HKEY_LOCAL_MACHINE\SOFTWARE` lets only LocalSystem
//! and administrators write. The service makes the key; the installer has no
//! part in it. It survives an upgrade. An uninstall removes it, and so does
//! `windows-restore-networking` unless the data directory is still the
//! service's own (`restore_windows.rs`).
//!
//! Not below `SOFTWARE\MasterVPN`: that key may be volatile, made with the
//! session flag's (`store::set_session_flag`), and would take the record with
//! it at a reboot.
use super::registry::{self, Key, Value};
use std::io;

const KEY: &str = r"SOFTWARE\MasterVPN Service";

/// Each is a value that exists or does not.
#[derive(Clone, Copy)]
pub(super) enum Fact {
    /// The service has a data directory of its own.
    OwnDirectory,
    /// Lockdown is on.
    Lockdown,
}

impl Fact {
    fn name(self) -> &'static str {
        match self {
            Self::OwnDirectory => "OwnDirectory",
            Self::Lockdown => "Lockdown",
        }
    }
}

pub(super) fn holds(fact: Fact) -> io::Result<bool> {
    Key::open(KEY)?.map_or(Ok(false), |key| key.has(fact.name()))
}

/// Returns once it would survive a loss of power.
pub(super) fn set(fact: Fact, holds: bool) -> io::Result<()> {
    let key = Key::create(KEY)?;
    if holds {
        key.set(fact.name(), &Value::Number(1))?;
    } else {
        key.unset(fact.name())?;
    }
    key.flush()
}

pub(super) fn forget() -> io::Result<()> {
    registry::delete(KEY)
}
