//! Decisions of the Windows service's data directory (`windows/store.rs`) that
//! need no Windows call: whose an object is, and the order in which the
//! service takes its directory over.
//!
//! Any user may create folders, junctions and files under `%ProgramData%`, so
//! whatever sits at the directory's path may be planted, or be the service's
//! own with something foreign inside after an administrator changed it. An
//! object is judged and moved through the same handle, never by its path
//! twice.
//!
//! Compiled on every platform so its tests run on Linux.
#![cfg_attr(not(windows), allow(dead_code))]
use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
};

/// Objects moved aside before giving up: each one means somebody recreated
/// the path between our create and open.
const ATTEMPTS: usize = 3;

const LOCAL_SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// `SE_DACL_PRESENT`.
const DACL_PRESENT: u16 = 0x0004;
const ACCESS_ALLOWED: u8 = 0;
/// `ACCESS_DENIED_ACE_TYPE` and its object, callback and callback-object forms.
const DENIED: [u8; 4] = [1, 6, 10, 12];
/// Every right to change a file or directory, what is in it or who may:
/// `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_DELETE_CHILD`,
/// `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`,
/// `GENERIC_ALL` and `GENERIC_WRITE`.
const CHANGES: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x000D_0000 | 0x5000_0000;

/// An object as its open handle describes it.
pub(crate) struct Description {
    pub directory: bool,
    /// A junction, a symbolic link or any other reparse point.
    pub reparse_point: bool,
    /// Names of the file. More than one is a hard link.
    pub links: u32,
    /// The self-relative security descriptor, with owner and DACL.
    pub descriptor: Vec<u8>,
}

/// Whose an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// Plain, owned by LocalSystem or Administrators, and nobody else may
    /// change it.
    Ours,
    /// The same, but somebody else may change it. Only an administrator can
    /// have allowed that.
    Loosened,
    /// A link of any kind, or somebody else's.
    Foreign,
}

fn standing(object: &Description) -> Standing {
    let linked = object.reparse_point || (!object.directory && object.links != 1);
    match owner(&object.descriptor) {
        Some(owner) if !linked && trusted(owner) => {}
        _ => return Standing::Foreign,
    }
    if only_trusted_may_change(&object.descriptor) == Some(true) {
        Standing::Ours
    } else {
        Standing::Loosened
    }
}

fn trusted(sid: &[u8]) -> bool {
    sid == LOCAL_SYSTEM || sid == ADMINISTRATORS
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// The SID at the start of `bytes`.
fn sid(bytes: &[u8]) -> Option<&[u8]> {
    bytes.get(..8 + 4 * usize::from(*bytes.get(1)?))
}

/// The owner a self-relative security descriptor names.
fn owner(descriptor: &[u8]) -> Option<&[u8]> {
    match u32_at(descriptor, 4)? as usize {
        0 => None,
        at => sid(descriptor.get(at..)?),
    }
}

/// Whether the DACL lets nobody but LocalSystem and Administrators change the
/// object; `None` if it cannot be read. Deny entries take nothing away here,
/// and an entry that only what is made inside would inherit counts too.
fn only_trusted_may_change(descriptor: &[u8]) -> Option<bool> {
    let dacl = u32_at(descriptor, 16)? as usize;
    if u16_at(descriptor, 2)? & DACL_PRESENT == 0 || dacl == 0 {
        // No DACL lets everybody do everything.
        return Some(false);
    }
    let list = descriptor.get(dacl..)?;
    let mut at = 8;
    for _ in 0..u16_at(list, 4)? {
        let size = usize::from(u16_at(list, at + 2)?);
        let entry = list.get(at..at + size)?;
        match *entry.first()? {
            ACCESS_ALLOWED => {
                if u32_at(entry, 4)? & CHANGES != 0 && !trusted(sid(entry.get(8..)?)?) {
                    return Some(false);
                }
            }
            kind if DENIED.contains(&kind) => {}
            // Conditional and object entries: nothing of ours has them.
            _ => return Some(false),
        }
        at += size;
    }
    Some(true)
}

/// Where an object was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// At the data directory's own path.
    Store,
    /// The lockdown setting in it.
    LockdownSetting,
    /// Anything else in it, at any depth.
    Inside,
}

/// Whether the service keeps the object, and closes it to others, rather than
/// moving it aside.
///
/// A loosened directory is kept because everything in it is judged too. A
/// loosened lockdown setting is kept because its presence is the setting:
/// without it traffic would be open.
fn kept(place: Place, object: &Description) -> bool {
    match standing(object) {
        Standing::Ours => place != Place::Store || object.directory,
        Standing::Loosened => match place {
            Place::Store => object.directory,
            Place::LockdownSetting => !object.directory,
            Place::Inside => false,
        },
        Standing::Foreign => false,
    }
}

/// What an object is opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// To judge it and close it to others.
    Judge,
    /// To judge it and rename it. This fails while another program holds it
    /// open without sharing that.
    Move,
}

/// The file system. Windows implements it with calls on handles.
pub(crate) trait Files {
    type Object;

    /// Makes a directory that only LocalSystem and Administrators may enter;
    /// `AlreadyExists` if anything has the name.
    fn create(&self, path: &Path) -> io::Result<()>;
    /// Opens the object itself, never what a link leads to.
    fn open(&self, path: &Path, purpose: Purpose) -> io::Result<Self::Object>;
    fn describe(&self, object: &Self::Object) -> io::Result<Description>;
    /// Leaves access to LocalSystem and Administrators alone. Changes this one
    /// object, nothing in it.
    fn close_to_others(&self, object: &Self::Object, directory: bool) -> io::Result<()>;
    /// Renames the open object, whatever its path names by now.
    fn rename(&self, object: &Self::Object, to: &Path) -> io::Result<()>;
    fn names(&self, directory: &Path) -> io::Result<Vec<OsString>>;
    fn remove_empty(&self, directory: &Path) -> io::Result<()>;
}

/// `Ok(None)` for an object that is not there.
fn present<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// What was found at one path.
enum Found {
    Nothing,
    KeptDirectory,
    KeptFile,
    /// Moved aside, or gone or replaced before it could be.
    Untrusted,
}

/// Takes the service's data directory at `store` over, creating it if needed:
/// afterwards the directory and everything in it is the service's own, and
/// `moved` lists where anything else went. Fails when the path is replaced
/// again after [`ATTEMPTS`] moves, or an object cannot be moved.
pub(crate) fn take_over(
    files: &impl Files,
    store: &Path,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for _ in 0..ATTEMPTS {
        match files.create(store) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        if let Found::KeptDirectory = settle(files, store, store, Place::Store, moved)? {
            return settle_contents(files, store, store, moved);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The MasterVPN data directory keeps being replaced by an untrusted object.",
    ))
}

/// What "Restore networking" may clean up at `store`.
#[derive(Debug)]
pub(crate) enum Remains {
    /// The service's directory. An error if something in it is not the
    /// service's and could not be moved aside.
    Ours(io::Result<()>),
    /// Nothing of the service's: the path is free, or held something foreign.
    /// An error if that is still there.
    Nothing(io::Result<()>),
}

/// The same for "Restore networking": creates nothing, and always answers.
pub(crate) fn inspect(files: &impl Files, store: &Path, moved: &mut Vec<PathBuf>) -> Remains {
    match settle(files, store, store, Place::Store, moved) {
        Ok(Found::KeptDirectory) => Remains::Ours(settle_contents(files, store, store, moved)),
        Ok(_) => Remains::Nothing(Ok(())),
        // Only something foreign keeps LocalSystem and administrators out.
        Err(error) => Remains::Nothing(Err(error)),
    }
}

/// Closes the object at `path` to others if it is the service's; otherwise
/// moves it aside.
fn settle(
    files: &impl Files,
    store: &Path,
    path: &Path,
    place: Place,
    moved: &mut Vec<PathBuf>,
) -> io::Result<Found> {
    let Some(object) = present(files.open(path, Purpose::Judge))? else {
        return Ok(Found::Nothing);
    };
    let description = files.describe(&object)?;
    if kept(place, &description) {
        files.close_to_others(&object, description.directory)?;
        return Ok(if description.directory {
            Found::KeptDirectory
        } else {
            Found::KeptFile
        });
    }
    // Two handles: asking for the right to rename at once would fail on the
    // service's own files while a program reads them.
    drop(object);
    moved.extend(move_aside(files, store, path, place)?);
    Ok(Found::Untrusted)
}

fn settle_contents(
    files: &impl Files,
    store: &Path,
    directory: &Path,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for name in files.names(directory)? {
        let path = directory.join(&name);
        let place = if directory == store && is_lockdown_setting(&name) {
            Place::LockdownSetting
        } else {
            Place::Inside
        };
        if let Found::KeptDirectory = settle(files, store, &path, place, moved)? {
            settle_contents(files, store, &path, moved)?;
        }
    }
    Ok(())
}

/// Windows finds the file whatever the case of its name.
fn is_lockdown_setting(name: &OsStr) -> bool {
    name.eq_ignore_ascii_case(crate::lockdown::FILE)
}

/// Moves the object at `path` into a new directory beside `store` that only
/// LocalSystem and Administrators may enter, and changes nothing about the
/// object: with a hard link that would change somebody's file elsewhere.
/// `None` if there is nothing to move any more.
fn move_aside(
    files: &impl Files,
    store: &Path,
    path: &Path,
    place: Place,
) -> io::Result<Option<PathBuf>> {
    let Some(object) = present(files.open(path, Purpose::Move))? else {
        return Ok(None);
    };
    // Judged again: the path may name another object by now.
    if kept(place, &files.describe(&object)?) {
        return Ok(None);
    }
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let folder = store.with_file_name(format!("MasterVPN.untrusted-{}", uuid::Uuid::new_v4()));
    files.create(&folder)?;
    let target = folder.join(name);
    if let Err(error) = files.rename(&object, &target) {
        let _ = files.remove_empty(&folder);
        return Err(error);
    }
    Ok(Some(target))
}

/// One step of "Restore networking", with its name for an error.
pub(crate) type Step<'a> = (&'static str, Box<dyn FnOnce() -> io::Result<()> + 'a>);

/// Runs every step, also after one failed: no state of one thing may keep
/// another from being released. Names each step that failed.
pub(crate) fn run_all(steps: Vec<Step<'_>>) -> io::Result<()> {
    let failed: Vec<String> = steps
        .into_iter()
        .filter_map(|(name, step)| step().err().map(|error| format!("{name}: {error}")))
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(failed.join("; ")))
    }
}

#[cfg(test)]
mod tests;
