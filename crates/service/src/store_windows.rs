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
//! Before the service has a directory of its own, nothing at the path counts,
//! however closed it looks: a user can move an administrator's directory there,
//! and one who may change its access list can close it and keep a handle that
//! still changes it. Whether the service has one is remembered where only
//! administrators write (`windows/record.rs`). From then on only they can
//! remove or change it.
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
/// `NT SERVICE\TrustedInstaller`, which owns what Windows itself installs.
const TRUSTED_INSTALLER: &[u8] = &[
    1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 0xB5, 0x89, 0xFB, 0x38, 0x19, 0x84, 0xC2, 0xCB, 0x5C,
    0x6C, 0x23, 0x6D, 0x57, 0x00, 0x77, 0x6E, 0xC0, 0x02, 0x64, 0x87,
];
/// In an entry that only what is made inside inherits: whoever makes it.
const CREATOR_OWNER: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];

/// `SE_DACL_PRESENT`.
const DACL_PRESENT: u16 = 0x0004;
const ACCESS_ALLOWED: u8 = 0;
/// `INHERIT_ONLY_ACE`: the entry gives nothing on the object itself.
const INHERIT_ONLY: u8 = 0x08;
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
    /// The same, but somebody else may change it.
    Loosened,
    /// A link of any kind, or somebody else's.
    Foreign,
}

impl Description {
    /// One name, and leads nowhere else.
    fn plain(&self) -> bool {
        !self.reparse_point && (self.directory || self.links == 1)
    }

    fn plain_file(&self) -> bool {
        self.plain() && !self.directory
    }
}

fn standing(object: &Description) -> Standing {
    match owner(&object.descriptor) {
        Some(owner) if object.plain() && trusted(owner) => {}
        _ => return Standing::Foreign,
    }
    if changed_only_by(&object.descriptor, |_, who| trusted(who)) == Some(true) {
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

/// Why the service may not run or load an installed file, or one in an
/// installed directory; `None` if only administrators, LocalSystem and Windows'
/// own installer can change it. A second name of a file changes nothing about
/// that: any user can give it one.
pub(crate) fn installed_fault(object: &Description) -> Option<&'static str> {
    let installer = |who: &[u8]| trusted(who) || who == TRUSTED_INSTALLER;
    // Only `installer` can make anything inside, and so be its creator.
    let may = |flags: u8, who: &[u8]| {
        installer(who) || (who == CREATOR_OWNER && flags & INHERIT_ONLY != 0)
    };
    if object.reparse_point {
        Some("is a link")
    } else if !owner(&object.descriptor).is_some_and(installer) {
        Some("belongs to somebody other than an administrator")
    } else if changed_only_by(&object.descriptor, may) != Some(true) {
        Some("can be changed by others than administrators")
    } else {
        None
    }
}

/// Whether the DACL lets only those change the object that `may` accepts, by an
/// entry's flags and SID; `None` if it cannot be read. Deny entries take nothing
/// away here.
fn changed_only_by(descriptor: &[u8], may: impl Fn(u8, &[u8]) -> bool) -> Option<bool> {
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
                if u32_at(entry, 4)? & CHANGES != 0 && !may(entry[1], sid(entry.get(8..)?)?) {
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

/// The direct host routes a session made, in the data directory.
pub(crate) const LEARNED_ROUTES: &str = "learned-routes";
/// Far more than the routes of one session need.
const LEARNED_ROUTES_LIMIT: u64 = 1024 * 1024;

/// Where an object was found in the service's directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// The lockdown setting.
    LockdownSetting,
    /// The record of routes to remove.
    LearnedRoutes,
    /// Anything else in it, at any depth.
    Inside,
}

impl Place {
    fn of(directory: &Path, store: &Path, name: &OsStr) -> Self {
        // Windows finds a file whatever the case of its name.
        if directory != store {
            Self::Inside
        } else if name.eq_ignore_ascii_case(crate::lockdown::FILE) {
            Self::LockdownSetting
        } else if name.eq_ignore_ascii_case(LEARNED_ROUTES) {
            Self::LearnedRoutes
        } else {
            Self::Inside
        }
    }

    /// How much of the file is read. One byte more than its reader accepts, so
    /// that a setting which is too long stays one that cannot be read.
    fn limit(self) -> u64 {
        match self {
            Self::LockdownSetting => crate::lockdown::MAX_BYTES + 1,
            _ => LEARNED_ROUTES_LIMIT,
        }
    }

    /// Whether the content still counts although the file does not stay.
    ///
    /// The lockdown setting counts while an administrator owns it: without it
    /// lockdown would lose the user's choice about local networks. The routes
    /// count whoever owns the file: their reader is strict, and the worst they
    /// can do is delete host routes.
    fn content_counts(self, object: &Description) -> bool {
        match self {
            Self::LockdownSetting => object.plain_file() && standing(object) != Standing::Foreign,
            Self::LearnedRoutes => object.plain_file(),
            Self::Inside => false,
        }
    }
}

/// What becomes of an object in the service's own directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Keep,
    /// Its content goes into a new file: a handle opened while others had
    /// access would still change the old one, whatever its access list says.
    Renew,
    MoveAside,
}

fn fate(place: Place, object: &Description) -> Fate {
    if standing(object) == Standing::Ours {
        Fate::Keep
    } else if place.content_counts(object) {
        Fate::Renew
    } else {
        Fate::MoveAside
    }
}

/// What becomes of the object at the data directory's own path at a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreFate {
    Keep,
    /// Moved aside; the content of these files goes into a new directory.
    Replace(&'static [&'static str]),
}

/// `known`: the service has had a directory of its own at this path.
fn store_fate(known: bool, object: &Description) -> StoreFate {
    if !known || !object.directory || !object.plain() {
        return StoreFate::Replace(&[]);
    }
    match standing(object) {
        Standing::Ours => StoreFate::Keep,
        // An administrator let others in.
        Standing::Loosened => StoreFate::Replace(&[crate::lockdown::FILE, LEARNED_ROUTES]),
        // An administrator took it, or removed it and somebody else came first.
        Standing::Foreign => StoreFate::Replace(&[LEARNED_ROUTES]),
    }
}

/// What an object is opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// To judge it and close it to others.
    Judge,
    /// To judge it and read it.
    Read,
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
    /// Opens the object itself, never what a link leads to. An error, not a
    /// wait, if a program must first answer for an oplock.
    fn open(&self, path: &Path, purpose: Purpose) -> io::Result<Self::Object>;
    fn describe(&self, object: &Self::Object) -> io::Result<Description>;
    /// Leaves access to LocalSystem and Administrators alone. Changes this one
    /// object, nothing in it.
    fn close_to_others(&self, object: &Self::Object, directory: bool) -> io::Result<()>;
    /// Renames the open object, whatever its path names by now.
    fn rename(&self, object: &Self::Object, to: &Path) -> io::Result<()>;
    /// At most the first `limit` bytes of the open file.
    fn read(&self, object: &Self::Object, limit: u64) -> io::Result<Vec<u8>>;
    /// Makes a new file with this content, in place of any at `path`, in one
    /// step. Only in the service's own directory.
    fn replace(&self, path: &Path, content: &[u8]) -> io::Result<()>;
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

/// Takes the service's data directory at `store` over, creating it if needed:
/// afterwards the directory and everything in it is the service's own, and
/// `moved` lists where anything else went. Fails when the path is replaced
/// again after [`ATTEMPTS`] moves, or an object cannot be moved.
///
/// `known`: the service has had a directory of its own at this path. A foreign
/// one is moved as a whole, without a look at how much is in it.
pub(crate) fn take_over(
    files: &impl Files,
    mut known: bool,
    store: &Path,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let mut contents: Vec<(&str, Vec<u8>)> = Vec::new();
    for _ in 0..ATTEMPTS {
        match files.create(store) {
            Ok(()) => {
                for (name, content) in contents {
                    files.replace(&store.join(name), &content)?;
                }
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let Some(object) = present(files.open(store, Purpose::Judge))? else {
            continue;
        };
        let fate = store_fate(known, &files.describe(&object)?);
        let StoreFate::Replace(names) = fate else {
            files.close_to_others(&object, true)?;
            return settle_contents(files, store, store, moved);
        };
        // Two handles: asking for the right to rename at once would fail on the
        // service's own files while a program reads them.
        drop(object);
        if known {
            contents.clear();
            for name in names {
                contents.extend(content(files, store, name)?.map(|content| (*name, content)));
            }
        }
        let aside = move_aside(files, store, store, |object| {
            store_fate(known, object) != StoreFate::Keep
        })?;
        // Whatever is there next is somebody else's.
        known &= aside.is_none();
        moved.extend(aside);
    }
    Err(replaced_again())
}

fn replaced_again() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The MasterVPN data directory keeps being replaced by an untrusted object.",
    )
}

/// The content of the file `name` in `store`, if there is one that counts.
fn content(files: &impl Files, store: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    let Some(object) = present(files.open(&store.join(name), Purpose::Read))? else {
        return Ok(None);
    };
    let place = Place::of(store, store, name.as_ref());
    if place.content_counts(&files.describe(&object)?) {
        files.read(&object, place.limit()).map(Some)
    } else {
        Ok(None)
    }
}

/// What "Restore networking" may clean up at `store`.
#[derive(Debug)]
pub(crate) enum Remains {
    /// The service's directory.
    Ours {
        /// An error if something in it is not the service's and could not be
        /// moved aside.
        settled: io::Result<()>,
        /// Whether a start would have kept the directory as it was found. By
        /// now its access list no longer tells: it is closed to others.
        trusted: bool,
    },
    /// No directory of the service's: the path is free, or held something
    /// foreign.
    Nothing {
        /// An error if that is still there.
        moved: io::Result<()>,
        /// The routes recorded in a directory the service once had. An error if
        /// they could not be read; it is then still there.
        routes: io::Result<Option<Vec<u8>>>,
    },
}

/// The same for "Restore networking": creates no directory. One that an
/// administrator let others into stays, as its files are only removed.
pub(crate) fn inspect(
    files: &impl Files,
    known: bool,
    store: &Path,
    moved: &mut Vec<PathBuf>,
) -> Remains {
    let ours = |object: &Description| {
        object.directory
            && match standing(object) {
                Standing::Ours => true,
                Standing::Loosened => known,
                Standing::Foreign => false,
            }
    };
    let nothing = |moved| Remains::Nothing {
        moved,
        routes: Ok(None),
    };
    let judged = present(files.open(store, Purpose::Judge)).and_then(|object| {
        let Some(object) = object else {
            return Ok(None);
        };
        let description = files.describe(&object)?;
        if ours(&description) {
            files.close_to_others(&object, true)?;
        }
        Ok(Some(description))
    });
    let description = match judged {
        Ok(Some(description)) => description,
        Ok(None) => return nothing(Ok(())),
        // Something foreign, or a program that holds it with an oplock. The
        // service's own directory may be behind it if there was one.
        Err(error) if known => {
            return Remains::Nothing {
                moved: Ok(()),
                routes: Err(error),
            };
        }
        Err(error) => return nothing(Err(error)),
    };
    if ours(&description) {
        return Remains::Ours {
            settled: settle_contents(files, store, store, moved),
            trusted: store_fate(known, &description) == StoreFate::Keep,
        };
    }
    let routes = match store_fate(known, &description) {
        StoreFate::Replace([]) | StoreFate::Keep => Ok(None),
        StoreFate::Replace(_) => content(files, store, LEARNED_ROUTES),
    };
    if routes.is_err() {
        return Remains::Nothing {
            moved: Ok(()),
            routes,
        };
    }
    let aside = move_aside(files, store, store, |object| !ours(object));
    Remains::Nothing {
        moved: aside.map(|aside| moved.extend(aside)),
        routes,
    }
}

/// Makes everything in a directory of the service's own the service's.
fn settle_contents(
    files: &impl Files,
    store: &Path,
    directory: &Path,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for name in files.names(directory)? {
        let place = Place::of(directory, store, &name);
        settle(files, store, &directory.join(name), place, moved)?;
    }
    Ok(())
}

fn settle(
    files: &impl Files,
    store: &Path,
    path: &Path,
    place: Place,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for _ in 0..ATTEMPTS {
        let Some(object) = present(files.open(path, Purpose::Judge))? else {
            return Ok(());
        };
        let description = files.describe(&object)?;
        match fate(place, &description) {
            Fate::Keep => {
                files.close_to_others(&object, description.directory)?;
                return if description.directory {
                    settle_contents(files, store, path, moved)
                } else {
                    Ok(())
                };
            }
            Fate::Renew => {
                drop(object);
                let Some(object) = present(files.open(path, Purpose::Read))? else {
                    return Ok(());
                };
                // Judged again: the path may name another object by now.
                if place.content_counts(&files.describe(&object)?) {
                    let content = files.read(&object, place.limit())?;
                    drop(object);
                    return files.replace(path, &content);
                }
            }
            Fate::MoveAside => {
                drop(object);
                let aside = move_aside(files, store, path, |object| {
                    fate(place, object) == Fate::MoveAside
                })?;
                if aside.is_some() {
                    moved.extend(aside);
                    return Ok(());
                }
            }
        }
    }
    Err(replaced_again())
}

/// Moves the object at `path` into a new directory beside `store` that only
/// LocalSystem and Administrators may enter, and changes nothing about the
/// object: with a hard link that would change somebody's file elsewhere.
/// `None` if there is nothing to move any more.
fn move_aside(
    files: &impl Files,
    store: &Path,
    path: &Path,
    goes: impl Fn(&Description) -> bool,
) -> io::Result<Option<PathBuf>> {
    let Some(object) = present(files.open(path, Purpose::Move))? else {
        return Ok(None);
    };
    // Judged again: the path may name another object by now.
    if !goes(&files.describe(&object)?) {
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

#[cfg(test)]
mod tests;
