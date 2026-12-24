//! The service's private data directory and its session journal.
//!
//! `%ProgramData%\MasterVPN` holds the session journal, the lockdown setting
//! and the service log. It is created with a protected DACL that grants only
//! LocalSystem and Administrators. Any user may create folders, junctions and
//! files under `%ProgramData%`, so on every start the service takes over
//! whatever sits at that path: [`crate::store_windows`] decides, this module
//! makes the Windows calls, each on an open handle.
//!
//! A planted object may let nobody but its owner in. LocalSystem then lacks
//! even the right to rename it: from the parent directory Windows grants
//! `DELETE`, but not the `SYNCHRONIZE` that a rename also asks for. The
//! take-over therefore uses the backup and restore privileges, with which an
//! object opens whatever its access list says, on the calling thread alone and
//! for no longer than it lasts.
//!
//! The journal is the Windows counterpart of the Linux ownership journal, but
//! much smaller: the WFP filters are the retained state, and the journal only
//! remembers which session they belong to, so a restarted service can offer
//! the same session ID to the desktop's Disconnect. It holds no secrets.
use super::{
    identity::{Handle, Impersonation},
    pipe::Descriptor,
};
use crate::store_windows::{self, Description, Files, Purpose, Remains};
use std::{
    ffi::OsString,
    io,
    mem::{offset_of, size_of},
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LUID,
        NO_ERROR,
    },
    Security::{
        AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, ImpersonateSelf,
        LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        SECURITY_ATTRIBUTES, SecurityImpersonation, SetKernelObjectSecurity,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, DELETE,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileRenameInfo, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
        SetFileInformationByHandle, WRITE_DAC,
    },
    System::{
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_VOLATILE, RegCloseKey,
            RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

/// Full control for LocalSystem and Administrators, inherited, nothing else.
/// The owner counts only for a new directory: an administrator who runs
/// "Restore networking" would otherwise own it alone.
const DIRECTORY_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Where the service keeps its files: `%ProgramData%\MasterVPN`.
pub fn directory_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("MasterVPN")
}

/// Runs `action` with the backup and restore privileges on this thread. Only
/// an object that keeps the service out needs them, so without them the action
/// still runs.
fn privileged<T>(action: impl FnOnce() -> T) -> T {
    let _privileges = enable_privileges().inspect_err(|error| {
        crate::log_warn!(
            "service",
            "The privileges to take over a locked data directory are missing: {error}"
        );
    });
    action()
}

/// Gives this thread a copy of the process's token with both privileges on,
/// until the result is dropped. The process's own token is not changed.
fn enable_privileges() -> io::Result<Impersonation> {
    // SAFETY: plain call on the current thread.
    if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let reverted_on_drop = Impersonation;
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the out-pointer is valid; the thread has a token.
    if unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            1,
            &mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
        let mut luid = LUID::default();
        // SAFETY: `name` is a NUL-terminated constant; the out-pointer is valid.
        if unsafe { LookupPrivilegeValueW(ptr::null(), name, &mut luid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: a live token and one complete entry; no previous state is
        // asked for.
        let adjusted = unsafe {
            AdjustTokenPrivileges(token.0, 0, &wanted, 0, ptr::null_mut(), ptr::null_mut())
        };
        // It succeeds even when the token does not hold the privilege, and
        // then says so here.
        // SAFETY: reads this thread's last error, set by the call above.
        let code = unsafe { GetLastError() };
        if adjusted == 0 || code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }
    Ok(reverted_on_drop)
}

/// The computer's file system, as [`store_windows`] uses it.
struct Disk {
    directory: Descriptor,
    file: Descriptor,
}

impl Disk {
    fn new() -> io::Result<Self> {
        Ok(Self {
            directory: Descriptor::from_sddl(DIRECTORY_SDDL)?,
            file: Descriptor::from_sddl(FILE_SDDL)?,
        })
    }
}

impl Files for Disk {
    type Object = Handle;

    fn create(&self, path: &Path) -> io::Result<()> {
        let name = wide(path);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.directory.raw(),
            bInheritHandle: 0,
        };
        // SAFETY: `name` is NUL-terminated and the attributes outlive the call.
        if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open(&self, path: &Path, purpose: Purpose) -> io::Result<Handle> {
        let name = wide(path);
        // None of the rights to judge collides with how another program
        // shares the object; the right to rename it does.
        let access = READ_CONTROL
            | match purpose {
                Purpose::Judge => WRITE_DAC,
                Purpose::Move => DELETE,
            };
        // With the backup and restore privileges, FILE_FLAG_BACKUP_SEMANTICS
        // grants these whatever the access list says.
        // SAFETY: `name` is NUL-terminated; no security attributes or template.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(handle))
    }

    fn describe(&self, object: &Handle) -> io::Result<Description> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open; `information` is the struct the call fills.
        if unsafe { GetFileInformationByHandle(object.0, &mut information) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Description {
            directory: information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            reparse_point: information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            links: information.nNumberOfLinks,
            descriptor: descriptor(object)?,
        })
    }

    /// Unlike `SetSecurityInfo`, the call passes nothing on to what a directory
    /// holds: that is judged first, and through a hard link it would change
    /// a file elsewhere.
    fn close_to_others(&self, object: &Handle, directory: bool) -> io::Result<()> {
        let wanted = if directory {
            &self.directory
        } else {
            &self.file
        };
        // SAFETY: the handle is open with WRITE_DAC and the descriptor is live.
        if unsafe {
            SetKernelObjectSecurity(
                object.0,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                wanted.raw(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Of a junction or symbolic link, moves the link.
    fn rename(&self, object: &Handle, to: &Path) -> io::Result<()> {
        let name = wide(to);
        let bytes = size_of_val(&name[..]);
        let size =
            size_of::<FILE_RENAME_INFO>().max(offset_of!(FILE_RENAME_INFO, FileName) + bytes);
        // Zeroes: an existing target is not replaced, and the name is a full
        // path. The length leaves out the closing NUL.
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let information = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: `buffer` is aligned for the structure and holds it with the
        // whole name; the handle is open with DELETE.
        let renamed = unsafe {
            (*information).FileNameLength = (bytes - size_of::<u16>()) as u32;
            ptr::copy_nonoverlapping(
                name.as_ptr(),
                (&raw mut (*information).FileName).cast::<u16>(),
                name.len(),
            );
            SetFileInformationByHandle(
                object.0,
                FileRenameInfo,
                information.cast_const().cast(),
                size as u32,
            )
        };
        if renamed == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn names(&self, directory: &Path) -> io::Result<Vec<OsString>> {
        std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    fn remove_empty(&self, directory: &Path) -> io::Result<()> {
        std::fs::remove_dir(directory)
    }
}

/// The object's owner and DACL as a self-relative security descriptor.
fn descriptor(object: &Handle) -> io::Result<Vec<u8>> {
    let wanted = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut size = 0u32;
    // SAFETY: a null buffer asks for the required size.
    unsafe { GetKernelObjectSecurity(object.0, wanted, ptr::null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptor = vec![0u8; size as usize];
    // SAFETY: `descriptor` holds `size` bytes; the handle is open with
    // READ_CONTROL.
    if unsafe {
        GetKernelObjectSecurity(
            object.0,
            wanted,
            descriptor.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

/// Takes the data directory over ([`store_windows::take_over`]) and returns
/// its path, with the paths untrusted objects were moved to.
pub fn ensure_directory() -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let path = directory_path();
    let disk = Disk::new()?;
    let mut moved = Vec::new();
    privileged(|| store_windows::take_over(&disk, &path, &mut moved)).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Taking over {} failed: {error}", path.display()),
        )
    })?;
    Ok((path, moved))
}

/// Moves whatever at or in the data directory is not the service's aside, for
/// "Restore networking", without creating the directory.
pub(super) fn inspect() -> io::Result<Remains> {
    let disk = Disk::new()?;
    let mut moved = Vec::new();
    let remains = privileged(|| store_windows::inspect(&disk, &directory_path(), &mut moved));
    for path in moved {
        crate::log_warn!(
            "service",
            "Moved an untrusted object to {}.",
            path.display()
        );
    }
    Ok(remains)
}

/// Publishes whether a session (or its retained protection) exists, so the
/// installer can refuse to upgrade over it. The key is volatile: it vanishes
/// at a reboot, exactly when the WFP filters do.
pub fn set_session_flag(active: bool) -> io::Result<()> {
    let key_name: Vec<u16> = r"SOFTWARE\MasterVPN\Runtime"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let value_name: Vec<u16> = "SessionActive".encode_utf16().chain(Some(0)).collect();
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: valid NUL-terminated names and out-pointers; the key is closed below.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_name.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let code = if active {
        let one = 1u32.to_ne_bytes();
        // SAFETY: `one` holds the four bytes a REG_DWORD needs.
        unsafe { RegSetValueExW(key, value_name.as_ptr(), 0, REG_DWORD, one.as_ptr(), 4) }
    } else {
        // SAFETY: `key` is open with KEY_SET_VALUE.
        match unsafe { RegDeleteValueW(key, value_name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => NO_ERROR,
            code => code,
        }
    };
    // SAFETY: `key` came from RegCreateKeyExW.
    unsafe { RegCloseKey(key) };
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub use crate::session_journal::{Journal, Record, Startup};

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs as whoever runs the tests: only calls on objects of its own.
    #[test]
    fn the_calls_on_handles_agree_with_the_decisions() {
        let place = std::env::temp_dir().join(format!("mastervpn-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&place).unwrap();
        let disk = Disk::new().unwrap();
        let (from, to) = (place.join("from"), place.join("to"));
        std::fs::write(&from, "").unwrap();

        let object = disk.open(&from, Purpose::Judge).unwrap();
        let description = disk.describe(&object).unwrap();
        assert!(!description.directory && !description.reparse_point);
        assert_eq!(description.links, 1);
        // SE_DACL_PROTECTED: nothing is inherited any more.
        let protected = |object: &Handle| descriptor(object).unwrap()[3] & 0x10 != 0;
        assert!(!protected(&object));
        disk.close_to_others(&object, false).unwrap();
        assert!(protected(&object));
        drop(object);

        let object = disk.open(&from, Purpose::Move).unwrap();
        disk.rename(&object, &to).unwrap();
        drop(object);
        assert_eq!(disk.names(&place).unwrap(), ["to"]);
        assert_eq!(
            disk.open(&from, Purpose::Judge).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        // An existing name is not replaced.
        std::fs::write(&from, "").unwrap();
        let object = disk.open(&from, Purpose::Move).unwrap();
        assert!(disk.rename(&object, &to).is_err());
        drop(object);

        let directory = disk.open(&place, Purpose::Judge).unwrap();
        assert!(disk.describe(&directory).unwrap().directory);
        drop(directory);
        std::fs::remove_dir_all(&place).unwrap();
    }
}
