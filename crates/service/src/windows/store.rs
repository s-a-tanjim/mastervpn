//! The service's private data directory and its session journal. UNVERIFIED:
//! see the module root.
//!
//! `%ProgramData%\MasterVPN` holds the session journal and the service log. It
//! is created with a protected DACL that grants only LocalSystem and
//! Administrators. Any user may create folders, junctions and files under
//! `%ProgramData%`, so on every start the service opens whatever sits at that
//! path without following reparse points, moves it aside when it is a reparse
//! point, not a directory, or owned by somebody else, and re-applies the DACL
//! through the same handle.
//!
//! The journal is the Windows counterpart of the Linux ownership journal, but
//! much smaller: the WFP filters are the retained state, and the journal only
//! remembers which session they belong to, so a restarted service can offer
//! the same session ID to the desktop's Disconnect. It holds no secrets.
use std::{io, path::PathBuf, ptr};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR,
    },
    Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
    Security::{
        ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        MoveFileExW, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
    },
};

/// Full control for LocalSystem and Administrators, inherited, nothing else.
const DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Objects moved aside before giving up: each one means somebody recreated
/// the path between our create and open.
const ATTEMPTS: usize = 3;

fn wide(path: &std::path::Path) -> Vec<u16> {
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

fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Vec<u8>> {
    let mut size = 0u32;
    // SAFETY: a null buffer asks for the required size.
    unsafe { CreateWellKnownSid(kind, ptr::null_mut(), ptr::null_mut(), &mut size) };
    let mut sid = vec![0u8; size as usize];
    // SAFETY: `sid` holds `size` bytes.
    if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

/// What to do with the object found at the data directory's path.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Use,
    MoveAside,
}

/// Only a plain directory owned by LocalSystem or Administrators is used. A
/// junction or symbolic link would redirect our files; a file or a folder a
/// user owns would keep that user's access.
fn verdict(attributes: u32, owner_trusted: bool) -> Verdict {
    let directory = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if directory && !reparse && owner_trusted {
        Verdict::Use
    } else {
        Verdict::MoveAside
    }
}

/// Owned file handle.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateFileW and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

impl Handle {
    /// Opens the object at `name` itself, never a reparse point's target, for
    /// reading its owner and writing its DACL. `None` when LocalSystem may not
    /// do that: such an object is not ours.
    fn open(name: &[u16]) -> io::Result<Option<Self>> {
        // SAFETY: `name` is NUL-terminated; no security attributes or template.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: reads this thread's last error, set by CreateFileW.
            return match unsafe { GetLastError() } {
                ERROR_ACCESS_DENIED => Ok(None),
                code => Err(io::Error::from_raw_os_error(code as i32)),
            };
        }
        Ok(Some(Self(handle)))
    }

    fn attributes(&self) -> io::Result<u32> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open; `information` is the struct the call fills.
        if unsafe { GetFileInformationByHandle(self.0, &mut information) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(information.dwFileAttributes)
    }

    fn owner_trusted(&self) -> io::Result<bool> {
        let mut owner: PSID = ptr::null_mut();
        let mut found: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the handle is open with READ_CONTROL; the OS allocates the
        // descriptor that `owner` points into.
        let code = unsafe {
            GetSecurityInfo(
                self.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut found,
            )
        };
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let trusted = [WinLocalSystemSid, WinBuiltinAdministratorsSid]
            .into_iter()
            .any(|kind| {
                // SAFETY: `owner` points into `found`, freed below; `sid` is a
                // complete SID from CreateWellKnownSid.
                well_known(kind)
                    .is_ok_and(|mut sid| unsafe { EqualSid(owner, sid.as_mut_ptr().cast()) } != 0)
            });
        // SAFETY: allocated by GetSecurityInfo.
        unsafe { LocalFree(found) };
        Ok(trusted)
    }

    /// Replaces the DACL with `descriptor`'s, protected from inheritance.
    fn protect(&self, descriptor: &super::pipe::Descriptor) -> io::Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid for the lifetime of `descriptor`.
        if unsafe {
            GetSecurityDescriptorDacl(descriptor.raw(), &mut present, &mut dacl, &mut defaulted)
        } == 0
            || present == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle is open with WRITE_DAC; `dacl` points into
        // `descriptor`, which is still alive.
        let code = unsafe {
            SetSecurityInfo(
                self.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }
}

/// Creates the directory if needed and returns its path, with the paths any
/// untrusted object found there was moved to. Fails when the path is
/// replaced again after [`ATTEMPTS`] moves, or an object cannot be moved.
pub fn ensure_directory() -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let path = directory_path();
    let name = wide(&path);
    let descriptor = super::pipe::Descriptor::from_sddl(DIRECTORY_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.raw(),
        bInheritHandle: 0,
    };
    let mut moved = Vec::new();
    for _ in 0..ATTEMPTS {
        // SAFETY: `name` is NUL-terminated and the attributes outlive the call.
        if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0
            && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(handle) = Handle::open(&name)?
            && verdict(handle.attributes()?, handle.owner_trusted()?) == Verdict::Use
        {
            // Re-apply the protected DACL, in case an older install or an
            // administrator loosened it.
            handle.protect(&descriptor)?;
            return Ok((path, moved));
        }
        // Any handle is closed by now. Renaming a junction or symbolic link
        // moves the link, not its target. LocalSystem may rename any
        // child of %ProgramData% (FILE_DELETE_CHILD on the parent), whatever
        // the object's own DACL says (API inference).
        let aside = path.with_file_name(format!("MasterVPN.untrusted-{}", uuid::Uuid::new_v4()));
        let target = wide(&aside);
        // SAFETY: both names are NUL-terminated; no flags, so never a copy.
        if unsafe { MoveFileExW(name.as_ptr(), target.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        moved.push(aside);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The MasterVPN data directory keeps being replaced by an untrusted object.",
    ))
}

/// Whether the data directory exists as a plain directory owned by
/// LocalSystem or Administrators, without creating or changing it. Cleanup
/// outside the service checks this so it never deletes through a planted
/// junction.
pub fn directory_trusted() -> io::Result<bool> {
    match Handle::open(&wide(&directory_path())) {
        Ok(Some(handle)) => {
            Ok(verdict(handle.attributes()?, handle.owner_trusted()?) == Verdict::Use)
        }
        Ok(None) => Ok(false),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(code) if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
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

    #[test]
    fn only_a_plain_trusted_directory_is_used() {
        let directory = FILE_ATTRIBUTE_DIRECTORY;
        assert_eq!(verdict(directory, true), Verdict::Use);
        assert_eq!(verdict(directory, false), Verdict::MoveAside);
        // A junction or a directory symbolic link.
        let link = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
        assert_eq!(verdict(link, true), Verdict::MoveAside);
        // FILE_ATTRIBUTE_NORMAL: a file named MasterVPN.
        assert_eq!(verdict(0x80, true), Verdict::MoveAside);
    }
}
