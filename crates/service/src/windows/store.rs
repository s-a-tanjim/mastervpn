//! The service's private data directory and its session journal. UNVERIFIED:
//! see the module root.
//!
//! `%ProgramData%\MasterVPN` holds the session journal and the service log. It
//! is created with a protected DACL that grants only LocalSystem and
//! Administrators, and on every start the service refuses a directory that
//! somebody else owns (any user may create folders under `%ProgramData%`) and
//! re-applies that DACL.
//!
//! The journal is the Windows counterpart of the Linux ownership journal, but
//! much smaller: the WFP filters are the retained state, and the journal only
//! remembers which session they belong to, so a restarted service can offer
//! the same session ID to the desktop's Disconnect. It holds no secrets.
use std::{io, path::PathBuf, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, LocalFree, NO_ERROR},
    Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW},
    Security::{
        ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::CreateDirectoryW,
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
    },
};

/// Full control for LocalSystem and Administrators, inherited, nothing else.
const DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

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

/// Creates the directory if needed and returns its path. Fails when it exists
/// but is owned by anyone other than LocalSystem or Administrators.
pub fn ensure_directory() -> io::Result<PathBuf> {
    let path = directory_path();
    let name = wide(&path);
    let descriptor = super::pipe::Descriptor::from_sddl(DIRECTORY_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.raw(),
        bInheritHandle: 0,
    };
    // SAFETY: `name` is NUL-terminated and the attributes outlive the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0
        && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
    {
        return Err(io::Error::last_os_error());
    }
    let mut owner: PSID = ptr::null_mut();
    let mut found: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the OS allocates the descriptor that `owner` points into.
    let code = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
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
            well_known(kind)
                .is_ok_and(|mut sid| unsafe { EqualSid(owner, sid.as_mut_ptr().cast()) } != 0)
        });
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(found) };
    if !trusted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The MasterVPN data directory is owned by an untrusted account.",
        ));
    }
    // Re-apply the protected DACL, in case an older install or an administrator
    // loosened it.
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
    // SAFETY: `dacl` points into `descriptor`, which is still alive.
    let code = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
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
    Ok(path)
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
