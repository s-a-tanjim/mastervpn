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
//! object opens whatever its access list says, on one thread alone and for no
//! longer than it lasts.
//!
//! A call on an object of another user's may also wait on them: Windows holds
//! it until whoever has an oplock on the object answers, for ever if they do
//! not. Every open here returns at once instead. What cannot be told so, a
//! rename above all, runs on a thread that is given up after [`LIMIT`].
//!
//! The journal is the Windows counterpart of the Linux ownership journal, but
//! much smaller: the WFP filters are the retained state, and the journal only
//! remembers which session they belong to, so a restarted service can offer
//! the same session ID to the desktop's Disconnect. It holds no secrets.
use super::{
    identity::{Handle, Impersonation},
    pipe::Descriptor,
    record::{self, Fact},
};
use crate::{
    bounded::within,
    store_windows::{self, Description, Files, Purpose, Remains},
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read},
    mem::{ManuallyDrop, offset_of, size_of},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::{Path, PathBuf},
    ptr,
    thread::JoinHandle,
    time::{Duration, Instant},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_COMPLETE_IF_OPLOCKED, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT,
            FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS,
            GetLastError, HANDLE, LUID, NO_ERROR, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
            STATUS_OPLOCK_BREAK_IN_PROGRESS, UNICODE_STRING,
        },
        Security::{
            AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetKernelObjectSecurity,
            ImpersonateSelf, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_BACKUP_NAME,
            SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, SECURITY_ATTRIBUTES, SecurityImpersonation,
            SetKernelObjectSecurity, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_RENAME_INFO,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileRenameInfo,
            GetFileInformationByHandle, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
            WRITE_DAC,
        },
        System::{
            IO::{CancelSynchronousIo, IO_STATUS_BLOCK},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_VOLATILE,
                RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
            },
            Threading::{GetCurrentThread, OpenThreadToken},
        },
    },
};

/// The longest a take-over may last. A start that has not finished by then
/// fails, and Windows starts the service again.
const LIMIT: Duration = Duration::from_secs(10);
/// A virus scanner may hold a file for a moment, and so its directory in place.
const RENAME_ATTEMPTS: usize = 5;
const RENAME_PAUSE: Duration = Duration::from_millis(200);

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
    /// No call begins after this, however much there still is to do.
    until: Instant,
}

impl Disk {
    fn new() -> io::Result<Self> {
        Ok(Self {
            directory: Descriptor::from_sddl(DIRECTORY_SDDL)?,
            file: Descriptor::from_sddl(FILE_SDDL)?,
            until: Instant::now() + LIMIT,
        })
    }

    fn in_time(&self) -> io::Result<()> {
        if Instant::now() < self.until {
            Ok(())
        } else {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
}

impl Files for Disk {
    type Object = Handle;

    fn create(&self, path: &Path) -> io::Result<()> {
        self.in_time()?;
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

    /// `CreateFileW` cannot ask not to wait for an oplock, so this is what it
    /// calls itself.
    fn open(&self, path: &Path, purpose: Purpose) -> io::Result<Handle> {
        self.in_time()?;
        // The path without Windows' own rewriting: it is absolute.
        let mut name: Vec<u16> = r"\??\".encode_utf16().chain(wide(path)).collect();
        let bytes = size_of_val(&name[..name.len() - 1]);
        let length = u16::try_from(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
        let text = UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: name.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: &text,
            Attributes: OBJ_CASE_INSENSITIVE,
            ..Default::default()
        };
        // None of the rights to judge collides with how another program
        // shares the object; the rights to read or rename it do.
        let access = READ_CONTROL
            | SYNCHRONIZE
            | FILE_READ_ATTRIBUTES
            | match purpose {
                Purpose::Judge => WRITE_DAC,
                Purpose::Read => FILE_READ_DATA,
                Purpose::Move => DELETE,
            };
        let mut handle: HANDLE = ptr::null_mut();
        let mut outcome = IO_STATUS_BLOCK::default();
        // With the backup and restore privileges, FILE_OPEN_FOR_BACKUP_INTENT
        // grants these whatever the access list says.
        // SAFETY: `attributes` leads to `text` and `name`, which outlive the
        // call; the other pointers are valid outputs or may be null.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &attributes,
                &mut outcome,
                ptr::null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_COMPLETE_IF_OPLOCKED
                    | FILE_OPEN_FOR_BACKUP_INTENT
                    | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT,
                ptr::null(),
                0,
            )
        };
        if status < 0 {
            // SAFETY: plain conversion of a number.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let handle = Handle(handle);
        if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
            // The next call on the handle would wait.
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("a program holds {} with an oplock", path.display()),
            ));
        }
        Ok(handle)
    }

    fn describe(&self, object: &Handle) -> io::Result<Description> {
        self.in_time()?;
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
        self.in_time()?;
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
        // whole name.
        unsafe {
            (*information).FileNameLength = (bytes - size_of::<u16>()) as u32;
            ptr::copy_nonoverlapping(
                name.as_ptr(),
                (&raw mut (*information).FileName).cast::<u16>(),
                name.len(),
            );
        }
        let mut attempt = 1;
        loop {
            self.in_time()?;
            // SAFETY: `buffer` holds `size` bytes, as filled above; the handle
            // is open with DELETE.
            let renamed = unsafe {
                SetFileInformationByHandle(
                    object.0,
                    FileRenameInfo,
                    information.cast_const().cast(),
                    size as u32,
                )
            };
            if renamed != 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            let held = [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION]
                .map(|code| Some(code as i32))
                .contains(&error.raw_os_error());
            if !held || attempt == RENAME_ATTEMPTS {
                return Err(error);
            }
            attempt += 1;
            std::thread::sleep(RENAME_PAUSE);
        }
    }

    fn read(&self, object: &Handle, limit: u64) -> io::Result<Vec<u8>> {
        self.in_time()?;
        // SAFETY: the handle is open; it stays `object`'s to close.
        let file = ManuallyDrop::new(unsafe { File::from_raw_handle(object.0) });
        let mut content = Vec::new();
        (&*file).take(limit).read_to_end(&mut content)?;
        Ok(content)
    }

    fn replace(&self, path: &Path, content: &[u8]) -> io::Result<()> {
        self.in_time()?;
        crate::lockdown::replace_file(path, content)
    }

    fn names(&self, directory: &Path) -> io::Result<Vec<OsString>> {
        std::fs::read_dir(directory)?
            .map(|entry| {
                self.in_time()?;
                Ok(entry?.file_name())
            })
            .collect()
    }

    /// Runs after a failure too, so it is not refused when the time is over.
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

/// Ends the call that `thread` waits in; its next one in [`Disk`] is refused.
pub(super) fn interrupt(thread: &JoinHandle<()>) {
    // SAFETY: a live thread handle. It fails when the thread waits in no call,
    // and then there is nothing to end.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

/// Takes the data directory over ([`store_windows::take_over`]) and returns
/// its path, with the paths untrusted objects were moved to. Returns within
/// [`LIMIT`] whatever others do with what is there.
pub fn ensure_directory() -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let path = directory_path();
    let store = path.clone();
    let moved = within(LIMIT, interrupt, move || {
        let known = record::holds(Fact::OwnDirectory)?;
        let disk = Disk::new()?;
        let mut moved = Vec::new();
        privileged(|| store_windows::take_over(&disk, known, &store, &mut moved))?;
        // Before anything is saved in it: without this the next start would
        // not trust what is there.
        if !known {
            record::set(Fact::OwnDirectory, true)?;
        }
        Ok(moved)
    })
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Taking over {} failed: {error}", path.display()),
        )
    })?;
    Ok((path, moved))
}

/// Moves whatever at or in the data directory is not the service's aside, for
/// "Restore networking", without creating the directory. The caller sets the
/// limit.
pub(super) fn inspect() -> io::Result<Remains> {
    let known = record::holds(Fact::OwnDirectory)?;
    let disk = Disk::new()?;
    let mut moved = Vec::new();
    let remains =
        privileged(|| store_windows::inspect(&disk, known, &directory_path(), &mut moved));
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
    use std::{io::Write, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::{
        Foundation::{ERROR_IO_PENDING, STATUS_PENDING},
        Storage::FileSystem::FILE_FLAG_OVERLAPPED,
        System::{
            IO::{DeviceIoControl, OVERLAPPED},
            Ioctl::FSCTL_REQUEST_BATCH_OPLOCK,
        },
    };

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
        // An existing name is not replaced by a rename, and is by a new file.
        std::fs::write(&from, "").unwrap();
        let object = disk.open(&from, Purpose::Move).unwrap();
        assert!(disk.rename(&object, &to).is_err());
        drop(object);
        disk.replace(&to, b"content").unwrap();
        let object = disk.open(&to, Purpose::Read).unwrap();
        assert_eq!(disk.read(&object, 100).unwrap(), b"content");
        drop(object);
        // A handle on the file before does not keep the new one out, nor write
        // to it.
        let mut old = File::options().write(true).open(&to).unwrap();
        disk.replace(&to, b"content anew").unwrap();
        old.write_all(b"CHANGED").unwrap();
        drop(old);
        assert_eq!(std::fs::read(&to).unwrap(), b"content anew");
        let object = disk.open(&to, Purpose::Read).unwrap();
        assert_eq!(disk.read(&object, 4).unwrap(), b"cont");
        drop(object);

        let directory = disk.open(&place, Purpose::Judge).unwrap();
        assert!(disk.describe(&directory).unwrap().directory);
        drop(directory);
        std::fs::remove_dir_all(&place).unwrap();
    }

    /// The holder is this process itself, which never answers.
    #[test]
    fn an_open_does_not_wait_for_an_oplock() {
        let place = std::env::temp_dir().join(format!("mastervpn-oplock-{}", uuid::Uuid::new_v4()));
        std::fs::write(&place, "planted").unwrap();
        let holder = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&place)
            .unwrap();
        let mut request = Box::new(OVERLAPPED::default());
        // SAFETY: an overlapped handle, and `request` lives until after it closes.
        let granted = unsafe {
            DeviceIoControl(
                holder.as_raw_handle(),
                FSCTL_REQUEST_BATCH_OPLOCK,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut *request,
            )
        };
        // SAFETY: reads this thread's last error, set by the call above.
        assert!(granted == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING);
        let path = place.clone();
        let opened = within(Duration::from_secs(5), interrupt, move || {
            Disk::new()?.open(&path, Purpose::Judge).map(drop)
        });
        assert_eq!(opened.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        // Closing the handle ends the request; its answer is written meanwhile.
        drop(holder);
        // SAFETY: `request` is alive; Windows writes to it behind the compiler's back.
        while unsafe { ptr::read_volatile(&request.Internal) } == STATUS_PENDING as usize {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_file(&place).unwrap();
    }
}
