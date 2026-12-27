//! Files outside the service's data directory. Every user may read them, and
//! so hold one with an oplock: whoever opens it then waits until the holder
//! answers, for ever if they do not.
//!
//! - The hosts file, which the service reads and replaces ([`super::ras`]).
//! - The libraries beside the service, the OpenConnect helper and the two
//!   programs of Windows that the service runs. It opens these first
//!   ([`keep`]).
//!
//! What Windows opens by itself, such as the libraries of a program it starts,
//! holds up all of Windows then and is not looked after here.
use super::identity::Handle;
use crate::hosts_windows::patiently;
use std::{
    fs::File,
    io::{self, Read},
    mem::{ManuallyDrop, size_of, size_of_val},
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::Path,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_COMPLETE_IF_OPLOCKED, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
            OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_OPLOCK_BREAK_IN_PROGRESS,
            UNICODE_STRING,
        },
        Storage::FileSystem::{
            FILE_ACCESS_RIGHTS, FILE_EXECUTE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

/// More than the attempts of [`patiently`] need.
const OPEN_LIMIT: Duration = Duration::from_secs(5);

/// Opens what is at an absolute path, sharing it with everybody. `WouldBlock`
/// if a program must first answer for an oplock: `CreateFileW` cannot ask for
/// that, so this is what it calls itself.
pub(super) fn open_now(
    path: &Path,
    access: FILE_ACCESS_RIGHTS,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<Handle> {
    // The path without Windows' own rewriting.
    let mut name: Vec<u16> = r"\??\"
        .encode_utf16()
        .chain(path.as_os_str().encode_wide())
        .collect();
    let length = u16::try_from(size_of_val(&name[..])).map_err(|_| io::ErrorKind::InvalidInput)?;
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
    let mut handle: HANDLE = ptr::null_mut();
    let mut outcome = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes` leads to `text` and `name`, which outlive the call;
    // the other pointers are valid outputs or may be null.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut outcome,
            ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            options | FILE_COMPLETE_IF_OPLOCKED | FILE_SYNCHRONOUS_IO_NONALERT,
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

/// Whether the call failed because another program has the file open or locked.
pub(super) fn held(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || [ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION]
            .map(|code| Some(code as i32))
            .contains(&error.raw_os_error())
}

/// The same for replacing a file: one that is open without shared deletion is
/// "access denied".
pub(super) fn irreplaceable(error: &io::Error) -> bool {
    held(error) || error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

/// At most the first `limit` bytes of a file. Links are followed.
pub(super) fn read(path: &Path, limit: u64, until: Instant) -> io::Result<Vec<u8>> {
    patiently(until, held, || {
        let handle = open_now(path, FILE_READ_DATA, FILE_NON_DIRECTORY_FILE)?;
        // SAFETY: the handle is open; it stays `handle`'s to close.
        let file = ManuallyDrop::new(unsafe { File::from_raw_handle(handle.0) });
        let mut contents = Vec::new();
        (&*file).take(limit).read_to_end(&mut contents)?;
        Ok(contents)
    })
}

/// Opens a program or library that Windows is about to load. While the result
/// lives nobody is given an oplock that a further open would wait for: those
/// are only for whoever alone has the file open.
pub(super) fn keep(path: &Path) -> io::Result<Handle> {
    patiently(Instant::now() + OPEN_LIMIT, held, || {
        open_now(path, FILE_READ_DATA | FILE_EXECUTE, FILE_NON_DIRECTORY_FILE)
    })
}
