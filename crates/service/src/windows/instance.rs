//! The lock of [`crate::instance`] on Windows: a pipe that nobody connects to.
//! Only Administrators and LocalSystem can create one under
//! `ProtectedPrefix\Administrators`, so nobody else can keep the service from
//! starting, as with a mutex of a known name.
use super::pipe::Descriptor;
use std::{
    io, mem,
    os::windows::io::{FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND},
    System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE},
};

const NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\mastervpn-instance";
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Held for as long as the handle is. `AddrInUse` while another process has it,
/// or when this one may not create it: Windows gives the same answer to both.
pub(super) fn claim() -> io::Result<OwnedHandle> {
    let descriptor = Descriptor::from_sddl(SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.raw(),
        bInheritHandle: 0,
    };
    let name: Vec<u16> = NAME.encode_utf16().chain(Some(0)).collect();
    // SAFETY: a NUL-terminated name, and attributes that outlive the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            0,
            0,
            &attributes,
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        let held = [ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY]
            .iter()
            .any(|code| error.raw_os_error() == Some(*code as i32));
        return Err(if held {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                "Another MasterVPN controller is running, or this is not an elevated prompt.",
            )
        } else {
            error
        });
    }
    // SAFETY: just returned by Windows and owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe) })
}
