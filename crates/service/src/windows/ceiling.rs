//! The service's ceiling of memory and processes: a job of its own, as the
//! systemd unit has limits on Linux. An allocation beyond it fails, which ends
//! the service as a crash does: the filters stay and Windows starts it again.
use std::{
    ffi::c_void,
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::System::{
    JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    },
    Threading::GetCurrentProcess,
};

/// 512 MiB committed by each process. The service takes some tens with every
/// engine loaded; anything near this is a leak.
const MEMORY: usize = 512 * 1024 * 1024;
/// The service and the few system tools it or a driver's library runs, one or
/// two at a time.
const PROCESSES: u32 = 32;

/// Puts this process into the job. It stays there once the handle is closed.
pub(super) fn set() -> io::Result<()> {
    // SAFETY: a job without name or attributes; the result is checked.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by Windows and owned by nobody else.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    // SAFETY: all-zero limits are valid.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = PROCESSES;
    limits.ProcessMemoryLimit = MEMORY;
    // SAFETY: a live job, this process's pseudo handle, and a record of the
    // size given.
    let done = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast::<c_void>(),
            mem::size_of_val(&limits) as u32,
        ) != 0
            && AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) != 0
    };
    if done {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
