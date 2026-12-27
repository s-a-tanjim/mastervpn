//! Keeps a crash of this process from writing its memory, which holds profile
//! keys and passwords, to disk. Called first thing in `main`; child processes
//! inherit the Unix limit and the Windows error mode.

/// Best effort: a system that refuses leaves its default in place.
#[cfg(unix)]
pub fn disable_dumps() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid and writable; only this process is changed.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) == 0 {
            // Linux ignores a limit of 0 when dumps go to a program, as on
            // Ubuntu and Fedora, and refuses every dump at 1 (fs/coredump.c).
            limit.rlim_cur = if cfg!(target_os = "linux") {
                limit.rlim_max.min(1)
            } else {
                0
            };
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }
}

/// Without a fault box an unhandled exception ends the process with no report.
/// A fail-fast (`abort`, a damaged heap) skips that mode, so the program is
/// also excluded from Windows Error Reporting, for everyone where this account
/// may. Local dumps an administrator turns on for all programs remain.
#[cfg(windows)]
pub fn disable_dumps() {
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode},
        ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerAddExcludedApplication, WerSetFlags},
    };
    // SAFETY: plain flags for this process.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    }
    let program = std::env::current_exe().ok();
    let Some(name) = program.as_deref().and_then(std::path::Path::file_name) else {
        return;
    };
    let name: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(name)
        .chain([0])
        .collect();
    // SAFETY: a NUL-terminated name that outlives both calls.
    unsafe {
        if WerAddExcludedApplication(name.as_ptr(), 1) < 0 {
            WerAddExcludedApplication(name.as_ptr(), 0);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn the_limit_refuses_files_and_programs() {
        super::disable_dumps();
        let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
        let line = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .unwrap();
        let soft = line.split_whitespace().nth(4).unwrap();
        assert!(["0", "1"].contains(&soft), "{line}");
    }
}
