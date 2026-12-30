//! The controller's memory ceiling. macOS gives a daemon none that is
//! documented: of launchd's limits, `ResidentSetSize` counts reserved address
//! space, of which every process has hundreds of gigabytes.
use crate::vital::end_process;

/// 512 MiB. An idle controller takes a few, a tunnel under full load some tens
/// for its packets; anything near this is a leak.
const LIMIT: u64 = 512 * 1024 * 1024;

/// Ends the process once it holds more than [`LIMIT`], before the system runs
/// out. The watchdog's thread calls this at every look.
pub(crate) fn check() {
    if footprint().is_some_and(|bytes| bytes > LIMIT) {
        end_process("The controller holds more than 512 MiB of memory.");
    }
}

/// What Activity Monitor shows as this process's memory.
fn footprint() -> Option<u64> {
    // SAFETY: all-zero is a valid value of this plain record.
    let mut usage: libc::rusage_info_v0 = unsafe { std::mem::zeroed() };
    let own = i32::try_from(std::process::id()).ok()?;
    // SAFETY: a live record of the kind the flavor names.
    let result =
        unsafe { libc::proc_pid_rusage(own, libc::RUSAGE_INFO_V0, (&raw mut usage).cast()) };
    (result == 0).then_some(usage.ri_phys_footprint)
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_process_is_far_below_its_ceiling() {
        let bytes = super::footprint().expect("a process can read its own usage");
        assert!(bytes > 0 && bytes < super::LIMIT, "{bytes}");
    }
}
