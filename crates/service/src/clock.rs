//! Authentication deadlines include suspended time and ignore wall-clock changes.
use std::time::Duration;

/// Windows: the interrupt-time count, in 100 ns units, includes time spent
/// asleep and ignores wall-clock changes.
#[cfg(windows)]
pub(crate) fn boot_time() -> Option<Duration> {
    let mut value = 0u64;
    // SAFETY: QueryInterruptTime writes one u64 through a valid pointer.
    unsafe { windows_sys::Win32::System::WindowsProgramming::QueryInterruptTime(&mut value) };
    Some(Duration::from_nanos(value.checked_mul(100)?))
}

/// macOS and iOS: `CLOCK_MONOTONIC_RAW` is the continuous clock, which keeps
/// counting while the device sleeps (`CLOCK_UPTIME_RAW` is the one that stops).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn boot_time() -> Option<Duration> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one initialized timespec through a valid pointer.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut value) } != 0 {
        return None;
    }
    duration(value)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn boot_time() -> Option<Duration> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one initialized timespec through a valid pointer.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
        return None;
    }
    duration(value)
}

#[cfg(unix)]
fn duration(value: libc::timespec) -> Option<Duration> {
    if value.tv_sec < 0 || !(0..1_000_000_000).contains(&value.tv_nsec) {
        return None;
    }
    Some(Duration::new(value.tv_sec as u64, value.tv_nsec as u32))
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn the_interrupt_clock_is_monotonic() {
        let first = boot_time().expect("QueryInterruptTime always succeeds");
        assert!(first > Duration::ZERO);
        assert!(boot_time().unwrap() >= first);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    #[test]
    fn the_continuous_clock_is_monotonic() {
        let first = boot_time().expect("CLOCK_MONOTONIC_RAW is always available");
        assert!(first > Duration::ZERO);
        assert!(boot_time().unwrap() >= first);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn validates_clock_values_and_reads_the_linux_boot_clock() {
        assert_eq!(
            duration(libc::timespec {
                tv_sec: 3,
                tv_nsec: 4
            }),
            Some(Duration::new(3, 4))
        );
        for (tv_sec, tv_nsec) in [(-1, 0), (0, -1), (0, 1_000_000_000)] {
            assert!(duration(libc::timespec { tv_sec, tv_nsec }).is_none());
        }
        let first = boot_time().expect("Linux CLOCK_BOOTTIME is required for authentication");
        assert!(boot_time().unwrap() >= first);
    }
}
