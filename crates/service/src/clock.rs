//! Authentication deadlines include suspended time and ignore wall-clock changes.
use std::time::Duration;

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

fn duration(value: libc::timespec) -> Option<Duration> {
    if value.tv_sec < 0 || !(0..1_000_000_000).contains(&value.tv_nsec) {
        return None;
    }
    Some(Duration::new(value.tv_sec as u64, value.tv_nsec as u32))
}

#[cfg(test)]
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
