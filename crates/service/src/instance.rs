//! One controller at a time, and none beside a command that changes what a
//! controller owns: both hold the same lock, which the system frees with the
//! process.
use std::{
    io,
    time::{Duration, Instant},
};

/// A controller that was just stopped may need this long to be gone.
const GRACE: Duration = Duration::from_secs(10);
const LOOK_AGAIN: Duration = Duration::from_millis(250);

/// Takes the lock with `claim`, which answers `AddrInUse` while another process
/// holds it, and waits a little for that one to end.
pub(crate) fn wait_for<T>(claim: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    wait_within(GRACE, claim)
}

fn wait_within<T>(grace: Duration, mut claim: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let start = Instant::now();
    loop {
        match claim() {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && start.elapsed() < grace => {
                std::thread::sleep(LOOK_AGAIN);
            }
            result => return result,
        }
    }
}

/// For a command that works without a controller: refuses while the lock is
/// held. Any other failure, such as a full disk, is only said, since these
/// commands are an administrator's way out of a blocked network.
pub(crate) fn unless_running<T>(claimed: io::Result<T>) -> io::Result<Option<T>> {
    match claimed {
        Ok(lock) => Ok(Some(lock)),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "A MasterVPN controller is running. Turn blocking off and disconnect in MasterVPN, or stop its service first.",
        )),
        Err(error) => {
            crate::log_warn!(
                "controller",
                "Whether a controller is running could not be checked: {error}"
            );
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held() -> io::Error {
        io::ErrorKind::AddrInUse.into()
    }

    #[test]
    fn a_lock_that_is_freed_in_time_is_taken() {
        let mut tries = 0;
        let taken = wait_within(Duration::from_secs(60), || {
            tries += 1;
            if tries < 3 { Err(held()) } else { Ok(tries) }
        });
        assert_eq!(taken.unwrap(), 3);
    }

    #[test]
    fn a_lock_that_stays_held_or_fails_is_not_waited_for_longer() {
        let error = wait_within(Duration::ZERO, || Err::<(), _>(held())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        let mut tries = 0;
        let failed = wait_within(Duration::from_secs(60), || {
            tries += 1;
            Err::<(), _>(io::Error::from(io::ErrorKind::StorageFull))
        });
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::StorageFull);
        assert_eq!(tries, 1);
    }

    #[test]
    fn only_a_running_controller_stops_a_command() {
        assert_eq!(unless_running(Ok(7)).unwrap(), Some(7));
        let refused = unless_running(Err::<(), _>(held())).unwrap_err();
        assert!(refused.to_string().contains("is running"));
        let full = io::Error::from(io::ErrorKind::StorageFull);
        assert_eq!(unless_running(Err::<(), _>(full)).unwrap(), None);
    }
}
