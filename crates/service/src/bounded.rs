//! Work that may wait on something another user controls, with a limit.
//!
//! Windows lets a call on a file wait until whoever holds an oplock on it
//! answers, without a time limit of its own. Such work runs on a thread of its
//! own; a caller that has waited long enough goes on without it.
use std::{
    io,
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

/// What `work` returns, or `TimedOut` after `limit`. `interrupt` then ends the
/// call its thread waits in; the thread itself may still finish later, so what
/// it does must stay harmless then.
pub(crate) fn within<T: Send + 'static>(
    limit: Duration,
    interrupt: impl FnOnce(&JoinHandle<()>),
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (done, result) = mpsc::sync_channel(1);
    let worker = thread::Builder::new().spawn(move || {
        let _ = done.send(work());
    })?;
    match result.recv_timeout(limit) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            interrupt(&worker);
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("it did not finish within {} s", limit.as_secs()),
            ))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other("it panicked")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn work_that_waits_for_ever_is_interrupted_and_left() {
        let (_never, wait) = mpsc::channel::<()>();
        let interrupted = AtomicBool::new(false);
        let error = within(
            Duration::from_millis(20),
            |_| interrupted.store(true, Ordering::SeqCst),
            move || wait.recv().map_err(io::Error::other),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(interrupted.load(Ordering::SeqCst));
    }

    #[test]
    fn results_errors_and_panics_come_back_at_once() {
        let limit = Duration::from_secs(60);
        let unused = |_: &JoinHandle<()>| panic!("interrupted");
        assert_eq!(within(limit, unused, || Ok(7)).unwrap(), 7);
        let error = within::<()>(limit, unused, || Err(io::ErrorKind::NotFound.into()));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(within::<()>(limit, unused, || panic!("on purpose")).is_err());
    }
}
