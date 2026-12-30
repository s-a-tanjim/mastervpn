//! Ends a thread that sleeps in `poll` for as long as its protocol allows.
use std::{
    io::{self, Read},
    os::{
        fd::{AsRawFd, RawFd},
        unix::net::UnixStream,
    },
    time::Duration,
};

/// The owner's end: the thread is asked to stop when it is dropped.
pub(crate) struct Stopper {
    _wake: UnixStream,
}

/// The thread's end.
pub(crate) struct StopSignal {
    asked: UnixStream,
}

pub(crate) fn stop_signal() -> io::Result<(Stopper, StopSignal)> {
    let (wake, asked) = UnixStream::pair()?;
    asked.set_nonblocking(true)?;
    Ok((Stopper { _wake: wake }, StopSignal { asked }))
}

impl StopSignal {
    pub fn asked(&self) -> bool {
        !matches!((&self.asked).read(&mut [0]),
        Err(error) if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ))
    }
}

impl AsRawFd for StopSignal {
    fn as_raw_fd(&self) -> RawFd {
        self.asked.as_raw_fd()
    }
}

/// An entry for [`wait`].
pub(crate) fn poll_for(fd: &impl AsRawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    }
}

/// Waits for one of the events, at most for `limit`.
pub(crate) fn wait(fds: &mut [libc::pollfd], limit: Duration) -> io::Result<()> {
    // Rounded up: a wait that ended early would only be repeated.
    let limit =
        libc::c_int::try_from(limit.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX);
    // SAFETY: valid pollfd entries that outlive the call, and their count.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, limit) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn dropping_the_owners_end_wakes_the_thread() {
        let (stopper, signal) = stop_signal().unwrap();
        assert!(!signal.asked());
        let started = Instant::now();
        wait(
            &mut [poll_for(&signal, libc::POLLIN)],
            Duration::from_micros(20_500),
        )
        .unwrap();
        assert!(started.elapsed() >= Duration::from_micros(20_500));
        let thread = std::thread::spawn(move || {
            while !signal.asked() {
                wait(
                    &mut [poll_for(&signal, libc::POLLIN)],
                    Duration::from_secs(60),
                )
                .unwrap();
            }
        });
        let started = Instant::now();
        drop(stopper);
        thread.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
