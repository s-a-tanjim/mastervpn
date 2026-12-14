//! Network change and wake-up hints. UNVERIFIED on a real Mac.
//!
//! An `AF_ROUTE` socket delivers a message for every address, interface and
//! route change. Nothing in a message is parsed: any message only nudges a
//! watch channel, and the executor's heartbeat and full policy checks stay
//! authoritative, as with the Linux netlink and Windows notification monitors.
//!
//! Sleep and wake are caught separately: `Instant` does not advance while the
//! Mac sleeps and the wall clock does, so a heartbeat whose two clocks
//! disagree by more than a few seconds marks a wake.
use socket2::{Domain, Socket, Type};
use std::{io, os::fd::AsRawFd, time::Duration};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::watch,
    task::JoinHandle,
    time::Instant,
};

/// How often the two clocks are compared.
const WAKE_CHECK: Duration = Duration::from_secs(2);
/// A gap between the clocks larger than this was a sleep, not scheduling delay.
const SLEPT_AT_LEAST: Duration = Duration::from_secs(5);

pub struct Monitor {
    changes: watch::Receiver<()>,
    tasks: Vec<JoinHandle<()>>,
}

impl Monitor {
    pub fn start() -> io::Result<Self> {
        let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
        socket.set_nonblocking(true)?;
        // SAFETY: the socket owns a valid, open descriptor for as long as the
        // AsyncFd owns the socket, and `as_raw_fd` always returns that one.
        let readable = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .map_err(io::Error::from)?;
        let (sender, changes) = watch::channel(());
        let routes = {
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                loop {
                    let Ok(mut ready) = readable.readable().await else {
                        return;
                    };
                    // Drain what is queued; a burst is one wake-up.
                    loop {
                        // SAFETY: recv writes at most `buffer.len()` bytes into a valid buffer.
                        let read = unsafe {
                            libc::recv(
                                readable.get_ref().as_raw_fd(),
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                0,
                            )
                        };
                        if read <= 0 {
                            break;
                        }
                    }
                    ready.clear_ready();
                    sender.send_replace(());
                }
            })
        };
        let wake = tokio::spawn(async move {
            let mut tick = tokio::time::interval(WAKE_CHECK);
            let (mut monotonic, mut wall) = (Instant::now(), std::time::SystemTime::now());
            loop {
                tick.tick().await;
                let (now_monotonic, now_wall) = (Instant::now(), std::time::SystemTime::now());
                let slept = now_wall
                    .duration_since(wall)
                    .unwrap_or_default()
                    .saturating_sub(now_monotonic.duration_since(monotonic));
                if slept > SLEPT_AT_LEAST {
                    sender.send_replace(());
                }
                (monotonic, wall) = (now_monotonic, now_wall);
            }
        });
        Ok(Self {
            changes,
            tasks: vec![routes, wake],
        })
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
