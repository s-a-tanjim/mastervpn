//! Network change and wake-up hints. UNVERIFIED on a real Mac.
//!
//! An `AF_ROUTE` socket delivers a message for every address, interface and
//! route change. A message only nudges a watch channel, at most 4 times a
//! second, unless it certainly tells of no change ([`crate::route_messages`]);
//! the executor's heartbeat and full policy checks stay authoritative, as with
//! the Linux netlink and Windows notification monitors.
//!
//! Sleep and wake are caught separately: `Instant` does not advance while the
//! Mac sleeps and the wall clock does, so a heartbeat whose two clocks
//! disagree by more than a few seconds marks a wake.
use crate::{changes::NOTICE_PAUSE, route_messages::tells_of_change};
use socket2::{Domain, Socket, Type};
use std::{io, os::fd::AsRawFd, time::Duration};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::watch,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior},
};

/// Room for some 400 messages: the kernel drops what does not fit and tells
/// nobody.
const RECEIVE_BUFFER: usize = 128 * 1024;
/// So many at once, and some may have been dropped: a change, whatever they say.
const MAYBE_DROPPED: usize = 200;
/// Most messages read in one round before yielding to other work.
const DRAIN_LIMIT: usize = 4096;
/// Before a socket that failed is opened again. The periodic checks go on
/// meanwhile.
const REOPEN: Duration = Duration::from_secs(5);

/// How often the two clocks are compared.
const WAKE_CHECK: Duration = Duration::from_secs(2);
/// A gap between the clocks larger than this was a sleep, not scheduling delay.
const SLEPT_AT_LEAST: Duration = Duration::from_secs(5);

fn open() -> io::Result<AsyncFd<Socket>> {
    let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
    socket.set_nonblocking(true)?;
    socket.set_recv_buffer_size(RECEIVE_BUFFER)?;
    // SAFETY: the socket owns a valid, open descriptor for as long as the
    // AsyncFd owns the socket, and `as_raw_fd` always returns that one.
    unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }.map_err(io::Error::from)
}

/// The next message's length, as far as it fits into `buffer`.
fn receive(socket: &Socket, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: recv writes at most `buffer.len()` bytes into a valid buffer.
    let read = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            0,
        )
    };
    match usize::try_from(read) {
        Err(_) => Err(io::Error::last_os_error()),
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(length) => Ok(length),
    }
}

/// Passes `socket`'s notices on until it fails, and returns why.
async fn forward(socket: &AsyncFd<Socket>, sender: &watch::Sender<()>) -> io::Error {
    // Only the header of a message is read; the rest may be cut off.
    let mut buffer = [0u8; 2048];
    loop {
        let mut ready = match socket.readable().await {
            Ok(ready) => ready,
            Err(error) => return error,
        };
        // Drain what is queued; a burst is one wake-up.
        let (mut changed, mut messages) = (false, 0);
        while messages < DRAIN_LIMIT {
            match receive(socket.get_ref(), &mut buffer) {
                Ok(length) => {
                    messages += 1;
                    changed |= tells_of_change(&buffer[..length]);
                }
                Err(error) => match error.kind() {
                    io::ErrorKind::WouldBlock => {
                        ready.clear_ready();
                        break;
                    }
                    io::ErrorKind::Interrupted => {}
                    // Messages were dropped.
                    _ if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        changed = true;
                        break;
                    }
                    _ => return error,
                },
            }
        }
        if changed || messages >= MAYBE_DROPPED {
            sender.send_replace(());
        }
        // Without delaying the first wake-up.
        tokio::time::sleep(NOTICE_PAUSE).await;
    }
}

pub struct Monitor {
    changes: watch::Receiver<()>,
    tasks: Vec<JoinHandle<()>>,
}

impl Monitor {
    pub fn start() -> io::Result<Self> {
        let mut socket = open()?;
        let (sender, changes) = watch::channel(());
        let routes = {
            let sender = sender.clone();
            tokio::spawn(async move {
                loop {
                    let error = forward(&socket, &sender).await;
                    crate::log_warn!(
                        "network",
                        "Watching for network changes failed ({error}); starting again."
                    );
                    // Each notice requests a check: now, and for what changed
                    // while nobody watched.
                    sender.send_replace(());
                    socket = loop {
                        tokio::time::sleep(REOPEN).await;
                        if let Ok(socket) = open() {
                            break socket;
                        }
                    };
                    sender.send_replace(());
                }
            })
        };
        let wake = tokio::spawn(async move {
            let mut tick = tokio::time::interval(WAKE_CHECK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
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
