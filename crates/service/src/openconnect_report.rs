//! What openconnect runs in place of a configuration script, and of a
//! browser: this program under another name ([`PROGRAM`]), as openconnect's
//! own unprivileged user. It configures nothing. It sends the controller what
//! the server assigned, or the page it wants opened, over the channel both
//! inherited, and then carries packets between openconnect and that channel.
//!
//! The channel keeps message boundaries. Its first messages are reports
//! (`mastervpn_core::remote_access::openconnect::Report`); after the tunnel's,
//! each message is one IP packet.
use mastervpn_core::remote_access::openconnect::{sign_in_message, tunnel_message};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    process::ExitCode,
};

pub const PROGRAM: &str = "/usr/lib/mastervpn/openconnect-report";
/// The variable that holds the channel's descriptor number.
pub const CHANNEL: &str = "MASTERVPN_CHANNEL";
/// openconnect's own variable: the descriptor it exchanges packets on.
const PACKETS: &str = "VPNFD";
/// Packets moved one way before the other way has a turn.
const BURST: usize = 64;

/// Whether this process was started as the report program.
pub fn is_requested() -> bool {
    std::env::args_os().next().is_some_and(|name| {
        std::path::Path::new(&name).file_name() == std::path::Path::new(PROGRAM).file_name()
    })
}

pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn run() -> io::Result<()> {
    let channel = inherited(CHANNEL)?;
    // openconnect passes a browser the page as its only argument, and a
    // script none.
    if let Some(page) = std::env::args().nth(1) {
        let message = sign_in_message(&page).ok_or(io::ErrorKind::InvalidInput)?;
        return send(&channel, message.as_bytes());
    }
    end_with_parent()?;
    let packets = inherited(PACKETS)?;
    let message = tunnel_message(|name| std::env::var(name).ok());
    send(
        &channel,
        message.ok_or(io::ErrorKind::InvalidInput)?.as_bytes(),
    )?;
    shuttle(&packets, &channel);
    Ok(())
}

/// Takes the descriptor whose number the variable holds.
fn inherited(variable: &str) -> io::Result<OwnedFd> {
    let fd: RawFd = std::env::var(variable)
        .ok()
        .and_then(|number| number.parse().ok())
        .filter(|fd| *fd > 2)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: fcntl takes no pointer here; it fails on a closed descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is open, and this program opened none itself, so
    // nothing else in it owns the number.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// openconnect's death would otherwise go unseen: its end of the packet
/// socket does not report it.
fn end_with_parent() -> io::Result<()> {
    // SAFETY: prctl and getppid with scalar arguments.
    unsafe {
        let parent = libc::getppid();
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            return Err(io::Error::last_os_error());
        }
        if parent == 1 || libc::getppid() != parent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
    }
    Ok(())
}

fn send(channel: &OwnedFd, message: &[u8]) -> io::Result<()> {
    if write(channel.as_raw_fd(), message)? == message.len() {
        Ok(())
    } else {
        Err(io::ErrorKind::WriteZero.into())
    }
}

/// Reads one message or packet; 0 once the other side is gone.
pub(crate) fn read(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the pointer and length are of the live buffer.
    let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    usize::try_from(read).map_err(|_| io::Error::last_os_error())
}

fn write(fd: RawFd, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: the pointer and length are of the live slice.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    usize::try_from(written).map_err(|_| io::Error::last_os_error())
}

/// Waits until one of the descriptors is ready; `false` when that failed or
/// one of them ended with nothing left to read.
pub(crate) fn wait<const N: usize>(mut polled: [libc::pollfd; N]) -> bool {
    loop {
        // SAFETY: the array lives for the call and N is its length.
        let ready = unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, -1) };
        if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        let ended = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
        return ready > 0
            && !polled
                .iter()
                .any(|fd| fd.revents & ended != 0 && fd.revents & libc::POLLIN == 0);
    }
}

struct Ended;

/// One way of a [`shuttle`].
struct Way {
    from: RawFd,
    to: RawFd,
    buffer: Vec<u8>,
    /// The length of the packet that still waits in the buffer.
    waiting: usize,
}

impl Way {
    fn new(from: RawFd, to: RawFd) -> Self {
        Self {
            from,
            to,
            // The largest IP packet.
            buffer: vec![0; 65_535],
            waiting: 0,
        }
    }

    fn turn(&mut self) -> Result<(), Ended> {
        use io::ErrorKind::{
            BrokenPipe, ConnectionRefused, ConnectionReset, Interrupted, NotConnected, WouldBlock,
        };
        for _ in 0..BURST {
            if self.waiting == 0 {
                match read(self.from, &mut self.buffer) {
                    Ok(0) => return Err(Ended),
                    Ok(length) => self.waiting = length,
                    Err(error) => match error.kind() {
                        WouldBlock => return Ok(()),
                        Interrupted => continue,
                        _ => return Err(Ended),
                    },
                }
            }
            if let Err(error) = write(self.to, &self.buffer[..self.waiting]) {
                match error.kind() {
                    WouldBlock => return Ok(()),
                    Interrupted => continue,
                    BrokenPipe | ConnectionRefused | ConnectionReset | NotConnected => {
                        return Err(Ended);
                    }
                    // This packet cannot be delivered: a link that is still
                    // down, or no IP packet at all.
                    _ => {}
                }
            }
            self.waiting = 0;
        }
        Ok(())
    }
}

/// Carries packets both ways, whole, until either side ends. Both descriptors
/// must be non-blocking.
pub(crate) fn shuttle(left: &OwnedFd, right: &OwnedFd) {
    let (left, right) = (left.as_raw_fd(), right.as_raw_fd());
    let mut there = Way::new(left, right);
    let mut back = Way::new(right, left);
    let wanted = |reads: &Way, writes: &Way| {
        let mut events = 0;
        if reads.waiting == 0 {
            events |= libc::POLLIN;
        }
        if writes.waiting != 0 {
            events |= libc::POLLOUT;
        }
        events
    };
    loop {
        let polled = [
            (left, wanted(&there, &back)),
            (right, wanted(&back, &there)),
        ]
        .map(|(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        });
        if !wait(polled) || there.turn().is_err() || back.turn().is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Socket, Type};

    fn pair(kind: Type) -> (Socket, OwnedFd) {
        let (near, far) = Socket::pair(Domain::UNIX, kind, None).unwrap();
        far.set_nonblocking(true).unwrap();
        near.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        (near, far.into())
    }

    fn received(socket: &Socket) -> Vec<u8> {
        let mut buffer = [0; 2048];
        let length = read(socket.as_raw_fd(), &mut buffer).unwrap();
        buffer[..length].to_vec()
    }

    #[test]
    fn packets_cross_whole_and_in_order_until_the_channel_closes() {
        let (openconnect, packets) = pair(Type::DGRAM);
        let (controller, channel) = pair(Type::SEQPACKET);
        let relay = std::thread::spawn(move || shuttle(&packets, &channel));
        // More than one turn, with nothing merged.
        let sent: Vec<Vec<u8>> = (1..200u8)
            .map(|n| vec![n; usize::from(n) * 5 + 20])
            .collect();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for packet in &sent {
                    openconnect.send(packet).unwrap();
                }
            });
            for packet in &sent {
                assert_eq!(&received(&controller), packet);
            }
        });
        controller.send(b"back").unwrap();
        assert_eq!(received(&openconnect), b"back");
        drop(controller);
        relay.join().unwrap();
    }
}
