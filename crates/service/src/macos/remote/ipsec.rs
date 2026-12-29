//! Whether L2TP really runs inside IPsec, asked of the kernel.
use crate::remote_access_macos::pf_key::{MAX_MESSAGE, Protection, VERSION, dump_request};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::Ipv4Addr,
    time::Duration,
};
use zeroize::Zeroizing;

/// The kernel queues the whole list before the request returns.
const ANSWER: Duration = Duration::from_millis(100);
const ROOM: usize = 1024 * 1024;
/// Far above what a computer has.
const MOST_MESSAGES: usize = 4096;

/// Whether security associations encrypt and authenticate what goes to and
/// comes from `server`.
pub(super) fn protects(server: Ipv4Addr) -> io::Result<bool> {
    let socket = Socket::new(
        Domain::from(libc::PF_KEY),
        Type::RAW,
        Some(Protocol::from(i32::from(VERSION))),
    )?;
    // A list cut short for lack of room is an error below.
    socket.set_recv_buffer_size(ROOM)?;
    socket.set_read_timeout(Some(ANSWER))?;
    let process = std::process::id();
    (&socket).write_all(&dump_request(process))?;
    let mut protection = Protection::new(server, process);
    // The messages carry the keys.
    let mut message = Zeroizing::new([0; MAX_MESSAGE]);
    for _ in 0..MOST_MESSAGES {
        let length = (&socket).read(&mut message[..])?;
        if protection
            .take(&message[..length])
            .map_err(io::Error::other)?
        {
            return Ok(protection.complete());
        }
    }
    Err(io::Error::other("too many IPsec associations"))
}
