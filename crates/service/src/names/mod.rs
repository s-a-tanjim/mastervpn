//! Name rules and split DNS, shared by the Linux and macOS controllers: the
//! per-session state ([`state`]) and the DNS forwarder ([`forwarder`]). Each
//! platform supplies a [`forwarder::Host`] for its guard, routes and sockets.
// Windows parses sessions with the state but builds no forwarder.
#![cfg_attr(windows, allow(dead_code))]
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{io, mem::size_of, os::fd::RawFd};

#[cfg(any(target_os = "macos", test))]
pub(crate) mod darwin;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod forwarder;
pub(crate) mod state;

/// Binds a socket to one interface, so it leaves there even if routes
/// change. `ipv6` names the socket's family (macOS sets it per family).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn bind_to_index(fd: RawFd, index: u32, ipv6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let (level, option) = {
        let _ = ipv6;
        (libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX)
    };
    #[cfg(target_os = "macos")]
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let value = index as libc::c_int;
    // SAFETY: a valid descriptor and a live c_int of the given size.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
