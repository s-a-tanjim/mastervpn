//! A utun device the controller creates and owns, for engines that move
//! packets themselves (OpenVPN 3 Core, PPTP, SSTP). UNVERIFIED on a real Mac: see
//! the module root. `scripts/macos/openvpn-smoke.py` and `pptp-smoke.py` exercise it in CI.
//!
//! The device exists while its control socket is open: closing the last
//! descriptor removes the interface with its addresses and routes. Packets
//! carry a 4-byte address-family header in network byte order.
use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

const CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

pub(crate) struct Utun {
    fd: OwnedFd,
    name: String,
}

impl Utun {
    /// The next free utun.
    pub(crate) fn create() -> io::Result<Self> {
        // SAFETY: plain socket creation; the result is checked.
        let raw =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: valid descriptor; FD_CLOEXEC keeps it out of helper processes.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: zeroed plain C structs.
        let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
        for (slot, byte) in info.ctl_name.iter_mut().zip(CONTROL_NAME) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: valid descriptor and a ctl_info the ioctl fills in.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: zeroed plain C struct.
        let mut address: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
        address.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
        address.sc_family = libc::AF_SYSTEM as u8;
        address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        address.sc_id = info.ctl_id;
        // Unit 0 asks the kernel for the next free utun.
        address.sc_unit = 0;
        // SAFETY: valid descriptor and address of the stated length.
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_ctl).cast(),
                size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = interface_name(&fd)?;
        if !super::commands::is_utun(&name) {
            return Err(io::Error::other("the kernel named the device unexpectedly"));
        }
        Ok(Self { fd, name })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn fd(&self) -> &OwnedFd {
        &self.fd
    }
}

fn interface_name(fd: &OwnedFd) -> io::Result<String> {
    let mut name = [0u8; libc::IFNAMSIZ + 1];
    let mut length = libc::IFNAMSIZ as libc::socklen_t;
    // SAFETY: valid descriptor; the buffer holds `length` bytes.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    String::from_utf8(name[..end].to_vec())
        .map_err(|_| io::Error::other("unreadable interface name"))
}
