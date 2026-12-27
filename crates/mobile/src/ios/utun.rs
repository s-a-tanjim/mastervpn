//! The tunnel's own device in the extension's process.
//!
//! No public interface hands it out. The extension is given it as an open
//! kernel-control socket, which WireGuard's iOS app finds the same way: it asks
//! each descriptor what it is connected to.
use std::{ffi::c_int, os::fd::RawFd};

const UTUN_CONTROL: &[u8] = b"com.apple.net.utun_control";
/// An extension opens few files, and their numbers are the lowest free ones.
const HIGHEST: RawFd = 1024;

// `sys/kern_control.h`, `sys/sys_domain.h` and `net/if_utun.h`, which the iOS
// SDK leaves out.
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const SYSPROTO_CONTROL: c_int = 2;
const UTUN_OPT_IFNAME: c_int = 2;

#[repr(C)]
struct ControlInfo {
    id: u32,
    name: [u8; 96],
}

#[repr(C)]
struct ControlAddress {
    length: u8,
    family: u8,
    system: u16,
    id: u32,
    unit: u32,
    reserved: [u32; 5],
}

// The size is part of the request's number, and of the address.
const _: () = assert!(size_of::<ControlInfo>() == (CTLIOCGINFO as usize >> 16) & 0x1fff);
const _: () = assert!(size_of::<ControlAddress>() == 32);

/// Its descriptor, which the system owns.
pub(super) fn find() -> Option<RawFd> {
    (0..=HIGHEST).find(|descriptor| {
        connected_control(*descriptor)
            .is_some_and(|control| utun_control(*descriptor) == Some(control))
            && has_interface(*descriptor)
    })
}

/// The kernel control a socket is connected to. `None` for any other file.
fn connected_control(descriptor: RawFd) -> Option<u32> {
    // SAFETY: integers, for which zeros are valid.
    let mut address: ControlAddress = unsafe { std::mem::zeroed() };
    let mut length = size_of_val(&address) as libc::socklen_t;
    // SAFETY: the address can be written and `length` is its size. A number
    // that is no open socket is an error.
    let result = unsafe { libc::getpeername(descriptor, (&raw mut address).cast(), &mut length) };
    (result == 0 && c_int::from(address.family) == libc::AF_SYSTEM).then_some(address.id)
}

/// The number the kernel gave the utun control since it started.
fn utun_control(descriptor: RawFd) -> Option<u32> {
    let mut info = ControlInfo {
        id: 0,
        name: [0; 96],
    };
    info.name[..UTUN_CONTROL.len()].copy_from_slice(UTUN_CONTROL);
    // SAFETY: the request reads and writes one of these, whose name ends in 0.
    let result = unsafe { libc::ioctl(descriptor, CTLIOCGINFO, &raw mut info) };
    (result == 0).then_some(info.id)
}

/// Whether the kernel names an interface for it.
fn has_interface(descriptor: RawFd) -> bool {
    let mut name = [0u8; libc::IFNAMSIZ];
    let mut length = name.len() as libc::socklen_t;
    // SAFETY: the name can be written and `length` is its size.
    let result = unsafe {
        libc::getsockopt(
            descriptor,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        )
    };
    result == 0 && name.starts_with(b"utun")
}
