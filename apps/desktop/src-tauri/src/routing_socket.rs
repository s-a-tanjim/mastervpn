//! macOS's kernel routing table, read through `sysctl` as `rt_msghdr`
//! messages. UNVERIFIED on a real Mac.

/// `sizeof(struct rt_msghdr)`; the addresses follow it.
pub(crate) const HEADER: usize = 92;
pub(crate) const RTF_GATEWAY: i32 = 0x2;
/// A route used only by sockets bound to its interface.
pub(crate) const RTF_IFSCOPE: i32 = 0x100_0000;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_LINK: u8 = 18;

/// One route. The addresses are raw socket addresses: a length byte, a
/// family byte, then data.
pub(crate) struct Message<'a> {
    pub(crate) interface: u16,
    pub(crate) flags: i32,
    pub(crate) destination: &'a [u8],
    pub(crate) gateway: &'a [u8],
    /// Often shorter than its family's address, and without a family.
    pub(crate) netmask: Option<&'a [u8]>,
}

/// One that does not parse is skipped, and a damaged length ends the list.
pub(crate) fn messages(mut dump: &[u8]) -> Vec<Message<'_>> {
    let mut found = Vec::new();
    while let Some(length) = dump
        .get(..2)
        .map(|bytes| usize::from(u16::from_ne_bytes([bytes[0], bytes[1]])))
        .filter(|length| (HEADER..=dump.len()).contains(length))
    {
        found.extend(message(&dump[..length]));
        dump = &dump[length..];
    }
    found
}

fn message(message: &[u8]) -> Option<Message<'_>> {
    let word = |at: usize| {
        Some(i32::from_ne_bytes(
            message.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    // Destination (bit 0), gateway (bit 1) and netmask (bit 2) come first,
    // in that order.
    let present = word(12)?;
    if present & 3 != 3 {
        return None;
    }
    let destination = address(message.get(HEADER..)?)?;
    let next = HEADER + destination.len().next_multiple_of(4);
    let gateway = address(message.get(next..)?)?;
    let next = next + gateway.len().next_multiple_of(4);
    let netmask = (present & 4 != 0)
        .then(|| {
            let bytes = message.get(next..)?;
            bytes.get(..usize::from(*bytes.first()?))
        })
        .flatten();
    Some(Message {
        interface: u16::from_ne_bytes([message[4], message[5]]),
        flags: word(8)?,
        destination,
        gateway,
        netmask,
    })
}

/// The socket address at the start of `bytes`, by its own length field.
fn address(bytes: &[u8]) -> Option<&[u8]> {
    let length = usize::from(*bytes.first()?);
    bytes.get(..length).filter(|address| address.len() >= 2)
}

#[cfg(target_os = "macos")]
pub(crate) fn interface_name(index: u16) -> Option<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer holds IF_NAMESIZE bytes, as if_indextoname requires;
    // on success it is NUL-terminated.
    unsafe {
        if libc::if_indextoname(u32::from(index), name.as_mut_ptr()).is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(name.as_ptr())
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// The routes of a family (0 for all), by an operation such as
/// `NET_RT_FLAGS` and its argument.
#[cfg(target_os = "macos")]
pub(crate) fn dump(family: i32, operation: i32, argument: i32) -> Option<Vec<u8>> {
    let mut name = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        operation,
        argument,
    ];
    let mut length = 0usize;
    // SAFETY: a size query: `name` holds the given number of integers, no
    // buffer is passed and `length` receives the size.
    let sized = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if sized != 0 {
        return None;
    }
    // The table may grow between the two calls.
    let mut buffer = vec![0u8; length + 4096];
    length = buffer.len();
    // SAFETY: `buffer` holds `length` writable bytes; the kernel writes at
    // most that many and stores the count in `length`.
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name.len() as libc::c_uint,
            buffer.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    buffer.truncate(length);
    Some(buffer)
}

/// Builders for messages as the kernel writes them.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;

    pub(crate) fn inet(address: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![16, AF_INET, 0, 0];
        bytes.extend(address);
        bytes.resize(16, 0);
        bytes
    }

    pub(crate) fn link(name: &str, address: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            20,
            AF_LINK,
            0,
            0,
            6,
            name.len() as u8,
            address.len() as u8,
            0,
        ];
        bytes.extend(name.bytes());
        bytes.extend(address);
        bytes.resize(20, 0);
        bytes
    }

    pub(crate) fn message(interface: u16, flags: i32, addresses: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0; HEADER];
        bytes[4..6].copy_from_slice(&interface.to_ne_bytes());
        bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
        bytes[12..16].copy_from_slice(&((1i32 << addresses.len()) - 1).to_ne_bytes());
        for address in addresses {
            let start = bytes.len();
            bytes.extend(address);
            // An empty address still takes one word.
            let length = address.len().max(1).next_multiple_of(4);
            bytes.resize(start + length, 0);
        }
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_ne_bytes());
        bytes
    }
}
