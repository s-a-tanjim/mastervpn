//! The kernel's routing and ARP tables, through `sysctl`. The Wi-Fi name
//! needs the Location permission, which MasterVPN does not ask for, so a
//! network is known by its gateway's hardware address alone.
//! UNVERIFIED on a real Mac.
use super::HardwareAddress;
#[cfg(target_os = "macos")]
use super::Uplink;
use std::net::Ipv4Addr;

const RTF_GATEWAY: i32 = 0x2;
const RTF_LLINFO: i32 = 0x400;
/// A route used only by sockets bound to its interface.
const RTF_IFSCOPE: i32 = 0x100_0000;
/// `sizeof(struct rt_msghdr)`; the addresses follow it.
const HEADER: usize = 92;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;

/// One IPv4 route: where it leads and what it goes through.
#[derive(Debug, PartialEq, Eq)]
struct Route {
    interface: u16,
    scoped: bool,
    destination: Ipv4Addr,
    via: Via,
}

#[derive(Debug, PartialEq, Eq)]
enum Via {
    Gateway(Ipv4Addr),
    Hardware(HardwareAddress),
}

/// Reads `rt_msghdr` messages; one that does not parse is skipped, and a
/// damaged length ends the list.
fn routes(mut dump: &[u8]) -> Vec<Route> {
    let mut found = Vec::new();
    while let Some(length) = dump
        .get(..2)
        .map(|bytes| usize::from(u16::from_ne_bytes([bytes[0], bytes[1]])))
        .filter(|length| (HEADER..=dump.len()).contains(length))
    {
        found.extend(route(&dump[..length]));
        dump = &dump[length..];
    }
    found
}

fn route(message: &[u8]) -> Option<Route> {
    let word = |at: usize| {
        Some(i32::from_ne_bytes(
            message.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    // Destination (bit 0) and gateway (bit 1) come first, in that order.
    if word(12)? & 3 != 3 {
        return None;
    }
    let destination = address(&message[HEADER..])?;
    let next = HEADER + destination.len().next_multiple_of(4);
    let gateway = address(message.get(next..)?)?;
    let via = match gateway[1] {
        AF_INET => Via::Gateway(ipv4(gateway)?),
        AF_LINK => {
            // sockaddr_dl: name length at 5, address length at 6, data at 8.
            let start = 8 + usize::from(*gateway.get(5)?);
            let length = usize::from(*gateway.get(6)?);
            let bytes = gateway.get(start..start + length)?;
            Via::Hardware(HardwareAddress::new(bytes.try_into().ok()?)?)
        }
        _ => return None,
    };
    Some(Route {
        interface: u16::from_ne_bytes([message[4], message[5]]),
        scoped: word(8)? & RTF_IFSCOPE != 0,
        destination: ipv4(destination)?,
        via,
    })
}

/// The socket address at the start of `bytes`, by its own length field.
fn address(bytes: &[u8]) -> Option<&[u8]> {
    let length = usize::from(*bytes.first()?);
    bytes.get(..length).filter(|address| address.len() >= 2)
}

fn ipv4(address: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = address.get(4..8)?.try_into().ok()?;
    (address[1] == AF_INET).then(|| octets.into())
}

/// The default route of a physical interface; the unscoped one first.
fn default_route(
    routes: &[Route],
    physical: impl Fn(u16) -> Option<String>,
) -> Option<(String, Ipv4Addr)> {
    let mut candidates: Vec<_> = routes
        .iter()
        .filter(|route| route.destination.is_unspecified())
        .filter_map(|route| match route.via {
            Via::Gateway(gateway) => Some((route.scoped, physical(route.interface)?, gateway)),
            Via::Hardware(_) => None,
        })
        .collect();
    candidates.sort_by_key(|(scoped, ..)| *scoped);
    candidates
        .into_iter()
        .next()
        .map(|(_, interface, gateway)| (interface, gateway))
}

fn neighbour(
    routes: &[Route],
    gateway: Ipv4Addr,
    on: impl Fn(u16) -> bool,
) -> Option<HardwareAddress> {
    routes.iter().find_map(|route| match route.via {
        Via::Hardware(address) if route.destination == gateway && on(route.interface) => {
            Some(address)
        }
        _ => None,
    })
}

/// Tunnels and loopback never identify a network.
fn is_physical(interface: &str) -> bool {
    !["utun", "ppp", "ipsec", "gif", "stf", "lo"]
        .iter()
        .any(|virtual_name| interface.starts_with(virtual_name))
}

#[cfg(target_os = "macos")]
pub(super) fn uplink() -> Option<Uplink> {
    let (interface, gateway) = default_route(&routes(&dump(RTF_GATEWAY)?), |index| {
        interface_name(index).filter(|name| is_physical(name))
    })?;
    Some(Uplink {
        interface,
        gateway: Some(gateway),
    })
}

#[cfg(target_os = "macos")]
pub(super) fn hardware_address(uplink: &Uplink, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    neighbour(&routes(&dump(RTF_LLINFO)?), gateway, |index| {
        interface_name(index).as_deref() == Some(uplink.interface.as_str())
    })
}

#[cfg(target_os = "macos")]
pub(super) fn network(_: &Uplink) -> Option<(String, String)> {
    None
}

#[cfg(target_os = "macos")]
fn interface_name(index: u16) -> Option<String> {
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

/// The IPv4 routes that carry one of `flags`.
#[cfg(target_os = "macos")]
fn dump(flags: i32) -> Option<Vec<u8>> {
    let mut name = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        flags,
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

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01];

    fn inet(address: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![16, AF_INET, 0, 0];
        bytes.extend(address);
        bytes.resize(16, 0);
        bytes
    }

    fn link(name: &str, address: &[u8]) -> Vec<u8> {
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

    fn message(interface: u16, flags: i32, addresses: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0; HEADER];
        bytes[4..6].copy_from_slice(&interface.to_ne_bytes());
        bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
        bytes[12..16].copy_from_slice(&((1i32 << addresses.len()) - 1).to_ne_bytes());
        bytes.extend(addresses.concat());
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_ne_bytes());
        bytes
    }

    fn physical(index: u16) -> Option<String> {
        let name = ["lo0", "en0", "utun4", "en1"][usize::from(index) - 1];
        is_physical(name).then(|| name.into())
    }

    #[test]
    fn finds_the_physical_default_route_and_its_routers_hardware_address() {
        let any = inet([0; 4]);
        let table = routes(
            &[
                message(3, RTF_GATEWAY, &[any.clone(), inet([10, 8, 0, 1])]),
                message(
                    4,
                    RTF_GATEWAY | RTF_IFSCOPE,
                    &[any.clone(), inet([198, 51, 100, 1])],
                ),
                message(2, RTF_GATEWAY, &[any, inet([192, 0, 2, 1]), vec![0; 4]]),
            ]
            .concat(),
        );
        assert_eq!(table.len(), 3);
        assert_eq!(
            default_route(&table, physical),
            Some(("en0".into(), Ipv4Addr::new(192, 0, 2, 1)))
        );
        let neighbours = routes(
            &[
                message(2, RTF_LLINFO, &[inet([192, 0, 2, 9]), link("", &[])]),
                message(4, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en1", &[2; 6])]),
                message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]),
            ]
            .concat(),
        );
        let found = neighbour(&neighbours, Ipv4Addr::new(192, 0, 2, 1), |index| index == 2);
        assert_eq!(found, HardwareAddress::new(ROUTER));
        assert_eq!(
            neighbour(&neighbours, Ipv4Addr::new(192, 0, 2, 9), |_| true),
            None
        );
    }

    #[test]
    fn damaged_messages_are_skipped_without_reading_past_them() {
        let good = message(2, RTF_GATEWAY, &[inet([0; 4]), inet([192, 0, 2, 1])]);
        assert_eq!(routes(&good).len(), 1);
        for cut in 0..good.len() {
            assert!(routes(&good[..cut]).is_empty(), "{cut}");
        }
        // Lengths inside the message that point past its end.
        for at in [HEADER, HEADER + 16] {
            let mut bad = good.clone();
            bad[at] = 255;
            assert!(routes(&bad).is_empty());
        }
        let mut bad = message(2, RTF_LLINFO, &[inet([192, 0, 2, 1]), link("en0", &ROUTER)]);
        bad[HEADER + 16 + 6] = 250;
        assert!(routes(&[bad, good].concat()).len() == 1);
        assert!(routes(&[0; 200]).is_empty());
    }
}
