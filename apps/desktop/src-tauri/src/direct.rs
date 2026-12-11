//! The ordinary connection the Routing page calls "Direct": the default
//! route of the main routing table and the address of its interface. Read
//! from local kernel state only; nothing is sent anywhere.
use mastervpn_core::model::DirectNetwork;

#[cfg(target_os = "linux")]
pub fn read() -> Option<DirectNetwork> {
    // VPN sessions route through their own tables, so the main table keeps
    // describing the direct path while one is connected.
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let (interface, gateway) = default_route(&table)?;
    Some(DirectNetwork {
        address: interface_address(&interface).map(|address| address.to_string()),
        gateway: gateway.map(|gateway| gateway.to_string()),
        interface,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn read() -> Option<DirectNetwork> {
    None
}

/// The lowest-metric IPv4 default route of `/proc/net/route`.
#[cfg(any(target_os = "linux", test))]
fn default_route(table: &str) -> Option<(String, Option<std::net::Ipv4Addr>)> {
    const UP: u16 = 0x1;
    const GATEWAY: u16 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let [
                interface,
                destination,
                gateway,
                flags,
                _,
                _,
                metric,
                mask,
                ..,
            ] = fields[..]
            else {
                return None;
            };
            let flags = u16::from_str_radix(flags, 16).ok()?;
            if destination != "00000000" || mask != "00000000" || flags & UP == 0 {
                return None;
            }
            let named = !interface.is_empty()
                && interface.len() <= 15
                && interface
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte));
            if !named {
                return None;
            }
            // The kernel prints the big-endian address as a host integer.
            let gateway = u32::from_str_radix(gateway, 16).ok()?;
            Some((
                metric.parse::<u32>().ok()?,
                interface.to_string(),
                (flags & GATEWAY != 0 && gateway != 0)
                    .then(|| std::net::Ipv4Addr::from(gateway.to_ne_bytes())),
            ))
        })
        .min_by_key(|(metric, ..)| *metric)
        .map(|(_, interface, gateway)| (interface, gateway))
}

#[cfg(target_os = "linux")]
fn interface_address(name: &str) -> Option<std::net::Ipv4Addr> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success `list` owns a linked list that is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: `cursor` is a live node of the list returned above.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: the list owns a NUL-terminated name and a socket address
        // whose family says which structure it is.
        let matches = unsafe {
            std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes() == name.as_bytes()
                && i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET
        };
        if matches {
            // SAFETY: an AF_INET address is a sockaddr_in.
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            found = Some(std::net::Ipv4Addr::from(
                address.sin_addr.s_addr.to_ne_bytes(),
            ));
            break;
        }
    }
    // SAFETY: `list` came from getifaddrs and is not used afterwards.
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

    #[test]
    fn reads_this_computer_into_addresses_or_reports_nothing() {
        if let Some(network) = read() {
            eprintln!("{network:?}");
            for value in [network.address, network.gateway].into_iter().flatten() {
                value.parse::<std::net::Ipv4Addr>().unwrap();
            }
        }
    }

    #[test]
    fn picks_the_lowest_metric_default_route_and_decodes_its_gateway() {
        let gateway = u32::from_ne_bytes([192, 168, 1, 1]);
        let other = u32::from_ne_bytes([10, 0, 0, 1]);
        let table = format!(
            "{HEADER}wlan0\t00000000\t{other:08X}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{gateway:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        );
        assert_eq!(
            default_route(&table),
            Some(("eth0".into(), Some([192, 168, 1, 1].into())))
        );
    }

    #[test]
    fn accepts_a_default_route_without_a_gateway_and_ignores_unusable_rows() {
        let table =
            format!("{HEADER}ppp0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n");
        assert_eq!(default_route(&table), Some(("ppp0".into(), None)));
        for row in [
            "eth0\t00000000\t0101A8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0", // down
            "eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0", // not default
            "bad name\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
            "eth0\t00000000\tzz\t0003\t0\t0\t0\t00000000\t0\t0\t0",
            "eth0\t00000000",
        ] {
            assert_eq!(default_route(&format!("{HEADER}{row}\n")), None, "{row}");
        }
        assert_eq!(default_route(""), None);
    }
}
