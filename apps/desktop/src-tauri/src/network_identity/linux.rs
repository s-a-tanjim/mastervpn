//! NetworkManager's connection UUID, over the system bus, and the kernel's
//! ARP table. A host without NetworkManager has the gateway alone.
use super::{HardwareAddress, Uplink};
use crate::system_bus::{self, network_manager};
use std::net::Ipv4Addr;

pub(super) fn uplink() -> Option<Uplink> {
    // VPN sessions route through their own tables, so the main table keeps
    // describing the network while one is connected.
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let (interface, gateway) = crate::direct::default_route(&table)?;
    Some(Uplink { interface, gateway })
}

pub(super) fn hardware_address(uplink: &Uplink, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    neighbour(
        &std::fs::read_to_string("/proc/net/arp").ok()?,
        &uplink.interface,
        gateway,
    )
}

/// The complete entry for `gateway` on `interface` in `/proc/net/arp`.
fn neighbour(table: &str, interface: &str, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    const COMPLETE: u32 = 0x2;
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [address, _, flags, hardware, _, device] = fields[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
        (device == interface && address.parse() == Ok(gateway) && flags & COMPLETE != 0)
            .then(|| HardwareAddress::parse(hardware))
            .flatten()
    })
}

/// The identifier and name of the connection active on the interface.
pub(super) fn network(uplink: &Uplink) -> Option<(String, String)> {
    let bus = system_bus::connect()?;
    let active = network_manager::active_connection(&bus, &uplink.interface)?;
    let read = |name| network_manager::connection_property(&bus, &active, name);
    let uuid = uuid::Uuid::parse_str(read("Uuid")?.str()?).ok()?;
    Some((format!("nm:{uuid}"), read("Id")?.str()?.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:5e:00:53:01     *        wlan0
192.0.2.1        0x1         0x2         02:00:5e:00:53:02     *        eth0
192.0.2.7        0x1         0x0         00:00:00:00:00:00     *        wlan0
192.0.2.8        0x1         0x0         02:00:5e:00:53:08     *        wlan0
";

    #[test]
    fn takes_the_gateways_complete_entry_on_the_uplink_only() {
        let read = |interface, last| {
            neighbour(TABLE, interface, Ipv4Addr::new(192, 0, 2, last)).map(|a| a.to_string())
        };
        assert_eq!(read("wlan0", 1).as_deref(), Some("02:00:5e:00:53:01"));
        assert_eq!(read("eth0", 1).as_deref(), Some("02:00:5e:00:53:02"));
        assert_eq!(read("eth1", 1), None);
        assert_eq!(read("wlan0", 9), None);
        // Not answered yet, or no longer valid.
        assert_eq!(read("wlan0", 7), None);
        assert_eq!(read("wlan0", 8), None);
        assert_eq!(neighbour("", "wlan0", Ipv4Addr::new(192, 0, 2, 1)), None);
    }
}
