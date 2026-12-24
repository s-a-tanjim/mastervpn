//! IP Helper routes, addresses, interface metrics and per-interface DNS.
//!
//! Every object written here is scoped to the MasterVPN adapter's LUID, so
//! closing the adapter removes addresses and routes with it, and DNS settings
//! belong to an interface that no longer exists. That is the Windows analogue
//! of the Linux private routing table: we never edit routes on other
//! interfaces. The physical interfaces' own DNS servers stay configured;
//! off-tunnel DNS is stopped by the WFP guard (`wfp.rs`), not by resolver
//! ordering, mirroring the Linux design where systemd-resolved routing domains
//! are not treated as a leak barrier.

use crate::remote_access_windows::without_own_addresses;
use ipnet::IpNet;
use std::{io, mem, net::IpAddr};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid,
                ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
                DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2,
                GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
                InitializeIpForwardEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
                MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
                MIB_UNICASTIPADDRESS_TABLE, SetInterfaceDnsSettings, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, MIB_IPPROTO_NETMGMT,
            SOCKADDR_INET,
        },
    },
    core::GUID,
};

fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    // SAFETY: an all-zero SOCKADDR_INET is valid.
    let mut socket: SOCKADDR_INET = unsafe { mem::zeroed() };
    match address {
        IpAddr::V4(v4) => {
            socket.Ipv4.sin_family = AF_INET;
            socket.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            socket.Ipv6.sin6_family = AF_INET6;
            socket.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    socket
}

fn from_sockaddr(socket: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family tag selects the active union member.
    unsafe {
        match socket.si_family {
            AF_INET => Some(IpAddr::from(socket.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(socket.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

/// Assign a tunnel address. An identical existing address is accepted.
pub fn add_address(luid: NET_LUID_LH, network: IpNet) -> io::Result<()> {
    // SAFETY: Initialize* fills defaults (infinite lifetimes, etc.).
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = sockaddr(network.addr());
    row.OnLinkPrefixLength = network.prefix_len();
    // Skip duplicate address detection on a point-to-point tunnel.
    row.DadState = IpDadStatePreferred;
    // SAFETY: fully initialized row.
    match unsafe { CreateUnicastIpAddressEntry(&row) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}

fn route_row(luid: NET_LUID_LH, destination: IpNet, metric: u32) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: Initialize* fills defaults.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = sockaddr(destination.network());
    row.DestinationPrefix.PrefixLength = destination.prefix_len();
    // On-link: an unspecified next hop of the same family.
    row.NextHop = sockaddr(match destination {
        IpNet::V4(_) => IpAddr::from([0u8; 4]),
        IpNet::V6(_) => IpAddr::from([0u8; 16]),
    });
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Route `destination` through the tunnel. Full tunnel uses `0.0.0.0/0` and
/// `::/0` on the tunnel with interface metric 0, as wireguard-windows does;
/// WireGuardNT is expected to keep its own UDP socket off the tunnel (see the
/// endpoint-loop item in docs/windows.md).
pub fn add_route(luid: NET_LUID_LH, destination: IpNet) -> io::Result<()> {
    // SAFETY: fully initialized row.
    match unsafe { CreateIpForwardEntry2(&route_row(luid, destination, 0)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}

/// Routes `destinations` through the tunnel, but for this computer's own
/// addresses ([`without_own_addresses`]). Returns the routes made, which a
/// check compares with the table.
pub fn add_routes(luid: NET_LUID_LH, destinations: &[IpNet]) -> io::Result<Vec<IpNet>> {
    let routes = without_own_addresses(destinations, &addresses_beside(luid)?);
    for route in &routes {
        add_route(luid, *route)?;
    }
    Ok(routes)
}

/// This computer's addresses on every interface but the tunnel's.
pub fn addresses_beside(tunnel: NET_LUID_LH) -> io::Result<Vec<IpAddr>> {
    // SAFETY: reading the integer view of the LUID union.
    let tunnel = unsafe { tunnel.Value };
    Ok(unicast_addresses()?
        .into_iter()
        .filter(|(luid, ..)| *luid != tunnel)
        .map(|(_, address, _)| address)
        .collect())
}

#[allow(dead_code)] // Closing the adapter removes routes; kept for repair tooling.
pub fn delete_route(luid: NET_LUID_LH, destination: IpNet) -> io::Result<()> {
    // SAFETY: fully initialized row.
    match unsafe { DeleteIpForwardEntry2(&route_row(luid, destination, 0)) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// A route this module added on an interface other than the tunnel's: a
/// learned direct address through the physical default gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostRoute {
    pub destination: IpAddr,
    /// The interface's LUID value.
    pub interface: u64,
    pub next_hop: IpAddr,
}

impl HostRoute {
    fn row(&self) -> MIB_IPFORWARD_ROW2 {
        let mut row = route_row(
            NET_LUID_LH {
                Value: self.interface,
            },
            IpNet::from(self.destination),
            0,
        );
        row.NextHop = sockaddr(self.next_hop);
        row
    }
}

/// The default route of this family on an interface that is not loopback
/// and not in `exclude` (LUID values), on a connected interface. As Windows
/// ranks them, the lowest route metric plus interface metric wins.
/// Returns the interface's LUID value and the next hop (unspecified when the
/// route is on-link, as on a PPP link).
pub fn physical_default(ipv6: bool, exclude: &[u64]) -> io::Result<Option<(u64, IpAddr)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: the OS allocates `table`; freed below.
    check(unsafe { GetIpForwardTable2(family, &mut table) })?;
    let mut best: Option<(u32, u64, IpAddr)> = None;
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let luid = row.InterfaceLuid.Value;
            if row.DestinationPrefix.PrefixLength != 0
                || exclude.contains(&luid)
                || luid >> 48 == LOOPBACK_TYPE
            {
                continue;
            }
            let Some(next_hop) = from_sockaddr(&row.NextHop) else {
                continue;
            };
            let Some(interface) = connected_metric(row.InterfaceLuid, family) else {
                continue;
            };
            let metric = row.Metric.saturating_add(interface);
            if best.is_none_or(|(known, ..)| metric < known) {
                best = Some((metric, luid, next_hop));
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(best.map(|(_, luid, next_hop)| (luid, next_hop)))
}

/// The interface's metric for `family`, if it is connected.
fn connected_metric(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> Option<u32> {
    // SAFETY: Initialize* then Get* fill the row for this interface/family.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    check(unsafe { GetIpInterfaceEntry(&mut row) }).ok()?;
    row.Connected.then_some(row.Metric)
}

/// Adds a host route outside the tunnel. False when the same one was there
/// already: whose it is, the caller knows.
pub fn add_host_route(route: &HostRoute) -> io::Result<bool> {
    // SAFETY: fully initialized row.
    match unsafe { CreateIpForwardEntry2(&route.row()) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
        code => check(code).map(|()| true),
    }
}

/// Removes a host route this module added. One already gone is success.
pub fn delete_host_route(route: &HostRoute) -> io::Result<()> {
    // SAFETY: fully initialized row.
    match unsafe { DeleteIpForwardEntry2(&route.row()) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// Every route of both families: its interface's LUID value and index, and
/// its destination.
pub fn routes() -> io::Result<Vec<(u64, u32, IpNet)>> {
    Ok(table()?
        .into_iter()
        .map(|(luid, index, network, _)| (luid, index, network))
        .collect())
}

/// [`routes`] with each route's next hop.
fn table() -> io::Result<Vec<(u64, u32, IpNet, IpAddr)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the OS allocates `table`; freed below.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let mut routes = Vec::new();
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if let Some(address) = from_sockaddr(&row.DestinationPrefix.Prefix)
                && let Ok(network) = IpNet::new(address, row.DestinationPrefix.PrefixLength)
                && let Some(next_hop) = from_sockaddr(&row.NextHop)
            {
                routes.push((
                    row.InterfaceLuid.Value,
                    row.InterfaceIndex,
                    network,
                    next_hop,
                ));
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(routes)
}

/// Host routes (/32, /128) in the table.
pub fn host_routes() -> io::Result<Vec<HostRoute>> {
    Ok(table()?
        .into_iter()
        .filter(|(_, _, network, _)| network.prefix_len() == network.max_prefix_len())
        .map(|(interface, _, network, next_hop)| HostRoute {
            destination: network.addr(),
            interface,
            next_hop,
        })
        .collect())
}

/// Destinations currently routed on the adapter, for verification.
pub fn routes_on(luid: NET_LUID_LH) -> io::Result<Vec<IpNet>> {
    // SAFETY: reading the integer view of the LUID union.
    let wanted = unsafe { luid.Value };
    Ok(routes()?
        .into_iter()
        .filter(|(luid, ..)| *luid == wanted)
        .map(|(_, _, network)| network)
        .collect())
}

/// Pin the tunnel's interface metric so its routes win over equal-length
/// routes on physical interfaces.
pub fn set_interface_metric(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
    metric: u32,
) -> io::Result<()> {
    // SAFETY: Initialize* then Get* fill the row for this interface/family.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.UseAutomaticMetric = false;
    row.Metric = metric;
    // SetIpInterfaceEntry rejects IPv4 rows with a non-zero SitePrefixLength.
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Set the tunnel's link MTU for one family (IPv6 needs at least 1280).
pub fn set_mtu(luid: NET_LUID_LH, family: ADDRESS_FAMILY, mtu: u32) -> io::Result<()> {
    // SAFETY: Initialize* then Get* fill the row for this interface/family.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.NlMtu = mtu;
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// `IF_TYPE_SOFTWARE_LOOPBACK`, in the top 16 bits of a LUID.
const LOOPBACK_TYPE: u64 = 24;

/// The interface Windows would use to reach `destination` right now, other
/// than MasterVPN's own adapters and loopback: where the OpenVPN transport
/// socket is bound (`IP_UNICAST_IF`), so it never loops into the tunnel.
/// Read before the tunnel's routes exist.
pub fn best_interface(destination: IpAddr, own: &[GUID]) -> io::Result<(u32, NET_LUID_LH)> {
    let target = sockaddr(destination);
    // SAFETY: all-zero rows are valid out-parameters.
    let mut route: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
    let mut source: SOCKADDR_INET = unsafe { mem::zeroed() };
    // SAFETY: no interface constraint, valid in/out pointers.
    check(unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &target,
            0,
            &mut route,
            &mut source,
        )
    })?;
    let luid = route.InterfaceLuid;
    // SAFETY: reading the integer view of the LUID union.
    let value = unsafe { luid.Value };
    let ours = own.iter().any(|guid| {
        let mut mine: NET_LUID_LH = unsafe { mem::zeroed() };
        // SAFETY: valid pointers; failure means that adapter does not exist.
        let found = unsafe { ConvertInterfaceGuidToLuid(guid, &mut mine) };
        found == NO_ERROR && unsafe { mine.Value } == value
    });
    if ours || value >> 48 == LOOPBACK_TYPE || route.InterfaceIndex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no physical route to the VPN server",
        ));
    }
    Ok((route.InterfaceIndex, luid))
}

/// Whether the interface with this index and LUID still exists and is up.
pub fn interface_up(index: u32, luid: NET_LUID_LH) -> bool {
    // SAFETY: an all-zero row with the LUID set is a valid query.
    let mut row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
    row.InterfaceLuid = luid;
    // IfOperStatusUp is 1.
    let found = unsafe { GetIfEntry2(&mut row) };
    found == NO_ERROR && row.InterfaceIndex == index && row.OperStatus == 1
}

/// The interface index of a LUID.
pub fn index_of(luid: NET_LUID_LH) -> io::Result<u32> {
    let mut index = 0u32;
    // SAFETY: valid pointers.
    check(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) })?;
    Ok(index)
}

/// The LUID value of the interface with this GUID, if it exists.
pub fn luid_of(guid: &GUID) -> io::Result<u64> {
    let mut luid: NET_LUID_LH = unsafe { mem::zeroed() };
    // SAFETY: valid pointers.
    check(unsafe { ConvertInterfaceGuidToLuid(guid, &mut luid) })?;
    // SAFETY: reading the integer view of the LUID union.
    Ok(unsafe { luid.Value })
}

pub fn interface_guid(luid: NET_LUID_LH) -> io::Result<GUID> {
    let mut guid: GUID = unsafe { mem::zeroed() };
    // SAFETY: valid out-pointer.
    check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
    Ok(guid)
}

/// Set the tunnel interface's name servers (Windows 10 2004 / Windows 11
/// `SetInterfaceDnsSettings`). IPv4 and IPv6 servers are separate calls.
/// An empty list clears that family.
pub fn set_dns(luid: NET_LUID_LH, servers: &[IpAddr]) -> io::Result<()> {
    let guid = interface_guid(luid)?;
    for (ipv6, flag) in [(false, 0), (true, DNS_SETTING_IPV6)] {
        let list = servers
            .iter()
            .filter(|server| server.is_ipv6() == ipv6)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut name_server: Vec<u16> = list.encode_utf16().chain(Some(0)).collect();
        // SAFETY: an all-zero settings block is valid; unused strings stay null.
        let mut settings: DNS_INTERFACE_SETTINGS = unsafe { mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = u64::from(DNS_SETTING_NAMESERVER | flag);
        settings.NameServer = name_server.as_mut_ptr();
        // SAFETY: `settings` and `name_server` outlive the call.
        check(unsafe { SetInterfaceDnsSettings(guid, &settings) })?;
    }
    Ok(())
}

/// Addresses (with prefix lengths) on this computer's interfaces, other than
/// MasterVPN's own adapters (the `own` GUIDs), for "allow local network
/// access". Read when a connection is requested; later changes do not widen
/// the exemption.
pub fn interface_addresses(own: &[GUID]) -> Vec<(IpAddr, u8)> {
    let own_luids: Vec<u64> = own
        .iter()
        .filter_map(|guid| {
            let mut mine: NET_LUID_LH = unsafe { mem::zeroed() };
            // SAFETY: valid pointers; failure only means the adapter does not exist yet.
            (unsafe { ConvertInterfaceGuidToLuid(guid, &mut mine) } == NO_ERROR)
                .then_some(unsafe { mine.Value })
        })
        .collect();
    unicast_addresses()
        .unwrap_or_default()
        .into_iter()
        .filter(|(luid, ..)| !own_luids.contains(luid))
        .map(|(_, address, prefix)| (address, prefix))
        .collect()
}

/// Every interface's addresses: the interface's LUID value, the address and
/// its prefix length.
fn unicast_addresses() -> io::Result<Vec<(u64, IpAddr, u8)>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the OS allocates `table`; freed below.
    check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) })?;
    let mut addresses = Vec::new();
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if let Some(address) = from_sockaddr(&row.Address) {
                addresses.push((row.InterfaceLuid.Value, address, row.OnLinkPrefixLength));
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(addresses)
}
