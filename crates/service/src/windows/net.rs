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

use crate::routes_windows::{foreign_address, foreign_route, laid};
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
                DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
                FreeMibTable, GetBestRoute2, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
                GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
                MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
                MIB_UNICASTIPADDRESS_TABLE, SetInterfaceDnsSettings, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, MIB_IPPROTO_NETMGMT,
            RouterDiscoveryDisabled, SOCKADDR_INET,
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

/// An interface's LUID as one number.
pub fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: reading the integer view of a plain-data union.
    unsafe { luid.Value }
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
    // SAFETY: `row` is a valid out-parameter.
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

/// Route exactly `destination` through the tunnel. WireGuardNT is expected to
/// keep its own UDP socket off the tunnel (see the endpoint-loop item in
/// docs/windows.md).
pub fn add_route(luid: NET_LUID_LH, destination: IpNet) -> io::Result<()> {
    // SAFETY: fully initialized row.
    match unsafe { CreateIpForwardEntry2(&route_row(luid, destination, 0)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}

/// Routes `destinations` through the tunnel, everything as two halves, but for
/// this computer's own addresses ([`laid`]). Returns the routes made, which a
/// check compares with the table.
pub fn add_routes(luid: NET_LUID_LH, destinations: &[IpNet]) -> io::Result<Vec<IpNet>> {
    let routes = laid(destinations, &addresses_beside(luid)?);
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

/// The default routes of this family on connected interfaces other than
/// loopback: the interface's LUID value and the next hop (unspecified when the
/// route is on-link, as on a PPP link). As Windows ranks them, the lowest route
/// metric plus interface metric comes first.
pub fn default_routes(ipv6: bool) -> io::Result<Vec<(u64, IpAddr)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: the OS allocates `table`; freed below.
    check(unsafe { GetIpForwardTable2(family, &mut table) })?;
    let mut found: Vec<(u32, u64, IpAddr)> = Vec::new();
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let luid = row.InterfaceLuid.Value;
            if row.DestinationPrefix.PrefixLength != 0 || luid >> 48 == LOOPBACK_TYPE {
                continue;
            }
            if let Some(next_hop) = from_sockaddr(&row.NextHop)
                && let Some(interface) = connected_metric(row.InterfaceLuid, family)
            {
                found.push((row.Metric.saturating_add(interface), luid, next_hop));
            }
        }
        FreeMibTable(table.cast());
    }
    found.sort_by_key(|(metric, ..)| *metric);
    Ok(found
        .into_iter()
        .map(|(_, luid, next_hop)| (luid, next_hop))
        .collect())
}

/// The interface's metric for `family`, if it is connected.
fn connected_metric(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> Option<u32> {
    // SAFETY: Initialize* then Get* fill the row for this interface/family.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    // SAFETY: `row` is a valid out-parameter.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    // SAFETY: `row` is initialized and names an interface and family.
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
    let wanted = luid_value(luid);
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
    // SAFETY: `row` is a valid out-parameter.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    // SAFETY: `row` is initialized and names an interface and family.
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.UseAutomaticMetric = false;
    row.Metric = metric;
    // SetIpInterfaceEntry rejects IPv4 rows with a non-zero SitePrefixLength.
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }
    // SAFETY: `row` was filled by the read above.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Keeps Windows from configuring the tunnel's interface by what arrives
/// through it: no router discovery, and no DHCP because a router said so.
/// A family that is off on the interface has nothing to refuse.
pub fn refuse_autoconfiguration(luid: NET_LUID_LH) -> io::Result<()> {
    for family in [AF_INET, AF_INET6] {
        // SAFETY: Initialize* then Get* fill the row for this interface/family.
        let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
        // SAFETY: `row` is a valid out-parameter.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = luid;
        // SAFETY: `row` is initialized and names an interface and family.
        match unsafe { GetIpInterfaceEntry(&mut row) } {
            ERROR_NOT_FOUND => continue,
            code => check(code)?,
        }
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        row.ManagedAddressConfigurationSupported = false;
        row.OtherStatefulConfigurationSupported = false;
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        // SAFETY: `row` was filled by the read above.
        check(unsafe { SetIpInterfaceEntry(&mut row) })?;
    }
    Ok(())
}

/// Takes the addresses and routes off the tunnel's interface that are neither
/// one of `addresses` nor Windows' own: a connection of Windows' can have been
/// given some before the guard knew its interface.
pub fn keep_only(luid: NET_LUID_LH, addresses: &[IpNet]) -> io::Result<()> {
    let tunnel = luid_value(luid);
    for (_, address, prefix) in unicast_addresses()?
        .into_iter()
        .filter(|(luid, address, _)| *luid == tunnel && foreign_address(*address, addresses))
    {
        // SAFETY: Initialize* fills defaults.
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { mem::zeroed() };
        // SAFETY: `row` is a valid out-parameter.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Address = sockaddr(address);
        row.OnLinkPrefixLength = prefix;
        // SAFETY: fully initialized row.
        match unsafe { DeleteUnicastIpAddressEntry(&row) } {
            ERROR_NOT_FOUND => {}
            code => check(code)?,
        }
    }
    for (_, _, network, next_hop) in table()?
        .into_iter()
        .filter(|(luid, _, network, _)| *luid == tunnel && foreign_route(network, &[], addresses))
    {
        let mut row = route_row(luid, network, 0);
        row.NextHop = sockaddr(next_hop);
        // SAFETY: fully initialized row.
        match unsafe { DeleteIpForwardEntry2(&row) } {
            ERROR_NOT_FOUND => {}
            code => check(code)?,
        }
    }
    Ok(())
}

/// Set the tunnel's link MTU for one family (IPv6 needs at least 1280).
pub fn set_mtu(luid: NET_LUID_LH, family: ADDRESS_FAMILY, mtu: u32) -> io::Result<()> {
    // SAFETY: Initialize* then Get* fill the row for this interface/family.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    // SAFETY: `row` is a valid out-parameter.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    // SAFETY: `row` is initialized and names an interface and family.
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.NlMtu = mtu;
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }
    // SAFETY: `row` was filled by the read above.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// `IF_TYPE_SOFTWARE_LOOPBACK`, in the top 16 bits of a LUID.
const LOOPBACK_TYPE: u64 = 24;

/// The interface Windows would use to reach `destination` right now: its index
/// and LUID.
pub fn best_interface(destination: IpAddr) -> io::Result<(u32, NET_LUID_LH)> {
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
    // SAFETY: reading the integer view of the LUID union.
    let loopback = unsafe { route.InterfaceLuid.Value } >> 48 == LOOPBACK_TYPE;
    if loopback || route.InterfaceIndex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no route to the address",
        ));
    }
    Ok((route.InterfaceIndex, route.InterfaceLuid))
}

/// Whether the interface with this index and LUID still exists and is up.
pub fn interface_up(index: u32, luid: NET_LUID_LH) -> bool {
    // SAFETY: an all-zero row with the LUID set is a valid query.
    let mut row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
    row.InterfaceLuid = luid;
    // IfOperStatusUp is 1.
    // SAFETY: as above; `row` is a valid out-parameter.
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
    // SAFETY: an all-zero LUID is valid.
    let mut luid: NET_LUID_LH = unsafe { mem::zeroed() };
    // SAFETY: valid pointers.
    check(unsafe { ConvertInterfaceGuidToLuid(guid, &mut luid) })?;
    // SAFETY: reading the integer view of the LUID union.
    Ok(unsafe { luid.Value })
}

pub fn interface_guid(luid: NET_LUID_LH) -> io::Result<GUID> {
    // SAFETY: an all-zero GUID is valid.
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

/// Every interface's addresses: the interface's LUID value, the address and
/// its prefix length.
pub fn unicast_addresses() -> io::Result<Vec<(u64, IpAddr, u8)>> {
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
