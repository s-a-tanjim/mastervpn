//! IP Helper routes, addresses, interface metrics and per-interface DNS.
//! UNVERIFIED: see the module root.
//!
//! Every object written here is scoped to the MasterVPN adapter's LUID, so
//! closing the adapter removes addresses and routes with it, and DNS settings
//! belong to an interface that no longer exists. That is the Windows analogue
//! of the Linux private routing table: we never edit routes on other
//! interfaces. The physical interfaces' own DNS servers stay configured;
//! off-tunnel DNS is stopped by the WFP guard (`wfp.rs`), not by resolver
//! ordering, mirroring the Linux design where systemd-resolved routing domains
//! are not treated as a leak barrier.

use ipnet::IpNet;
use std::{io, mem, net::IpAddr};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
                CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
                DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
                DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
                GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
                MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
                SetInterfaceDnsSettings, SetIpInterfaceEntry,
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

#[allow(dead_code)] // Closing the adapter removes routes; kept for repair tooling.
pub fn delete_route(luid: NET_LUID_LH, destination: IpNet) -> io::Result<()> {
    // SAFETY: fully initialized row.
    match unsafe { DeleteIpForwardEntry2(&route_row(luid, destination, 0)) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// Destinations currently routed on the adapter, for verification.
pub fn routes_on(luid: NET_LUID_LH) -> io::Result<Vec<IpNet>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the OS allocates `table`; freed below.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let mut routes = Vec::new();
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if row.InterfaceLuid.Value != luid.Value {
                continue;
            }
            if let Some(address) = from_sockaddr(&row.DestinationPrefix.Prefix)
                && let Ok(network) = IpNet::new(address, row.DestinationPrefix.PrefixLength)
            {
                routes.push(network);
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(routes)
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
/// the adapter with `own` as its GUID, for "allow local network access". Read
/// when a connection is requested; later changes do not widen the exemption.
pub fn interface_addresses(own: &GUID) -> Vec<(IpAddr, u8)> {
    let mut mine: NET_LUID_LH = unsafe { mem::zeroed() };
    // SAFETY: valid pointers; failure only means the adapter does not exist yet.
    let own_luid = (unsafe { ConvertInterfaceGuidToLuid(own, &mut mine) } == NO_ERROR)
        .then_some(unsafe { mine.Value });
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the OS allocates `table`; freed below.
    if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) } != NO_ERROR {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    // SAFETY: `NumEntries` rows follow the header.
    unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if Some(row.InterfaceLuid.Value) == own_luid {
                continue;
            }
            if let Some(address) = from_sockaddr(&row.Address) {
                addresses.push((address, row.OnLinkPrefixLength));
            }
        }
        FreeMibTable(table.cast());
    }
    addresses
}
