//! The Network List Manager's network ID and the IP Helper neighbour table.
//! UNVERIFIED on Windows.
use super::{HardwareAddress, Uplink};
use crate::host_network::forward_table;
use std::net::Ipv4Addr;
use windows::Win32::{
    Networking::NetworkListManager::{INetworkListManager, NetworkListManager},
    System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    },
};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::{
        IpHelper::{
            GetIfEntry2, GetIpInterfaceEntry, GetIpNetEntry2, MIB_IF_ROW2, MIB_IPINTERFACE_ROW,
            MIB_IPNET_ROW2,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{AF_INET, NlnsIncomplete, NlnsUnreachable, SOCKADDR_INET},
};

/// Ethernet, Wi-Fi and mobile broadband. Tunnels (Wintun, WireGuardNT) and
/// RAS links have other types and never identify a network.
const PHYSICAL: [u32; 4] = [6, 71, 243, 244];

pub(super) struct Adapter {
    luid: NET_LUID_LH,
    guid: u128,
}

pub(super) fn uplink() -> Option<Uplink> {
    forward_table(AF_INET)?
        .into_iter()
        .filter(|route| route.DestinationPrefix.PrefixLength == 0)
        .filter_map(|route| {
            let mut link = MIB_IF_ROW2 {
                InterfaceLuid: route.InterfaceLuid,
                ..Default::default()
            };
            let mut address = MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceLuid: route.InterfaceLuid,
                ..Default::default()
            };
            // SAFETY: both rows are valid, writable and name an interface.
            let read = unsafe {
                GetIfEntry2(&mut link) == NO_ERROR && GetIpInterfaceEntry(&mut address) == NO_ERROR
            };
            if !read || !PHYSICAL.contains(&link.Type) || link.OperStatus != IfOperStatusUp {
                return None;
            }
            let gateway = ipv4(&route.NextHop).filter(|gateway| !gateway.is_unspecified());
            let name = String::from_utf16_lossy(&link.Alias);
            let guid = link.InterfaceGuid;
            Some((
                u64::from(route.Metric) + u64::from(address.Metric),
                Uplink {
                    interface: name.trim_end_matches('\0').into(),
                    gateway,
                    adapter: Adapter {
                        luid: route.InterfaceLuid,
                        guid: windows::core::GUID::from_values(
                            guid.data1, guid.data2, guid.data3, guid.data4,
                        )
                        .to_u128(),
                    },
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, uplink)| uplink)
}

fn ipv4(address: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: the family says which member of the union is valid.
    unsafe {
        (address.si_family == AF_INET)
            .then(|| Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
    }
}

pub(super) fn hardware_address(uplink: &Uplink, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    let mut row = MIB_IPNET_ROW2 {
        InterfaceLuid: uplink.adapter.luid,
        ..Default::default()
    };
    // Assigning plain-data union members; the family matches the address.
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(gateway.octets());
    // SAFETY: `row` is valid and names an address and an interface.
    if unsafe { GetIpNetEntry2(&mut row) } != NO_ERROR
        || row.State == NlnsIncomplete
        || row.State == NlnsUnreachable
        || row.PhysicalAddressLength != 6
    {
        return None;
    }
    HardwareAddress::new(row.PhysicalAddress[..6].try_into().ok()?)
}

/// Balances one successful `CoInitializeEx` on this thread.
struct Com;

impl Com {
    fn start() -> Option<Self> {
        // SAFETY: no reserved pointer; a success is undone by Drop.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .is_ok()
            .then_some(Self)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: this thread's CoInitializeEx succeeded.
        unsafe { CoUninitialize() };
    }
}

/// The identifier and name of the network the adapter is connected to.
pub(super) fn network(uplink: &Uplink) -> Option<(String, String)> {
    // Declared first, so it outlives every interface below.
    let _com = Com::start()?;
    // SAFETY: COM is initialized on this thread; the interfaces are used and
    // released on it.
    unsafe {
        let manager: INetworkListManager =
            CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL).ok()?;
        let connections = manager.GetNetworkConnections().ok()?;
        loop {
            let mut next = [None];
            connections.Next(&mut next, None).ok()?;
            let [Some(connection)] = next else {
                return None;
            };
            if connection.GetAdapterId().ok()?.to_u128() != uplink.adapter.guid {
                continue;
            }
            let network = connection.GetNetwork().ok()?;
            let id = uuid::Uuid::from_u128(network.GetNetworkId().ok()?.to_u128());
            return Some((format!("nlm:{id}"), network.GetName().ok()?.to_string()));
        }
    }
}
