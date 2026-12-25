//! Routes, adapters and neighbours from the IP Helper, the Network List
//! Manager's network ID, and Wi-Fi security from the WLAN service.
//! UNVERIFIED on Windows.
use super::{HardwareAddress, Link, Medium, Route, internet_links, wlan_profile};
use crate::host_network::{forward_table, ip, is_vpn};
use mastervpn_core::other_vpn::windows::{Device, Origin, PPP};
use mastervpn_ipc::{
    network_devices,
    ras_connections::{self, Listed},
};
use std::{cell::OnceCell, collections::HashMap, net::Ipv4Addr, path::PathBuf, ptr};
use windows::Win32::{
    Networking::NetworkListManager::{INetworkListManager, NetworkListManager},
    System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    },
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, HANDLE, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            GetIfEntry2, GetIpInterfaceEntry, GetIpNetEntry2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
            MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2,
        },
        Ndis::{
            IfOperStatusUp, NET_LUID_LH, NdisPhysicalMediumNative802_11,
            NdisPhysicalMediumWirelessLan,
        },
        WiFi::{
            DOT11_AUTH_ALGO_RSNA, DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA,
            DOT11_AUTH_ALGO_WPA_PSK, DOT11_AUTH_ALGO_WPA3_ENT, DOT11_AUTH_ALGO_WPA3_ENT_192,
            DOT11_AUTH_ALGO_WPA3_SAE, DOT11_CIPHER_ALGO_NONE, DOT11_CIPHER_ALGO_WEP,
            DOT11_CIPHER_ALGO_WEP40, DOT11_CIPHER_ALGO_WEP104, WLAN_CONNECTION_ATTRIBUTES,
            WlanCloseHandle, WlanFreeMemory, WlanGetProfile, WlanOpenHandle, WlanQueryInterface,
            wlan_intf_opcode_current_connection,
        },
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable},
};

/// IANA interface types: Ethernet and Wi-Fi.
const ETHERNET: u32 = 6;
const WIFI: u32 = 71;
/// `HardwareInterface`, the first bit of `InterfaceAndOperStatusFlags`. A
/// virtual switch or bridge lacks it, whatever adapter it hides.
const HARDWARE: u8 = 1;

pub(super) struct Adapter {
    luid: NET_LUID_LH,
    guid: windows_sys::core::GUID,
    kind: u32,
}

/// Links that are up and belong to no recognised VPN. A tunnel or RAS link of
/// other software stays in, as one that cannot be trusted.
pub(super) fn links() -> Option<Vec<Link>> {
    let system = System::default();
    let mut adapters: HashMap<u64, Option<(String, Adapter)>> = HashMap::new();
    let mut routes = Vec::new();
    for row in forward_table(AF_UNSPEC)? {
        // SAFETY: reading the integer view of a plain-data union.
        let luid = unsafe { row.InterfaceLuid.Value };
        let known = adapters
            .entry(luid)
            .or_insert_with(|| adapter(&row, &system));
        let Some(destination) = ip(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        if known.is_none() || row.Loopback {
            continue;
        }
        let mut interface = MIB_IPINTERFACE_ROW {
            Family: if destination.is_ipv4() {
                AF_INET
            } else {
                AF_INET6
            },
            InterfaceLuid: row.InterfaceLuid,
            ..Default::default()
        };
        // SAFETY: the row is valid, writable and names an interface.
        let read = unsafe { GetIpInterfaceEntry(&mut interface) } == NO_ERROR;
        routes.push(Route {
            link: luid,
            destination: format!("{destination}/{}", row.DestinationPrefix.PrefixLength),
            gateway: ip(&row.NextHop).filter(|gateway| !gateway.is_unspecified()),
            metric: row
                .Metric
                .saturating_add(if read { interface.Metric } else { 0 }),
        });
    }
    let links = internet_links(&routes);
    Some(
        links
            .into_iter()
            .filter_map(|(luid, gateway)| {
                let (interface, adapter) = adapters.remove(&luid)??;
                Some(Link {
                    interface,
                    gateway,
                    adapter,
                })
            })
            .collect(),
    )
}

/// What tells who made an adapter, read once and only when one needs it.
/// Unread, nobody is known to have made any.
#[derive(Default)]
struct System {
    devices: OnceCell<Vec<Device>>,
    connections: OnceCell<Vec<Listed>>,
}

impl System {
    /// Whether an adapter is MasterVPN's or that of VPN software it recognises.
    /// A name proves that only with a device an administrator installed: any
    /// user can dial a connection under any name.
    fn recognises(&self, row: &MIB_IF_ROW2, name: &str, description: &str) -> bool {
        let id = row.InterfaceGuid;
        let guid = uuid::Uuid::from_fields(id.data1, id.data2, id.data3, &id.data4);
        let guid = format!("{{{guid}}}");
        if row.Type == PPP {
            return self.dialled_by_controller(&guid);
        }
        // SAFETY: reading the integer view of a plain-data union.
        let luid = unsafe { row.InterfaceLuid.Value };
        is_vpn(name, description) && {
            let devices = self
                .devices
                .get_or_init(|| network_devices::read().unwrap_or_default());
            Origin::of(row.Type, &guid, luid, devices, &[]).installed()
        }
    }

    /// Whether the connection was dialled from the controller's phonebook
    /// (crates/service/src/windows/ras.rs), which users cannot open. A
    /// phonebook of theirs can name the same GUID, so every connection with it
    /// has to be the controller's.
    fn dialled_by_controller(&self, guid: &str) -> bool {
        let Some(data) = std::env::var_os("ProgramData") else {
            return false;
        };
        let phonebook = PathBuf::from(data).join(r"MasterVPN\ras\session.pbk");
        let phonebook = phonebook.to_string_lossy().to_lowercase();
        let connections = self
            .connections
            .get_or_init(|| ras_connections::read().unwrap_or_default());
        let mut own = connections
            .iter()
            .filter(|listed| listed.connection.on(guid))
            .peekable();
        own.peek().is_some() && own.all(|listed| listed.phonebook.to_lowercase() == phonebook)
    }
}

/// The adapter of a route; `None` when it is down or a recognised VPN's.
fn adapter(route: &MIB_IPFORWARD_ROW2, system: &System) -> Option<(String, Adapter)> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: route.InterfaceLuid,
        ..Default::default()
    };
    // SAFETY: the row is valid, writable and names an interface.
    let read = unsafe { GetIfEntry2(&mut row) } == NO_ERROR;
    let text = |units: &[u16]| {
        let end = units.iter().position(|unit| *unit == 0);
        String::from_utf16_lossy(&units[..end.unwrap_or(units.len())])
    };
    let (name, description) = (text(&row.Alias), text(&row.Description));
    if read && (row.OperStatus != IfOperStatusUp || system.recognises(&row, &name, &description)) {
        return None;
    }
    let hardware = row.InterfaceAndOperStatusFlags._bitfield & HARDWARE != 0;
    let kind = if !read || !hardware {
        0
    } else if [
        NdisPhysicalMediumNative802_11,
        NdisPhysicalMediumWirelessLan,
    ]
    .contains(&row.PhysicalMediumType)
    {
        WIFI
    } else {
        row.Type
    };
    Some((
        name,
        Adapter {
            luid: route.InterfaceLuid,
            guid: row.InterfaceGuid,
            kind,
        },
    ))
}

pub(super) fn hardware_address(link: &Link, gateway: Ipv4Addr) -> Option<HardwareAddress> {
    let mut row = MIB_IPNET_ROW2 {
        InterfaceLuid: link.adapter.luid,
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

pub(super) fn describe(link: &Link) -> (Medium, Option<(String, String)>) {
    let medium = match link.adapter.kind {
        ETHERNET => Medium::Wired,
        WIFI => wifi_security(&link.adapter.guid),
        _ => Medium::Unknown,
    };
    (medium, network(link))
}

struct Wlan(HANDLE);

impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: the handle came from WlanOpenHandle and is closed once.
        unsafe { WlanCloseHandle(self.0, ptr::null()) };
    }
}

/// The saved profile of a Wi-Fi network, without its secrets. `name` ends with
/// a NUL.
fn profile(wlan: &Wlan, interface: &windows_sys::core::GUID, name: &[u16]) -> Option<String> {
    let mut xml = ptr::null_mut();
    // SAFETY: an open handle and a terminated name; `xml` receives an
    // allocation freed below. Flags and access are optional.
    let read = unsafe {
        WlanGetProfile(
            wlan.0,
            interface,
            name.as_ptr(),
            ptr::null(),
            &mut xml,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if read != ERROR_SUCCESS || xml.is_null() {
        return None;
    }
    // SAFETY: the profile is NUL-terminated.
    let text = unsafe {
        let length = (0..).take_while(|at| *xml.add(*at) != 0).count();
        String::from_utf16(std::slice::from_raw_parts(xml, length)).ok()
    };
    // SAFETY: allocated by WlanGetProfile; the text was copied out.
    unsafe { WlanFreeMemory(xml.cast()) };
    text
}

/// How the current Wi-Fi connection is secured. An enterprise network counts
/// only when its profile checks who this computer signs in to. Windows 11
/// refuses to tell without the location permission; the network then cannot be
/// trusted.
fn wifi_security(interface: &windows_sys::core::GUID) -> Medium {
    let (mut version, mut handle) = (0, ptr::null_mut());
    // SAFETY: client version 2; both outputs are writable.
    if unsafe { WlanOpenHandle(2, ptr::null(), &mut version, &mut handle) } != ERROR_SUCCESS {
        return Medium::UnreadableWifi;
    }
    let wlan = Wlan(handle);
    let (mut size, mut data) = (0u32, ptr::null_mut());
    // SAFETY: an open handle; `data` receives an allocation freed below.
    let read = unsafe {
        WlanQueryInterface(
            wlan.0,
            interface,
            wlan_intf_opcode_current_connection,
            ptr::null(),
            &mut size,
            &mut data,
            ptr::null_mut(),
        )
    };
    if read != ERROR_SUCCESS || data.is_null() {
        return Medium::UnreadableWifi;
    }
    let connection = (size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>()).then(|| {
        // SAFETY: the allocation holds the structure this query returns.
        unsafe { *data.cast::<WLAN_CONNECTION_ATTRIBUTES>() }
    });
    // SAFETY: allocated by WlanQueryInterface; nothing refers to it any more.
    unsafe { WlanFreeMemory(data) };
    let Some(connection) = connection else {
        return Medium::UnreadableWifi;
    };
    let security = connection.wlanSecurityAttributes;
    let enterprise = matches!(
        security.dot11AuthAlgorithm,
        DOT11_AUTH_ALGO_WPA
            | DOT11_AUTH_ALGO_RSNA
            | DOT11_AUTH_ALGO_WPA3_ENT_192
            | DOT11_AUTH_ALGO_WPA3_ENT
    );
    let password = matches!(
        security.dot11AuthAlgorithm,
        DOT11_AUTH_ALGO_WPA_PSK | DOT11_AUTH_ALGO_RSNA_PSK | DOT11_AUTH_ALGO_WPA3_SAE
    );
    let weak = matches!(
        security.dot11CipherAlgorithm,
        DOT11_CIPHER_ALGO_NONE
            | DOT11_CIPHER_ALGO_WEP
            | DOT11_CIPHER_ALGO_WEP40
            | DOT11_CIPHER_ALGO_WEP104
    );
    if security.bSecurityEnabled == 0 || weak || !(enterprise || password) {
        return Medium::UnsecuredWifi;
    }
    if password {
        return Medium::SecuredWifi;
    }
    let name = connection.strProfileName;
    if !name.contains(&0) {
        return Medium::UnreadableWifi;
    }
    match profile(&wlan, interface, &name) {
        Some(profile) if wlan_profile::checks_server(&profile) => Medium::SecuredWifi,
        Some(_) => Medium::UnsecuredWifi,
        None => Medium::UnreadableWifi,
    }
}

/// The identifier and name of the network the adapter is connected to.
fn network(link: &Link) -> Option<(String, String)> {
    // Declared first, so it outlives every interface below.
    let _com = Com::start()?;
    let guid = link.adapter.guid;
    let guid =
        windows::core::GUID::from_values(guid.data1, guid.data2, guid.data3, guid.data4).to_u128();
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
            if connection.GetAdapterId().ok()?.to_u128() != guid {
                continue;
            }
            let network = connection.GetNetwork().ok()?;
            let id = uuid::Uuid::from_u128(network.GetNetworkId().ok()?.to_u128());
            return Some((format!("nlm:{id}"), network.GetName().ok()?.to_string()));
        }
    }
}
