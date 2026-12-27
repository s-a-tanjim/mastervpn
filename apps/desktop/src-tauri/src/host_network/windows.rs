//! Routes and adapters from the IP Helper, name rules from the registry.
//! UNVERIFIED on Windows.
use super::{interface_text, network_text, owner, resolver, vpns, without_repeats};
use mastervpn_core::{
    model::{HostNetwork, HostOwner, HostResolver, HostRoute, HostRouteKind, HostRouteOrigin},
    other_vpn::{
        IpNet,
        windows::{self as other_vpn, NameRules, Origin, StoredRule},
    },
};
use mastervpn_ipc::{network_devices, ras_connections};
use std::{collections::HashMap, net::IpAddr, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
            GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_DHCP, MIB_IPPROTO_LOCAL,
        MIB_IPPROTO_NETMGMT, NlroDHCP, NlroRouterAdvertisement, SOCKADDR_INET, SOCKET_ADDRESS,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegGetValueW, RegOpenKeyExW,
    },
};

/// Adapters or list entries followed before giving up on a damaged list.
const MAX_ENTRIES: usize = 512;

pub(super) fn read() -> Option<HostNetwork> {
    let table = forward_table(AF_UNSPEC)?;
    let adapters = adapters();
    let mut host = HostNetwork {
        incomplete: adapters.is_none(),
        ..Default::default()
    };
    let adapters = adapters.unwrap_or_default();
    host.routes = without_repeats(
        table
            .iter()
            .filter_map(|row| {
                // SAFETY: reading the integer view of a plain-data union.
                let adapter = adapters.get(&unsafe { row.InterfaceLuid.Value });
                route(row, adapter)
            })
            .collect(),
    );
    let (rules, mut resolvers) = name_rules();
    let seen = vpns::windows(&tunnels(&adapters), &destinations(&table), &rules);
    let claiming = resolvers.iter_mut().filter(|(_, claims)| *claims);
    for ((resolver, _), claim) in claiming.zip(seen.claims) {
        if let (Some(resolver), Some((interface, owner))) = (resolver, claim) {
            resolver.interface = interface_text(&interface);
            resolver.owner = owner;
        }
    }
    host.vpns = seen.vpns;
    host.conflict = seen.conflict;
    host.incomplete |= !seen.whole;
    host.resolvers = adapters
        .into_values()
        .filter_map(|adapter| adapter.dns)
        .chain(resolvers.into_iter().filter_map(|(resolver, _)| resolver))
        .collect();
    Some(host)
}

/// What the controller's detection needs of the adapters that are up and not
/// MasterVPN's.
fn tunnels(adapters: &HashMap<u64, Adapter>) -> Vec<other_vpn::Adapter> {
    // Without the devices no VPN is listed: the controller would keep none.
    let devices = network_devices::read().unwrap_or_default();
    // Without the connections a dialled line counts as a VPN, as there.
    let connections: Vec<_> = if adapters
        .values()
        .any(|adapter| adapter.up && adapter.about.kind == other_vpn::PPP)
    {
        let listed = ras_connections::read().unwrap_or_default();
        listed.into_iter().map(|listed| listed.connection).collect()
    } else {
        Vec::new()
    };
    adapters
        .iter()
        .filter(|(_, adapter)| {
            adapter.up
                && owner::windows::interface(&adapter.name, &adapter.description)
                    != Some(HostOwner::MasterVpn)
        })
        .map(|(luid, adapter)| other_vpn::Adapter {
            origin: Origin::of(
                adapter.about.kind,
                &adapter.about.guid,
                *luid,
                &devices,
                &connections,
            ),
            ..adapter.about.clone()
        })
        .collect()
}

fn destinations(table: &[MIB_IPFORWARD_ROW2]) -> Vec<(u32, IpNet)> {
    table
        .iter()
        .filter_map(|row| {
            let address = ip(&row.DestinationPrefix.Prefix)?;
            let network = IpNet::new(address, row.DestinationPrefix.PrefixLength).ok()?;
            Some((row.InterfaceIndex, network))
        })
        .collect()
}

/// The routing table of a family, or of both for `AF_UNSPEC`.
pub(crate) fn forward_table(family: ADDRESS_FAMILY) -> Option<Vec<MIB_IPFORWARD_ROW2>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: `table` receives an allocation that is freed below.
    if unsafe { GetIpForwardTable2(family, &mut table) } != NO_ERROR {
        return None;
    }
    // SAFETY: on success the table holds `NumEntries` rows after its header.
    let rows = unsafe {
        let first = ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
    }
    .to_vec();
    // SAFETY: the rows were copied out; nothing refers to the table any more.
    unsafe { FreeMibTable(table.cast()) };
    Some(rows)
}

struct Adapter {
    name: String,
    description: String,
    metrics: [u32; 2],
    up: bool,
    dns: Option<HostResolver>,
    /// As the controller sees it, without its origin.
    about: other_vpn::Adapter,
}

/// The adapter is unknown when it is hidden or went away since.
fn route(row: &MIB_IPFORWARD_ROW2, adapter: Option<&Adapter>) -> Option<HostRoute> {
    let destination = ip(&row.DestinationPrefix.Prefix)?;
    let length = row.DestinationPrefix.PrefixLength;
    let limited_broadcast = destination == IpAddr::from([255; 4]);
    if length > if destination.is_ipv4() { 32 } else { 128 }
        || destination.is_multicast()
        || limited_broadcast
        || adapter.is_some_and(|adapter| !adapter.up)
    {
        return None;
    }
    let origin = if row.Origin == NlroDHCP || row.Protocol == MIB_IPPROTO_DHCP {
        HostRouteOrigin::Dhcp
    } else if row.Origin == NlroRouterAdvertisement {
        HostRouteOrigin::RouterAdvertisement
    } else if row.Protocol == MIB_IPPROTO_LOCAL {
        HostRouteOrigin::Kernel
    } else if row.Protocol == MIB_IPPROTO_NETMGMT {
        HostRouteOrigin::Static
    } else {
        HostRouteOrigin::Other
    };
    let interface_metric = adapter.map_or(0, |adapter| {
        adapter.metrics[usize::from(destination.is_ipv6())]
    });
    let (name, description) = adapter.map_or(("", ""), |adapter| {
        (adapter.name.as_str(), adapter.description.as_str())
    });
    Some(HostRoute {
        destination: network_text(destination, length),
        kind: if row.Loopback {
            HostRouteKind::Local
        } else {
            HostRouteKind::Unicast
        },
        gateway: ip(&row.NextHop)
            .filter(|gateway| !gateway.is_unspecified())
            .map(|gateway| gateway.to_string()),
        interface: interface_text(name),
        table: 0,
        metric: row.Metric.saturating_add(interface_metric),
        origin,
        owner: owner::windows::route(name, description, origin),
    })
}

pub(crate) fn ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member of the union is valid.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::from(
                address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )),
            AF_INET6 => Some(IpAddr::from(address.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

/// Adapters by LUID, disconnected ones included.
fn adapters() -> Option<HashMap<u64, Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 * 1024u32;
    // The list may grow between two calls.
    for _ in 0..3 {
        // Whole u64 words, so the list is aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `buffer` holds at least `size` writable, aligned bytes.
        let result =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, ptr::null(), first, &mut size) };
        match result {
            // SAFETY: on success the buffer holds the list, and outlives it.
            ERROR_SUCCESS => return Some(unsafe { listed(first) }),
            ERROR_BUFFER_OVERFLOW => {}
            _ => return None,
        }
    }
    None
}

/// # Safety
/// `next` starts a valid list from `GetAdaptersAddresses`.
unsafe fn listed(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> HashMap<u64, Adapter> {
    let mut found = HashMap::new();
    // SAFETY: every pointer followed belongs to the list the caller vouches
    // for; its strings are NUL-terminated.
    unsafe {
        while let Some(adapter) = next.as_ref() {
            if found.len() == MAX_ENTRIES {
                break;
            }
            next = adapter.Next;
            let name = wide_text(adapter.FriendlyName);
            let description = wide_text(adapter.Description);
            let mut servers = Vec::new();
            let mut server = adapter.FirstDnsServerAddress.cast_const();
            while let Some(entry) = server.as_ref() {
                if servers.len() == MAX_ENTRIES {
                    break;
                }
                servers.extend(socket_address(&entry.Address));
                server = entry.Next;
            }
            let mut addresses = Vec::new();
            let mut address = adapter.FirstUnicastAddress.cast_const();
            while let Some(entry) = address.as_ref() {
                if addresses.len() == MAX_ENTRIES {
                    break;
                }
                addresses.extend(socket_address(&entry.Address));
                address = entry.Next;
            }
            let suffix = wide_text(adapter.DnsSuffix);
            // SAFETY of the union: the IPv4 index is plain data; without IPv4
            // it is 0 and IPv6's names the adapter.
            let index = match adapter.Anonymous1.Anonymous.IfIndex {
                0 => adapter.Ipv6IfIndex,
                index => index,
            };
            let about = other_vpn::Adapter {
                index,
                name: name.clone(),
                guid: ansi_text(adapter.AdapterName),
                kind: adapter.IfType,
                origin: Origin::default(),
                addresses,
                dns: servers.clone(),
                suffix: suffix.clone(),
            };
            let up = adapter.OperStatus == IfOperStatusUp;
            let owner = owner::windows::interface(&name, &description);
            let dns = up
                .then(|| {
                    let domains = (!suffix.is_empty()).then_some((suffix, false));
                    let owner = owner.unwrap_or(HostOwner::Unknown);
                    resolver(interface_text(&name), servers, domains, owner)
                })
                .flatten();
            found.insert(
                adapter.Luid.Value,
                Adapter {
                    name,
                    description,
                    metrics: [adapter.Ipv4Metric, adapter.Ipv6Metric],
                    up,
                    dns,
                    about,
                },
            );
        }
    }
    found
}

/// # Safety
/// The pointer, unless null, leads to a socket address of the given length.
unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let mut copy = SOCKADDR_INET::default();
    let length = usize::try_from(address.iSockaddrLength)
        .ok()?
        .min(size_of::<SOCKADDR_INET>());
    if address.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: `length` bytes are readable, as the caller vouches, and fit in
    // `copy`, a plain-data union.
    unsafe {
        ptr::copy_nonoverlapping(
            address.lpSockaddr.cast::<u8>(),
            ptr::addr_of_mut!(copy).cast::<u8>(),
            length,
        );
    }
    ip(&copy)
}

/// # Safety
/// `text`, unless null, is NUL-terminated.
unsafe fn ansi_text(text: *const u8) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: as the caller vouches.
    unsafe { std::ffi::CStr::from_ptr(text.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// # Safety
/// `text`, unless null, is NUL-terminated.
unsafe fn wide_text(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: the units up to the terminator are readable.
    let units = unsafe {
        let length = (0..).take_while(|at| *text.add(*at) != 0).count();
        std::slice::from_raw_parts(text, length)
    };
    String::from_utf16_lossy(units)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The Name Resolution Policy Table: rules of this computer and of a group
/// policy. Both are readable by every user. The rules of other programs as the
/// controller judges them, and every rule as shown, unless nothing of it can
/// be, with whether it is one of [`NameRules::claims`], in the same order.
fn name_rules() -> (NameRules, Vec<(Option<HostResolver>, bool)>) {
    let mut rules = NameRules::default();
    let mut shown = Vec::new();
    for path in [other_vpn::NAME_RULES, other_vpn::POLICY_NAME_RULES] {
        let Some(table) = Key::open(HKEY_LOCAL_MACHINE, &wide(path)) else {
            continue;
        };
        for key in table.subkeys() {
            let stored = StoredRule {
                version: table.number(&key, "Version"),
                names: table.text(&key, "Name", RRF_RT_REG_MULTI_SZ),
                servers: table.text(&key, "GenericDNSServers", RRF_RT_REG_SZ),
                options: table.number(&key, "ConfigOptions"),
                restriction: table.text(&key, "IPSECCARestriction", RRF_RT_REG_SZ),
                values: Key::open(table.0, &key).map_or_else(Vec::new, |rule| rule.values()),
            };
            let Some(rule) = stored.rule() else {
                continue;
            };
            // Our own name rules send names to the forwarder.
            let name = String::from_utf16_lossy(&key);
            let claims = !rule.servers.iter().copied().any(owner::is_forwarder)
                && rules.add(path, name.trim_end_matches('\0'), &stored);
            let resolver = resolver(
                None,
                rule.servers,
                rule.names.into_iter().map(|name| (name, true)),
                HostOwner::Unknown,
            );
            shown.push((resolver, claims));
        }
    }
    (rules, shown)
}

struct Key(HKEY);

impl Key {
    /// `path` is NUL-terminated.
    fn open(parent: HKEY, path: &[u16]) -> Option<Self> {
        let mut key = ptr::null_mut();
        // SAFETY: a valid parent, a terminated path, and `key` receives a
        // handle that Drop closes.
        let opened = unsafe { RegOpenKeyExW(parent, path.as_ptr(), 0, KEY_READ, &mut key) };
        (opened == ERROR_SUCCESS).then_some(Self(key))
    }

    /// Names, NUL-terminated.
    fn subkeys(&self) -> Vec<Vec<u16>> {
        // The longest key name is 255 characters.
        let mut name = [0u16; 256];
        (0..MAX_ENTRIES as u32)
            .map_while(|index| {
                let mut length = name.len() as u32;
                // SAFETY: `name` holds `length` units; the other outputs are
                // optional.
                let read = unsafe {
                    RegEnumKeyExW(
                        self.0,
                        index,
                        name.as_mut_ptr(),
                        &mut length,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                (read == ERROR_SUCCESS).then(|| {
                    let mut name = name[..length as usize].to_vec();
                    name.push(0);
                    name
                })
            })
            .collect()
    }

    /// The names of the key's values.
    fn values(&self) -> Vec<String> {
        // The longest value name is 16,383 characters.
        let mut name = vec![0u16; 16 * 1024];
        (0..MAX_ENTRIES as u32)
            .map_while(|index| {
                let mut length = name.len() as u32;
                // SAFETY: `name` holds `length` units; the other outputs are
                // optional.
                let read = unsafe {
                    RegEnumValueW(
                        self.0,
                        index,
                        name.as_mut_ptr(),
                        &mut length,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                (read == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&name[..length as usize]))
            })
            .collect()
    }

    /// A number value of a subkey.
    fn number(&self, subkey: &[u16], name: &str) -> Option<u32> {
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: terminated names, and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                subkey.as_ptr(),
                wide(name).as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (read == ERROR_SUCCESS).then_some(value)
    }

    /// A text value of a subkey; the texts of a list stay NUL-separated.
    /// Longer values than any rule needs are not read.
    fn text(&self, subkey: &[u16], name: &str, kind: u32) -> Option<String> {
        let mut value = vec![0u16; 8192];
        let mut size = size_of_val(value.as_slice()) as u32;
        // SAFETY: terminated names, and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                subkey.as_ptr(),
                wide(name).as_ptr(),
                kind,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut size,
            )
        };
        (read == ERROR_SUCCESS).then(|| {
            value.truncate(size as usize / 2);
            String::from_utf16_lossy(&value)
                .trim_end_matches('\0')
                .to_owned()
        })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegOpenKeyExW and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}
