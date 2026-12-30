//! Traffic guard through the Windows Filtering Platform.
//!
//! Mirrors the Linux nftables guard (`crates/service/src/wireguard/firewall.rs`):
//! armed **before** the adapter exists, kept through failures and guarded
//! retries, released only on explicit Disconnect or "Restore networking".
//!
//! # Objects
//!
//! One provider ([`PROVIDER_KEY`]) and one sublayer ([`SUBLAYER_KEY`], weight
//! `0xFFFF`) owned by MasterVPN. All filters carry the provider key, so
//! recovery can find and remove exactly ours and nothing else. Filters live in
//! the four ALE authorization layers:
//! `ALE_AUTH_CONNECT_V4/V6` (outbound) and `ALE_AUTH_RECV_ACCEPT_V4/V6`
//! (inbound). They decide per connection and take an interface for the one
//! that holds the local address. What a packet arrived on is therefore judged
//! before them, per packet, in `INBOUND_IPPACKET_V4/V6`: nobody on another
//! network reaches the tunnel's address, whatever the interfaces' weak-host
//! setting (CVE-2019-14899).
//!
//! What this computer forwards for others has no local socket, so the ALE
//! layers never see it. `IPFORWARD_V4/V6` do: nothing is forwarded while the
//! guard stands, into the tunnel or past it, in split mode too. Whether the
//! NAT of Hyper-V's and WSL's virtual switches passes there is not documented.
//!
//! # Filter layout (weights inside our sublayer; highest match decides)
//!
//! | Weight | Action | Match | Layers |
//! | --- | --- | --- | --- |
//! | 15 | permit | tunnel LUID, a session's resolver inside another VPN's network, port 53, UDP or TCP | connect v4/v6 |
//! | 14 | block | tunnel LUID, such a resolver: anything but DNS is the other VPN's | connect v4/v6 |
//! | 14, last | permit | with incoming connections allowed: local and arrival interface = tunnel LUID, local address = one of the tunnel's, TCP, UDP or an echo request | recv v4/v6 |
//! | 14 | block | connections that begin at the other end: local or arrival interface = tunnel LUID, not loopback | recv v4/v6 |
//! | 14 | permit | loopback flag | all four |
//! | 15 | permit | for AnyConnect, GlobalProtect and Fortinet the server's one TCP port, `openconnect-helper.exe` under its own account only | connect of its family |
//! | 14, recv 15 | block | everything else of that account, not loopback, the tunnel included | all four |
//! | 14 | block | local address = one of the tunnel's, interface index other than the tunnel's, not loopback | inbound IP packet v4/v6 |
//! | 14 | block | the server's address on the LUID of a VPN that may be any user's | all four |
//! | 13 | permit | local interface = tunnel LUID | connect v4/v6 |
//! | 13 | permit | each VPN server address:port: UDP (WireGuard, any program; OpenVPN UDP, the service only) or TCP (OpenVPN, the service only, outbound); for IKEv2, L2TP and PPTP the server's UDP/TCP ports, ESP and GRE, any program; for SSTP its one TCP port, `svchost.exe` only | connect (+ recv for UDP and IP protocols) of its family |
//! | 13 | permit | name sets, split DNS: this computer's own DNS servers, port 53, UDP or TCP, the service only | all four |
//! | 13 | permit | a reachable VPN's LUID, its DNS servers, port 53, UDP or TCP, the service only | all four |
//! | 13 | permit | a reachable VPN's LUID, those of its DNS servers that Windows asks for that VPN's names alone, port 53, UDP or TCP, the DNS Client service only | connect v4/v6 |
//! | 13 | permit | Tailscale's LUID and networks, port 53, UDP or TCP, `tailscaled.exe` as LocalSystem | connect v4/v6 |
//! | 12 | block | remote port 53, 853, 5353, 5355 (off-tunnel DNS, DoT, mDNS, LLMNR) | connect v4/v6 |
//! | 12 | block | everything of Windows' DNS Client service, whose lookups over HTTPS use neither a fixed port nor always the resolver's own address | connect v4/v6 |
//! | 12 | block | name sets: learned tunnel-ruled addresses | all four |
//! | 13 | permit | sign-in window: this network's DNS servers, port 53, UDP or TCP, the service as LocalSystem only | all four |
//! | 11 | permit | DHCPv4 (UDP 68→67), DHCPv6 (UDP 546→547), NDP (ICMPv6 133–137) | connect + recv |
//! | 11 | permit | a reachable VPN's LUID and the networks pinned at connect | all four |
//! | 10 | block | the LUID of every other VPN found | all four |
//! | 9 | permit | remote address in a local network the user left off the tunnel | connect + recv |
//! | 9 | permit | name sets: learned direct-ruled addresses | all four |
//! | 9 | permit | sign-in window: the sites' looked-up addresses, TCP port 443, any program | connect v4/v6 |
//! | 9 | permit | UDP or TCP of `tailscaled.exe` as LocalSystem, while Tailscale is kept reachable | connect v4/v6 |
//! | 1 | block | remote address in the protected set (split mode) | connect + recv |
//! | 0 | block | everything (full tunnel) | all four |
//! | 0 | block | everything | IP forward v4/v6 |
//!
//! The blocks on the tunnel stand from before it has an address until the next
//! one's replace them, or the release. Windows judges a flow where it began, so
//! the replies to what this computer sent pass them, and ICMP errors have a
//! layer of their own.
//!
//! A block in any sublayer beats a permit in ours, so this only ever narrows
//! what Windows Firewall or other products allow. It does not override them.
//!
//! Lockdown ("Block traffic without VPN") is a second, standing guard with
//! its own provider and sublayer ([`standing`]). It lets everything through
//! while a session's guard is armed, which then decides alone, and only as long
//! as the service's process runs.
//!
//! The other VPNs ([`Others`]) are those found when the session connected. A
//! program is its full path, which only administrators can write to: a copy
//! elsewhere has another application ID. A reachable VPN of any other
//! program gets no permit for its own packets outside the tunnel.
//!
//! The name sets ([`NameSets`]) change while connected, as the DNS forwarder
//! learns addresses. They carry a mark in their provider data, so each
//! change replaces exactly them; releasing the guard removes them with the
//! rest.
//!
//! A web sign-in's window ([`SignInPasses`]) has a dynamic session of its
//! own, so its filters go with the service even when the guard stays.
//!
//! # Lifetime: the important decision
//!
//! [`Persistence::UntilReboot`] (the default here) opens a **non-dynamic**
//! session, so the filters survive a crash of the service, like the Linux
//! guard survives SIGKILL. They are not `FWPM_FILTER_FLAG_PERSISTENT`, so a
//! reboot (or BFE restart) clears them, also like nftables. Recovery after a
//! crash must call [`remove_owned`] through an authorized "Restore
//! networking" or a journaled recovery; until then the machine stays blocked.
//!
//! [`Persistence::Dynamic`] (`FWPM_SESSION_FLAG_DYNAMIC`, what
//! wireguard-windows uses) removes everything when the engine handle closes,
//! including on a crash. It is simpler and can never strand a user offline,
//! but it **does not** give the Linux "retained after controller failure"
//! guarantee. Which one ships is a qualification decision (docs/windows.md).

use super::net;
use crate::{
    bounded::within,
    left_permits,
    other_vpns::{Reachable, SystemLookups},
    remote_access_windows::DNS_CLIENT_SID,
    sign_in_windows::{self, Pass},
};
use ipnet::IpNet;
use mastervpn_core::connection::model::FailureCode;
use std::{
    collections::BTreeSet,
    io, mem,
    net::{IpAddr, SocketAddr},
    path::Path,
    ptr,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            Ndis::NET_LUID_LH,
            WindowsFilteringPlatform::{
                FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB,
                FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
                FWP_CONDITION_VALUE0_0, FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL,
                FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_NOT_EQUAL,
                FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
                FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
                FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID,
                FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_INTERFACE_INDEX,
                FWPM_CONDITION_IP_ARRIVAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_ADDRESS,
                FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
                FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
                FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_NONE, FWPM_FILTER_FLAG_PERSISTENT,
                FWPM_FILTER0, FWPM_FILTER0_0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_INBOUND_IPPACKET_V4,
                FWPM_LAYER_INBOUND_IPPACKET_V6, FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6,
                FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC,
                FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0,
                FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
                FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
                FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0,
                FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
                FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
            },
        },
        Networking::WinSock::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

pub(super) mod standing;
pub(super) use standing::local_system;

/// MasterVPN's WFP provider for a session's guard. Never reuse for anything else.
pub const PROVIDER_KEY: GUID = GUID::from_u128(0xd12e9fa5_9bd8_42c8_b567_4ee9fbb11994);
/// MasterVPN's WFP sublayer for a session's guard.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0xa987ce89_b0f7_49af_bcde_f706308642cd);

/// Who owns a set of filters: a provider and its sublayer.
struct Owner {
    provider: GUID,
    sublayer: GUID,
    sublayer_weight: u16,
    description: &'static str,
    /// The provider and sublayer survive reboots, so persistent filters can
    /// use them.
    persistent: bool,
}

/// A session's guard: gone at a reboot, like the Linux nftables guard.
const SESSION: Owner = Owner {
    provider: PROVIDER_KEY,
    sublayer: SUBLAYER_KEY,
    sublayer_weight: u16::MAX,
    description: "MasterVPN traffic protection",
    persistent: false,
};

/// `FWP_E_ALREADY_EXISTS`.
const ALREADY_EXISTS: u32 = 0x8032_0009;
/// `FWP_E_FILTER_NOT_FOUND`.
const FILTER_NOT_FOUND: u32 = 0x8032_0003;
/// `FWP_E_SUBLAYER_NOT_FOUND`, `FWP_E_PROVIDER_NOT_FOUND`.
const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;

#[derive(Clone, Copy)]
struct Layer {
    key: GUID,
    v6: bool,
    /// Outbound (`ALE_AUTH_CONNECT`) rather than inbound (`ALE_AUTH_RECV_ACCEPT`).
    connect: bool,
}

const LAYERS: [Layer; 4] = [
    Layer {
        key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        v6: false,
        connect: true,
    },
    Layer {
        key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        v6: true,
        connect: true,
    },
    Layer {
        key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        v6: false,
        connect: false,
    },
    Layer {
        key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        v6: true,
        connect: false,
    },
];

/// Where every packet that arrives is judged, before any connection it is
/// part of.
const PACKET_LAYERS: [Layer; 2] = [
    Layer {
        key: FWPM_LAYER_INBOUND_IPPACKET_V4,
        v6: false,
        connect: false,
    },
    Layer {
        key: FWPM_LAYER_INBOUND_IPPACKET_V6,
        v6: true,
        connect: false,
    },
];

/// Where a packet that is not this computer's own is judged, on its way from
/// one interface to another. Ports, programs and loopback are unknown here.
const FORWARD_LAYERS: [Layer; 2] = [
    Layer {
        key: FWPM_LAYER_IPFORWARD_V4,
        v6: false,
        connect: false,
    },
    Layer {
        key: FWPM_LAYER_IPFORWARD_V6,
        v6: true,
        connect: false,
    },
];

/// Every layer that may hold a filter of ours.
fn every_layer() -> impl Iterator<Item = Layer> {
    LAYERS
        .into_iter()
        .chain(PACKET_LAYERS)
        .chain(FORWARD_LAYERS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Persistence {
    Dynamic,
    UntilReboot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Block everything that does not use the tunnel (full tunnel).
    Full,
    /// Block only these destinations off the tunnel (split tunnel). Includes
    /// `RoutePlan::blocked()` (IPv6 blocked because the tunnel lacks it).
    Protected(Vec<IpNet>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    /// An IP protocol without ports, such as GRE (47); the endpoint's port
    /// is ignored.
    Ip(u8),
}

/// A VPN server the guard lets through outside the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub transport: Transport,
    /// When set, only sockets of this program (its WFP application ID, from
    /// [`application_id`]) may reach the server. WireGuardNT's sockets are
    /// kernel sockets with no application, so WireGuard leaves this unset.
    pub application: Option<Vec<u8>>,
    /// When set, only sockets of this account, as a security descriptor only
    /// it passes ([`standing::account`]). The account then reaches nothing but
    /// this server and loopback, whatever else is let out.
    pub account: Option<Vec<u8>>,
}

impl Endpoint {
    pub fn wireguard(address: SocketAddr) -> Self {
        Self {
            address,
            transport: Transport::Udp,
            application: None,
            account: None,
        }
    }
}

/// The longest naming a program may take.
const NAMING_LIMIT: Duration = Duration::from_secs(5);

/// The WFP application ID of a program, for an endpoint permit scoped to it.
/// Whether Windows opens the program for it, and so may wait for another
/// user's oplock, is not documented.
pub fn application_id(path: &Path) -> io::Result<Vec<u8>> {
    let name = wide(&path.to_string_lossy());
    within(NAMING_LIMIT, super::store::interrupt, move || {
        named_application(&name)
    })
}

/// `name` must be NUL-terminated.
fn named_application(name: &[u16]) -> io::Result<Vec<u8>> {
    let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
    // SAFETY: NUL-terminated path; the OS allocates `blob`, freed below.
    check(unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) })?;
    if blob.is_null() {
        return Err(io::Error::other("WFP returned no application ID"));
    }
    // SAFETY: `blob` holds `size` bytes at `data`.
    let id = unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec() };
    // SAFETY: the OS allocated `blob`, freed once and not used after.
    unsafe { FwpmFreeMemory0((&mut blob as *mut *mut FWP_BYTE_BLOB).cast()) };
    if id.is_empty() {
        return Err(io::Error::other("WFP returned an empty application ID"));
    }
    Ok(id)
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub scope: Scope,
    /// VPN servers whose transport stays allowed outside the tunnel.
    pub endpoints: Vec<Endpoint>,
    /// Local networks the user chose to leave off the tunnel.
    pub local: Vec<IpNet>,
    pub others: Others,
    /// The other end of the tunnel may connect to this computer.
    pub incoming: bool,
}

impl Policy {
    /// The addresses of the session's servers.
    fn servers(&self) -> Vec<IpNet> {
        self.endpoints
            .iter()
            .map(|endpoint| IpNet::from(endpoint.address.ip()))
            .collect()
    }
}

/// The other VPNs a session found, and whose sockets their permits match.
#[derive(Clone, Debug, Default)]
pub struct Others {
    pub tunnels: Vec<OtherTunnel>,
    /// The service's application ID.
    pub service: Vec<u8>,
    /// `tailscaled.exe`'s application ID, while Tailscale is kept reachable
    /// and its service is what it seems.
    pub tailscaled: Option<Vec<u8>>,
    /// The security descriptor only LocalSystem passes.
    pub system: Vec<u8>,
}

impl Others {
    /// The LUID of the kept VPN that `rule` permits something for. Tailscale's
    /// own packets name no interface, but are only right while its is there.
    fn permitted_for(&self, rule: &Rule) -> Option<u64> {
        if rule.name != TAILSCALE_PACKETS {
            return rule.permitted_interface();
        }
        self.tunnels
            .iter()
            .find(|tunnel| tunnel.tailscale)
            .map(|tunnel| tunnel.luid)
    }
}

#[derive(Clone, Debug)]
pub struct OtherTunnel {
    pub luid: u64,
    /// Whether it may be any user's ([`BlockedTunnel::untrusted`]).
    pub untrusted: bool,
    pub tailscale: bool,
    /// `None`: nothing leaves through it.
    pub open: Option<Reachable>,
}

/// Another VPN's tunnel that nothing leaves through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedTunnel {
    pub luid: u64,
    /// Whether it may be any user's, whose routes Windows follows: the session's
    /// own packets to its server are blocked on it too.
    pub untrusted: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("Filters from an earlier MasterVPN session are still installed.")]
    Retained,
    #[error("The Windows Filtering Platform refused a change.")]
    Platform(#[from] io::Error),
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

struct Engine(HANDLE);

// SAFETY: a Base Filtering Engine session handle has no thread affinity; the
// API is RPC to BFE. Users serialize their transactions (`NameSets` sits
// behind a mutex).
unsafe impl Send for Engine {}

/// Provider data that marks a name-set filter.
const NAMES_MARK: u8 = b'N';
/// Provider data that marks a permit on another VPN's interface.
const OTHER_VPN_MARK: u8 = b'V';
/// Provider data that marks a permit on the session's own interface.
const TUNNEL_MARK: u8 = b'T';
/// Provider data that marks a sign-in window's filter.
const WINDOW_MARK: u8 = b'W';

/// The permit for what Tailscale's service sends outside the tunnel.
const TAILSCALE_PACKETS: &str = "MasterVPN permit Tailscale's own packets";

/// The block of what this computer forwards for others.
const FORWARDED: &str = "MasterVPN block forwarded traffic";

impl Engine {
    fn open(persistence: Persistence) -> io::Result<Self> {
        // SAFETY: an all-zero session is valid; only flags are set.
        let mut session: FWPM_SESSION0 = unsafe { mem::zeroed() };
        if persistence == Persistence::Dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        // Fail rather than wait forever on a transaction another process holds.
        session.txnWaitTimeoutInMSec = 5_000;
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: local engine, Windows authentication, valid pointers.
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        Ok(Self(handle))
    }

    /// Apply `change` atomically: all filters appear together or none do.
    fn transaction<T>(&self, change: impl FnOnce(&Self) -> io::Result<T>) -> io::Result<T> {
        // SAFETY: valid engine handle.
        check(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        match change(self) {
            Ok(value) => {
                // SAFETY: valid engine handle with the transaction begun above.
                check(unsafe { FwpmTransactionCommit0(self.0) })?;
                Ok(value)
            }
            Err(error) => {
                // SAFETY: valid engine handle with the transaction begun above.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(error)
            }
        }
    }

    fn ensure_provider_and_sublayer(&self, owner: &Owner) -> io::Result<()> {
        let mut name = wide("MasterVPN");
        let mut description = wide(owner.description);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        // SAFETY: all-zero structures are valid; pointers outlive the calls.
        let mut provider: FWPM_PROVIDER0 = unsafe { mem::zeroed() };
        provider.providerKey = owner.provider;
        provider.displayData = display;
        if owner.persistent {
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        }
        // SAFETY: valid engine handle; `provider` and the strings it names outlive the call.
        match unsafe { FwpmProviderAdd0(self.0, &provider, ptr::null_mut()) } {
            0 | ALREADY_EXISTS => {}
            code => check(code)?,
        }
        let mut provider_key = owner.provider;
        // SAFETY: an all-zero sublayer is valid.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { mem::zeroed() };
        sublayer.subLayerKey = owner.sublayer;
        sublayer.displayData = display;
        sublayer.providerKey = &mut provider_key;
        sublayer.weight = owner.sublayer_weight;
        if owner.persistent {
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        }
        // SAFETY: valid engine handle; `sublayer` and what it names outlive the call.
        match unsafe { FwpmSubLayerAdd0(self.0, &sublayer, ptr::null_mut()) } {
            0 | ALREADY_EXISTS => Ok(()),
            code => check(code),
        }
    }

    /// Adds a session guard's filter, with `mark` if it is a permit that may
    /// not outlive who watches it.
    fn add(&self, rule: &Rule, mark: u8) -> io::Result<u64> {
        let mark = rule.watched().then_some(mark);
        self.add_filter(&SESSION, rule, mark, false)
    }

    /// Adds `rule` as `owner`'s filter, carrying `mark` as its provider data,
    /// kept across reboots when `persistent`.
    fn add_filter(
        &self,
        owner: &Owner,
        rule: &Rule,
        mark: Option<u8>,
        persistent: bool,
    ) -> io::Result<u64> {
        let mut mark_byte = [mark.unwrap_or_default()];
        let mut storage = Storage::default();
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = rule
            .conditions
            .iter()
            .map(|condition| storage.condition(condition))
            .collect();
        let mut name = wide(rule.name);
        let mut provider_key = owner.provider;
        // SAFETY: an all-zero filter is valid; every pointer below outlives the call.
        let mut filter: FWPM_FILTER0 = unsafe { mem::zeroed() };
        filter.displayData.name = name.as_mut_ptr();
        filter.flags = if persistent {
            FWPM_FILTER_FLAG_PERSISTENT
        } else {
            FWPM_FILTER_FLAG_NONE
        };
        filter.providerKey = &mut provider_key;
        filter.providerData = if mark.is_some() {
            FWP_BYTE_BLOB {
                size: 1,
                data: mark_byte.as_mut_ptr(),
            }
        } else {
            FWP_BYTE_BLOB {
                size: 0,
                data: ptr::null_mut(),
            }
        };
        filter.layerKey = rule.layer.key;
        filter.subLayerKey = owner.sublayer;
        let mut exact_weight = rule.exact_weight();
        filter.weight = match &mut exact_weight {
            Some(weight) => FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 { uint64: weight },
            },
            None => FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: rule.weight },
            },
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        filter.action = FWPM_ACTION0 {
            r#type: rule.action,
            Anonymous: FWPM_ACTION0_0 {
                // SAFETY: an all-zero GUID is valid; neither action reads it.
                filterType: unsafe { mem::zeroed() },
            },
        };
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        let mut id = 0u64;
        // SAFETY: valid engine handle; `filter`, `exact_weight` and `storage`
        // with its values outlive the call.
        check(unsafe { FwpmFilterAdd0(self.0, &filter, ptr::null_mut(), &mut id) })?;
        drop(storage);
        Ok(id)
    }

    fn delete(&self, id: u64) -> io::Result<()> {
        // SAFETY: valid engine handle.
        match unsafe { FwpmFilterDeleteById0(self.0, id) } {
            0 | FILTER_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// Deletes the session guard's filters `ids` together and reads back that
    /// they are gone.
    fn withdraw(&self, ids: &BTreeSet<u64>) -> io::Result<()> {
        self.transaction(|engine| ids.iter().try_for_each(|id| engine.delete(*id)))?;
        if self.owned()?.iter().any(|id| ids.contains(id)) {
            return Err(io::Error::other("a withdrawn permit is still there"));
        }
        Ok(())
    }

    /// IDs of every filter of a session's guard, in every layer.
    fn owned(&self) -> io::Result<Vec<u64>> {
        self.owned_by(&SESSION, |_| true)
    }

    /// IDs of a session guard's filters that carry `mark`.
    fn marked(&self, mark: u8) -> io::Result<Vec<u64>> {
        self.owned_by(&SESSION, |filter| {
            filter.providerData.size == 1
                && !filter.providerData.data.is_null()
                // SAFETY: one byte, as `size` says.
                && unsafe { *filter.providerData.data } == mark
        })
    }

    /// IDs of `owner`'s filters that `keep` selects, in every layer.
    fn owned_by(
        &self,
        owner: &Owner,
        keep: impl Fn(&FWPM_FILTER0) -> bool,
    ) -> io::Result<Vec<u64>> {
        let mut ids = Vec::new();
        for layer in every_layer() {
            let mut provider_key = owner.provider;
            // SAFETY: an all-zero template is valid.
            let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { mem::zeroed() };
            template.providerKey = &mut provider_key;
            template.layerKey = layer.key;
            template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
            template.actionMask = u32::MAX;
            let mut handle: HANDLE = ptr::null_mut();
            // SAFETY: valid engine handle; `template` and its key outlive the call.
            check(unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, &mut handle) })?;
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut returned = 0u32;
                // SAFETY: valid engine and enumeration handles, and valid out-pointers.
                let code =
                    unsafe { FwpmFilterEnum0(self.0, handle, 64, &mut entries, &mut returned) };
                if code != 0 {
                    // SAFETY: the enumeration handle made above, closed once.
                    unsafe { FwpmFilterDestroyEnumHandle0(self.0, handle) };
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
                // SAFETY: `returned` filter pointers.
                unsafe {
                    for index in 0..returned as usize {
                        let filter = &**entries.add(index);
                        if keep(filter) {
                            ids.push(filter.filterId);
                        }
                    }
                    if !entries.is_null() {
                        FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast());
                    }
                }
                if returned < 64 {
                    break;
                }
            }
            // SAFETY: the enumeration handle made above, closed once.
            unsafe { FwpmFilterDestroyEnumHandle0(self.0, handle) };
        }
        Ok(ids)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: valid handle, closed once. For a dynamic session this also
        // removes every object it added.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Condition {
    LocalInterface(u64),
    /// The interface the packet came in by, whichever holds its address.
    ArrivalInterface(u64),
    LocalAddress(IpAddr),
    /// The packet's interface has another index than this.
    OtherInterface(u32),
    NotLoopback,
    /// `FWPM_CONDITION_ALE_APP_ID`: the program that owns the socket.
    Application(Vec<u8>),
    /// `FWPM_CONDITION_ALE_USER_ID`: the socket's user passes an access
    /// check against this self-relative security descriptor.
    User(Vec<u8>),
    Loopback,
    RemoteNetwork(IpNet),
    RemotePort(u16),
    LocalPort(u16),
    Protocol(u8),
    /// ICMP type shares the local-port field (`FWPM_CONDITION_ICMP_TYPE`).
    IcmpType(u16),
}

/// Keeps condition values that WFP receives by pointer alive until the
/// filter is added.
// Boxes, not plain Vec elements: WFP holds raw pointers to each value, which
// must not move when a later push reallocates the Vec.
#[derive(Default)]
#[allow(clippy::vec_box)]
struct Storage {
    u64s: Vec<Box<u64>>,
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    bytes: Vec<Box<[u8]>>,
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
}

impl Storage {
    fn condition(&mut self, condition: &Condition) -> FWPM_FILTER_CONDITION0 {
        let (field, match_type, r#type, value) = match condition {
            Condition::LocalInterface(luid) | Condition::ArrivalInterface(luid) => {
                let mut boxed = Box::new(*luid);
                let pointer: *mut u64 = &mut *boxed;
                self.u64s.push(boxed);
                (
                    if matches!(condition, Condition::LocalInterface(_)) {
                        FWPM_CONDITION_IP_LOCAL_INTERFACE
                    } else {
                        FWPM_CONDITION_IP_ARRIVAL_INTERFACE
                    },
                    FWP_MATCH_EQUAL,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 { uint64: pointer },
                )
            }
            Condition::Application(id) => {
                let mut bytes: Box<[u8]> = id.clone().into_boxed_slice();
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: bytes.len() as u32,
                    data: bytes.as_mut_ptr(),
                });
                let pointer: *mut FWP_BYTE_BLOB = &mut *blob;
                self.bytes.push(bytes);
                self.blobs.push(blob);
                (
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: pointer },
                )
            }
            Condition::User(descriptor) => {
                let mut bytes: Box<[u8]> = descriptor.clone().into_boxed_slice();
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: bytes.len() as u32,
                    data: bytes.as_mut_ptr(),
                });
                let pointer: *mut FWP_BYTE_BLOB = &mut *blob;
                self.bytes.push(bytes);
                self.blobs.push(blob);
                (
                    FWPM_CONDITION_ALE_USER_ID,
                    FWP_MATCH_EQUAL,
                    FWP_SECURITY_DESCRIPTOR_TYPE,
                    FWP_CONDITION_VALUE0_0 { sd: pointer },
                )
            }
            Condition::OtherInterface(index) => (
                FWPM_CONDITION_INTERFACE_INDEX,
                FWP_MATCH_NOT_EQUAL,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: *index },
            ),
            Condition::Loopback | Condition::NotLoopback => (
                FWPM_CONDITION_FLAGS,
                if matches!(condition, Condition::Loopback) {
                    FWP_MATCH_FLAGS_ALL_SET
                } else {
                    FWP_MATCH_FLAGS_NONE_SET
                },
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            ),
            Condition::LocalAddress(address) => {
                let network = Condition::RemoteNetwork(IpNet::from(*address));
                return FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    ..self.condition(&network)
                };
            }
            Condition::RemoteNetwork(IpNet::V4(network)) => {
                // WFP takes IPv4 addresses and masks in host byte order.
                let mut boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(network.network()),
                    mask: u32::from(network.netmask()),
                });
                let pointer: *mut FWP_V4_ADDR_AND_MASK = &mut *boxed;
                self.v4.push(boxed);
                (
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: pointer,
                    },
                )
            }
            Condition::RemoteNetwork(IpNet::V6(network)) => {
                let mut boxed = Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: network.network().octets(),
                    prefixLength: network.prefix_len(),
                });
                let pointer: *mut FWP_V6_ADDR_AND_MASK = &mut *boxed;
                self.v6.push(boxed);
                (
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: pointer,
                    },
                )
            }
            Condition::RemotePort(port) => (
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: *port },
            ),
            Condition::LocalPort(port) | Condition::IcmpType(port) => (
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: *port },
            ),
            Condition::Protocol(protocol) => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: *protocol },
            ),
        };
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: match_type,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type,
                Anonymous: value,
            },
        }
    }
}

struct Rule {
    name: &'static str,
    layer: Layer,
    weight: u8,
    action: FWP_ACTION_TYPE,
    /// Conditions on the same field are ORed by WFP; different fields are ANDed.
    conditions: Vec<Condition>,
}

fn loopback_rule(layer: Layer) -> Rule {
    Rule {
        name: "MasterVPN permit loopback",
        layer,
        weight: 14,
        action: FWP_ACTION_PERMIT,
        conditions: vec![Condition::Loopback],
    }
}

/// DHCP and, for IPv6, neighbor discovery: the link keeps its address.
fn link_rules(layer: Layer) -> Vec<Rule> {
    let (client, server) = if layer.v6 { (546, 547) } else { (68, 67) };
    let mut rules = vec![Rule {
        name: "MasterVPN permit DHCP",
        layer,
        weight: 11,
        action: FWP_ACTION_PERMIT,
        conditions: vec![
            Condition::Protocol(IPPROTO_UDP as u8),
            Condition::LocalPort(client),
            Condition::RemotePort(server),
        ],
    }];
    if layer.v6 {
        let mut conditions = vec![Condition::Protocol(IPPROTO_ICMPV6 as u8)];
        // Router solicitation/advertisement, neighbor solicitation/advertisement, redirect.
        conditions.extend((133..=137).map(Condition::IcmpType));
        rules.push(Rule {
            name: "MasterVPN permit neighbor discovery",
            layer,
            weight: 11,
            action: FWP_ACTION_PERMIT,
            conditions,
        });
    }
    rules
}

/// Blocks everything in `layer` that no other rule permits.
fn block_all(layer: Layer, name: &'static str) -> Rule {
    Rule {
        name,
        layer,
        weight: 0,
        action: FWP_ACTION_BLOCK,
        conditions: Vec::new(),
    }
}

/// Conditions for the `networks` of the layer's family.
fn remote_networks(layer: Layer, networks: &[IpNet]) -> Vec<Condition> {
    networks
        .iter()
        .filter(|network| matches!(network, IpNet::V6(_)) == layer.v6)
        .map(|network| Condition::RemoteNetwork(*network))
        .collect()
}

/// The permit for `local` networks of the layer's family, if there are any.
fn local_rule(layer: Layer, local: &[IpNet], weight: u8) -> Option<Rule> {
    let conditions = remote_networks(layer, local);
    (!conditions.is_empty()).then_some(Rule {
        name: "MasterVPN permit local networks",
        layer,
        weight,
        action: FWP_ACTION_PERMIT,
        conditions,
    })
}

/// Drops what arrives for one of the tunnel's `addresses` on an interface
/// other than the tunnel's.
fn arrival_rules(index: u32, addresses: &[IpAddr]) -> Vec<Rule> {
    PACKET_LAYERS
        .into_iter()
        .filter_map(|layer| {
            let mut conditions: Vec<Condition> = addresses
                .iter()
                .filter(|address| address.is_ipv6() == layer.v6)
                .map(|address| Condition::LocalAddress(*address))
                .collect();
            if conditions.is_empty() {
                return None;
            }
            conditions.extend([Condition::OtherInterface(index), Condition::NotLoopback]);
            Some(Rule {
                name: "MasterVPN block the tunnel's address on other interfaces",
                layer,
                weight: 14,
                action: FWP_ACTION_BLOCK,
                conditions,
            })
        })
        .collect()
}

/// Drops what begins at the other end of the tunnel, router advertisements
/// included, above every permit but loopback's.
fn unasked_rules(luid: u64) -> Vec<Rule> {
    LAYERS
        .into_iter()
        .filter(|layer| !layer.connect)
        .flat_map(|layer| {
            [
                Condition::LocalInterface(luid),
                Condition::ArrivalInterface(luid),
            ]
            .map(|interface| Rule {
                name: "MasterVPN block connections from the tunnel",
                layer,
                weight: 14,
                action: FWP_ACTION_BLOCK,
                conditions: vec![interface, Condition::NotLoopback],
            })
        })
        .collect()
}

/// The name of the permits of [`incoming_rules`].
const INCOMING_CONNECTIONS: &str = "MasterVPN permit connections from the tunnel";

/// Lets in TCP, UDP and pings that begin at the other end of the tunnel and are
/// for one of its `addresses`: above [`unasked_rules`] only, and below what
/// blocks a helper's account ([`Rule::exact_weight`]). Windows' own firewall
/// still decides about each.
fn incoming_rules(luid: u64, addresses: &[IpAddr]) -> Vec<Rule> {
    const ECHO: u16 = 8;
    const ECHO_V6: u16 = 128;
    let mut rules = Vec::new();
    for layer in LAYERS.into_iter().filter(|layer| !layer.connect) {
        let own: Vec<Condition> = addresses
            .iter()
            .filter(|address| address.is_ipv6() == layer.v6)
            .map(|address| Condition::LocalAddress(*address))
            .collect();
        if own.is_empty() {
            continue;
        }
        let (icmp, echo) = if layer.v6 {
            (IPPROTO_ICMPV6, ECHO_V6)
        } else {
            (IPPROTO_ICMP, ECHO)
        };
        for kind in [
            vec![
                Condition::Protocol(IPPROTO_TCP as u8),
                Condition::Protocol(IPPROTO_UDP as u8),
            ],
            vec![Condition::Protocol(icmp as u8), Condition::IcmpType(echo)],
        ] {
            let mut conditions = vec![
                Condition::LocalInterface(luid),
                Condition::ArrivalInterface(luid),
            ];
            conditions.extend(own.iter().cloned());
            conditions.extend(kind);
            rules.push(Rule {
                name: INCOMING_CONNECTIONS,
                layer,
                weight: 14,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
    }
    rules
}

/// The rules installed when protection is armed, before any adapter exists.
/// `dns_client` is the security descriptor only [`DNS_CLIENT_SID`] passes.
fn base_rules(policy: &Policy, dns_client: &[u8]) -> Vec<Rule> {
    let mut rules = Vec::new();
    for layer in LAYERS {
        let v6 = layer.v6;
        rules.push(loopback_rule(layer));
        for account in policy.endpoints.iter().filter_map(|e| e.account.as_ref()) {
            rules.push(Rule {
                name: "MasterVPN block all else of a VPN helper's account",
                layer,
                // What arrives has no permit of the account's own, and this is
                // above the one for incoming connections.
                weight: if layer.connect { 14 } else { 15 },
                action: FWP_ACTION_BLOCK,
                conditions: vec![Condition::User(account.clone()), Condition::NotLoopback],
            });
        }
        for endpoint in policy
            .endpoints
            .iter()
            .filter(|e| e.address.is_ipv6() == v6)
        {
            // A TCP connection is authorized once, outbound; UDP replies are
            // also checked inbound.
            if endpoint.transport == Transport::Tcp && !layer.connect {
                continue;
            }
            let (protocol, port) = match endpoint.transport {
                Transport::Udp => (IPPROTO_UDP as u8, Some(endpoint.address.port())),
                Transport::Tcp => (IPPROTO_TCP as u8, Some(endpoint.address.port())),
                Transport::Ip(protocol) => (protocol, None),
            };
            let mut conditions = vec![Condition::RemoteNetwork(IpNet::from(endpoint.address.ip()))];
            conditions.extend(port.map(Condition::RemotePort));
            conditions.push(Condition::Protocol(protocol));
            if let Some(application) = &endpoint.application {
                conditions.push(Condition::Application(application.clone()));
            }
            if let Some(account) = &endpoint.account {
                conditions.push(Condition::User(account.clone()));
            }
            rules.push(Rule {
                name: "MasterVPN permit VPN server",
                layer,
                // Above the block of all else of its account.
                weight: if endpoint.account.is_some() { 15 } else { 13 },
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
        if layer.connect {
            rules.push(Rule {
                name: "MasterVPN block off-tunnel DNS",
                layer,
                weight: 12,
                action: FWP_ACTION_BLOCK,
                conditions: [53, 853, 5353, 5355]
                    .into_iter()
                    .map(Condition::RemotePort)
                    .collect(),
            });
            rules.push(Rule {
                name: "MasterVPN block Windows' lookups outside the tunnel",
                layer,
                weight: 12,
                action: FWP_ACTION_BLOCK,
                conditions: vec![Condition::User(dns_client.to_vec())],
            });
        }
        rules.extend(link_rules(layer));
        rules.extend(local_rule(layer, &policy.local, 9));
        rules.extend(other_vpn_rules(layer, &policy.others, &policy.servers()));
        match &policy.scope {
            Scope::Full => rules.push(block_all(layer, "MasterVPN block outside the tunnel")),
            Scope::Protected(protected) => {
                let conditions = remote_networks(layer, protected);
                if !conditions.is_empty() {
                    rules.push(Rule {
                        name: "MasterVPN block protected destinations outside the tunnel",
                        layer,
                        weight: 1,
                        action: FWP_ACTION_BLOCK,
                        conditions,
                    });
                }
            }
        }
    }
    rules.extend(FORWARD_LAYERS.map(|layer| block_all(layer, FORWARDED)));
    rules
}

/// Port 53 over UDP and TCP.
fn dns_port() -> [Condition; 3] {
    [
        Condition::RemotePort(53),
        Condition::Protocol(IPPROTO_UDP as u8),
        Condition::Protocol(IPPROTO_TCP as u8),
    ]
}

fn hosts(addresses: &[IpAddr]) -> Vec<IpNet> {
    addresses.iter().copied().map(IpNet::from).collect()
}

impl Rule {
    /// Whether it is a permit that is only right while its session is looked
    /// after: one on an interface, or Tailscale's outside the tunnel.
    fn watched(&self) -> bool {
        self.permitted_interface().is_some() || self.name == TAILSCALE_PACKETS
    }

    /// Its place where the 16 steps of `weight` do not suffice. Windows gives a
    /// filter some weight within its step, each 2^60 wide; this is the end of
    /// step 14, above every filter there and below step 15.
    fn exact_weight(&self) -> Option<u64> {
        const STEP: u64 = 1 << 60;
        (self.name == INCOMING_CONNECTIONS).then_some(15 * STEP - 1)
    }

    /// The LUID of the interface it lets packets through, if it names one.
    fn permitted_interface(&self) -> Option<u64> {
        if self.action != FWP_ACTION_PERMIT {
            return None;
        }
        self.conditions
            .iter()
            .find_map(|condition| match condition {
                Condition::LocalInterface(luid) => Some(*luid),
                _ => None,
            })
    }
}

/// Blocks a tunnel, below what is permitted of a kept one. The permit for our
/// `servers` goes before that and names no interface, so on a tunnel that may
/// be any user's they are blocked above it. That rule names the servers: a
/// LUID is given out again, and may become that of our own next link.
fn blocked_tunnel(layer: Layer, tunnel: BlockedTunnel, servers: &[IpNet]) -> Vec<Rule> {
    let interface = Condition::LocalInterface(tunnel.luid);
    let mut rules = vec![Rule {
        name: "MasterVPN block another VPN",
        layer,
        weight: 10,
        action: FWP_ACTION_BLOCK,
        conditions: vec![interface.clone()],
    }];
    let mut conditions = remote_networks(layer, servers);
    if tunnel.untrusted && !conditions.is_empty() {
        conditions.push(interface);
        rules.push(Rule {
            name: "MasterVPN block the VPN server through another VPN",
            layer,
            weight: 14,
            action: FWP_ACTION_BLOCK,
            conditions,
        });
    }
    rules
}

/// The other VPNs' filters: each tunnel is blocked but for the networks and
/// DNS servers pinned for a reachable one.
fn other_vpn_rules(layer: Layer, others: &Others, servers: &[IpNet]) -> Vec<Rule> {
    let mut rules = Vec::new();
    for tunnel in &others.tunnels {
        let blocked = BlockedTunnel {
            luid: tunnel.luid,
            untrusted: tunnel.untrusted,
        };
        rules.extend(blocked_tunnel(layer, blocked, servers));
        let Some(open) = &tunnel.open else {
            continue;
        };
        for chunk in remote_networks(layer, &open.networks).chunks(SET_CHUNK) {
            let mut conditions = vec![Condition::LocalInterface(tunnel.luid)];
            conditions.extend_from_slice(chunk);
            rules.push(Rule {
                name: "MasterVPN permit another VPN's networks",
                layer,
                weight: 11,
                action: FWP_ACTION_PERMIT,
                conditions: conditions.clone(),
            });
            // MagicDNS asks a tailnet's own DNS servers from this process.
            if let Some(tailscaled) = &others.tailscaled
                && tunnel.tailscale
                && layer.connect
            {
                conditions.extend(dns_port());
                conditions.push(Condition::Application(tailscaled.clone()));
                conditions.push(Condition::User(others.system.clone()));
                rules.push(Rule {
                    name: "MasterVPN permit Tailscale's lookups in its network",
                    layer,
                    weight: 13,
                    action: FWP_ACTION_PERMIT,
                    conditions,
                });
            }
        }
        let mut conditions = remote_networks(layer, &hosts(&open.resolvers));
        if !conditions.is_empty() {
            conditions.push(Condition::LocalInterface(tunnel.luid));
            conditions.extend(dns_port());
            conditions.push(Condition::Application(others.service.clone()));
            rules.push(Rule {
                name: "MasterVPN permit another VPN's DNS servers to the service",
                layer,
                weight: 13,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
    }
    // Tailscale's own packets to its servers and peers. The DNS block above
    // it leaves out ports 53, 853, 5353 and 5355.
    if let Some(tailscaled) = &others.tailscaled
        && layer.connect
    {
        rules.push(Rule {
            name: TAILSCALE_PACKETS,
            layer,
            weight: 9,
            action: FWP_ACTION_PERMIT,
            conditions: vec![
                Condition::Protocol(IPPROTO_UDP as u8),
                Condition::Protocol(IPPROTO_TCP as u8),
                Condition::Application(tailscaled.clone()),
                Condition::User(others.system.clone()),
            ],
        });
    }
    rules
}

/// Lets Windows' DNS Client ask a kept VPN's DNS servers on its interface.
/// `dns_client` is the security descriptor only [`DNS_CLIENT_SID`] passes.
fn lookup_rules(lookups: &[SystemLookups], dns_client: &[u8]) -> Vec<Rule> {
    let mut rules = Vec::new();
    // The blocks it goes before are on outbound connections alone.
    for layer in LAYERS.into_iter().filter(|layer| layer.connect) {
        for SystemLookups { luid, servers } in lookups {
            let mut conditions = remote_networks(layer, &hosts(servers));
            if conditions.is_empty() {
                continue;
            }
            conditions.push(Condition::LocalInterface(*luid));
            conditions.extend(dns_port());
            conditions.push(Condition::User(dns_client.to_vec()));
            rules.push(Rule {
                name: "MasterVPN permit another VPN's DNS servers to Windows' DNS Client",
                layer,
                weight: 13,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
    }
    rules
}

/// `dns_only` are the session's resolvers inside another VPN's networks.
fn tunnel_rules(luid: u64, dns_only: &[IpAddr]) -> Vec<Rule> {
    let mut rules = Vec::new();
    for layer in LAYERS.into_iter().filter(|layer| layer.connect) {
        rules.push(Rule {
            name: "MasterVPN permit tunnel interface",
            layer,
            weight: 13,
            action: FWP_ACTION_PERMIT,
            conditions: vec![Condition::LocalInterface(luid)],
        });
        let mut conditions = remote_networks(layer, &hosts(dns_only));
        if conditions.is_empty() {
            continue;
        }
        conditions.push(Condition::LocalInterface(luid));
        rules.push(Rule {
            name: "MasterVPN block all but DNS to a resolver in another VPN's network",
            layer,
            weight: 14,
            action: FWP_ACTION_BLOCK,
            conditions: conditions.clone(),
        });
        conditions.extend(dns_port());
        rules.push(Rule {
            name: "MasterVPN permit DNS to a resolver in another VPN's network",
            layer,
            weight: 15,
            action: FWP_ACTION_PERMIT,
            conditions,
        });
    }
    rules
}

/// An armed guard. Dropping it does **not** release protection for
/// [`Persistence::UntilReboot`]; call [`Guard::release`].
pub struct Guard {
    engine: Engine,
    base: Vec<u64>,
    tunnel: Vec<u64>,
    /// The permits among `tunnel`.
    tunnel_permits: BTreeSet<u64>,
    /// The addresses `tunnel` protects.
    addresses: Vec<IpAddr>,
    incoming: bool,
    /// The LUID of a kept VPN and a filter that permits something on it, or
    /// Tailscale's own packets. These are in `base` too.
    kept: Vec<(u64, u64)>,
    /// What Windows' DNS Client may ask kept VPNs; `None` until a full check
    /// of this attempt has decided it.
    lookups: Option<Vec<SystemLookups>>,
    /// The filters for `lookups`. These are in `base` and `kept` too.
    lookup_permits: BTreeSet<u64>,
    /// The security descriptor only the DNS Client passes.
    dns_client: Vec<u8>,
    /// LUIDs of tunnels that appeared after the guard was armed.
    late: Vec<u64>,
    /// The session's servers.
    servers: Vec<IpNet>,
}

impl Guard {
    /// Arm protection. Refuses if an earlier session's filters remain, so the
    /// caller reports `recoveryRequired` instead of stacking guards.
    pub fn arm(policy: &Policy, persistence: Persistence) -> Result<Self, GuardError> {
        let engine = Engine::open(persistence)?;
        if !engine.owned()?.is_empty() {
            return Err(GuardError::Retained);
        }
        let dns_client = standing::account(DNS_CLIENT_SID)?;
        let rules = base_rules(policy, &dns_client);
        let base = engine.transaction(|engine| {
            engine.ensure_provider_and_sublayer(&SESSION)?;
            rules
                .iter()
                .map(|rule| engine.add(rule, OTHER_VPN_MARK))
                .collect::<io::Result<Vec<_>>>()
        })?;
        let kept = rules
            .iter()
            .zip(&base)
            .filter_map(|(rule, id)| Some((policy.others.permitted_for(rule)?, *id)))
            .collect();
        Ok(Self {
            engine,
            base,
            tunnel: Vec::new(),
            tunnel_permits: BTreeSet::new(),
            addresses: Vec::new(),
            incoming: policy.incoming,
            kept,
            lookups: None,
            lookup_permits: BTreeSet::new(),
            dns_client,
            late: Vec::new(),
            servers: policy.servers(),
        })
    }

    /// Before the (new) tunnel adapter has its `addresses`: they are reached
    /// only through it, and nothing that begins at its other end comes in.
    /// Atomically replaces every filter for an earlier adapter from a guarded
    /// retry, so protection never lapses. Nothing is permitted yet.
    pub fn protect_tunnel(&mut self, luid: NET_LUID_LH, addresses: &[IpAddr]) -> io::Result<()> {
        let mut rules = unasked_rules(net::luid_value(luid));
        rules.extend(arrival_rules(net::index_of(luid)?, addresses));
        let old = self.tunnel.clone();
        self.tunnel = self.engine.transaction(|engine| {
            let added = rules
                .iter()
                .map(|rule| engine.add(rule, TUNNEL_MARK))
                .collect::<io::Result<Vec<_>>>()?;
            for id in &old {
                engine.delete(*id)?;
            }
            Ok(added)
        })?;
        self.tunnel_permits.clear();
        self.addresses = addresses.to_vec();
        Ok(())
    }

    /// Lets this computer's traffic out through the adapter that
    /// [`Self::protect_tunnel`] was called for. Only DNS reaches the `dns_only`
    /// resolvers through it. With `Policy::incoming`, connections to its own
    /// addresses come in.
    pub fn permit_tunnel(&mut self, luid: NET_LUID_LH, dns_only: &[IpAddr]) -> io::Result<()> {
        if self.tunnel.is_empty() || !self.tunnel_permits.is_empty() {
            return Err(io::Error::other("not a tunnel that was just protected"));
        }
        let mut rules = tunnel_rules(net::luid_value(luid), dns_only);
        if self.incoming {
            // The server chose the addresses. With one of another interface it
            // would reach what listens on that alone.
            let others = net::addresses_beside(luid)?;
            if self.addresses.iter().any(|own| others.contains(own)) {
                return Err(io::Error::other(
                    "another interface has the tunnel's address, so incoming connections cannot be allowed",
                ));
            }
            rules.extend(incoming_rules(net::luid_value(luid), &self.addresses));
        }
        let added = self.engine.transaction(|engine| {
            rules
                .iter()
                .map(|rule| engine.add(rule, TUNNEL_MARK))
                .collect::<io::Result<Vec<_>>>()
        })?;
        self.tunnel_permits = rules
            .iter()
            .zip(&added)
            .filter_map(|(rule, id)| rule.permitted_interface().map(|_| *id))
            .collect();
        self.tunnel.extend(added);
        Ok(())
    }

    /// Blocks other VPNs' tunnels that were not there at connect.
    pub fn block_new(&mut self, tunnels: &[BlockedTunnel]) -> io::Result<()> {
        let new: Vec<BlockedTunnel> = tunnels
            .iter()
            .filter(|tunnel| !self.late.contains(&tunnel.luid))
            .copied()
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let added = self.engine.transaction(|engine| {
            new.iter()
                .flat_map(|tunnel| LAYERS.map(|layer| (layer, *tunnel)))
                .flat_map(|(layer, tunnel)| blocked_tunnel(layer, tunnel, &self.servers))
                .map(|rule| engine.add(&rule, OTHER_VPN_MARK))
                .collect::<io::Result<Vec<_>>>()
        })?;
        self.base.extend(added);
        self.late.extend(new.iter().map(|tunnel| tunnel.luid));
        Ok(())
    }

    /// Lets Windows' DNS Client ask exactly `lookups`, but nothing on an
    /// interface whose permits were withdrawn. Returns whether that is new.
    pub fn permit_lookups(&mut self, mut lookups: Vec<SystemLookups>) -> io::Result<bool> {
        lookups.retain(|vpn| self.permits(vpn.luid));
        if self.lookups.as_ref() == Some(&lookups) {
            return Ok(false);
        }
        self.withdraw_lookups()?;
        let rules = lookup_rules(&lookups, &self.dns_client);
        let added = self.engine.transaction(|engine| {
            rules
                .iter()
                .map(|rule| engine.add(rule, OTHER_VPN_MARK))
                .collect::<io::Result<Vec<_>>>()
        })?;
        self.kept.extend(
            rules
                .iter()
                .zip(&added)
                .filter_map(|(rule, id)| Some((rule.permitted_interface()?, *id))),
        );
        self.base.extend(&added);
        self.lookup_permits = added.into_iter().collect();
        self.lookups = Some(lookups);
        Ok(true)
    }

    /// Withdraws what [`permit_lookups`](Self::permit_lookups) let through.
    pub fn withdraw_lookups(&mut self) -> io::Result<()> {
        self.delete(self.lookup_permits.clone())?;
        self.lookups = None;
        Ok(())
    }

    /// Deletes our filters `ids`, reads back that they are gone and forgets
    /// them. After an error the next call tries again.
    fn delete(&mut self, ids: BTreeSet<u64>) -> io::Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        self.engine.withdraw(&ids)?;
        self.base.retain(|id| !ids.contains(id));
        self.tunnel.retain(|id| !ids.contains(id));
        self.kept.retain(|(_, id)| !ids.contains(id));
        for permits in [&mut self.tunnel_permits, &mut self.lookup_permits] {
            permits.retain(|id| !ids.contains(id));
        }
        Ok(())
    }

    /// The permits of the kept VPNs with the interfaces `luids`.
    fn permits_on(&self, luids: &[u64]) -> BTreeSet<u64> {
        self.kept
            .iter()
            .filter(|(luid, _)| luids.contains(luid))
            .map(|(_, id)| *id)
            .collect()
    }

    /// Whether a kept VPN still has its permits.
    pub fn permits(&self, luid: u64) -> bool {
        self.kept.iter().any(|(kept, _)| *kept == luid)
    }

    /// Withdraws every permit of the kept VPNs with the interfaces `luids`,
    /// Tailscale's own packets included, for the rest of the session, and
    /// reads back that they are gone and the rest is there.
    /// The block on each stays, so nothing passes on an adapter that gets one.
    pub fn withdraw(&mut self, luids: &[u64]) -> io::Result<()> {
        let lost = self.permits_on(luids);
        if lost.is_empty() {
            return Ok(());
        }
        self.delete(lost)?;
        if !self.whole()? {
            return Err(io::Error::other("the guard differs after the change"));
        }
        Ok(())
    }

    /// Withdraws the permits on the session's own adapter, before it goes. The
    /// blocks of [`Self::protect_tunnel`] stay until the next adapter's replace
    /// them, or the release: the adapter still has its addresses.
    pub fn revoke_tunnel(&mut self) -> io::Result<()> {
        self.delete(self.tunnel_permits.clone())
    }

    /// Every filter we added is still present and ours. An added filter
    /// cannot be changed, only deleted, so its ID stands for its content; the
    /// provider tells it from another's after BFE restarted its count.
    pub fn whole(&self) -> io::Result<bool> {
        let owned: BTreeSet<u64> = self.engine.owned()?.into_iter().collect();
        Ok(self
            .base
            .iter()
            .chain(&self.tunnel)
            .all(|id| owned.contains(id)))
    }

    /// [`Self::whole`]; a guard that cannot be read is not.
    pub fn verify(&self) -> bool {
        self.whole().unwrap_or_else(unread)
    }

    /// Explicit release after safe cleanup (user Disconnect).
    pub fn release(self) -> io::Result<()> {
        remove_all(&self.engine, &SESSION)
    }
}

/// What [`left_permits::withdraw`] takes out of a guard in one transaction.
pub enum Part {
    Tunnel,
    Lookups,
    /// The kept VPN with this interface.
    Kept(u64),
}

impl left_permits::Permits for Guard {
    type Part = Part;

    fn parts(&self) -> Vec<Part> {
        let luids: BTreeSet<u64> = self.kept.iter().map(|(luid, _)| *luid).collect();
        let mut parts = Vec::new();
        if !self.tunnel_permits.is_empty() {
            parts.push(Part::Tunnel);
        }
        if !self.lookup_permits.is_empty() {
            parts.push(Part::Lookups);
        }
        parts.extend(luids.into_iter().map(Part::Kept));
        parts
    }

    async fn take_out(&mut self, part: Part) -> io::Result<()> {
        match part {
            Part::Tunnel => self.revoke_tunnel(),
            Part::Lookups => self.withdraw_lookups(),
            Part::Kept(luid) => self.delete(self.permits_on(&[luid])),
        }
    }
}

/// Addresses per name-set filter: WFP ORs conditions on one field.
const SET_CHUNK: usize = 512;

/// The name sets' filters for `sets`: learned tunnel-ruled addresses blocked
/// off the tunnel, learned direct ones permitted, and under split DNS this
/// computer's own DNS servers permitted on port 53 to the service only.
fn name_rules(sets: &crate::names::state::GuardSets, application: &[u8]) -> Vec<Rule> {
    let mut rules = Vec::new();
    for layer in LAYERS {
        let family = |addresses: &[IpAddr]| -> Vec<IpAddr> {
            addresses
                .iter()
                .filter(|address| address.is_ipv6() == layer.v6)
                .copied()
                .collect()
        };
        for chunk in family(&sets.tunnel).chunks(SET_CHUNK) {
            rules.push(Rule {
                name: "MasterVPN block learned tunnel addresses outside the tunnel",
                layer,
                weight: 12,
                action: FWP_ACTION_BLOCK,
                conditions: chunk
                    .iter()
                    .map(|address| Condition::RemoteNetwork(IpNet::from(*address)))
                    .collect(),
            });
        }
        for chunk in family(&sets.direct).chunks(SET_CHUNK) {
            rules.push(Rule {
                name: "MasterVPN permit learned direct addresses",
                layer,
                weight: 9,
                action: FWP_ACTION_PERMIT,
                conditions: chunk
                    .iter()
                    .map(|address| Condition::RemoteNetwork(IpNet::from(*address)))
                    .collect(),
            });
        }
        let resolvers = family(&sets.resolvers);
        if !resolvers.is_empty() {
            let mut conditions: Vec<Condition> = resolvers
                .iter()
                .map(|address| Condition::RemoteNetwork(IpNet::from(*address)))
                .collect();
            conditions.extend(dns_port());
            conditions.push(Condition::Application(application.to_vec()));
            rules.push(Rule {
                name: "MasterVPN permit this computer's DNS servers to the service",
                layer,
                weight: 13,
                action: FWP_ACTION_PERMIT,
                conditions,
            });
        }
    }
    rules
}

/// The guard's name sets, kept beside it by the DNS forwarder's host. Their
/// filters outlive a crash with the guard's and go with its release.
pub struct NameSets {
    engine: Engine,
    application: Vec<u8>,
    /// How many filters the last replacement installed.
    installed: usize,
}

impl NameSets {
    /// `application` is the service's WFP application ID: only its sockets
    /// may reach this computer's own DNS servers.
    pub fn open(persistence: Persistence, application: Vec<u8>) -> io::Result<Self> {
        Ok(Self {
            engine: Engine::open(persistence)?,
            application,
            installed: 0,
        })
    }

    /// Replaces every name-set filter, an earlier attempt's included, with
    /// ones for `sets`, in one transaction.
    pub fn replace(&mut self, sets: &crate::names::state::GuardSets) -> io::Result<()> {
        let rules = name_rules(sets, &self.application);
        self.engine.transaction(|engine| {
            for id in engine.marked(NAMES_MARK)? {
                engine.delete(id)?;
            }
            for rule in &rules {
                engine.add_filter(&SESSION, rule, Some(NAMES_MARK), false)?;
            }
            Ok(())
        })?;
        self.installed = rules.len();
        Ok(())
    }

    /// The name sets' filters are all still there.
    pub fn verify(&self) -> bool {
        self.engine
            .marked(NAMES_MARK)
            .is_ok_and(|ids| ids.len() == self.installed)
    }
}

/// The filters for `pass`, in the layers of its addresses' families.
fn pass_rules(pass: &Pass, service: &[u8], system: &[u8]) -> Vec<Rule> {
    let addresses = hosts(&pass.addresses);
    let mut rules = Vec::new();
    for layer in LAYERS {
        // As for an endpoint: TCP is authorized once, outbound.
        if !pass.udp && !layer.connect {
            continue;
        }
        let mut conditions = remote_networks(layer, &addresses);
        if conditions.is_empty() {
            continue;
        }
        conditions.push(Condition::RemotePort(pass.port));
        conditions.push(Condition::Protocol(IPPROTO_TCP as u8));
        if pass.udp {
            conditions.push(Condition::Protocol(IPPROTO_UDP as u8));
        }
        if pass.service_only {
            conditions.push(Condition::Application(service.to_vec()));
            conditions.push(Condition::User(system.to_vec()));
        }
        rules.push(Rule {
            name: if pass.service_only {
                "MasterVPN permit sign-in lookups to the service"
            } else {
                "MasterVPN permit sign-in sites"
            },
            layer,
            weight: pass.weight,
            action: FWP_ACTION_PERMIT,
            conditions,
        });
    }
    rules
}

/// The filters of an open sign-in window, beside the session's guard. They
/// are dynamic, unlike the guard's: gone when this is dropped or the service
/// ends, however it does.
pub struct SignInPasses {
    engine: Engine,
    service: Vec<u8>,
    system: Vec<u8>,
    installed: BTreeSet<u64>,
}

impl SignInPasses {
    /// Lets the service ask `servers`. `service` is its WFP application ID.
    pub fn open(servers: &[IpAddr], service: Vec<u8>) -> io::Result<Self> {
        let mut passes = Self {
            engine: Engine::open(Persistence::Dynamic)?,
            service,
            system: local_system()?,
            installed: BTreeSet::new(),
        };
        passes.add(&sign_in_windows::lookups(servers))?;
        Ok(passes)
    }

    fn add(&mut self, pass: &Pass) -> io::Result<()> {
        let rules = pass_rules(pass, &self.service, &self.system);
        let added = self.engine.transaction(|engine| {
            rules
                .iter()
                .map(|rule| engine.add_filter(&SESSION, rule, Some(WINDOW_MARK), false))
                .collect::<io::Result<Vec<_>>>()
        })?;
        self.installed.extend(added);
        Ok(())
    }
}

impl sign_in_windows::Filters for SignInPasses {
    fn admit(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
        self.add(&sign_in_windows::pages(addresses))
    }

    fn intact(&self) -> bool {
        self.engine
            .marked(WINDOW_MARK)
            .is_ok_and(|ids| ids.into_iter().collect::<BTreeSet<_>>() == self.installed)
    }
}

/// Whether a sign-in window's filter is there, whoever's window it is.
pub fn sign_in_passes_left() -> io::Result<bool> {
    let engine = Engine::open(Persistence::Dynamic)?;
    Ok(!engine.marked(WINDOW_MARK)?.is_empty())
}

/// Removes every filter `owner` has, then its sublayer and provider.
fn remove_all(engine: &Engine, owner: &Owner) -> io::Result<()> {
    // Name the failing call: BFE's codes alone do not say which one it was.
    let step = |what: &'static str| {
        move |error: io::Error| io::Error::new(error.kind(), format!("{what}: {error}"))
    };
    engine.transaction(|engine| {
        for id in engine
            .owned_by(owner, |_| true)
            .map_err(step("enumerating filters"))?
        {
            engine.delete(id).map_err(step("deleting a filter"))?;
        }
        // SAFETY: valid engine handle and key.
        match unsafe { FwpmSubLayerDeleteByKey0(engine.0, &owner.sublayer) } {
            0 | SUBLAYER_NOT_FOUND => {}
            code => check(code).map_err(step("deleting the sublayer"))?,
        }
        // SAFETY: valid engine handle and key.
        match unsafe { FwpmProviderDeleteByKey0(engine.0, &owner.provider) } {
            0 | PROVIDER_NOT_FOUND => Ok(()),
            code => check(code).map_err(step("deleting the provider")),
        }
    })
}

/// "Restore networking": remove every filter, the sublayer and the provider
/// of a session's guard left by a crashed or replaced service. Touches
/// nothing else, lockdown's standing guard included.
pub fn remove_owned() -> io::Result<()> {
    // A dynamic session may not delete objects added by a non-dynamic one
    // (FWP_E_DYNAMIC_SESSION_IN_PROGRESS), which is how the guard is armed.
    remove_all(&Engine::open(Persistence::UntilReboot)?, &SESSION)
}

/// Takes the permits on interfaces, the session's own and other VPNs', and
/// those for Tailscale's packets out of a guard that an ended service left:
/// nobody watches those interfaces, and Windows gives their LUIDs out again.
pub fn revoke_left() -> io::Result<()> {
    // Not dynamic, as in `remove_owned`.
    let engine = Engine::open(Persistence::UntilReboot)?;
    let mut left = engine.marked(OTHER_VPN_MARK)?;
    left.extend(engine.marked(TUNNEL_MARK)?);
    engine.withdraw(&left.into_iter().collect())
}

/// Takes the same out of the guard of a session that nobody watches any more.
/// If that fails, or without a guard object (a restarted service), out of
/// whatever filters there are, over a connection of its own.
pub async fn withdraw_permits(guard: Option<&mut Guard>) -> io::Result<()> {
    let Some(guard) = guard else {
        return revoke_left();
    };
    let Err(error) = left_permits::withdraw(guard).await else {
        return Ok(());
    };
    revoke_left().map_err(|again| io::Error::other(format!("{error}; then {again}")))
}

/// How many filters of ours there are, of a session's guard and lockdown's.
pub fn left() -> io::Result<usize> {
    let engine = Engine::open(Persistence::Dynamic)?;
    Ok(engine.owned()?.len() + standing::count(&engine)?)
}

/// Whether an attempt may connect, the first or a retry, once what an earlier one
/// left of its interface has `ended`. That can take long, so only then it asks
/// whether the guard is whole: nothing connects outside it.
pub fn begin_attempt(
    ended: io::Result<()>,
    guarded: impl FnOnce() -> bool,
) -> Result<(), FailureCode> {
    ended.map_err(|error| {
        crate::log_error!("engine", "Removing the previous attempt failed: {error}");
        FailureCode::CleanupIncomplete
    })?;
    if guarded() {
        Ok(())
    } else {
        Err(FailureCode::ProtectionLost)
    }
}

/// The guard as armed; without a guard object (a restarted service), that
/// filters remain.
pub fn intact(guard: Option<&Guard>) -> bool {
    match guard {
        Some(guard) => guard.verify(),
        None => retained().unwrap_or_else(unread),
    }
}

fn unread(error: io::Error) -> bool {
    crate::log_error!("guard", "The guard's filters could not be read: {error}");
    false
}

/// What an attempt reports whose guard could not be armed.
pub fn not_armed(error: GuardError) -> FailureCode {
    match error {
        GuardError::Retained => FailureCode::CleanupIncomplete,
        GuardError::Platform(error) => {
            crate::log_error!("guard", "The guard could not be armed: {error}");
            FailureCode::ProtectionLost
        }
    }
}

/// Whether filters from an earlier session are installed (startup recovery).
pub fn retained() -> io::Result<bool> {
    Ok(!Engine::open(Persistence::Dynamic)?.owned()?.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn same(one: &Layer, other: &Layer) -> bool {
        let fields = |key: GUID| (key.data1, key.data2, key.data3, key.data4);
        fields(one.key) == fields(other.key)
    }

    /// Stands for the security descriptor only Windows' DNS Client passes.
    const DNS_CLIENT_ONLY: [u8; 1] = [9];

    fn endpoint_rules(policy: &Policy) -> Vec<(bool, bool, Vec<Condition>)> {
        base_rules(policy, &DNS_CLIENT_ONLY)
            .into_iter()
            .filter(|rule| rule.weight == 13)
            .map(|rule| (rule.layer.v6, rule.layer.connect, rule.conditions))
            .collect()
    }

    fn policy(endpoints: Vec<Endpoint>) -> Policy {
        Policy {
            scope: Scope::Full,
            endpoints,
            local: Vec::new(),
            others: Others::default(),
            incoming: false,
        }
    }

    #[test]
    fn an_attempt_begins_only_behind_a_whole_guard_and_after_the_last_one_ended() {
        assert_eq!(begin_attempt(Ok(()), || true), Ok(()));
        assert_eq!(
            begin_attempt(Ok(()), || false),
            Err(FailureCode::ProtectionLost)
        );
        assert_eq!(
            begin_attempt(Err(io::Error::other("held")), || true),
            Err(FailureCode::CleanupIncomplete)
        );
    }

    #[test]
    fn nothing_is_forwarded_whatever_else_is_permitted() {
        let split = Scope::Protected(vec!["198.51.100.0/24".parse().unwrap()]);
        for scope in [Scope::Full, split] {
            let policy = Policy {
                scope,
                local: vec!["192.0.2.0/24".parse().unwrap()],
                others: others(Some(vec![7]), true),
                ..policy(vec![Endpoint::wireguard(
                    "192.0.2.10:51820".parse().unwrap(),
                )])
            };
            let sets = crate::names::state::GuardSets {
                direct: vec!["203.0.113.7".parse().unwrap()],
                ..Default::default()
            };
            let mut rules = base_rules(&policy, &DNS_CLIENT_ONLY);
            rules.extend(tunnel_rules(3, &[]));
            rules.extend(name_rules(&sets, &[1]));
            for forward in FORWARD_LAYERS {
                let found: Vec<&Rule> = rules
                    .iter()
                    .filter(|rule| same(&rule.layer, &forward))
                    .collect();
                assert_eq!(found.len(), 1);
                assert_eq!(found[0].action, FWP_ACTION_BLOCK);
                assert!(found[0].conditions.is_empty());
                // Released and recovered with the rest.
                assert!(every_layer().any(|layer| same(&layer, &forward)));
            }
        }
    }

    #[test]
    fn wireguard_endpoints_permit_udp_both_ways_for_any_program() {
        let rules = endpoint_rules(&policy(vec![Endpoint::wireguard(
            "192.0.2.10:51820".parse().unwrap(),
        )]));
        assert_eq!(rules.len(), 2);
        for (v6, _, conditions) in &rules {
            assert!(!v6);
            assert_eq!(
                conditions,
                &vec![
                    Condition::RemoteNetwork("192.0.2.10/32".parse().unwrap()),
                    Condition::RemotePort(51820),
                    Condition::Protocol(IPPROTO_UDP as u8),
                ]
            );
        }
        assert!(rules.iter().any(|rule| rule.1) && rules.iter().any(|rule| !rule.1));
    }

    #[test]
    fn openvpn_endpoints_are_scoped_to_the_service() {
        let application = vec![1, 2, 3, 4];
        let tcp = endpoint_rules(&policy(vec![Endpoint {
            address: "[2001:db8::1]:443".parse().unwrap(),
            transport: Transport::Tcp,
            application: Some(application.clone()),
            account: None,
        }]));
        // TCP: outbound authorization only, IPv6 layer only.
        assert_eq!(tcp.len(), 1);
        assert!(tcp[0].0 && tcp[0].1);
        assert!(tcp[0].2.contains(&Condition::Protocol(IPPROTO_TCP as u8)));
        assert!(
            tcp[0]
                .2
                .contains(&Condition::Application(application.clone()))
        );
        let udp = endpoint_rules(&policy(vec![Endpoint {
            address: "198.51.100.1:1194".parse().unwrap(),
            transport: Transport::Udp,
            application: Some(application.clone()),
            account: None,
        }]));
        assert_eq!(udp.len(), 2);
        assert!(udp.iter().all(|rule| {
            rule.2
                .contains(&Condition::Application(application.clone()))
        }));
    }

    #[test]
    fn an_endpoint_can_be_one_programs_run_by_one_account() {
        let user = standing::account("S-1-5-21-1-2-3-1001").unwrap();
        assert_ne!(user, standing::account("S-1-5-21-9-2-3-1001").unwrap());
        assert_ne!(user, standing::local_system().unwrap());
        let endpoint = Endpoint {
            address: "192.0.2.10:443".parse().unwrap(),
            transport: Transport::Tcp,
            application: Some(vec![1, 2]),
            account: Some(user.clone()),
        };
        let split = Scope::Protected(vec!["198.51.100.0/24".parse().unwrap()]);
        for scope in [Scope::Full, split] {
            let policy = Policy {
                scope,
                local: vec!["203.0.113.0/24".parse().unwrap()],
                ..policy(vec![endpoint.clone()])
            };
            let rules = base_rules(&policy, &DNS_CLIENT_ONLY);
            let (above, below): (Vec<_>, Vec<_>) = rules
                .iter()
                .filter(|rule| rule.conditions.contains(&Condition::User(user.clone())))
                .partition(|rule| rule.action == FWP_ACTION_PERMIT);
            // Whatever is selected, nothing else leaves or reaches it, in any
            // layer and over any protocol.
            assert_eq!(below.len(), LAYERS.len());
            for layer in LAYERS {
                assert!(below.iter().any(|rule| {
                    (rule.layer.v6, rule.layer.connect) == (layer.v6, layer.connect)
                }));
            }
            assert!(below.iter().all(|rule| {
                rule.weight == if rule.layer.connect { 14 } else { 15 }
                    && rule.conditions == [Condition::User(user.clone()), Condition::NotLoopback]
            }));
            // Loopback aside, every other permit is below that block.
            assert!(rules.iter().all(|rule| {
                rule.action != FWP_ACTION_PERMIT
                    || rule.weight < 14
                    || rule.conditions == [Condition::Loopback]
                    || rule.conditions.contains(&Condition::User(user.clone()))
            }));
            assert_eq!((above.len(), above[0].weight), (1, 15));
            assert!(above[0].layer.connect && !above[0].layer.v6);
            // Each on a field of its own, so all of them must hold.
            assert_eq!(
                above[0].conditions,
                [
                    Condition::RemoteNetwork("192.0.2.10/32".parse().unwrap()),
                    Condition::RemotePort(443),
                    Condition::Protocol(IPPROTO_TCP as u8),
                    Condition::Application(vec![1, 2]),
                    Condition::User(user.clone()),
                ]
            );
        }
        // Nor does what is permitted later: the tunnel, or a sign-in's pages.
        assert!(tunnel_rules(7, &[]).iter().all(|rule| rule.weight < 14));
        // Incoming connections are only permitted where the block is at 15.
        assert!(
            incoming_rules(7, &["10.8.0.2".parse().unwrap()])
                .iter()
                .all(|rule| rule.weight == 14 && !rule.layer.connect)
        );
    }

    #[test]
    fn ip_protocol_endpoints_match_no_port_in_both_directions() {
        let rules = endpoint_rules(&policy(vec![Endpoint {
            address: "192.0.2.10:0".parse().unwrap(),
            transport: Transport::Ip(47),
            application: None,
            account: None,
        }]));
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|rule| rule.1) && rules.iter().any(|rule| !rule.1));
        for (_, _, conditions) in rules {
            assert_eq!(
                conditions,
                vec![
                    Condition::RemoteNetwork("192.0.2.10/32".parse().unwrap()),
                    Condition::Protocol(47),
                ]
            );
        }
    }

    #[test]
    fn the_endpoint_permit_outranks_the_dns_block() {
        let policy = policy(vec![Endpoint::wireguard("192.0.2.10:53".parse().unwrap())]);
        let rules = base_rules(&policy, &DNS_CLIENT_ONLY);
        let permit = rules.iter().find(|rule| rule.weight == 13).unwrap();
        let block = rules
            .iter()
            .find(|rule| rule.name == "MasterVPN block off-tunnel DNS")
            .unwrap();
        assert!(permit.weight > block.weight);
    }

    #[test]
    fn windows_own_lookups_leave_through_the_tunnel_alone() {
        let resolver: IpAddr = "192.0.2.53".parse().unwrap();
        let split = Scope::Protected(vec!["198.51.100.0/24".parse().unwrap()]);
        for scope in [Scope::Full, split] {
            let policy = Policy {
                scope,
                // The resolver's own network is left off the tunnel.
                local: vec!["192.0.2.0/24".parse().unwrap()],
                others: others(Some(vec![7]), true),
                ..policy(Vec::new())
            };
            let rules = base_rules(&policy, &DNS_CLIENT_ONLY);
            let blocks: Vec<&Rule> = rules
                .iter()
                .filter(|rule| {
                    rule.conditions
                        .contains(&Condition::User(DNS_CLIENT_ONLY.to_vec()))
                })
                .collect();
            // Both families, whatever the address and port.
            assert_eq!(blocks.len(), 2);
            assert!(blocks[0].layer.v6 != blocks[1].layer.v6);
            for block in blocks {
                assert!(block.layer.connect && block.action == FWP_ACTION_BLOCK);
                assert_eq!(block.conditions.len(), 1);
                // Loopback, where the forwarder listens, and the tunnel
                // outrank it. Of the other permits only those for one
                // program do.
                assert!(loopback_rule(block.layer).weight > block.weight);
                assert!(tunnel_rules(3, &[])[0].weight > block.weight);
                assert!(rules.iter().all(|rule| {
                    rule.action != FWP_ACTION_PERMIT
                        || rule.weight < block.weight
                        || rule.conditions.iter().any(|condition| {
                            matches!(condition, Condition::Loopback | Condition::Application(_))
                        })
                }));
            }
            // Neither do addresses learned for direct names or a sign-in's pages.
            let sets = crate::names::state::GuardSets {
                direct: vec![resolver],
                ..Default::default()
            };
            assert!(name_rules(&sets, &[1]).iter().all(|rule| rule.weight < 12));
            assert!(sign_in_windows::pages(&[resolver]).weight < 12);
        }
        // WFP takes the descriptor made for it.
        assert!(!standing::account(DNS_CLIENT_SID).unwrap().is_empty());
    }

    #[test]
    fn name_sets_rank_against_the_guard_and_stay_bounded() {
        let address = |text: &str| -> IpAddr { text.parse().unwrap() };
        let sets = crate::names::state::GuardSets {
            tunnel: (0..600u32)
                .map(|n| IpAddr::from(std::net::Ipv4Addr::from(0xc612_0000 + n)))
                .collect(),
            direct: vec![address("203.0.113.7"), address("2001:db8::7")],
            resolvers: vec![address("192.0.2.53")],
        };
        let rules = name_rules(&sets, &[1, 2, 3]);
        // 600 IPv4 addresses: two filters in each of the two IPv4 layers.
        let tunnel: Vec<_> = rules.iter().filter(|rule| rule.weight == 12).collect();
        assert_eq!(tunnel.len(), 4);
        assert!(tunnel.iter().all(|rule| !rule.layer.v6
            && rule.action == FWP_ACTION_BLOCK
            && rule.conditions.len() <= SET_CHUNK));
        // Direct addresses outrank the guard's blocks but not its DNS block
        // or another VPN's.
        let direct: Vec<_> = rules.iter().filter(|rule| rule.weight == 9).collect();
        assert_eq!(direct.len(), 4);
        assert!(direct.iter().all(|rule| rule.action == FWP_ACTION_PERMIT));
        // The resolver permit outranks the DNS block, for the service only.
        let resolvers: Vec<_> = rules.iter().filter(|rule| rule.weight == 13).collect();
        assert_eq!(resolvers.len(), 2);
        assert!(resolvers.iter().all(|rule| {
            rule.conditions.contains(&Condition::RemotePort(53))
                && rule
                    .conditions
                    .contains(&Condition::Application(vec![1, 2, 3]))
        }));
        assert!(name_rules(&Default::default(), &[1]).is_empty());
    }

    #[test]
    fn a_sign_in_window_opens_https_to_its_sites_and_lookups_to_the_service() {
        let address = |text: &str| -> IpAddr { text.parse().unwrap() };
        let (service, system) = (vec![1, 2], vec![3, 4]);
        let sites = [address("203.0.113.9"), address("2001:db8::9")];
        let pages = pass_rules(&sign_in_windows::pages(&sites), &service, &system);
        // Outbound only, each family in its own layer.
        assert_eq!(pages.len(), 2);
        for (rule, site) in pages.iter().zip(sites) {
            assert!(rule.layer.connect && rule.layer.v6 == site.is_ipv6());
            assert_eq!(rule.action, FWP_ACTION_PERMIT);
            assert_eq!(
                rule.conditions,
                vec![
                    Condition::RemoteNetwork(IpNet::from(site)),
                    Condition::RemotePort(443),
                    Condition::Protocol(IPPROTO_TCP as u8),
                ]
            );
        }
        let lookups = pass_rules(
            &sign_in_windows::lookups(&[address("192.0.2.53")]),
            &service,
            &system,
        );
        assert_eq!(lookups.len(), 2);
        for rule in &lookups {
            assert!(!rule.layer.v6);
            assert_eq!(
                rule.conditions,
                vec![
                    Condition::RemoteNetwork("192.0.2.53/32".parse().unwrap()),
                    Condition::RemotePort(53),
                    Condition::Protocol(IPPROTO_TCP as u8),
                    Condition::Protocol(IPPROTO_UDP as u8),
                    Condition::Application(service.clone()),
                    Condition::User(system.clone()),
                ]
            );
        }
        // The guard's own order: other VPNs and DNS stay blocked for a page,
        // the final block does not hold it; a lookup passes the DNS block.
        let mut full = policy(Vec::new());
        full.others = others(None, false);
        for rule in base_rules(&full, &DNS_CLIENT_ONLY) {
            if rule.action == FWP_ACTION_BLOCK {
                assert_eq!(rule.weight > pages[0].weight, rule.weight > 1);
                assert!(rule.weight < lookups[0].weight);
            }
        }
        assert!(pass_rules(&sign_in_windows::pages(&[]), &service, &system).is_empty());
    }

    fn others(tailscaled: Option<Vec<u8>>, open: bool) -> Others {
        Others {
            tunnels: vec![
                OtherTunnel {
                    luid: 5,
                    untrusted: false,
                    tailscale: true,
                    open: open.then(|| Reachable {
                        networks: vec!["198.51.100.0/24".parse().unwrap()],
                        resolvers: vec!["198.51.100.53".parse().unwrap()],
                    }),
                },
                OtherTunnel {
                    luid: 6,
                    untrusted: false,
                    tailscale: false,
                    open: None,
                },
            ],
            service: vec![1],
            tailscaled,
            system: vec![2],
        }
    }

    fn other_rules(others: &Others) -> Vec<Rule> {
        LAYERS
            .into_iter()
            .flat_map(|layer| other_vpn_rules(layer, others, &[]))
            .collect()
    }

    #[test]
    fn every_other_vpn_is_blocked_but_for_its_pinned_networks() {
        let rules = other_rules(&others(Some(vec![7]), true));
        for luid in [5, 6] {
            let blocks = rules.iter().filter(|rule| {
                rule.action == FWP_ACTION_BLOCK
                    && rule.weight == 10
                    && rule.conditions == [Condition::LocalInterface(luid)]
            });
            assert_eq!(blocks.count(), LAYERS.len());
        }
        let network = Condition::RemoteNetwork("198.51.100.0/24".parse().unwrap());
        for rule in rules
            .iter()
            .filter(|rule| rule.action == FWP_ACTION_PERMIT && rule.weight != 9)
        {
            // Through its own interface, to pinned addresses only.
            assert!(!rule.layer.v6);
            assert!(rule.conditions.contains(&Condition::LocalInterface(5)));
            assert!(rule.conditions.iter().any(|condition| {
                *condition == network
                    || *condition == Condition::RemoteNetwork("198.51.100.53/32".parse().unwrap())
            }));
            // Above the DNS block only for a known program on port 53.
            assert!(
                rule.weight < 12
                    || (rule.conditions.contains(&Condition::RemotePort(53))
                        && rule.conditions.iter().any(|condition| {
                            matches!(condition, Condition::Application(id) if id == &[1] || id == &[7])
                        }))
            );
        }
        // Every permit on an interface can be withdrawn by its LUID.
        for rule in &rules {
            let interface = rule.conditions.contains(&Condition::LocalInterface(5));
            let expected = (rule.action == FWP_ACTION_PERMIT && interface).then_some(5);
            assert_eq!(rule.permitted_interface(), expected);
        }
        // All of a kept VPN's go with it, Tailscale's own packets too, and
        // nothing that blocks does.
        for rule in &rules {
            let expected = (rule.action == FWP_ACTION_PERMIT).then_some(5);
            assert_eq!(others(Some(vec![7]), true).permitted_for(rule), expected);
        }
        // A guard nobody looks after keeps no permit of another VPN.
        for rule in &rules {
            assert_eq!(rule.watched(), rule.action == FWP_ACTION_PERMIT);
        }
        // Nothing opens a blocked one.
        let blocked = other_rules(&others(None, false));
        assert!(blocked.iter().all(|rule| rule.action == FWP_ACTION_BLOCK));
    }

    #[test]
    fn a_tunnel_that_may_be_any_users_does_not_reach_the_vpn_server() {
        let server = Endpoint::wireguard("192.0.2.10:51820".parse().unwrap());
        let mut policy = policy(vec![server]);
        policy.others = others(None, true);
        policy.others.tunnels[1].untrusted = true;
        let rules = base_rules(&policy, &DNS_CLIENT_ONLY);
        let address = Condition::RemoteNetwork("192.0.2.10/32".parse().unwrap());
        let on = |luid| {
            let interface = Condition::LocalInterface(luid);
            rules.iter().filter(move |rule| {
                rule.action == FWP_ACTION_BLOCK && rule.conditions.contains(&interface)
            })
        };
        let blocks: Vec<_> = on(6).filter(|rule| rule.weight != 10).collect();
        // Out and in, in the server's family, above every permit for it.
        assert_eq!(blocks.len(), 2);
        for block in &blocks {
            assert!(!block.layer.v6);
            let conditions = [address.clone(), Condition::LocalInterface(6)];
            assert_eq!(block.conditions, conditions);
            for permit in rules.iter().filter(|rule| {
                rule.action == FWP_ACTION_PERMIT && rule.conditions.contains(&address)
            }) {
                assert!(block.weight > permit.weight);
            }
        }
        // An administrator's VPN may carry the session's own packets.
        assert!(on(5).all(|rule| rule.weight == 10));
        // One that came later is blocked alike.
        let late = BlockedTunnel {
            luid: 7,
            untrusted: true,
        };
        for layer in LAYERS {
            let weights: Vec<u8> = blocked_tunnel(layer, late, &policy.servers())
                .iter()
                .map(|rule| rule.weight)
                .collect();
            let expected: &[u8] = if layer.v6 { &[10] } else { &[10, 14] };
            assert_eq!(weights, expected);
        }
    }

    #[test]
    fn windows_resolver_asks_a_kept_vpns_servers_on_its_interface_alone() {
        let lookups = [SystemLookups {
            luid: 5,
            servers: vec![
                "198.51.100.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ],
        }];
        let permits = lookup_rules(&lookups, &DNS_CLIENT_ONLY);
        assert_eq!(permits.len(), 2);
        for (permit, server) in permits.iter().zip(["198.51.100.53/32", "2001:db8::53/128"]) {
            assert!(permit.layer.connect && permit.action == FWP_ACTION_PERMIT);
            // One server, interface, port and account, over UDP or TCP.
            assert_eq!(
                permit.conditions,
                [
                    Condition::RemoteNetwork(server.parse().unwrap()),
                    Condition::LocalInterface(5),
                    Condition::RemotePort(53),
                    Condition::Protocol(IPPROTO_UDP as u8),
                    Condition::Protocol(IPPROTO_TCP as u8),
                    Condition::User(DNS_CLIENT_ONLY.to_vec()),
                ]
            );
            // Withdrawn with the interface's other permits.
            assert_eq!(permit.permitted_interface(), Some(5));
        }
        assert!(permits[0].layer.v6 != permits[1].layer.v6);
        assert!(lookup_rules(&[], &DNS_CLIENT_ONLY).is_empty());

        let split = Scope::Protected(vec!["198.51.100.0/24".parse().unwrap()]);
        for scope in [Scope::Full, split] {
            for open in [true, false] {
                let policy = Policy {
                    scope: scope.clone(),
                    others: others(Some(vec![7]), open),
                    ..policy(Vec::new())
                };
                let rules = base_rules(&policy, &DNS_CLIENT_ONLY);
                for permit in &permits {
                    // Above both blocks, and above every block that names
                    // the kept VPN's interface.
                    for name in [
                        "MasterVPN block off-tunnel DNS",
                        "MasterVPN block Windows' lookups outside the tunnel",
                        "MasterVPN block another VPN",
                    ] {
                        let mut blocks = rules
                            .iter()
                            .filter(|rule| {
                                rule.name == name
                                    && rule.layer.connect
                                    && rule.layer.v6 == permit.layer.v6
                            })
                            .peekable();
                        assert!(blocks.peek().is_some());
                        assert!(blocks.all(|block| block.weight < permit.weight));
                    }
                }
                // The guard as armed has no such permit.
                assert!(rules.iter().all(|rule| {
                    rule.action == FWP_ACTION_BLOCK
                        || !rule
                            .conditions
                            .contains(&Condition::User(DNS_CLIENT_ONLY.to_vec()))
                }));
            }
        }
    }

    #[test]
    fn only_the_verified_tailscale_service_sends_outside_the_tunnel() {
        let outside = |others: &Others| -> Vec<Rule> {
            other_rules(others)
                .into_iter()
                .filter(|rule| rule.weight == 9)
                .collect()
        };
        assert!(outside(&others(None, true)).is_empty());
        let rules = outside(&others(Some(vec![7]), true));
        assert_eq!(rules.len(), 2);
        for rule in rules {
            assert!(rule.layer.connect);
            assert!(rule.conditions.contains(&Condition::Application(vec![7])));
            assert!(rule.conditions.contains(&Condition::User(vec![2])));
        }
    }

    #[test]
    fn the_tunnels_address_is_reached_through_the_tunnel_alone() {
        let v4: IpAddr = "10.0.0.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::2".parse().unwrap();
        assert!(arrival_rules(7, &[]).is_empty());
        assert_eq!(arrival_rules(7, &[v4]).len(), 1);
        let rules = arrival_rules(7, &[v4, v6]);
        assert_eq!(rules.len(), PACKET_LAYERS.len());
        for (rule, address) in rules.iter().zip([v4, v6]) {
            assert_eq!(rule.layer.v6, address.is_ipv6());
            assert_eq!(rule.action, FWP_ACTION_BLOCK);
            assert_eq!(
                rule.conditions,
                [
                    Condition::LocalAddress(address),
                    Condition::OtherInterface(7),
                    Condition::NotLoopback
                ]
            );
        }
    }

    #[test]
    fn incoming_connections_reach_only_the_tunnels_own_addresses() {
        let v4: IpAddr = "10.8.0.2".parse().unwrap();
        let v6: IpAddr = "2001:db8:8::2".parse().unwrap();
        let rules = incoming_rules(7, &[v4, v6]);
        assert_eq!(rules.len(), 4);
        for (is_v6, address, icmp, echo) in [
            (false, v4, IPPROTO_ICMP as u8, 8),
            (true, v6, IPPROTO_ICMPV6 as u8, 128),
        ] {
            let conditions: Vec<_> = rules
                .iter()
                .filter(|rule| rule.layer.v6 == is_v6)
                .map(|rule| rule.conditions.clone())
                .collect();
            let on_tunnel = [
                Condition::LocalInterface(7),
                Condition::ArrivalInterface(7),
                Condition::LocalAddress(address),
            ];
            let with = |kind: [Condition; 2]| [&on_tunnel[..], &kind].concat();
            assert_eq!(
                conditions,
                [
                    with([
                        Condition::Protocol(IPPROTO_TCP as u8),
                        Condition::Protocol(IPPROTO_UDP as u8),
                    ]),
                    with([Condition::Protocol(icmp), Condition::IcmpType(echo)]),
                ]
            );
        }
        for rule in &rules {
            assert!(!rule.layer.connect && rule.action == FWP_ACTION_PERMIT);
            // Above the whole of step 14 and below step 15.
            assert_eq!(rule.exact_weight(), Some(0xEFFF_FFFF_FFFF_FFFF));
            // Withdrawn with the tunnel's other permits.
            assert_eq!(rule.permitted_interface(), Some(7));
        }
        assert!(
            unasked_rules(7)
                .iter()
                .all(|rule| rule.exact_weight().is_none())
        );
        // A tunnel without a family has nothing to reach in it.
        assert!(incoming_rules(7, &[v4]).iter().all(|rule| !rule.layer.v6));
        assert!(incoming_rules(7, &[]).is_empty());
    }

    #[test]
    fn nothing_that_begins_beyond_the_tunnel_comes_in() {
        let rules = unasked_rules(7);
        for v6 in [false, true] {
            for interface in [Condition::LocalInterface(7), Condition::ArrivalInterface(7)] {
                let wanted = [interface, Condition::NotLoopback];
                assert!(rules.iter().any(|rule| {
                    rule.layer.v6 == v6 && !rule.layer.connect && rule.conditions == wanted
                }));
            }
        }
        assert_eq!(rules.len(), 4);
        // Every permit for what arrives is below it, whatever it is for:
        // servers, DHCP, router discovery, names, a sign-in, another VPN.
        let policy = Policy {
            local: vec!["192.0.2.0/24".parse().unwrap()],
            others: others(Some(vec![7]), true),
            ..policy(vec![Endpoint::wireguard(
                "192.0.2.10:51820".parse().unwrap(),
            )])
        };
        let address: IpAddr = "192.0.2.53".parse().unwrap();
        let sets = crate::names::state::GuardSets {
            direct: vec![address],
            resolvers: vec![address],
            ..Default::default()
        };
        let mut permits = base_rules(&policy, &DNS_CLIENT_ONLY);
        permits.extend(tunnel_rules(7, &[address]));
        permits.extend(name_rules(&sets, &[1]));
        permits.extend(pass_rules(
            &sign_in_windows::lookups(&[address]),
            &[1],
            &[2],
        ));
        for block in &rules {
            assert_eq!((block.action, block.weight), (FWP_ACTION_BLOCK, 14));
            // It is no permit, so it stays when those are withdrawn.
            assert!(!block.watched());
            for permit in permits
                .iter()
                .filter(|rule| rule.action == FWP_ACTION_PERMIT && same(&rule.layer, &block.layer))
            {
                assert!(
                    permit.weight < block.weight || permit.conditions == [Condition::Loopback],
                    "{}",
                    permit.name
                );
            }
        }
    }

    #[test]
    fn a_resolver_in_another_vpns_network_gets_dns_alone_through_the_tunnel() {
        // Only outward: what comes in is judged by `unasked_rules`.
        assert_eq!(tunnel_rules(3, &[]).len(), 2);
        let server: IpAddr = "198.51.100.53".parse().unwrap();
        let rules = tunnel_rules(3, &[server]);
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().all(|rule| rule.layer.connect));
        let host = Condition::RemoteNetwork(IpNet::from(server));
        let of = |action| -> Vec<&Rule> {
            rules
                .iter()
                .filter(|rule| rule.action == action && rule.conditions.contains(&host))
                .collect()
        };
        assert!(
            of(FWP_ACTION_BLOCK)
                .iter()
                .all(|rule| rule.weight == 14 && rule.conditions.len() == 2)
        );
        assert!(
            of(FWP_ACTION_PERMIT)
                .iter()
                .all(|rule| rule.weight == 15
                    && rule.conditions.contains(&Condition::RemotePort(53)))
        );
        assert!(rules.iter().all(|rule| {
            rule.conditions.contains(&Condition::LocalInterface(3))
                && (rule.weight == 13 || rule.conditions.contains(&host))
        }));
    }
}
