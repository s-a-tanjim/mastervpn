//! Thin FFI to WireGuardNT (`wireguard.dll`).
//!
//! # Why WireGuardNT through our own FFI
//!
//! The first design named "the WireGuard embeddable tunnel service". Upstream
//! offers two embedding levels (<https://www.wireguard.com/embedding/>):
//!
//! 1. `tunnel.dll` from wireguard-windows (`embeddable-dll-service`): one extra
//!    Windows service per tunnel, fed a `.conf` file. It configures addresses,
//!    routes, DNS **and its own WFP kill switch** itself.
//! 2. `wireguard.dll` (WireGuardNT): creates a kernel adapter and accepts a
//!    binary configuration; addresses, routes, DNS and firewall are the
//!    caller's job.
//!
//! MasterVPN's plan assigns ownership of every route, DNS setting and firewall
//! rule to its network-policy module and keeps one controller process. Option
//! 1 would hand those to a second service that competes with our guard and
//! needs the private key in a file. Option 2 matches the Linux design (kernel
//! WireGuard + our own routing/DNS/guard), so this module uses WireGuardNT.
//!
//! We call the DLL through ~10 `GetProcAddress` lookups instead of the
//! third-party `wireguard-nt` crate: the surface is small and stable
//! (`wireguard.h`), we control how the DLL is located (absolute path next to
//! the service executable, no `PATH` search), and there is no extra wrapper to
//! audit or keep in step with the driver. The crate remains a reasonable
//! alternative if its maintenance and API fit after review.
//!
//! The struct layouts below transcribe `wireguard.h` (all `ALIGNED(8)`). They
//! were compared field by field with the header shipped in wireguard-nt 1.1
//! (the pinned release) on 2026-12-14; the compile-time assertions below keep
//! the Rust layout equal to that transcription.

use ipnet::IpNet;
use std::{
    ffi::c_void,
    io, mem,
    net::{IpAddr, SocketAddr},
    path::Path,
    ptr,
    sync::Arc,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_MORE_DATA, FreeLibrary, GetLastError, HMODULE},
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, SOCKADDR_INET},
        System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LoadLibraryExW,
        },
    },
    core::{BOOL, GUID, PCWSTR},
};
use zeroize::Zeroizing;

type AdapterHandle = *mut c_void;

// wireguard.h: WIREGUARD_INTERFACE_FLAG
const INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const INTERFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
const INTERFACE_REPLACE_PEERS: u32 = 1 << 3;
// wireguard.h: WIREGUARD_PEER_FLAG
const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
const PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
const PEER_HAS_ENDPOINT: u32 = 1 << 3;
const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;
// wireguard.h: WIREGUARD_ADAPTER_STATE
const ADAPTER_STATE_DOWN: i32 = 0;
const ADAPTER_STATE_UP: i32 = 1;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WgInterface {
    flags: u32,
    listen_port: u16,
    private_key: [u8; 32],
    public_key: [u8; 32],
    peers_count: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WgPeer {
    flags: u32,
    reserved: u32,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    persistent_keepalive: u16,
    endpoint: SOCKADDR_INET,
    tx_bytes: u64,
    rx_bytes: u64,
    /// 100 ns intervals since 1601-01-01 UTC; zero when never.
    last_handshake: u64,
    allowed_ips_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union WgAddress {
    v4: IN_ADDR,
    v6: IN6_ADDR,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WgAllowedIp {
    address: WgAddress,
    family: u16,
    cidr: u8,
    /// WIREGUARD_ALLOWED_IP_FLAG; zero (none defined in the pinned release).
    flags: u32,
}

// Sizes and offsets transcribed by hand from wireguard.h (ALIGNED(8) structs
// as compiled by MSVC). Checked at compile time for the Windows target so the
// Rust layout cannot drift from this transcription; the transcription itself
// must still be compared with the pinned header.
const _: () = {
    assert!(mem::size_of::<SOCKADDR_INET>() == 28);
    assert!(mem::size_of::<WgInterface>() == 80);
    assert!(mem::offset_of!(WgInterface, private_key) == 6);
    assert!(mem::offset_of!(WgInterface, peers_count) == 72);
    assert!(mem::size_of::<WgPeer>() == 136);
    assert!(mem::offset_of!(WgPeer, public_key) == 8);
    assert!(mem::offset_of!(WgPeer, persistent_keepalive) == 72);
    assert!(mem::offset_of!(WgPeer, endpoint) == 76);
    assert!(mem::offset_of!(WgPeer, tx_bytes) == 104);
    assert!(mem::offset_of!(WgPeer, last_handshake) == 120);
    assert!(mem::offset_of!(WgPeer, allowed_ips_count) == 128);
    assert!(mem::size_of::<WgAllowedIp>() == 24);
    assert!(mem::offset_of!(WgAllowedIp, family) == 16);
    assert!(mem::offset_of!(WgAllowedIp, cidr) == 18);
    assert!(mem::offset_of!(WgAllowedIp, flags) == 20);
};

type CreateAdapter = unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> AdapterHandle;
type CloseAdapter = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuid = unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH);
type SetAdapterState = unsafe extern "system" fn(AdapterHandle, i32) -> BOOL;
type SetConfiguration = unsafe extern "system" fn(AdapterHandle, *const c_void, u32) -> BOOL;
type GetConfiguration = unsafe extern "system" fn(AdapterHandle, *mut c_void, *mut u32) -> BOOL;
type GetRunningDriverVersion = unsafe extern "system" fn() -> u32;

/// A loaded `wireguard.dll`. Unloaded when the last adapter is dropped.
pub struct Library {
    module: HMODULE,
    create: CreateAdapter,
    close: CloseAdapter,
    luid: GetAdapterLuid,
    set_state: SetAdapterState,
    set_configuration: SetConfiguration,
    get_configuration: GetConfiguration,
    #[allow(dead_code)]
    driver_version: GetRunningDriverVersion,
}

// SAFETY: the DLL's exported functions are documented as thread-safe per adapter.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

impl Library {
    /// Load the signed `wireguard.dll` installed next to the service. Only the
    /// absolute path and System32 are searched; never `PATH` or the CWD.
    pub fn load_beside_executable() -> io::Result<Arc<Self>> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| io::Error::other("service executable has no directory"))?;
        Self::load(&dir.join("wireguard.dll"))
    }

    pub fn load(path: &Path) -> io::Result<Arc<Self>> {
        if !path.is_absolute() {
            return Err(io::Error::other(
                "wireguard.dll must be loaded by absolute path",
            ));
        }
        let wide = wide(path.as_os_str());
        let _kept = super::public_files::keep(path)?;
        // SAFETY: NUL-terminated path; flags restrict dependency search.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        // No Authenticode check: the DLL sits beside the service executable in
        // a directory only Administrators can write (see `super::dll`).
        macro_rules! symbol {
            ($name:literal, $type:ty) => {{
                // SAFETY: `module` is loaded; the name is NUL-terminated.
                match unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) } {
                    // SAFETY: wireguard.h declares this export with the target type.
                    Some(function) => unsafe {
                        mem::transmute::<unsafe extern "system" fn() -> isize, $type>(function)
                    },
                    None => {
                        // SAFETY: loaded above, unused afterwards.
                        unsafe { FreeLibrary(module) };
                        return Err(io::Error::other(concat!("wireguard.dll lacks ", $name)));
                    }
                }
            }};
        }
        Ok(Arc::new(Self {
            module,
            create: symbol!("WireGuardCreateAdapter", CreateAdapter),
            close: symbol!("WireGuardCloseAdapter", CloseAdapter),
            luid: symbol!("WireGuardGetAdapterLUID", GetAdapterLuid),
            set_state: symbol!("WireGuardSetAdapterState", SetAdapterState),
            set_configuration: symbol!("WireGuardSetConfiguration", SetConfiguration),
            get_configuration: symbol!("WireGuardGetConfiguration", GetConfiguration),
            driver_version: symbol!("WireGuardGetRunningDriverVersion", GetRunningDriverVersion),
        }))
    }

    /// Zero when the driver is not loaded.
    #[allow(dead_code)] // Reserved for diagnostics.
    pub fn driver_version(&self) -> u32 {
        // SAFETY: no arguments.
        unsafe { (self.driver_version)() }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: every adapter holds an Arc, so none is alive here.
        unsafe { FreeLibrary(self.module) };
    }
}

/// One WireGuardNT adapter created by this process. Dropping it closes the
/// handle, which removes the adapter together with its addresses and routes.
pub struct Adapter {
    library: Arc<Library>,
    handle: AdapterHandle,
}

// SAFETY: see `Library`.
unsafe impl Send for Adapter {}

/// Input for [`Adapter::configure`]. Holds secrets; no Debug.
pub struct Interface {
    pub private_key: Zeroizing<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub peers: Vec<Peer>,
}

pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
    pub endpoint: SocketAddr,
    pub persistent_keepalive: Option<u16>,
    pub allowed_ips: Vec<IpNet>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerStatistics {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Unix seconds of the latest handshake, if any.
    pub last_handshake: Option<u64>,
}

impl Adapter {
    /// `name` is the adapter alias shown in Network Connections. A fixed
    /// `guid` keeps the same interface identity (and usually LUID) across
    /// guarded retries, which the WFP guard relies on only as an optimisation.
    pub fn create(library: Arc<Library>, name: &str, guid: &GUID) -> io::Result<Self> {
        let name = wide(name.as_ref());
        let tunnel_type = wide("MasterVPN".as_ref());
        // SAFETY: NUL-terminated strings and a valid GUID pointer.
        let handle = unsafe { (library.create)(name.as_ptr(), tunnel_type.as_ptr(), guid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { library, handle })
    }

    pub fn luid(&self) -> NET_LUID_LH {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: valid adapter handle and out-pointer.
        unsafe { (self.library.luid)(self.handle, &mut luid) };
        luid
    }

    pub fn set_up(&self, up: bool) -> io::Result<()> {
        let state = if up {
            ADAPTER_STATE_UP
        } else {
            ADAPTER_STATE_DOWN
        };
        // SAFETY: valid adapter handle.
        if unsafe { (self.library.set_state)(self.handle, state) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Replace the whole configuration. The encoded buffer is zeroized on drop.
    pub fn configure(&self, interface: &Interface) -> io::Result<()> {
        let buffer = encode(interface)?;
        // SAFETY: `buffer` is an 8-aligned WIREGUARD_INTERFACE block of the stated size.
        if unsafe {
            (self.library.set_configuration)(
                self.handle,
                buffer.as_ptr().cast::<c_void>(),
                (buffer.len() * 8) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Per-peer counters in configuration order.
    pub fn statistics(&self) -> io::Result<Vec<PeerStatistics>> {
        let mut bytes = 4096u32;
        let buffer = loop {
            let mut buffer = Zeroizing::new(vec![0u64; (bytes as usize).div_ceil(8)]);
            // SAFETY: the buffer holds `bytes` bytes; the driver updates `bytes`.
            if unsafe {
                (self.library.get_configuration)(
                    self.handle,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    &mut bytes,
                )
            } != 0
            {
                break buffer;
            }
            // SAFETY: plain Win32 call.
            if unsafe { GetLastError() } != ERROR_MORE_DATA || bytes > 1 << 20 {
                return Err(io::Error::last_os_error());
            }
        };
        decode_statistics(&buffer, bytes as usize)
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: valid handle, closed once.
        unsafe { (self.library.close)(self.handle) };
    }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(Some(0)).collect()
}

fn sockaddr(endpoint: SocketAddr) -> SOCKADDR_INET {
    // SAFETY: an all-zero SOCKADDR_INET is valid.
    let mut address: SOCKADDR_INET = unsafe { mem::zeroed() };
    match endpoint {
        SocketAddr::V4(v4) => {
            address.Ipv4.sin_family = AF_INET;
            address.Ipv4.sin_port = v4.port().to_be();
            address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            address.Ipv6.sin6_family = AF_INET6;
            address.Ipv6.sin6_port = v6.port().to_be();
            address.Ipv6.sin6_addr.u.Byte = v6.ip().octets();
            address.Ipv6.Anonymous.sin6_scope_id = v6.scope_id();
        }
    }
    address
}

/// Serialize WIREGUARD_INTERFACE, then each WIREGUARD_PEER followed by its
/// WIREGUARD_ALLOWED_IPs, into an 8-aligned, zeroizing buffer.
fn encode(interface: &Interface) -> io::Result<Zeroizing<Vec<u64>>> {
    let ips: usize = interface.peers.iter().map(|p| p.allowed_ips.len()).sum();
    let bytes = mem::size_of::<WgInterface>()
        + interface.peers.len() * mem::size_of::<WgPeer>()
        + ips * mem::size_of::<WgAllowedIp>();
    // Reserve once so no reallocation leaves secret copies behind.
    let mut buffer = Zeroizing::new(vec![0u64; bytes.div_ceil(8)]);
    let base = buffer.as_mut_ptr().cast::<u8>();
    let mut offset = 0;
    let mut flags = INTERFACE_HAS_PRIVATE_KEY | INTERFACE_REPLACE_PEERS;
    if interface.listen_port.is_some() {
        flags |= INTERFACE_HAS_LISTEN_PORT;
    }
    let header = WgInterface {
        flags,
        listen_port: interface.listen_port.unwrap_or(0),
        private_key: *interface.private_key,
        public_key: [0; 32],
        peers_count: u32::try_from(interface.peers.len()).map_err(io::Error::other)?,
    };
    // SAFETY: every write stays within `bytes` and at an 8-aligned offset,
    // because each struct's size is a multiple of eight.
    unsafe {
        base.add(offset).cast::<WgInterface>().write(header);
        offset += mem::size_of::<WgInterface>();
        for peer in &interface.peers {
            let mut flags = PEER_HAS_PUBLIC_KEY | PEER_HAS_ENDPOINT | PEER_REPLACE_ALLOWED_IPS;
            if peer.preshared_key.is_some() {
                flags |= PEER_HAS_PRESHARED_KEY;
            }
            if peer.persistent_keepalive.is_some() {
                flags |= PEER_HAS_PERSISTENT_KEEPALIVE;
            }
            base.add(offset).cast::<WgPeer>().write(WgPeer {
                flags,
                reserved: 0,
                public_key: peer.public_key,
                preshared_key: peer.preshared_key.as_deref().copied().unwrap_or([0; 32]),
                persistent_keepalive: peer.persistent_keepalive.unwrap_or(0),
                endpoint: sockaddr(peer.endpoint),
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake: 0,
                allowed_ips_count: u32::try_from(peer.allowed_ips.len())
                    .map_err(io::Error::other)?,
            });
            offset += mem::size_of::<WgPeer>();
            for network in &peer.allowed_ips {
                let (address, family) = match network.network() {
                    IpAddr::V4(v4) => (
                        WgAddress {
                            v4: IN_ADDR {
                                S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                                    S_addr: u32::from_ne_bytes(v4.octets()),
                                },
                            },
                        },
                        AF_INET,
                    ),
                    IpAddr::V6(v6) => (
                        WgAddress {
                            v6: IN6_ADDR {
                                u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 {
                                    Byte: v6.octets(),
                                },
                            },
                        },
                        AF_INET6,
                    ),
                };
                base.add(offset).cast::<WgAllowedIp>().write(WgAllowedIp {
                    address,
                    family,
                    cidr: network.prefix_len(),
                    flags: 0,
                });
                offset += mem::size_of::<WgAllowedIp>();
            }
        }
    }
    debug_assert_eq!(offset, bytes);
    Ok(buffer)
}

fn decode_statistics(buffer: &[u64], bytes: usize) -> io::Result<Vec<PeerStatistics>> {
    let bytes = bytes.min(buffer.len() * 8);
    let base = buffer.as_ptr().cast::<u8>();
    let malformed = || io::Error::other("WireGuardNT returned a malformed configuration");
    if bytes < mem::size_of::<WgInterface>() {
        return Err(malformed());
    }
    // SAFETY: bounds are checked before each read; offsets stay 8-aligned.
    unsafe {
        let header = base.cast::<WgInterface>().read();
        let mut offset = mem::size_of::<WgInterface>();
        let mut peers = Vec::with_capacity(header.peers_count.min(64) as usize);
        for _ in 0..header.peers_count {
            if offset + mem::size_of::<WgPeer>() > bytes {
                return Err(malformed());
            }
            let peer = base.add(offset).cast::<WgPeer>().read();
            offset += mem::size_of::<WgPeer>()
                + peer.allowed_ips_count as usize * mem::size_of::<WgAllowedIp>();
            peers.push(PeerStatistics {
                rx_bytes: peer.rx_bytes,
                tx_bytes: peer.tx_bytes,
                last_handshake: filetime_to_unix(peer.last_handshake),
            });
        }
        Ok(peers)
    }
}

/// Seconds between 1601-01-01 and 1970-01-01.
const EPOCH_DIFFERENCE: u64 = 11_644_473_600;

fn filetime_to_unix(filetime: u64) -> Option<u64> {
    (filetime != 0).then(|| (filetime / 10_000_000).saturating_sub(EPOCH_DIFFERENCE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_time_converts_from_filetime() {
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(EPOCH_DIFFERENCE * 10_000_000), Some(0));
    }
}
