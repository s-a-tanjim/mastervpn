//! Thin FFI to Wintun (`wintun.dll` 0.14, WireGuard LLC), the layer-3 adapter
//! the OpenVPN engine moves packets through.
//!
//! The service creates the adapter and configures it itself (addresses, MTU,
//! routes, DNS through [`super::net`], the WFP permit through [`super::wfp`]),
//! then starts a session and lends it to the engine (`mvp_wintun_io` in
//! `experiments/openvpn/adapter.h`). The engine only receives and sends
//! packets. AnyConnect, GlobalProtect and Fortinet have no engine in this
//! process: [`super::openconnect`] moves their packets with
//! [`Session::receive`] and [`Session::send`]. Signatures transcribe `wintun.h` from the pinned 0.14.1 archive.
//!
//! Drop order matters: the engine must be joined before its [`Session`] ends,
//! and the session must end before its [`Adapter`] closes. Closing the adapter
//! removes it together with its addresses and routes; Wintun 0.14 also removes
//! it when this process exits.
use super::dll::{self, Module};
use std::{ffi::c_void, io, ops::Deref, sync::Arc};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE},
        NetworkManagement::Ndis::NET_LUID_LH,
    },
    core::{GUID, PCWSTR},
};

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;

type CreateAdapter = unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> AdapterHandle;
type CloseAdapter = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuid = unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH);
type StartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type EndSession = unsafe extern "system" fn(SessionHandle);
pub type ReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
pub type ReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
pub type AllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
pub type SendPacket = unsafe extern "system" fn(SessionHandle, *const u8);
pub type GetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> *mut c_void;

/// Ring capacity per direction: a power of two between 128 KiB and 64 MiB.
const RING_CAPACITY: u32 = 0x40_0000;

/// `mvp_wintun_io` from adapter.h: the session plus Wintun's own exports.
#[repr(C)]
pub struct Io {
    pub size: u32,
    pub reserved: u32,
    pub session: SessionHandle,
    pub receive: ReceivePacket,
    pub release: ReleaseReceivePacket,
    pub allocate: AllocateSendPacket,
    pub send: SendPacket,
    pub read_wait_event: GetReadWaitEvent,
}

const _: () = {
    assert!(std::mem::size_of::<Io>() == 56);
    assert!(std::mem::offset_of!(Io, session) == 8);
    assert!(std::mem::offset_of!(Io, read_wait_event) == 48);
};

pub struct Library {
    _module: Module,
    create: CreateAdapter,
    close: CloseAdapter,
    luid: GetAdapterLuid,
    start: StartSession,
    end: EndSession,
    receive: ReceivePacket,
    release: ReleaseReceivePacket,
    allocate: AllocateSendPacket,
    send: SendPacket,
    read_wait_event: GetReadWaitEvent,
}

impl Library {
    pub fn load_beside_executable() -> io::Result<Arc<Self>> {
        let module = Module::load_beside_executable("wintun.dll")?;
        Ok(Arc::new(Self {
            create: dll::export!(module, "WintunCreateAdapter", CreateAdapter),
            close: dll::export!(module, "WintunCloseAdapter", CloseAdapter),
            luid: dll::export!(module, "WintunGetAdapterLUID", GetAdapterLuid),
            start: dll::export!(module, "WintunStartSession", StartSession),
            end: dll::export!(module, "WintunEndSession", EndSession),
            receive: dll::export!(module, "WintunReceivePacket", ReceivePacket),
            release: dll::export!(module, "WintunReleaseReceivePacket", ReleaseReceivePacket),
            allocate: dll::export!(module, "WintunAllocateSendPacket", AllocateSendPacket),
            send: dll::export!(module, "WintunSendPacket", SendPacket),
            read_wait_event: dll::export!(module, "WintunGetReadWaitEvent", GetReadWaitEvent),
            _module: module,
        }))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// One Wintun adapter created by this process.
pub struct Adapter {
    library: Arc<Library>,
    handle: AdapterHandle,
}

impl Adapter {
    /// A fixed `guid` keeps one interface identity across guarded retries.
    pub fn create(library: Arc<Library>, name: &str, guid: &GUID) -> io::Result<Self> {
        let name = wide(name);
        let tunnel_type = wide("MasterVPN");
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

    pub fn start_session(&self) -> io::Result<Session> {
        // SAFETY: valid adapter handle; the capacity is within Wintun's limits.
        let handle = unsafe { (self.library.start)(self.handle, RING_CAPACITY) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Session {
            library: self.library.clone(),
            handle,
        })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: created by this process, closed once; its session has ended.
        unsafe { (self.library.close)(self.handle) };
    }
}

/// A started packet session. End it only after the engine using it has joined.
pub struct Session {
    library: Arc<Library>,
    handle: SessionHandle,
}

impl Session {
    /// The record lent to the engine. Valid while this session lives.
    pub fn io(&self) -> Io {
        Io {
            size: std::mem::size_of::<Io>() as u32,
            reserved: 0,
            session: self.handle,
            receive: self.library.receive,
            release: self.library.release,
            allocate: self.library.allocate,
            send: self.library.send,
            read_wait_event: self.library.read_wait_event,
        }
    }

    /// The next packet programs sent into the tunnel, if one is there.
    pub fn receive(&self) -> io::Result<Option<Received<'_>>> {
        let mut length = 0;
        // SAFETY: a live session and a valid out-pointer.
        let packet = unsafe { (self.library.receive)(self.handle, &mut length) };
        if !packet.is_null() {
            return Ok(Some(Received {
                session: self,
                packet,
                length: length as usize,
            }));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
            Ok(None)
        } else {
            Err(error)
        }
    }

    /// Signalled when [`Self::receive`] has a packet. The session owns it.
    pub fn readable(&self) -> HANDLE {
        // SAFETY: a live session.
        unsafe { (self.library.read_wait_event)(self.handle) }
    }

    /// Hands `packet` to this computer; `false` when the ring is full and it
    /// was dropped.
    pub fn send(&self, packet: &[u8]) -> io::Result<bool> {
        let length = u32::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: a live session; Wintun refuses a length above its limit.
        let space = unsafe { (self.library.allocate)(self.handle, length) };
        if space.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                Ok(false)
            } else {
                Err(error)
            };
        }
        // SAFETY: `length` bytes were allocated for this packet, sent once.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), space, packet.len());
            (self.library.send)(self.handle, space);
        }
        Ok(true)
    }
}

// SAFETY: Wintun documents its receive and send functions as thread-safe, and
// the session ends only when its last owner drops it.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

/// A received packet, given back to the ring when dropped.
pub struct Received<'a> {
    session: &'a Session,
    packet: *mut u8,
    length: usize,
}

impl Deref for Received<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: Wintun lends `length` bytes until the packet is released.
        unsafe { std::slice::from_raw_parts(self.packet, self.length) }
    }
}

impl Drop for Received<'_> {
    fn drop(&mut self) {
        // SAFETY: received from this session and released once.
        unsafe { (self.session.library.release)(self.session.handle, self.packet) };
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: started by this process and ended once, after the engine joined.
        unsafe { (self.library.end)(self.handle) };
    }
}
