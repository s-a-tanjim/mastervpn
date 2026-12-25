//! One handle of the OpenVPN 3 Core adapter (`experiments/openvpn/adapter.h`),
//! for macOS and phones. The adapter comes as a table of its functions, which
//! macOS fills from a library it loads and the phone apps from the library
//! they are linked with. Whoever fills it has checked the ABI version.
//!
//! Each [`Engine`] is one native handle; dropping it cancels and joins the
//! engine's worker.
use crate::openvpn_server::Pin;
#[cfg(target_os = "macos")]
use mastervpn_core::openvpn::abi::SignInOffer;
use mastervpn_core::openvpn::abi::{
    self, AuthOffer, CREATE_WEB_SIGN_IN, FAILURE_REASON_SIZE, Snapshot, TransportOffer,
    TransportTarget, TunOffer,
};
#[cfg(mobile)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::{
    ffi::c_void,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::NonNull,
    sync::Arc,
};

pub(crate) type Handle = *mut c_void;

#[repr(C)]
#[derive(Default)]
pub(crate) struct Info {
    pub requires_password: u32,
    pub static_challenge: u32,
    pub challenge_echo: u32,
}

pub(crate) type Create = unsafe extern "C" fn(*const u8, usize, u32, *mut Info, *mut Handle) -> i32;
pub(crate) type Credentials =
    unsafe extern "C" fn(Handle, *const u8, usize, *const u8, usize, *const u8, usize) -> i32;
pub(crate) type PinTarget = unsafe extern "C" fn(Handle, *const TransportTarget) -> i32;
pub(crate) type PinResolved = unsafe extern "C" fn(Handle, u32, *const TransportTarget) -> i32;
pub(crate) type PinProxy = unsafe extern "C" fn(Handle, *const abi::Proxy<'_>) -> i32;
pub(crate) type StartEngine = unsafe extern "C" fn(Handle) -> i32;
pub(crate) type TransportRead = unsafe extern "C" fn(Handle, *mut TransportOffer) -> i32;
#[cfg(target_os = "macos")]
pub(crate) type TransportApproveInterface = unsafe extern "C" fn(Handle, u64, u32) -> i32;
pub(crate) type TunRead = unsafe extern "C" fn(Handle, *mut TunOffer) -> i32;
#[cfg(target_os = "macos")]
pub(crate) type TunApprove = unsafe extern "C" fn(Handle, u64, i32) -> i32;
#[cfg(mobile)]
pub(crate) type TransportLend = unsafe extern "C" fn(Handle, u64, *mut i32) -> i32;
#[cfg(mobile)]
pub(crate) type TransportDecide = unsafe extern "C" fn(Handle, u64) -> i32;
#[cfg(mobile)]
pub(crate) type TunApprovePackets = unsafe extern "C" fn(Handle, u64, i32) -> i32;
pub(crate) type SnapshotRead = unsafe extern "C" fn(Handle, *mut Snapshot) -> i32;
pub(crate) type FailureReason = unsafe extern "C" fn(Handle, *mut u8, usize) -> i32;
pub(crate) type AuthRead = unsafe extern "C" fn(Handle, *mut AuthOffer) -> i32;
#[cfg(target_os = "macos")]
pub(crate) type SignInRead = unsafe extern "C" fn(Handle, *mut SignInOffer) -> i32;
pub(crate) type AuthJoin = unsafe extern "C" fn(Handle, u64) -> i32;
pub(crate) type AuthReply = unsafe extern "C" fn(Handle, u64, Handle, *const u8, usize) -> i32;
pub(crate) type Destroy = unsafe extern "C" fn(Handle) -> i32;

/// The adapter's functions, all of one library.
pub struct Library {
    pub(crate) create: Create,
    pub(crate) credentials: Credentials,
    pub(crate) pin: PinTarget,
    pub(crate) pin_resolved: PinResolved,
    pub(crate) pin_proxy: PinProxy,
    pub(crate) start: StartEngine,
    pub(crate) transport_read: TransportRead,
    #[cfg(target_os = "macos")]
    pub(crate) transport_approve_interface: TransportApproveInterface,
    pub(crate) tun_read: TunRead,
    #[cfg(target_os = "macos")]
    pub(crate) tun_approve: TunApprove,
    #[cfg(mobile)]
    pub(crate) transport_lend: TransportLend,
    #[cfg(mobile)]
    pub(crate) transport_reject: TransportDecide,
    #[cfg(mobile)]
    pub(crate) transport_approve_protected: TransportDecide,
    #[cfg(mobile)]
    pub(crate) tun_approve_packets: TunApprovePackets,
    pub(crate) snapshot: SnapshotRead,
    pub(crate) failure_reason: FailureReason,
    pub(crate) auth_read: AuthRead,
    #[cfg(target_os = "macos")]
    pub(crate) sign_in_read: SignInRead,
    pub(crate) auth_join: AuthJoin,
    pub(crate) auth_reply: AuthReply,
    pub(crate) destroy: Destroy,
}

/// Engine calls report only that they failed; the cause comes from the
/// snapshot's typed failure and the logged failure reason.
#[derive(Debug)]
pub struct Refused;

fn checked(result: i32) -> Result<(), Refused> {
    if result == 0 { Ok(()) } else { Err(Refused) }
}

/// The engine's input for one attempt. Secret-bearing; no Debug.
pub struct Start<'a> {
    pub profile: &'a [u8],
    pub pin: Pin<'a>,
    pub username: &'a str,
    pub password: &'a str,
    pub response: &'a str,
    /// The profile allows a web sign-in, so the server is told that this
    /// client can do one.
    pub web_sign_in: bool,
}

/// One native handle: created, pinned and given credentials, not started.
pub struct Engine {
    library: Arc<Library>,
    handle: NonNull<c_void>,
    reason_logged: bool,
}

impl Engine {
    pub fn create(library: Arc<Library>, input: &Start<'_>) -> Result<Self, Refused> {
        let (engine, info) = Self::pinned(library, input)?;
        if info.static_challenge != 0 && input.response.is_empty() {
            return Err(Refused);
        }
        if info.requires_password != 0 || info.static_challenge != 0 {
            // SAFETY: borrowed, length-delimited buffers; the engine copies them.
            checked(unsafe {
                (engine.library.credentials)(
                    engine.ptr(),
                    input.username.as_ptr(),
                    input.username.len(),
                    input.password.as_ptr(),
                    input.password.len(),
                    input.response.as_ptr(),
                    input.response.len(),
                )
            })?;
        }
        Ok(engine)
    }

    /// A pinned handle without credentials, to take the answer to a joined
    /// handle's challenge ([`Engine::answer_authentication`]). The
    /// credentials of `input` are not used.
    pub fn create_for_answer(library: Arc<Library>, input: &Start<'_>) -> Result<Self, Refused> {
        Self::pinned(library, input).map(|(engine, _)| engine)
    }

    fn pinned(library: Arc<Library>, input: &Start<'_>) -> Result<(Self, Info), Refused> {
        let mut handle: Handle = std::ptr::null_mut();
        let mut info = Info::default();
        // SAFETY: the profile is borrowed for the call; `handle` and `info` are out-pointers.
        checked(unsafe {
            (library.create)(
                input.profile.as_ptr(),
                input.profile.len(),
                if input.web_sign_in {
                    CREATE_WEB_SIGN_IN
                } else {
                    0
                },
                &mut info,
                &mut handle,
            )
        })?;
        let engine = Self {
            library,
            handle: NonNull::new(handle).ok_or(Refused)?,
            reason_logged: false,
        };
        let library = &engine.library;
        // SAFETY: live handle; the call copies the target and any credentials.
        checked(unsafe {
            match &input.pin {
                Pin::Numeric(target) => (library.pin)(engine.ptr(), target),
                Pin::Resolved(remote, target) => {
                    (library.pin_resolved)(engine.ptr(), *remote, target)
                }
                Pin::Proxy(proxy) => (library.pin_proxy)(engine.ptr(), proxy),
            }
        })?;
        Ok((engine, info))
    }

    fn ptr(&self) -> Handle {
        self.handle.as_ptr()
    }

    /// Join a finished handle that asked a dynamic challenge, keeping the
    /// challenge for [`Engine::answer_authentication`].
    pub fn join_authentication(&mut self, generation: u64) -> Result<(), Refused> {
        // SAFETY: live handle.
        checked(unsafe { (self.library.auth_join)(self.ptr(), generation) })
    }

    /// Answer this joined handle's challenge into `next`, a fresh handle from
    /// the same profile and target ([`Engine::create_for_answer`]). The
    /// response is copied; nothing starts.
    pub fn answer_authentication(
        &mut self,
        generation: u64,
        next: &mut Engine,
        response: &str,
    ) -> Result<(), Refused> {
        // SAFETY: two live handles; the response is borrowed for the call.
        checked(unsafe {
            (self.library.auth_reply)(
                self.ptr(),
                generation,
                next.ptr(),
                response.as_ptr(),
                response.len(),
            )
        })
    }

    pub fn start(&mut self) -> Result<(), Refused> {
        // SAFETY: live handle.
        checked(unsafe { (self.library.start)(self.ptr()) })
    }

    pub fn transport_offer(&mut self) -> Result<TransportOffer, Refused> {
        let mut offer = TransportOffer::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.transport_read)(self.ptr(), &mut offer) })?;
        Ok(offer)
    }

    /// Binds the pending socket to `interface` (`IP_BOUND_IF`).
    #[cfg(target_os = "macos")]
    pub fn approve_transport(&mut self, generation: u64, interface: u32) -> Result<(), Refused> {
        // SAFETY: live handle.
        checked(unsafe {
            (self.library.transport_approve_interface)(self.ptr(), generation, interface)
        })
    }

    pub fn tun_offer(&mut self) -> Result<TunOffer, Refused> {
        let mut offer = TunOffer::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.tun_read)(self.ptr(), &mut offer) })?;
        Ok(offer)
    }

    /// Lends the utun: the engine keeps its own duplicate, the caller keeps
    /// the original until the engine is joined.
    #[cfg(target_os = "macos")]
    pub fn approve_tun(&mut self, generation: u64, utun: BorrowedFd<'_>) -> Result<(), Refused> {
        // SAFETY: live handle; the descriptor is borrowed for the call.
        checked(unsafe { (self.library.tun_approve)(self.ptr(), generation, utun.as_raw_fd()) })
    }

    /// A duplicate of the pending socket, for the system to keep out of the
    /// VPN. Nothing else is to be set on it: it is the engine's own socket.
    #[cfg(mobile)]
    pub fn lend_transport(&mut self, generation: u64) -> Result<OwnedFd, Refused> {
        let mut descriptor = -1;
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.transport_lend)(self.ptr(), generation, &mut descriptor) })?;
        if descriptor < 0 {
            return Err(Refused);
        }
        // SAFETY: a duplicate that the call just made for its caller to close.
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    }

    /// The system keeps the lent socket out of the VPN: the engine connects.
    #[cfg(mobile)]
    pub fn approve_protected(&mut self, generation: u64) -> Result<(), Refused> {
        // SAFETY: live handle.
        checked(unsafe { (self.library.transport_approve_protected)(self.ptr(), generation) })
    }

    /// The engine gives the pending socket up without having sent anything.
    #[cfg(mobile)]
    pub fn reject_transport(&mut self, generation: u64) -> Result<(), Refused> {
        // SAFETY: live handle.
        checked(unsafe { (self.library.transport_reject)(self.ptr(), generation) })
    }

    /// Lends one end of a pair of datagram sockets in place of a TUN: the
    /// engine keeps its own duplicate.
    #[cfg(mobile)]
    pub fn approve_packets(&mut self, generation: u64, end: BorrowedFd<'_>) -> Result<(), Refused> {
        // SAFETY: live handle; the descriptor is borrowed for the call.
        checked(unsafe {
            (self.library.tun_approve_packets)(self.ptr(), generation, end.as_raw_fd())
        })
    }

    pub fn auth_offer(&mut self) -> Result<AuthOffer, Refused> {
        let mut offer = AuthOffer::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.auth_read)(self.ptr(), &mut offer) })?;
        Ok(offer)
    }

    /// The server's request for a web sign-in, while it holds the attempt.
    #[cfg(target_os = "macos")]
    pub fn sign_in_offer(&mut self) -> Result<SignInOffer, Refused> {
        let mut offer = SignInOffer::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.sign_in_read)(self.ptr(), &mut offer) })?;
        Ok(offer)
    }

    /// The engine's state; logs why it failed the first time it has.
    pub fn snapshot(&mut self) -> Result<Snapshot, Refused> {
        let mut snapshot = Snapshot::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.snapshot)(self.ptr(), &mut snapshot) })?;
        if snapshot.failure != 0 && !self.reason_logged {
            self.reason_logged = true;
            let reason = self.failure_reason();
            crate::log_warn!("engine", "OpenVPN stopped: {reason}.");
            // A refused socket says why: 1 address mismatch, 2 socket
            // facts, 3 limit, 4 order.
            if let Ok(offer) = self.transport_offer()
                && offer.error != 0
            {
                crate::log_warn!(
                    "engine",
                    "Transport offer {}: state {}, reason {}.",
                    offer.generation,
                    offer.state,
                    offer.error
                );
            }
        }
        Ok(snapshot)
    }

    /// A Core error label such as `AUTH_FAILED`; never engine or server text.
    fn failure_reason(&self) -> String {
        let mut text = [0u8; FAILURE_REASON_SIZE];
        // SAFETY: live handle; `text` holds FAILURE_REASON_SIZE bytes.
        if unsafe { (self.library.failure_reason)(self.ptr(), text.as_mut_ptr(), text.len()) } != 0
        {
            return "no cause recorded".to_owned();
        }
        let length = text.iter().position(|byte| *byte == 0).unwrap_or(0);
        let reason = &text[..length];
        if reason.is_empty()
            || !reason
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            return "no cause recorded".to_owned();
        }
        String::from_utf8_lossy(reason).into_owned()
    }
}

// SAFETY: the adapter ties a handle to no thread, and `&mut self` serializes
// the calls as it asks (adapter.h).
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: live handle, destroyed once. Destroy cancels and joins the worker.
        if unsafe { (self.library.destroy)(self.ptr()) } != 0 {
            // An engine that cannot be joined may still use its packets' way or
            // its socket; never continue to cleanup with it alive.
            crate::log_error!(
                "engine",
                "Native engine shutdown failed; terminating with protection retained."
            );
            std::process::abort();
        }
    }
}
