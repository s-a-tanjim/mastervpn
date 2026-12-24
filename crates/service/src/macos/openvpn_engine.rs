//! The OpenVPN 3 Core adapter (`libmastervpn_openvpn.dylib`, built from
//! `experiments/openvpn`), loaded at run time. UNVERIFIED on a real Mac: see
//! the module root.
//!
//! Loading at run time keeps the default build and WireGuard independent of
//! the C++ engine, as on Windows: without the library the controller simply
//! offers no OpenVPN. The ABI version is checked before any handle exists.
//! Each [`Engine`] is one native handle; dropping it cancels and joins the
//! engine's worker.
use super::dylib::{self, export};
use crate::openvpn_server::Pin;
use mastervpn_core::openvpn::abi::{
    self, ABI_VERSION, AuthOffer, CREATE_WEB_SIGN_IN, FAILURE_REASON_SIZE, SignInOffer, Snapshot,
    TransportOffer, TransportTarget, TunOffer,
};
use std::{
    ffi::c_void,
    io,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::NonNull,
    sync::Arc,
};

type Handle = *mut c_void;

pub(super) const NAME: &str = "libmastervpn_openvpn.dylib";

#[repr(C)]
#[derive(Default)]
struct Info {
    requires_password: u32,
    static_challenge: u32,
    challenge_echo: u32,
}

type AbiVersion = unsafe extern "C" fn() -> u32;
type Create = unsafe extern "C" fn(*const u8, usize, u32, *mut Info, *mut Handle) -> i32;
type Credentials =
    unsafe extern "C" fn(Handle, *const u8, usize, *const u8, usize, *const u8, usize) -> i32;
type PinTarget = unsafe extern "C" fn(Handle, *const TransportTarget) -> i32;
type PinResolved = unsafe extern "C" fn(Handle, u32, *const TransportTarget) -> i32;
type PinProxy = unsafe extern "C" fn(Handle, *const abi::Proxy<'_>) -> i32;
type StartEngine = unsafe extern "C" fn(Handle) -> i32;
type TransportRead = unsafe extern "C" fn(Handle, *mut TransportOffer) -> i32;
type TransportApproveInterface = unsafe extern "C" fn(Handle, u64, u32) -> i32;
type TunRead = unsafe extern "C" fn(Handle, *mut TunOffer) -> i32;
type TunApprove = unsafe extern "C" fn(Handle, u64, i32) -> i32;
type SnapshotRead = unsafe extern "C" fn(Handle, *mut Snapshot) -> i32;
type FailureReason = unsafe extern "C" fn(Handle, *mut u8, usize) -> i32;
type AuthRead = unsafe extern "C" fn(Handle, *mut AuthOffer) -> i32;
type SignInRead = unsafe extern "C" fn(Handle, *mut SignInOffer) -> i32;
type AuthJoin = unsafe extern "C" fn(Handle, u64) -> i32;
type AuthReply = unsafe extern "C" fn(Handle, u64, Handle, *const u8, usize) -> i32;
type Destroy = unsafe extern "C" fn(Handle) -> i32;

pub struct Library {
    _library: dylib::Library,
    create: Create,
    credentials: Credentials,
    pin: PinTarget,
    pin_resolved: PinResolved,
    pin_proxy: PinProxy,
    start: StartEngine,
    transport_read: TransportRead,
    transport_approve_interface: TransportApproveInterface,
    tun_read: TunRead,
    tun_approve: TunApprove,
    snapshot: SnapshotRead,
    failure_reason: FailureReason,
    auth_read: AuthRead,
    sign_in_read: SignInRead,
    auth_join: AuthJoin,
    auth_reply: AuthReply,
    destroy: Destroy,
}

impl Library {
    /// Fails when the library is absent, not root's, incomplete or built for
    /// another ABI.
    pub fn load_beside_executable() -> io::Result<Arc<Self>> {
        Self::from_library(dylib::Library::load_beside_executable(NAME)?)
    }

    /// For the CI test, which loads the freshly built library.
    #[cfg(test)]
    pub fn load(path: &std::path::Path) -> io::Result<Arc<Self>> {
        Self::from_library(dylib::Library::open(path, NAME)?)
    }

    fn from_library(library: dylib::Library) -> io::Result<Arc<Self>> {
        let version = export!(library, "mvp_ovpn_abi_version", AbiVersion);
        // SAFETY: no arguments; checked before any other call.
        let found = unsafe { version() };
        if found != ABI_VERSION {
            return Err(io::Error::other(format!(
                "{NAME} has ABI {found}, expected {ABI_VERSION}"
            )));
        }
        Ok(Arc::new(Self {
            create: export!(library, "mvp_ovpn_create", Create),
            credentials: export!(library, "mvp_ovpn_credentials", Credentials),
            pin: export!(library, "mvp_ovpn_transport_pin", PinTarget),
            pin_resolved: export!(library, "mvp_ovpn_transport_pin_resolved", PinResolved),
            pin_proxy: export!(library, "mvp_ovpn_transport_pin_proxy", PinProxy),
            start: export!(library, "mvp_ovpn_start", StartEngine),
            transport_read: export!(library, "mvp_ovpn_transport_read", TransportRead),
            transport_approve_interface: export!(
                library,
                "mvp_ovpn_transport_approve_interface",
                TransportApproveInterface
            ),
            tun_read: export!(library, "mvp_ovpn_tun_read", TunRead),
            tun_approve: export!(library, "mvp_ovpn_tun_approve", TunApprove),
            snapshot: export!(library, "mvp_ovpn_snapshot", SnapshotRead),
            failure_reason: export!(library, "mvp_ovpn_failure_reason", FailureReason),
            auth_read: export!(library, "mvp_ovpn_auth_read", AuthRead),
            sign_in_read: export!(library, "mvp_ovpn_sign_in_read", SignInRead),
            auth_join: export!(library, "mvp_ovpn_auth_join", AuthJoin),
            auth_reply: export!(library, "mvp_ovpn_auth_reply", AuthReply),
            destroy: export!(library, "mvp_ovpn_destroy", Destroy),
            _library: library,
        }))
    }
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
    pub fn approve_tun(&mut self, generation: u64, utun: BorrowedFd<'_>) -> Result<(), Refused> {
        // SAFETY: live handle; the descriptor is borrowed for the call.
        checked(unsafe { (self.library.tun_approve)(self.ptr(), generation, utun.as_raw_fd()) })
    }

    pub fn auth_offer(&mut self) -> Result<AuthOffer, Refused> {
        let mut offer = AuthOffer::default();
        // SAFETY: live handle and out-pointer.
        checked(unsafe { (self.library.auth_read)(self.ptr(), &mut offer) })?;
        Ok(offer)
    }

    /// The server's request for a web sign-in, while it holds the attempt.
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

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: live handle, destroyed once. Destroy cancels and joins the worker.
        if unsafe { (self.library.destroy)(self.ptr()) } != 0 {
            // An engine that cannot be joined may still use the utun or its
            // socket; never continue to cleanup with it alive.
            crate::log_error!(
                "engine",
                "Native engine shutdown failed; terminating with protection retained."
            );
            std::process::abort();
        }
    }
}
