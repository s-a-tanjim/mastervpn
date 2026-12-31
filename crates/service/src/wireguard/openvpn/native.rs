//! Owning adapter for the native OpenVPN 3 Core library (`libpyxis_openvpn`).
//! The extern block names no library: the final link chooses the production
//! adapter or a test transport build. See build.rs.
use crate::{
    openvpn::{self, ObservedEngine, TransportEngine, TunnelEngine},
    openvpn_server::Pin,
    wireguard::EngineError,
};
use pyxis_core::openvpn::{
    abi::{
        AuthOffer, CREATE_WEB_SIGN_IN, FAILURE_REASON_SIZE, Proxy, SignInOffer, Snapshot,
        TransportOffer, TransportTarget, TunOffer,
    },
    profile::OpenVpnProfile,
};
use std::{
    ffi::c_void,
    marker::PhantomData,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::NonNull,
    rc::Rc,
    time::SystemTime,
};

#[repr(C)]
#[derive(Default)]
struct Info {
    requires_password: u32,
    static_challenge: u32,
    challenge_echo: u32,
}
// Every call copies what it borrows before it returns, and accepts any value of a
// plain argument. The handle must be live and used by one thread at a time.
unsafe extern "C" {
    fn pyxis_ovpn_abi_version() -> u32;
    fn pyxis_ovpn_create(
        profile: *const u8,
        length: usize,
        flags: u32,
        info: *mut Info,
        out: *mut *mut c_void,
    ) -> i32;
    fn pyxis_ovpn_credentials(
        handle: *mut c_void,
        user: *const u8,
        ulen: usize,
        password: *const u8,
        plen: usize,
        response: *const u8,
        rlen: usize,
    ) -> i32;
    fn pyxis_ovpn_transport_pin(handle: *mut c_void, target: *const TransportTarget) -> i32;
    fn pyxis_ovpn_transport_pin_resolved(
        handle: *mut c_void,
        remote: u32,
        target: *const TransportTarget,
    ) -> i32;
    fn pyxis_ovpn_transport_pin_proxy(handle: *mut c_void, proxy: *const Proxy<'_>) -> i32;
    fn pyxis_ovpn_start(handle: *mut c_void) -> i32;
    fn pyxis_ovpn_transport_read(handle: *mut c_void, out: *mut TransportOffer) -> i32;
    fn pyxis_ovpn_transport_approve(handle: *mut c_void, generation: u64, mark: u32) -> i32;
    fn pyxis_ovpn_tun_read(handle: *mut c_void, out: *mut TunOffer) -> i32;
    fn pyxis_ovpn_tun_approve(handle: *mut c_void, generation: u64, fd: i32) -> i32;
    fn pyxis_ovpn_snapshot(handle: *mut c_void, out: *mut Snapshot) -> i32;
    fn pyxis_ovpn_failure_reason(handle: *mut c_void, out: *mut u8, size: usize) -> i32;
    fn pyxis_ovpn_auth_read(handle: *mut c_void, out: *mut AuthOffer) -> i32;
    fn pyxis_ovpn_sign_in_read(handle: *mut c_void, out: *mut SignInOffer) -> i32;
    fn pyxis_ovpn_auth_join(handle: *mut c_void, generation: u64) -> i32;
    fn pyxis_ovpn_auth_reply(
        source: *mut c_void,
        generation: u64,
        target: *mut c_void,
        response: *const u8,
        length: usize,
    ) -> i32;
    fn pyxis_ovpn_destroy(handle: *mut c_void) -> i32;
}
pub struct Native {
    /// Live until `stop_join` takes it. `_serialized` keeps it on one thread.
    handle: Option<NonNull<c_void>>,
    target: TransportTarget,
    /// The failure's cause is logged once, when a snapshot first shows it.
    reason_logged: bool,
    _serialized: PhantomData<Rc<()>>,
}
/// The ABI version of the linked library.
pub(crate) fn abi_version() -> u32 {
    // SAFETY: no arguments and no state.
    unsafe { pyxis_ovpn_abi_version() }
}
fn checked(result: i32) -> Result<(), EngineError> {
    if result == 0 {
        Ok(())
    } else {
        Err(EngineError::OpenVpn)
    }
}
impl Native {
    pub fn new(
        profile: &OpenVpnProfile,
        target: &TransportTarget,
        username: &str,
        password: &str,
        response: &str,
        allow_challenge: bool,
    ) -> Result<Self, EngineError> {
        let (session, info) = Self::create(profile, &Pin::Numeric(*target))?;
        session.credentials(info, username, password, response, allow_challenge)?;
        Ok(session)
    }
    fn credentials(
        &self,
        info: Info,
        username: &str,
        password: &str,
        response: &str,
        allow_challenge: bool,
    ) -> Result<(), EngineError> {
        if !allow_challenge && (info.static_challenge != 0 || !response.is_empty()) {
            return Err(EngineError::InvalidConfiguration);
        }
        if info.requires_password != 0 || info.static_challenge != 0 {
            // SAFETY: live handle; each pointer has its length from the same string.
            checked(unsafe {
                pyxis_ovpn_credentials(
                    self.ptr()?,
                    username.as_ptr(),
                    username.len(),
                    password.as_ptr(),
                    password.len(),
                    response.as_ptr(),
                    response.len(),
                )
            })?;
        }
        Ok(())
    }
    fn create(profile: &OpenVpnProfile, pin: &Pin<'_>) -> Result<(Self, Info), EngineError> {
        // ABI is checked before any record/handle is exchanged.
        if !super::engine_fits(abi_version()) {
            return Err(EngineError::OpenVpn);
        }
        let source = profile.engine_source();
        let mut handle = std::ptr::null_mut();
        let mut info = Info::default();
        let flags = if profile.advanced().web_sign_in.is_some() {
            CREATE_WEB_SIGN_IN
        } else {
            0
        };
        // SAFETY: `source` outlives the call; both outputs are ours.
        checked(unsafe {
            pyxis_ovpn_create(source.as_ptr(), source.len(), flags, &mut info, &mut handle)
        })?;
        let session = Self {
            handle: Some(NonNull::new(handle).ok_or(EngineError::OpenVpn)?),
            target: match pin {
                Pin::Numeric(target) | Pin::Resolved(_, target) => *target,
                Pin::Proxy(proxy) => proxy.target,
            },
            reason_logged: false,
            _serialized: PhantomData,
        };
        // SAFETY: live handle; `pin` outlives the call, with the credentials a proxy names.
        checked(unsafe {
            match pin {
                Pin::Numeric(target) => pyxis_ovpn_transport_pin(session.ptr()?, target),
                Pin::Resolved(remote, target) => {
                    pyxis_ovpn_transport_pin_resolved(session.ptr()?, *remote, target)
                }
                Pin::Proxy(proxy) => pyxis_ovpn_transport_pin_proxy(session.ptr()?, proxy),
            }
        })?;
        Ok((session, info))
    }
    pub fn configured(config: &openvpn::Configuration) -> Result<Self, EngineError> {
        let (session, info) = Self::create_configured(config)?;
        let response = config.take_response()?;
        session.credentials(
            info,
            config.username(),
            config.password(),
            &response,
            config.profile().has_static_challenge(),
        )?;
        Ok(session)
    }
    fn create_configured(config: &openvpn::Configuration) -> Result<(Self, Info), EngineError> {
        config
            .profile()
            .validate_at(SystemTime::now())
            .map_err(|_| EngineError::OpenVpn)?;
        Self::create(config.profile(), &config.pin()?)
    }
    /// Why the engine failed: a Core error label such as `AUTH_FAILED`, or
    /// `CLIENT_HALT (server push refused: <option>)`, where the option's name is
    /// the server's: at most two short words of letters, digits, `-`, `_` and
    /// `!`. The adapter passes on no other engine or server text; what a server
    /// says when it ends the session is dropped.
    pub fn failure_reason(&self) -> Result<String, EngineError> {
        let mut text = [0u8; FAILURE_REASON_SIZE];
        // SAFETY: live handle; `text` has the length passed.
        checked(unsafe { pyxis_ovpn_failure_reason(self.ptr()?, text.as_mut_ptr(), text.len()) })?;
        let length = text
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(EngineError::OpenVpn)?;
        let reason = &text[..length];
        if reason.is_empty()
            || !reason
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            return Ok("no cause recorded".to_owned());
        }
        Ok(String::from_utf8_lossy(reason).into_owned())
    }
    /// The live native handle, for test-only native calls in the ABI experiments.
    pub fn ptr(&self) -> Result<*mut c_void, EngineError> {
        self.handle
            .map(NonNull::as_ptr)
            .ok_or(EngineError::NotRunning)
    }
}
impl TransportEngine for Native {
    fn start(&mut self) -> Result<(), EngineError> {
        // SAFETY: live handle.
        checked(unsafe { pyxis_ovpn_start(self.ptr()?) })
    }
    fn auth_offer(&mut self) -> Result<AuthOffer, EngineError> {
        let mut auth = AuthOffer::default();
        // SAFETY: live handle; the record has the ABI's layout.
        checked(unsafe { pyxis_ovpn_auth_read(self.ptr()?, &mut auth) })?;
        Ok(auth)
    }
    fn sign_in_offer(&mut self) -> Result<SignInOffer, EngineError> {
        let mut offer = SignInOffer::default();
        // SAFETY: live handle; the record has the ABI's layout.
        checked(unsafe { pyxis_ovpn_sign_in_read(self.ptr()?, &mut offer) })?;
        Ok(offer)
    }
    fn transport_offer(&mut self) -> Result<TransportOffer, EngineError> {
        let mut offer = TransportOffer::default();
        // SAFETY: live handle; the record has the ABI's layout.
        checked(unsafe { pyxis_ovpn_transport_read(self.ptr()?, &mut offer) })?;
        Ok(offer)
    }
    fn approve_transport(&mut self, generation: u64, mark: u32) -> Result<(), EngineError> {
        // SAFETY: live handle.
        checked(unsafe { pyxis_ovpn_transport_approve(self.ptr()?, generation, mark) })
    }
    fn failure(
        &mut self,
    ) -> Result<Option<pyxis_core::connection::model::FailureCode>, EngineError> {
        pyxis_core::openvpn::observation::EngineObservation::compile(&self.snapshot()?)
            .map(|value| value.failure())
            .map_err(|_| EngineError::OpenVpn)
    }
    fn stop_join(&mut self) {
        // SAFETY: taken from `handle`, so nothing uses or destroys it again.
        if let Some(handle) = self.handle.take()
            && unsafe { pyxis_ovpn_destroy(handle.as_ptr()) } != 0
        {
            // A failed join cannot release the journal lock to another owner.
            crate::log_error!(
                "engine",
                "Native engine shutdown failed; terminating with protection retained."
            );
            std::process::abort();
        }
    }
}
impl TunnelEngine for Native {
    fn tun_offer(&mut self) -> Result<TunOffer, EngineError> {
        let mut offer = TunOffer::default();
        // SAFETY: live handle; the record has the ABI's layout.
        checked(unsafe { pyxis_ovpn_tun_read(self.ptr()?, &mut offer) })?;
        Ok(offer)
    }
    fn approve_tun(&mut self, generation: u64, fd: BorrowedFd<'_>) -> Result<(), EngineError> {
        // SAFETY: live handle; the engine duplicates `fd`, which is open for the call.
        checked(unsafe { pyxis_ovpn_tun_approve(self.ptr()?, generation, fd.as_raw_fd()) })
    }
}
impl ObservedEngine for Native {
    fn join_authentication(&mut self, generation: u64) -> Result<(), EngineError> {
        // SAFETY: live handle.
        checked(unsafe { pyxis_ovpn_auth_join(self.ptr()?, generation) })
    }
    fn continue_authentication(
        &mut self,
        config: &openvpn::Configuration,
        generation: u64,
        response: &str,
    ) -> Result<Self, EngineError> {
        config
            .profile()
            .validate_at(SystemTime::now())
            .map_err(|_| EngineError::OpenVpn)?;
        let target = config.target()?.to_abi();
        if target.remote.family != self.target.remote.family
            || target.remote.bytes != self.target.remote.bytes
            || target.port != self.target.port
            || target.protocol != self.target.protocol
        {
            return Err(EngineError::InvalidConfiguration);
        }
        // No original password or static response is submitted to this handle.
        // Core independently binds its byte-identical profile and joined source.
        let (next, _) = Self::create_configured(config)?;
        // SAFETY: both handles are live and distinct; `response` outlives the call.
        checked(unsafe {
            pyxis_ovpn_auth_reply(
                self.ptr()?,
                generation,
                next.ptr()?,
                response.as_ptr(),
                response.len(),
            )
        })?;
        Ok(next)
    }
    fn snapshot(&mut self) -> Result<Snapshot, EngineError> {
        let mut snapshot = Snapshot::default();
        // SAFETY: live handle; the record has the ABI's layout.
        checked(unsafe { pyxis_ovpn_snapshot(self.ptr()?, &mut snapshot) })?;
        if snapshot.failure != 0 && !self.reason_logged {
            self.reason_logged = true;
            let reason = self.failure_reason()?;
            crate::log_warn!("engine", "OpenVPN stopped: {reason}.");
        }
        Ok(snapshot)
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        self.stop_join();
    }
}
