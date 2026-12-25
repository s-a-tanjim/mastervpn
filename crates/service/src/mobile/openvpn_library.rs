//! The OpenVPN engine that the app is linked with, if it is. A phone app loads
//! no library of its own at run time.
use crate::openvpn_engine::Library;
use mastervpn_core::model::UnavailableReason;
use std::sync::Arc;

#[cfg(not(phone_openvpn))]
pub(super) fn linked() -> Result<Arc<Library>, UnavailableReason> {
    Err(UnavailableReason::NotInBuild)
}

/// The version is checked before any other call.
#[cfg(phone_openvpn)]
pub(super) fn linked() -> Result<Arc<Library>, UnavailableReason> {
    use mastervpn_core::openvpn::abi::ABI_VERSION;
    // SAFETY: no arguments.
    let found = unsafe { native::mvp_ovpn_abi_version() };
    if found != ABI_VERSION {
        crate::log_error!(
            "engine",
            "The OpenVPN engine has ABI {found}, expected {ABI_VERSION}."
        );
        return Err(UnavailableReason::EngineNotLoaded);
    }
    Ok(Arc::new(native::library()))
}

#[cfg(phone_openvpn)]
mod native {
    use crate::openvpn_engine::*;
    use mastervpn_core::openvpn::abi::{
        AuthOffer, Proxy, Snapshot, TransportOffer, TransportTarget, TunOffer,
    };

    // `experiments/openvpn/adapter.h`; build.rs names the library.
    unsafe extern "C" {
        pub(super) fn mvp_ovpn_abi_version() -> u32;
        fn mvp_ovpn_create(
            profile: *const u8,
            length: usize,
            flags: u32,
            info: *mut Info,
            out: *mut Handle,
        ) -> i32;
        fn mvp_ovpn_credentials(
            handle: Handle,
            username: *const u8,
            username_length: usize,
            password: *const u8,
            password_length: usize,
            response: *const u8,
            response_length: usize,
        ) -> i32;
        fn mvp_ovpn_transport_pin(handle: Handle, target: *const TransportTarget) -> i32;
        fn mvp_ovpn_transport_pin_resolved(
            handle: Handle,
            remote: u32,
            target: *const TransportTarget,
        ) -> i32;
        fn mvp_ovpn_transport_pin_proxy(handle: Handle, proxy: *const Proxy<'_>) -> i32;
        fn mvp_ovpn_start(handle: Handle) -> i32;
        fn mvp_ovpn_transport_read(handle: Handle, out: *mut TransportOffer) -> i32;
        fn mvp_ovpn_transport_lend(handle: Handle, generation: u64, out: *mut i32) -> i32;
        fn mvp_ovpn_transport_reject(handle: Handle, generation: u64) -> i32;
        fn mvp_ovpn_transport_approve_protected(handle: Handle, generation: u64) -> i32;
        fn mvp_ovpn_tun_read(handle: Handle, out: *mut TunOffer) -> i32;
        fn mvp_ovpn_tun_approve_packets(handle: Handle, generation: u64, end: i32) -> i32;
        fn mvp_ovpn_snapshot(handle: Handle, out: *mut Snapshot) -> i32;
        fn mvp_ovpn_failure_reason(handle: Handle, out: *mut u8, size: usize) -> i32;
        fn mvp_ovpn_auth_read(handle: Handle, out: *mut AuthOffer) -> i32;
        fn mvp_ovpn_auth_join(handle: Handle, generation: u64) -> i32;
        fn mvp_ovpn_auth_reply(
            source: Handle,
            generation: u64,
            target: Handle,
            response: *const u8,
            length: usize,
        ) -> i32;
        fn mvp_ovpn_destroy(handle: Handle) -> i32;
    }

    pub(super) fn library() -> Library {
        Library {
            create: mvp_ovpn_create,
            credentials: mvp_ovpn_credentials,
            pin: mvp_ovpn_transport_pin,
            pin_resolved: mvp_ovpn_transport_pin_resolved,
            pin_proxy: mvp_ovpn_transport_pin_proxy,
            start: mvp_ovpn_start,
            transport_read: mvp_ovpn_transport_read,
            transport_lend: mvp_ovpn_transport_lend,
            transport_reject: mvp_ovpn_transport_reject,
            transport_approve_protected: mvp_ovpn_transport_approve_protected,
            tun_read: mvp_ovpn_tun_read,
            tun_approve_packets: mvp_ovpn_tun_approve_packets,
            snapshot: mvp_ovpn_snapshot,
            failure_reason: mvp_ovpn_failure_reason,
            auth_read: mvp_ovpn_auth_read,
            auth_join: mvp_ovpn_auth_join,
            auth_reply: mvp_ovpn_auth_reply,
            destroy: mvp_ovpn_destroy,
        }
    }
}
