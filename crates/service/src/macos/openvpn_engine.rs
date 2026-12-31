//! The OpenVPN 3 Core adapter (`libpyxis_openvpn.dylib`, built from
//! `experiments/openvpn`), loaded at run time. UNVERIFIED on a real Mac: see
//! the module root.
//!
//! Loading at run time keeps the default build and WireGuard independent of
//! the C++ engine, as on Windows: without the library the controller simply
//! offers no OpenVPN. The ABI version is checked before any handle exists.
use super::dylib::{self, export};
use crate::openvpn_engine::*;
pub use crate::openvpn_engine::{Engine, Library, Start};
use pyxis_core::openvpn::abi::ABI_VERSION;
use std::{io, sync::Arc};

type AbiVersion = unsafe extern "C" fn() -> u32;

pub(super) const NAME: &str = "libpyxis_openvpn.dylib";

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
        let version = export!(library, "pyxis_ovpn_abi_version", AbiVersion);
        // SAFETY: no arguments; checked before any other call.
        let found = unsafe { version() };
        if found != ABI_VERSION {
            return Err(io::Error::other(format!(
                "{NAME} has ABI {found}, expected {ABI_VERSION}"
            )));
        }
        Ok(Arc::new(Self {
            create: export!(library, "pyxis_ovpn_create", Create),
            credentials: export!(library, "pyxis_ovpn_credentials", Credentials),
            pin: export!(library, "pyxis_ovpn_transport_pin", PinTarget),
            pin_resolved: export!(library, "pyxis_ovpn_transport_pin_resolved", PinResolved),
            pin_proxy: export!(library, "pyxis_ovpn_transport_pin_proxy", PinProxy),
            start: export!(library, "pyxis_ovpn_start", StartEngine),
            transport_read: export!(library, "pyxis_ovpn_transport_read", TransportRead),
            transport_approve_interface: export!(
                library,
                "pyxis_ovpn_transport_approve_interface",
                TransportApproveInterface
            ),
            tun_read: export!(library, "pyxis_ovpn_tun_read", TunRead),
            tun_approve: export!(library, "pyxis_ovpn_tun_approve", TunApprove),
            #[cfg(mobile)]
            transport_lend: export!(library, "pyxis_ovpn_transport_lend", TransportLend),
            #[cfg(mobile)]
            transport_reject: export!(library, "pyxis_ovpn_transport_reject", TransportDecide),
            #[cfg(mobile)]
            transport_approve_protected: export!(
                library,
                "pyxis_ovpn_transport_approve_protected",
                TransportDecide
            ),
            #[cfg(mobile)]
            tun_approve_packets: export!(
                library,
                "pyxis_ovpn_tun_approve_packets",
                TunApprovePackets
            ),
            snapshot: export!(library, "pyxis_ovpn_snapshot", SnapshotRead),
            failure_reason: export!(library, "pyxis_ovpn_failure_reason", FailureReason),
            auth_read: export!(library, "pyxis_ovpn_auth_read", AuthRead),
            sign_in_read: export!(library, "pyxis_ovpn_sign_in_read", SignInRead),
            auth_join: export!(library, "pyxis_ovpn_auth_join", AuthJoin),
            auth_reply: export!(library, "pyxis_ovpn_auth_reply", AuthReply),
            destroy: export!(library, "pyxis_ovpn_destroy", Destroy),
        }))
    }
}
