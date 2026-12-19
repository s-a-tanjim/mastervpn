//! Windows system service.
//!
//! # Status: UNVERIFIED
//!
//! This module has **never been compiled by the repository build for a Windows
//! target, never been linked, and never been run**. It was written on Linux,
//! where `cfg(windows)` code is skipped. Only the FFI-heavy files were
//! type-checked once against `windows-sys` 0.61 for `x86_64-pc-windows-gnu` in
//! a throwaway harness with the repository's crate types stubbed (see
//! `docs/windows.md`); that proves names and signatures, not behaviour. Treat
//! every comment that describes Windows behaviour as an assumption to qualify.
//!
//! It mirrors the Linux controller (`docs/linux-controller.md`):
//!
//! | Linux | Windows (this module) |
//! | --- | --- |
//! | `/run/mastervpn/control.sock`, peer credentials | [`PIPE_NAME`] with a restrictive DACL, client token via impersonation ([`identity`]) |
//! | polkit `allow_active` | [`authorization::decide`]: the console session's user, or LocalSystem |
//! | kernel WireGuard + `wg` | `wireguard.dll` (WireGuardNT) through [`wireguard_nt`] |
//! | OpenVPN 3 Core + TUN fd | `mastervpn_openvpn.dll` over `wintun.dll` ([`openvpn`]) |
//! | strongSwan, xl2tpd, pppd | the built-in client, RAS ([`remote`]) |
//! | netlink routes / addresses | IP Helper ([`net`]) |
//! | systemd-resolved per-link DNS | `SetInterfaceDnsSettings` ([`net::set_dns`]) |
//! | owned nftables guard | WFP provider + sublayer ([`wfp`]) |
//! | systemd unit | `windows-service` dispatcher ([`service`]) |
//!
//! What is wired: the service entry point serves authenticated Status, Connect
//! and Disconnect for WireGuard over the pipe through the shared
//! [`crate::Controller`] and [`crate::executor`], with the [`tunnel`] adapter as
//! the executor's platform. A small journal ([`store`]) lets a restarted
//! service offer the same session to Disconnect while the WFP guard is retained.
//!
//! OpenVPN runs the OpenVPN 3 Core adapter (`mastervpn_openvpn.dll`) over a
//! Wintun adapter with the same guard, routes and DNS modules ([`openvpn`]).
//! IKEv2, L2TP and PPTP dial through Windows' own Remote Access Service with
//! a private phonebook, and the same guard, routes and DNS ([`remote`]).
//!
//! Not built: name rules and split DNS (requests that need them are refused),
//! OpenVPN web authentication, and Event Log reporting (the service writes
//! `service.log` in its data directory instead). See `docs/windows.md`.

pub mod authorization;
pub(crate) mod changes;
mod dll;
mod identity;
mod net;
mod openvpn;
mod openvpn_engine;
mod pipe;
mod ras;
mod remote;
pub mod service;
pub mod store;
mod tunnel;
mod wfp;
mod wintun;
mod wireguard_nt;

pub use openvpn::OpenVpnConfiguration;
pub use tunnel::Configuration;

/// Addresses on this computer's interfaces other than MasterVPN's own adapter.
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    net::interface_addresses(&[tunnel::ADAPTER_GUID, openvpn::ADAPTER_GUID])
}

/// "Restore networking": hangs up MasterVPN's IKEv2, L2TP or PPTP
/// connection, removes its phonebook and hosts pin, every MasterVPN filter
/// and the journal. For administrators and the uninstaller; touches nothing
/// else.
pub fn restore_networking() -> std::io::Result<()> {
    // A missing or untrusted data directory holds nothing of ours: only the
    // hosts pin, filters and flag are cleared then.
    let trusted = store::directory_trusted()?;
    if trusted {
        remote::remove_leftovers()?;
    } else {
        ras::unpin_hosts()?;
    }
    match wfp::remove_owned() {
        Ok(()) => {}
        // RPC_S_SERVER_UNAVAILABLE / ERROR_SERVICE_NOT_ACTIVE: without the
        // Base Filtering Engine no filter exists, so there is nothing to release.
        Err(error) if matches!(error.raw_os_error(), Some(1722 | 1062)) => {}
        Err(error) => return Err(error),
    }
    if trusted {
        store::Journal::in_directory(&store::directory_path()).clear()?;
    }
    store::set_session_flag(false)
}

/// The control pipe. Only Administrators and LocalSystem can create a pipe
/// under `ProtectedPrefix\Administrators`. The desktop still verifies that
/// the server end belongs to the MasterVPN service
/// (`GetNamedPipeServerProcessId` + the service SID) before sending anything,
/// as the Linux client checks for a root peer.
pub const PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control";

/// Service name registered by the installer (`packaging/windows`).
pub const SERVICE_NAME: &str = "MasterVPN";
