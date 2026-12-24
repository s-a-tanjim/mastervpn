//! Windows system service.
//!
//! # Status
//!
//! Built and unit-tested by CI (`windows-latest`); WireGuard, OpenVPN and the
//! RAS protocols are qualified in a Windows 11 VM. What is still unproven is
//! listed in `docs/windows.md` ("What must be proven").
//!
//! It mirrors the Linux controller (`docs/linux-controller.md`):
//!
//! | Linux | Windows (this module) |
//! | --- | --- |
//! | `/run/mastervpn/control.sock`, peer credentials | [`PIPE_NAME`] with a restrictive DACL, client token via impersonation ([`identity`]) |
//! | polkit `allow_active` | [`authorization::decide`]: the console session's user, or LocalSystem |
//! | kernel WireGuard + `wg` | `wireguard.dll` (WireGuardNT) through [`wireguard_nt`] |
//! | OpenVPN 3 Core + TUN fd | `mastervpn_openvpn.dll` over `wintun.dll` ([`openvpn`]) |
//! | `openconnect` as its own user | `openconnect-helper.exe` as a service with its own account ([`openconnect`]) |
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
//! IKEv2, L2TP, PPTP and SSTP dial through Windows' own Remote Access Service
//! with a private phonebook, and the same guard, routes and DNS ([`remote`]).
//! AnyConnect, GlobalProtect and Fortinet run in the OpenConnect helper over a
//! Wintun adapter ([`openconnect`]); `unsupported_on` still refuses them here.
//!
//! Name rules, split DNS and Block app DNS run the shared forwarder
//! ([`names`]). A web sign-in for OpenVPN opens a window in the guard
//! ([`sign_in`]). Records go to
//! `service.log` in the data directory and to the Event Log ([`event_log`]).
//! See `docs/windows.md`.

pub mod authorization;
pub(crate) mod changes;
mod dll;
pub(crate) mod event_log;
mod identity;
pub(crate) mod lockdown;
mod name_rules;
mod names;
mod net;
mod openconnect;
mod openvpn;
mod openvpn_engine;
mod other_vpns;
mod pipe;
mod ras;
mod registry;
mod remote;
pub mod service;
mod sign_in;
pub mod store;
mod tunnel;
mod wfp;
mod wintun;
mod wireguard_nt;

pub(crate) use names::bind_to_index;
pub use openvpn::OpenVpnConfiguration;
pub use tunnel::Configuration;

/// Addresses on this computer's interfaces other than MasterVPN's own adapter.
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    net::interface_addresses(&[tunnel::ADAPTER_GUID, openvpn::ADAPTER_GUID])
}

/// "Restore networking": hangs up MasterVPN's IKEv2, L2TP, PPTP or SSTP
/// connection, removes its phonebook and hosts pin, every MasterVPN filter and
/// name rule, the journal and the lockdown setting. For administrators and the
/// uninstaller, with the service stopped; touches nothing else.
pub fn restore_networking() -> std::io::Result<()> {
    // A missing or untrusted data directory holds nothing of ours: only the
    // hosts pin, filters and flag are cleared then.
    let trusted = store::directory_trusted()?;
    if trusted {
        remote::remove_leftovers()?;
    } else {
        ras::unpin_hosts()?;
    }
    name_rules::remove()?;
    match wfp::remove_owned() {
        Ok(()) => {}
        // RPC_S_SERVER_UNAVAILABLE / ERROR_SERVICE_NOT_ACTIVE: without the Base
        // Filtering Engine no session filter exists; they never persist.
        Err(error) if matches!(error.raw_os_error(), Some(1722 | 1062)) => {}
        Err(error) => return Err(error),
    }
    // Lockdown's filters are persistent: the engine loads them again when it
    // starts, so they must really be removed, or the uninstall fails.
    lockdown::turn_off(trusted.then(store::directory_path).as_deref())?;
    if trusted {
        names::remove_owned(&store::directory_path())?;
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
