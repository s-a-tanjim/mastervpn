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

use crate::{
    log_warn,
    store_windows::{Remains, Step, run_all},
};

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
///
/// The filters go whatever the state of the data directory, and every step is
/// tried even after one failed.
pub fn restore_networking() -> std::io::Result<()> {
    // First: a connection keeps its phonebook open. It ends after its permits,
    // and if those stay, they go with the rest of the filters below.
    if let Err(error) = or_no_engine(wfp::revoke_left()) {
        log_warn!(
            "service",
            "The permits on tunnels could not be withdrawn first: {error}"
        );
    }
    let hung_up = remote::hang_up();
    // Only what is certainly the service's is cleaned up. Something foreign
    // that cannot be moved holds nothing of ours, so it is no failure here.
    let (ours, settled) = match store::inspect() {
        Ok(Remains::Ours(settled)) => (true, settled),
        Ok(Remains::Nothing(settled)) => {
            if let Err(error) = settled {
                log_warn!(
                    "service",
                    "The data directory is not the service's and stays: {error}"
                );
            }
            (false, Ok(()))
        }
        Err(error) => (false, Err(error)),
    };
    // Something foreign may lead anywhere; what follows links keeps out then.
    let all_ours = ours && settled.is_ok();
    let directory = store::directory_path();
    let mut steps: Vec<Step<'_>> = vec![
        ("remote access connection", Box::new(|| hung_up)),
        ("traffic filters", Box::new(remove_filters)),
        ("name rules", Box::new(name_rules::remove)),
        ("hosts file", Box::new(ras::unpin_hosts)),
        ("data directory", Box::new(|| settled)),
    ];
    if ours {
        steps.push((
            "lockdown setting",
            Box::new(|| crate::lockdown::clear(&directory)),
        ));
        steps.push((
            "session journal",
            Box::new(|| store::Journal::in_directory(&directory).clear()),
        ));
    }
    if all_ours {
        steps.push((
            "phonebook",
            Box::new(|| ras::delete_phonebook(&ras::phonebook())),
        ));
        steps.push((
            "learned routes",
            Box::new(|| names::remove_owned(&directory)),
        ));
    }
    steps.push(("session flag", Box::new(|| store::set_session_flag(false))));
    run_all(steps)
}

/// Lockdown's filters are persistent: the engine loads them again when it
/// starts, so they must really be gone, or the uninstall fails.
fn remove_filters() -> std::io::Result<()> {
    let removed = [
        ("the session's", or_no_engine(wfp::remove_owned())),
        ("lockdown's", wfp::standing::remove_standing()),
    ];
    crate::restore_windows::filters(removed, wfp::left())
}

/// RPC_S_SERVER_UNAVAILABLE / ERROR_SERVICE_NOT_ACTIVE: without the Base
/// Filtering Engine no session filter exists; they never persist.
fn or_no_engine(removed: std::io::Result<()>) -> std::io::Result<()> {
    match removed {
        Err(error) if matches!(error.raw_os_error(), Some(1722 | 1062)) => Ok(()),
        result => result,
    }
}

/// The control pipe. Only Administrators and LocalSystem can create a pipe
/// under `ProtectedPrefix\Administrators`. The desktop still verifies that
/// the server end belongs to the MasterVPN service
/// (`GetNamedPipeServerProcessId` + the service SID) before sending anything,
/// as the Linux client checks for a root peer.
pub const PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control";

/// Service name registered by the installer (`packaging/windows`).
pub const SERVICE_NAME: &str = "MasterVPN";
