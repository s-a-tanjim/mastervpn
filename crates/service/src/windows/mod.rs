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
mod ceiling;
pub(crate) mod changes;
mod dll;
pub(crate) mod event_log;
mod identity;
mod installation;
mod instance;
mod ipsec;
pub(crate) mod lockdown;
mod name_rules;
mod names;
mod net;
mod openconnect;
mod openvpn;
mod openvpn_engine;
mod other_vpns;
mod pipe;
mod public_files;
mod ras;
mod record;
mod registry;
mod remote;
mod route_check;
pub mod service;
mod sign_in;
pub mod store;
mod system_folders;
mod tunnel;
mod uplink;
mod wfp;
mod wintun;
mod wireguard_nt;

use crate::{
    restore_windows::{self, Computer, Trace},
    store_windows::Remains,
};
use std::{io, thread::JoinHandle, time::Duration};

pub(crate) use names::bind_to_index;
pub use openvpn::OpenVpnConfiguration;
pub use restore_windows::Reason;
pub use tunnel::Configuration;

/// The addresses of this computer's own network. If they cannot be read, no
/// local network stays off the tunnel.
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    uplink::addresses().unwrap_or_else(|error| {
        crate::log_warn!("routing", "Local networks could not be read: {error}");
        Vec::new()
    })
}

/// The longest one step of "Restore networking" may take. Hanging up and the
/// filtering engine have shorter limits of their own; this one is for calls on
/// files that another user can delay.
const RESTORE_STEP_LIMIT: Duration = Duration::from_secs(30);

/// "Restore networking": hangs up MasterVPN's IKEv2, L2TP, PPTP or SSTP
/// connection, removes its phonebook and hosts pin, every MasterVPN filter and
/// name rule, the journal, the lockdown setting and what the service
/// remembers; for a recovery, not that the data directory is its own if it is.
/// For administrators and the uninstaller, with the service stopped, or it
/// refuses; touches nothing else.
///
/// The filters go before anything touches the data directory, and every step
/// is tried even after one failed ([`restore_windows`]).
pub fn restore_networking(reason: Reason) -> io::Result<()> {
    let _instance = crate::instance::unless_running(crate::instance::wait_for(instance::claim))?;
    restore_windows::restore(ThisComputer, reason, RESTORE_STEP_LIMIT)
}

struct ThisComputer;

impl Computer for ThisComputer {
    fn withdraw_permits(&self) -> io::Result<()> {
        or_no_engine(wfp::revoke_left())
    }

    fn hang_up(&self) -> io::Result<()> {
        remote::hang_up(&store::directory()?)
    }

    fn inspect_store(&self) -> io::Result<Remains> {
        store::inspect()
    }

    fn remove(&self, trace: Trace) -> io::Result<()> {
        let directory = store::directory;
        match trace {
            Trace::Filters => remove_filters(),
            Trace::NameRules => name_rules::remove(),
            Trace::HostsPin => ras::unpin_hosts(),
            Trace::Lockdown => record::set(record::Fact::Lockdown, false),
            Trace::LockdownSetting => crate::lockdown::clear(&directory()?),
            Trace::Journal => store::Journal::in_directory(&directory()?).clear(),
            Trace::Phonebook => ras::delete_phonebook(&ras::phonebook(&directory()?)),
            Trace::LearnedRoutes => names::remove_owned(&directory()?),
            Trace::SessionFlag => store::set_session_flag(false),
            Trace::Record => record::forget(),
        }
    }

    fn remove_routes(&self, record: &[u8]) -> io::Result<()> {
        names::remove_recorded(record)
    }

    fn interrupt(&self, thread: &JoinHandle<()>) {
        store::interrupt(thread);
    }
}

/// Lockdown's filters are persistent: the engine loads them again when it
/// starts, so they must really be gone, or the uninstall fails.
fn remove_filters() -> io::Result<()> {
    let removed = [
        ("the session's", or_no_engine(wfp::remove_owned())),
        ("lockdown's", wfp::standing::remove_standing()),
    ];
    restore_windows::filters(removed, wfp::left())
}

/// RPC_S_SERVER_UNAVAILABLE / ERROR_SERVICE_NOT_ACTIVE: without the Base
/// Filtering Engine no session filter exists; they never persist.
fn or_no_engine(removed: io::Result<()>) -> io::Result<()> {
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
