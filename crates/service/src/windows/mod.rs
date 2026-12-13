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
//! | netlink routes / addresses | IP Helper ([`net`]) |
//! | systemd-resolved per-link DNS | `SetInterfaceDnsSettings` ([`net::set_dns`]) |
//! | owned nftables guard | WFP provider + sublayer ([`wfp`]) |
//! | systemd unit | `windows-service` dispatcher ([`service`]) |
//!
//! What is wired today: the service entry point serves authenticated Status
//! over the pipe through the shared [`crate::Controller`], exactly like the
//! Linux read-only `serve`. Connect/Disconnect return `networkingUnavailable`,
//! because the shared executor (`crate::executor`) is still `cfg(linux)`. The
//! tunnel adapter in [`tunnel`] has the executor's `Platform` shape so it can
//! be attached once that executor is made portable; see `docs/windows.md`
//! ("Integration steps").

pub mod authorization;
mod identity;
mod pipe;
pub mod service;

// The networking adapters below are complete enough to review but are not yet
// reachable from the service; see the module documentation.
#[allow(dead_code)]
mod net;
#[allow(dead_code)]
mod tunnel;
#[allow(dead_code)]
mod wfp;
#[allow(dead_code)]
mod wireguard_nt;

/// The control pipe. The desktop must verify that the server end belongs to
/// the MasterVPN service (`GetNamedPipeServerProcessId` + the service SID)
/// before sending anything, as the Linux client checks for a root peer.
pub const PIPE_NAME: &str = r"\\.\pipe\mastervpn-control";

/// Service name registered by the installer (`packaging/windows`).
pub const SERVICE_NAME: &str = "MasterVPN";
