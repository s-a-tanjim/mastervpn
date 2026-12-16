//! macOS LaunchDaemon.
//!
//! # Status: UNVERIFIED
//!
//! Compiled by CI on `macos-latest` and exercised there under `sudo` by the
//! smoke test in `scripts/macos` (utun, routes, the pf anchor, DNS, SIGKILL
//! recovery, the Unix socket) against a WireGuard peer on loopback. It has
//! **never run on a real Mac**: sleep and wake, Wi-Fi and network switching
//! (so the endpoint route, which a loopback peer never needs), real interface
//! leak captures, the console-session and code-signing checks for ordinary
//! users, Gatekeeper and notarization, OS upgrades and behaviour across a
//! reboot are all unqualified. See `docs/macos.md`.
//!
//! It mirrors the Linux controller and the Windows service:
//!
//! | Linux | macOS (this module) |
//! | --- | --- |
//! | `/run/mastervpn/control.sock`, peer credentials | `/var/run/mastervpn/control.sock`, peer credentials |
//! | polkit `allow_active` | [`authorization`]: root, or a caller in the audit session on console |
//! | kernel WireGuard + `wg` | `gotatun` userspace WireGuard on a `utun` device |
//! | netlink routes / addresses | `route` and `ifconfig` ([`net`]) |
//! | systemd-resolved per-link DNS | one `State:` DNS entry in the dynamic store under a fixed service ID ([`net::set_dns`]) |
//! | owned nftables guard | a pf anchor under `com.apple/` ([`guard`]) |
//! | systemd unit | a launchd daemon (`packaging/macos`) |
//! | private `charon-systemd` on an xfrm link | the bundled charon with kernel-libipsec on a utun ([`remote`]) |
//! | charon + `xl2tpd` + `pppd` | a System Configuration L2TP service on a ppp link ([`remote`]) |
//!
//! IKEv2 and L2TP are UNVERIFIED beyond type checks and the unit tests of
//! `remote_access_macos`: CI has not built the bundled charon or run either
//! against a server. Not built: OpenVPN, PPTP, name rules and split DNS.
//! Requests that need them are refused.

mod authorization;
pub(crate) mod changes;
mod commands;
mod dynamic_store;
mod guard;
mod net;
mod remote;
pub mod service;
mod store;
mod tunnel;

pub use tunnel::Configuration;

/// Addresses on this computer's interfaces other than MasterVPN's own, for
/// "allow local network access".
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    net::local_addresses()
}
