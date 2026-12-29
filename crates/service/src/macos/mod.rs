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
//! | OpenVPN 3 Core on a TUN fd, socket marked | the same Core as a dylib on our utun, socket bound with `IP_BOUND_IF` ([`openvpn`]) |
//! | `pppd` + `pptp` | our own client (`mastervpn-pptp`) on our utun ([`remote`]) |
//! | DNS forwarder on a 127.77.x.y address; nftables sets; marked direct DNS | the same forwarder ([`crate::names`]) on the lo0 alias 127.77.77.53; pf tables; direct DNS bound to the physical interface and passed for root ([`names`]) |
//!
//! CI also runs OpenVPN (UDP and TCP, against an OpenVPN 2 server), PPTP
//! (against the crate's test peer) and name rules, split DNS and blocking app
//! DNS (mDNSResponder uses the loopback forwarder; pf's `user` match passes
//! the controller's direct queries and blocks others') on the same runner.
//! IKEv2 and L2TP are UNVERIFIED beyond type checks and unit tests: CI has not
//! built the bundled charon or run either against a server.

mod authorization;
pub(crate) mod changes;
mod commands;
mod dylib;
mod dynamic_store;
mod guard;
mod laid_routes;
pub(crate) mod lockdown;
pub(crate) mod memory;
mod names;
mod net;
mod openvpn;
mod openvpn_engine;
mod other_vpns;
mod remote;
pub mod service;
mod sign_in;
mod steps;
mod store;
mod tunnel;
mod utun;

pub use openvpn::OpenVpnConfiguration;
pub use tunnel::Configuration;

/// Addresses on this computer's interfaces other than MasterVPN's own, for
/// "allow local network access".
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    net::local_addresses()
}
