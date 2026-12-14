//! macOS LaunchDaemon.
//!
//! # Status: UNVERIFIED
//!
//! Compiled by CI on `macos-latest` and exercised there under `sudo` by the
//! smoke tests in `scripts/macos`, which establish that the mechanisms work
//! (utun, routes, a pf anchor, scutil DNS, the Unix socket). It has **never
//! run on a real Mac**: sleep and wake, Wi-Fi and network switching, real
//! interface leak captures, Gatekeeper and notarization, OS upgrades and
//! behaviour across a reboot are all unqualified. See `docs/macos.md`.
//!
//! It mirrors the Linux controller and the Windows service:
//!
//! | Linux | macOS (this module) |
//! | --- | --- |
//! | `/run/mastervpn/control.sock`, peer credentials | `/var/run/mastervpn/control.sock`, peer credentials |
//! | polkit `allow_active` | [`authorization::decide`]: root, or the user who owns `/dev/console` |
//! | kernel WireGuard + `wg` | `gotatun` userspace WireGuard on a `utun` device |
//! | netlink routes / addresses | `route` and `ifconfig` ([`net`]) |
//! | systemd-resolved per-link DNS | one `State:` DNS key under a fixed service ID ([`net::set_dns`]) |
//! | owned nftables guard | a pf anchor under `com.apple/` ([`guard`]) |
//! | systemd unit | a launchd daemon (`packaging/macos`) |
//!
//! Not built: OpenVPN, name rules and split DNS (requests that need them are
//! refused), and re-pointing the endpoint route when the physical default
//! route changes while connected.

mod authorization;
pub(crate) mod changes;
mod commands;
mod guard;
mod net;
pub mod service;
mod store;
mod tunnel;

pub use tunnel::Configuration;

/// Addresses on this computer's interfaces other than MasterVPN's own, for
/// "allow local network access".
pub(crate) fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    net::local_addresses()
}
