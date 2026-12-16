# macOS controller (in development)

## Status

A root LaunchDaemon carries WireGuard on macOS. CI on `macos-latest` compiles it, runs its unit tests and runs [`scripts/macos/smoke.py`](../scripts/macos/smoke.py) under `sudo` against a WireGuard peer on `127.0.0.1`. The smoke test is the qualification gate. It first passed on 2026-12-14: connect, routes, the guard, a blocked off-tunnel connection, SIGKILL recovery, disconnect cleanup and reconnect. It also records that DNS lookups did not send packets into the tunnel; DNS through the tunnel is unproven. A loopback peer never needs an endpoint host route, so that path does not run in CI.

It has never run on a real Mac. Unqualified: sleep and wake, Wi-Fi and network switching, the endpoint route repair, the console-session and code-signature checks for ordinary users, Gatekeeper and notarization, upgrades and reboot.

OpenVPN is not available on macOS. The desktop refuses it up front ("OpenVPN is not available on this platform.").

IKEv2 and L2TP/IPsec are in development: type-checked and unit-tested on Linux only, never run on a Mac, and not in the smoke test. PPTP is not offered. See [IKEv2, L2TP and PPTP](remote-access.md#macos).

## Design

`mastervpn-service macos-service` runs as the launchd daemon `com.mastervpn.controller` (`/Library/PrivilegedHelperTools/mastervpn-service`). It serves the same request/response JSON as the Linux controller and the Windows service.

| Concern | Mechanism |
| --- | --- |
| Tunnel | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace WireGuard, MPL-2.0) on a `utun` device |
| IKEv2 (in development) | The optional bundled strongSwan charon (kernel-libipsec) on a `utun` per virtual address, driven over VICI |
| L2TP/IPsec (in development) | A System Configuration L2TP service on `pppN`, created and removed by the controller |
| Addresses and routes | `/sbin/ifconfig`, `/sbin/route` |
| DNS | One dynamic-store entry, see [DNS](#dns) |
| Guard | A pf anchor, see [Guard](#guard) |
| Network changes | An `AF_ROUTE` socket nudges the executor; sleep and wake are detected by comparing the monotonic and wall clocks |
| Socket | `/var/run/mastervpn/control.sock`, mode 0666, in a root-owned 0755 directory |
| State | `/Library/Application Support/MasterVPN` (root, 0700): session journal, guard files, endpoint routes |

Split routing with protection uses the same rules as on Linux and Windows; on macOS it is unqualified. Not built: OpenVPN, domain rules and split DNS; requests that need them are refused.

Connection slots are shared with Linux and Windows (`crates/service/src/slots.rs`): 8 per ordinary UID, 4 reserved for root, 16 in total. A request has one second to arrive and the whole exchange five seconds; a caller that may only read Status is refused a body over 16 KiB. A failed accept (such as running out of descriptors) is logged and the listener continues after 100 ms.

### Decision: daemon instead of NetworkExtension

The first plan was a signed NetworkExtension packet-tunnel system extension with `includeAllNetworks`. A root daemon replaced it because:

- It can be built and smoke-tested on CI without an Apple Developer account or the Network Extension entitlement.
- pf blocks without the system exceptions `includeAllNetworks` carries.
- Split routing with protection can use the same rules as Linux and Windows. The extension design had to refuse those combinations.

Cost: a root daemon, which is attack surface the extension design avoided; Apple discourages direct pf and route manipulation; and pf and `route` behaviour across OS updates must be watched.

## Authorization

- Status: any local user who can open the socket.
- Connect, Disconnect and prompt answers: root, or a caller whose audit token (`LOCAL_PEERTOKEN`) has the audit session marked on console in `State:/Users/ConsoleUser` `SessionInfo`, for the same UID. At the login window the console belongs to root, which grants no one.
- SSH logins have their own audit session and are refused. This is policy, not a boundary against the same user, who can start a process inside their screen session.
- A build with `MASTERVPN_MACOS_CLIENT_REQUIREMENT` set to a code requirement also checks every non-root caller's code signature, and the client must use the hardened runtime. Without it the startup log says so and the console session alone decides. `build-pkg.sh` refuses a signed package (`MASTERVPN_INSTALLER_IDENTITY` set) without a requirement and treats an empty value as unset; `release.yml` takes it from the repository variable of the same name, empty today.

## Guard

The anchor `com.apple/250.mastervpn` is loaded with `pfctl`. The stock `anchor "com.apple/*"` rule in `/etc/pf.conf` evaluates it, so `pf.conf` is never edited. pf is enabled by reference token (`pfctl -E`, token kept in the data directory and returned with `-X`), so a Mac that had pf off gets it off again.

The guard is armed before the tunnel. It blocks everything except:

- the tunnel interface (for IKEv2, each utun of the session; for L2TP, `pppN`);
- peer endpoints (for L2TP, also UDP 1701 and ESP to the server), from any user or program;
- DHCP (by port only) and neighbour discovery;
- loopback;
- local networks the user allowed.

When the tunnel has DNS it also blocks off-tunnel ports 53, 853, 5353 and 5355, ahead of the local-network pass.

With local network access allowed, mDNS to Bonjour's groups (`224.0.0.251`, `ff02::fb`, port 5353) passes ahead of that block, for each address family that has an allowed local network, so AirPlay, AirPrint and `.local` names keep working. Unicast DNS, DNS over TLS and LLMNR stay blocked. Without local network access, mDNS stays blocked. AirDrop uses IPv6 link-local addresses over `awdl0`, which local network access does not cover, so it does not work while connected. Linux and Windows block mDNS off the tunnel in every case. None of this has been checked on a real Mac.

After loading, the controller checks the anchor against pf's own listing, that pf is enabled, and that the main ruleset still evaluates `com.apple/*`.

Endpoint host routes are recorded in the data directory and re-pointed at the current default route after a network change.

## DNS

The tunnel's servers are published as `State:/Network/Service/com.mastervpn.tunnel/DNS` in the SCDynamicStore (through the `system-configuration` crate) with `SupplementalMatchDomains` `[""]`, so every name resolves there. The entry is removed on disconnect and by `macos-restore-networking`.

## Recovery

A session journal and the retained guard survive SIGKILL. After a restart the controller reports `failed`, `degraded` or `cleanupIncomplete` and keeps protection until the user disconnects. `mastervpn-service macos-restore-networking` (root) removes the anchor, the pf reference, the recorded endpoint routes and the DNS entry, and clears the journal. `macos-session-active` (root) exits 0 when idle, 1 when the guard has rules or the journal names a session, and another code when it cannot tell.

In development: `remote-access.json` in the data directory records a running charon (PID and start time), its run directory and the L2TP service ID. Disconnect, an idle start and `macos-restore-networking` stop and remove them; a record that lists anything counts as a session for `macos-session-active`.

## Packaging

[`packaging/macos/build-pkg.sh`](../packaging/macos/build-pkg.sh) builds one product package with the app (`/Applications/MasterVPN.app`, non-relocatable) and the controller (binary, `uninstall.sh`, LaunchDaemon plist). Signing and notarization are optional through `MASTERVPN_INSTALLER_IDENTITY` and `MASTERVPN_NOTARY_PROFILE`; without them the package is unsigned and Gatekeeper rejects it from the Finder.

- **preinstall** runs `macos-session-active`. It refuses on active or unknown, stops the daemon, and checks again, restarting the daemon if the second check refuses. A first install skips it.
- **postinstall** sets ownership and modes and bootstraps the daemon, retrying while the old job is torn down. If macOS 13 or later has MasterVPN switched off under Login Items, it says so.
- **uninstall.sh** (sudo) stops the daemon and runs `macos-restore-networking`. If that fails it restarts the daemon and deletes nothing. Otherwise it removes the plist, binary, socket directory, data directory, logs and the app, and forgets the package receipts. Profiles in the user's account remain.

With `MASTERVPN_BUNDLE_STRONGSWAN=1`, [`build-strongswan.sh`](../packaging/macos/build-strongswan.sh) builds strongSwan's charon and the package carries it as a third component, `com.mastervpn.strongswan`: `mastervpn-charon`, `mastervpn-remote-hook` and `mastervpn-strongswan/` (libraries, licences, source tarball and source record) in `/Library/PrivilegedHelperTools`. Its preinstall refuses while a session is active, as the controller's does. Without it the controller offers L2TP but not IKEv2. In development: this path has never been built, and CI does not build it. `uninstall.sh` removes those files and forgets that receipt too.

CI job `package` installs the unsigned package with the system installer, checks that launchd runs the controller, updates over it and uninstalls ([`package-smoke.sh`](../scripts/macos/package-smoke.sh)).

### Release

`.github/workflows/release.yml` builds the package for Apple silicon on `macos-latest` and runs the same package smoke test. Job `install-macos` then assembles the release assets ([`assemble-assets.sh`](../scripts/release/assemble-assets.sh)) and runs [`install.sh`](../scripts/install.sh) against them through [`install-test.sh`](../scripts/release/install-test.sh). It installs, checks that the controller answers, runs again expecting "already up to date", and uninstalls. On a version tag the package is attached as `mastervpn-<version>-macos-arm64.pkg` only if that test passed. If the macOS jobs fail or GitHub has no macOS runner, the release goes out without it, and `install.sh` tells Mac users there is no installer.

The released package is unsigned until a Developer ID Installer certificate is set up. `install.sh` downloads it with curl, which adds no quarantine flag, and installs it with `sudo installer`, which accepts unsigned packages. Gatekeeper blocks it when opened from the Finder. No Intel (x86_64) package is built. None of the CI tests launches the desktop app.

Logs are in `/Library/Logs/MasterVPN` (root:admin, 0750). `service.log` rotates; launchd's `service.stderr.log` holds only what happens before it opens.

## Files

| Path | Role |
| --- | --- |
| `crates/service/src/macos/mod.rs` | Module map and status |
| `.../service.rs` | Daemon entry, runtime directory, `macos-restore-networking`, `macos-session-active` |
| `.../authorization.rs` | Console-session and code-signature checks |
| `.../tunnel.rs` | gotatun device, routes, guard, journal, endpoint route repair |
| `.../net.rs`, `.../commands.rs` | `ifconfig`/`route` calls, local addresses, command execution |
| `.../guard.rs` | pf anchor text, load, verify, release |
| `.../dynamic_store.rs` | SCDynamicStore reads and DNS entry |
| `.../changes.rs` | Network-change and wake hints |
| `.../store.rs` | Data directory |
| `.../remote.rs`, `.../remote/charon.rs`, `.../remote/l2tp.rs` | IKEv2 and L2TP executor, charon process and VICI, SC L2TP service (in development) |
| `crates/service/src/remote_access_macos.rs` | Their pure parts: charon configuration, VICI messages, SC dictionaries, failure mapping, leftovers record |
| `crates/service/src/strongswan_vici.rs` | VICI client and log classification shared with Linux |
| `crates/service/src/unix_socket.rs` | Socket binding shared with Linux |
| `crates/service/src/slots.rs` | Connection slots shared with Linux and Windows |
| `packaging/macos/` | `build-pkg.sh`, LaunchDaemon plist, `preinstall`, `postinstall`, `uninstall.sh`; `build-strongswan.sh`, `remote-hook`, `strongswan-scripts/preinstall` (in development) |
| `scripts/macos/smoke.py`, `package-smoke.sh`, `probe.py` | CI smoke, package and mechanism probes |
| `.github/workflows/macos-smoke.yml` | The `smoke` job: the smoke test, then the package install, update and uninstall |

## Known gaps

- Hostname endpoints are looked up only when the user approved it, before any guard exists.
- Name rules, split DNS, blocking app DNS and replacement DNS servers are refused. Status reports `supportedFeatures: []`, so the desktop hides those controls and does not send them.
- The installer package is unsigned unless the identity variables are set.

## Must still be proven on a real Mac

1. Sleep and wake, and Wi-Fi changes, with the guard held and the endpoint route repaired.
2. Packet captures of every state for IPv4, IPv6 and DNS leaks.
3. The console-session check for an ordinary user, with fast user switching, and the code-signature requirement with a signed client.
4. A signed, notarized package passing Gatekeeper; upgrade while idle and refusal while connected.
5. Behaviour across a reboot with a retained guard, and across macOS updates.
6. Interaction with other software that loads pf rules or changes routes.
7. IKEv2 with the bundled charon and L2TP through System Configuration: a connection each, with the guard, routes, DNS and recovery after SIGKILL.

## Parked NetworkExtension sources

`native/macos` holds the unfinished Swift packet-tunnel extension (`Package.swift`, `project.yml`, `Sources`, `Extension`, `App`, `Tests`) and `build-dmg.sh`. They were never compiled, signed or run, are not part of the product, and the `native-unverified` workflow only builds and tests the shared Swift target. Resuming that path needs the Apple entitlements and signing the daemon avoids.
