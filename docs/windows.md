# Windows controller (in development)

## Status: in development — compiled and unit-tested by CI, never installed or run

Everything on this page was written on a Linux machine with no Windows host, no signing certificate and no driver test. **Nothing here has been installed, started, connected or leak-tested on Windows.** Treat each statement about Windows behaviour as an assumption.

What has been checked:

- The Windows service module compiles for `x86_64-pc-windows-msvc` and its unit tests run in the `windows-latest` leg of `.github/workflows/check.yml`; clippy runs with `-D warnings`. Locally on Linux, `cargo clippy --target x86_64-pc-windows-gnu` type-checks the same code with a stub C compiler (see below). That proves names, signatures and compile-time struct layouts, nothing about behaviour.
- The `WIREGUARD_*` struct layouts in `wireguard_nt.rs` were compared field by field with the `wireguard.h` shipped in wireguard-nt 1.1 on 2026-12-14.
- The `openvpn-windows` job in `check.yml` builds the OpenVPN engine DLL with MSVC, runs its C ABI test and loads it from the service's Windows code (`engine_dll_creates_pins_and_joins_a_handle`). That proves it builds and its ABI matches, not that it connects.
- The `windows-installer` job in `check.yml` builds the unsigned MSI on every change. A green job proves the MSI builds, not that it installs.

Local type-check on Linux:

```sh
printf '#!/bin/sh\nexit 0\n' > /tmp/fakecc && chmod +x /tmp/fakecc
CC_x86_64_pc_windows_gnu=/tmp/fakecc AR_x86_64_pc_windows_gnu=/bin/true \
  cargo clippy --workspace --exclude mastervpn-desktop --target x86_64-pc-windows-gnu --locked --all-targets -- -D warnings
```

## What works in the code, and what is refused

The service accepts Status, Connect, Disconnect and Logs over the pipe for **WireGuard**, **OpenVPN**, and **IKEv2**, **L2TP** and **PPTP** (through Windows' own client, see [IKEv2, L2TP and PPTP](remote-access.md#windows); always offered). OpenVPN is offered (`supportedProtocols`) only when `mastervpn_openvpn.dll` and `wintun.dll` load beside the service; without them the service runs WireGuard only. Connect refuses (as `invalidProfile`, with the reason in the controller log) a request that needs a feature the Windows controller does not build:

- name rules (domain routing), split DNS, blocking app DNS and replacement DNS servers. Status reports `supportedFeatures: []`, so the desktop hides those controls and does not send them, and does not offer a routing map with names; the refusal is the backstop,
- OpenVPN dynamic (CRV1) and pending (web) authentication; these fail as `unsupportedConfiguration` when the server asks. Username/password and a profile's static challenge (one attempt) work in the code,
- hostname endpoints unless the user approved the lookup (the lookup uses the system resolver before any guard exists, as on Linux).

Without split DNS, every name is looked up through the tunnel: the tunnel adapter carries the session's DNS servers and the WFP guard blocks DNS elsewhere. Not qualified beyond the 2026-12-16 VM test.

Not built: Event Log reporting (the service writes `%ProgramData%\MasterVPN\service.log`, rotated at 4 MiB, readable by SYSTEM and Administrators only), sleep/wake handling beyond the periodic check, and tunnel latency statistics.

### What must be proven

In order of risk:

1. **WireGuardNT packaging on a clean Windows 11 machine.** The signed `wireguard.dll` installs its driver when the service first creates an adapter, and `WireGuardCloseAdapter` removes the adapter. The struct layouts were compared with the pinned header (see Status). Still open: the first adapter creation with the driver install.
2. **Endpoint routing loop.** Full tunnel adds `0.0.0.0/0` and `::/0` on the tunnel with interface metric 0 and relies on WireGuardNT keeping its own UDP socket on the physical route. If it does not, add explicit endpoint host routes through the best non-tunnel route.
3. **WFP enforcement and lifetime.** Capture packets on the physical interface during connect, steady state, tunnel loss, service crash (`taskkill /f`), guarded retry and disconnect, for IPv4, IPv6 and DNS. Check that the endpoint permit matches WireGuardNT's kernel (WSK) socket at the ALE layers. Decide between `Persistence::UntilReboot` (the current default, which mirrors the Linux guard surviving SIGKILL) and `Persistence::Dynamic`, which drops protection with the service.
4. **DNS.** Check that `SetInterfaceDnsSettings` applies on the supported Windows 11 builds, that smart multi-homed name resolution and LLMNR/mDNS do not leak past the port-53/853/5353/5355 blocks, and that DoH configured in the OS is understood. The WFP guard, not resolver ordering, is the leak barrier.
5. **Pipe identity.** `ImpersonateNamedPipeClient` after reading the length header; console-session checks under Fast User Switching, Remote Desktop and a locked screen; the pipe DACL against pipe-instance squatting; that an ordinary user cannot create a pipe under `ProtectedPrefix\Administrators` (API inference); the client-side check that the server PID belongs to the `MasterVPN` service.
6. **Service lifecycle.** SCM start/stop, crash restart through the installer's failure actions, restart after an error stop (API inference that LocalSystem may set the flag on its own service), pre-shutdown, sleep/wake, and an upgrade while connected (which must be refused or guarded).
7. **Data directory.** That the service moves a junction, symbolic link, file or user-owned folder planted at `%ProgramData%\MasterVPN` aside instead of following it (LocalSystem may rename any child of `%ProgramData%`: API inference).
8. **Installer.** Clean install, upgrade, uninstall and "Restore networking" removing only MasterVPN-owned objects.
9. **OpenVPN.** Against an OpenVPN 2.6 server, over UDP and TCP, IPv4 and IPv6, with a packet capture on the physical interface:
   - `IP_UNICAST_IF` set on the TCP socket before connect keeps it on the physical interface under a full tunnel;
   - the WFP server permit (scoped to `mastervpn-service.exe`) admits UDP replies at the receive layer;
   - Wintun installs its driver on first use while the guard is armed, and its adapter disappears when the service is killed;
   - Core 3.11.8 behaves under MSVC as on Linux (only the ABI test runs in CI);
   - guarded retry, disconnect cleanup, and WireGuard still working beside it.
10. **IKEv2, L2TP and PPTP (RAS).** Against the lab server, per protocol, with a capture on the physical interface (a bridged NIC: NAT does not carry GRE): RAS dials a private phonebook from LocalSystem; the IKEv2 entry signs in with EAP-MSCHAPv2 without an EAP configuration blob; the WFP permits match the traffic of Windows' IKE service and the L2TP and PPTP drivers; the hosts pin is honoured and removed; `taskkill` of the service leaves a connection that the restarted service recovers and Disconnect hangs up; each RAS error maps to the documented code.

## Design

The Windows service mirrors the [Linux controller](linux-controller.md). It uses the same shared `Controller`, the same envelope, the same authorization shape and the same protection semantics.

| Concern | Linux | Windows |
| --- | --- | --- |
| Process | systemd unit, root | Windows service `MasterVPN`, LocalSystem, own process |
| Transport | `/run/mastervpn/control.sock` | `\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control` |
| Framing | 4-byte big-endian length + JSON (`mastervpn_ipc::frame`) | Same code |
| Identity | `SO_PEERCRED` before reading a message | Client impersonation token after the 4-byte header, before the body |
| Authorization | polkit `allow_active`, root always | Console-session user or LocalSystem; others read Status only |
| Tunnel | kernel WireGuard | WireGuardNT (`wireguard.dll`) |
| OpenVPN | Core over a TUN descriptor, socket `SO_MARK` | Core over a Wintun session (`wintun.dll`), socket `IP_UNICAST_IF` |
| Routes | private table via netlink | IP Helper routes on the tunnel LUID |
| DNS | systemd-resolved per link | `SetInterfaceDnsSettings` on the tunnel interface |
| Guard | owned nftables table | owned WFP provider and sublayer |

### Files

| Path | Role |
| --- | --- |
| `crates/service/src/windows/mod.rs` | Module root, status banner, `PIPE_NAME`, `SERVICE_NAME` |
| `crates/service/src/windows/service.rs` | `windows-service` dispatcher; binds the pipe before reporting Running |
| `crates/service/src/windows/pipe.rs` | Named-pipe server, security descriptor, limits, task-local authorization handed to `Controller::shared` |
| `crates/service/src/windows/identity.rs` | Client PID, impersonation token, user SID, session, integrity, AppContainer; console user via `WTSQueryUserToken` |
| `crates/service/src/windows/authorization.rs` | Pure decision rules with unit tests |
| `crates/service/src/windows/wireguard_nt.rs` | `wireguard.dll` loader and configuration encoding |
| `crates/service/src/windows/net.rs` | Addresses, routes, interface metric, DNS |
| `crates/service/src/windows/wfp.rs` | Traffic guard |
| `crates/service/src/windows/tunnel.rs` | Session adapter; `impl Platform` for the shared executor |
| `crates/service/src/windows/bootstrap.rs` | Approved hostname endpoint lookup before protection |
| `crates/service/src/windows/openvpn.rs` | OpenVPN session adapter; `impl Platform` for a second executor |
| `crates/service/src/windows/openvpn_engine.rs` | `mastervpn_openvpn.dll` loader, ABI check, engine handle |
| `crates/service/src/windows/remote.rs` | IKEv2, L2TP and PPTP session adapter over RAS; `impl Platform` for a third executor |
| `crates/service/src/windows/ras.rs` | RAS calls (private phonebook, dial, status, projection, statistics, hang-up), interface lookup, hosts pin |
| `crates/service/src/remote_access_windows.rs` | The RAS engine's pure decisions, unit-tested on every host |
| `crates/service/src/windows/wintun.rs` | `wintun.dll` loader, adapter and session lent to the engine |
| `crates/service/src/windows/dll.rs` | Loading a DLL from beside the service only |
| `crates/service/src/slots.rs` | Connection slots per user SID, shared with Linux and macOS |
| `crates/service/src/openvpn_session_config.rs` | Windows OpenVPN request parsing (Linux has its own in `openvpn/`) |
| `experiments/openvpn/wintun_client.hpp` | Core TUN client over the lent Wintun session |
| `crates/service/src/windows/changes.rs` | Interface, address and route change notices for the executor |
| `crates/service/src/windows/store.rs` | Protected data directory, session journal, startup decision, session flag for the installer |
| `crates/service/src/main.rs` | `windows-service` subcommand under `cfg(windows)` only |
| `crates/service/Cargo.toml` | `[target.'cfg(windows)'.dependencies]` only |
| `packaging/windows/service-fragment.wxs` | WiX v3 fragment for Tauri's MSI: service, failure actions, `wireguard.dll`, `wintun.dll`, `mastervpn_openvpn.dll` |
| `packaging/windows/build-openvpn.ps1` | MSVC build of the OpenVPN engine with a pinned vcpkg |
| `packaging/windows/build-installer.ps1` | Build and signing outline with placeholder certificate and pins |

### Why WireGuardNT rather than the embeddable tunnel service

The first design named the embeddable tunnel service (`tunnel.dll`). That component runs one extra Windows service per tunnel, reads a configuration file, and configures addresses, routes, DNS and its own firewall. MasterVPN assigns those to its own network-policy module and keeps one controller process. WireGuardNT (`wireguard.dll`) gives the same kernel data path and leaves policy to the caller, which matches the Linux design. The module calls about ten exports through `GetProcAddress`. It does not use the third-party `wireguard-nt` crate: the surface is small, the DLL is loaded only by absolute path, and there is no extra wrapper to audit.

### Authorization

The pipe's DACL is `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)`. Interactive users get data read/write only. They must not get `GENERIC_WRITE`, because on a pipe `FILE_APPEND_DATA` is `FILE_CREATE_PIPE_INSTANCE`, which would let a user add a rogue server instance. The name lies under `ProtectedPrefix\Administrators`, where only Administrators and LocalSystem can create a pipe (API inference), so an ordinary user cannot take the name before the service starts. The first instance also uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatted name makes the service fail to start. Remote clients are rejected.

The server takes one of 16 request permits before it waits for a client on the listening instance, and creates the next instance only once a client connects, so at most 17 instances exist and no caller can exhaust them. If creating the next instance fails, the service logs it once and retries every 250 ms until it succeeds or the service stops, instead of ending the service. The 4-byte header must arrive within one second, and the whole request within five. After identification each user SID holds at most 8 connections, and 4 of the 16 are kept for LocalSystem (`crates/service/src/slots.rs`, shared with Linux and macOS). A caller that may only read Status is refused a body over 16 KiB.

For each connection, the server reads the 4-byte header, impersonates the client, opens the thread token, reverts (aborting the process if revert fails), and derives these facts: user SID, session ID, integrity level and AppContainer. `authorization::decide` grants networking commands only to the user at the active console session (same session ID and same SID as `WTSQueryUserToken(WTSGetActiveConsoleSessionId())`) and to LocalSystem. Low-integrity and AppContainer callers are always refused. Everyone else who can open the pipe may read Status. Sessions belong to `SHARED_OWNER`, as on Linux. The caller's code is not checked: without a signing certificate there is nothing to check against, so any program the console user runs at medium integrity or above may control networking.

`Controller::shared` takes a plain function pointer, so the per-connection decision reaches it through a tokio task-local. `Peer::uid` carries the SID's last sub-authority purely as a log label.

### Traffic guard (WFP)

All objects carry provider key `d12e9fa5-9bd8-42c8-b567-4ee9fbb11994` and live in sublayer `a987ce89-b0f7-49af-bcde-f706308642cd` (weight `0xFFFF`), in the four ALE authorization layers. The highest-weight match in the sublayer decides:

| Weight | Action | Match |
| --- | --- | --- |
| 15 | permit | local interface = tunnel LUID |
| 14 | permit | loopback |
| 13 | permit | UDP to/from each pinned WireGuard endpoint; for OpenVPN, the pinned server's address, port and protocol from `mastervpn-service.exe` only (TCP in the connect layers); for IKEv2, L2TP and PPTP, the server's UDP 500, 4500 and 1701, TCP 1723 and GRE, any program |
| 12 | block | remote port 53, 853, 5353, 5355 (outbound) |
| 11 | permit | DHCPv4, DHCPv6, ICMPv6 neighbor discovery (types 133–137) |
| 10 | permit | local networks the user left off the tunnel |
| 1 | block | protected destinations (split mode, including IPv6 blocked for IPv4-only tunnels) |
| 0 | block | everything (full tunnel) |

Unlike the Linux guard, DHCP is permitted, as the brief for this work required; Linux leaves DHCP unqualified. The DHCP permits match ports only, as in WireGuard for Windows and Mullvad, and the WireGuard and RAS server permits name no program because that traffic comes from kernel drivers without an application ID: any local program can send to those ports and servers outside the tunnel. The guard is armed before the adapter exists. A guarded retry swaps the tunnel permit for the new LUID in one transaction. Reconcile withdraws only the tunnel permit, and only an explicit Disconnect releases the whole guard. If filters from an earlier session are found at arm time, Connect fails (`cleanupIncomplete`) instead of stacking guards. `wfp::remove_owned` is the "Restore networking" primitive. No authenticated command exposes it yet.

## Lifetime and recovery

Decided 2026-12-14 (reviewed against the Linux behaviour): the guard uses `Persistence::UntilReboot` everywhere, so it survives a service stop, a service crash and an upgrade, and is cleared by a reboot (or a Base Filtering Engine restart). A user is never silently moved to cleartext; the cost is that they are offline until Disconnect, "Restore networking" or a restart.

- **Stop and pre-shutdown** cancel the executor, close the adapter and keep the filters.
- **Start** compares the retained filters with `%ProgramData%\MasterVPN\session.json`: filters and journal recover that session (status shows `failed`, cleanup required, and Disconnect releases it); filters without a journal get a fresh session ID; a journal without filters (after a reboot) is deleted. A RAS connection dialled from the service's phonebook counts as retained and goes to the IKEv2, L2TP and PPTP executor; with nothing to recover, a leftover phonebook and hosts pin are deleted.
- **Crash** restarts the service after 5 seconds, every time (the installer sets all three failure actions to restart). At start the service also sets its failure-actions-on-non-crash flag, so a stop with an error code (a failed pipe or data directory) restarts it too.
- **Install and upgrade** are refused while a session or its retained protection exists: the service publishes the volatile value `HKLM\SOFTWARE\MasterVPN\Runtime\SessionActive`, and the MSI's launch condition reads it. Disconnect first.
- **Uninstall** runs `mastervpn-service.exe windows-restore-networking` (deferred, as LocalSystem, after the service stops and before files are removed; not during a major upgrade). If it fails, the uninstall rolls back. Administrators can run the same command from an elevated prompt at any time. When the data directory is missing or untrusted (see below), it removes only the hosts pin, the filters and the session flag, and deletes nothing inside that path.
- **Qualify:** with Fast Startup, "Shut down" may preserve Base Filtering Engine state across the next boot, so "a reboot clears the filters" may hold only for Restart.

The data directory `%ProgramData%\MasterVPN` is LocalSystem's and Administrators' only. Any user may create folders, junctions and files under `%ProgramData%`, so at every start the service opens whatever is at that path without following reparse points. A reparse point, a non-directory or an object owned by anyone else is renamed to `MasterVPN.untrusted-<uuid>` and logged, and a fresh directory is created; after three such moves the service refuses to start. The protected DACL is re-applied through the same handle.

## OpenVPN

The engine is the same OpenVPN 3 Core 3.11.8 adapter as on Linux (`experiments/openvpn`, C ABI 13), built with MSVC as `mastervpn_openvpn.dll` with a static C runtime and static OpenSSL. The service loads it and `wintun.dll` at start; neither configures Windows. Core's own Windows TUN, which sets routes, DNS and WFP filters itself, is not compiled in.

One attempt (`windows/openvpn.rs`), in executor order:

1. **Prepare.** Refuse if filters from an earlier session remain. Look up an approved hostname before any guard exists. Journal the session with `"protocol":"OpenVPN"`, so a restarted service hands it to the OpenVPN executor. Create, pin and authenticate a fresh engine handle.
2. **Arm.** The WFP guard as for WireGuard, with one server permit scoped to the service's application ID.
3. **Start** the engine.
4. **Verify.** When Core opens its socket, the service binds it to the interface `GetBestRoute2` gives for the server (never a MasterVPN adapter or loopback) with `IP_UNICAST_IF`/`IPV6_UNICAST_IF`. Core then reads the option back. When the server's settings arrive, they are checked against the user's selection (the shared `TunPlan`). Then the service creates the Wintun adapter (fixed GUID, distinct from WireGuard's) and sets its addresses, MTU, metric 0, routes and DNS. It permits the adapter in the guard and lends the started Wintun session to Core, which runs the packet loop. Connected is reported only after a check of the guard, the routes and the bound interface.
5. **Reconcile.** Join the engine, end the session, close the adapter and withdraw the tunnel permit. Only Disconnect releases the guard.

A reconnect inside one engine handle (a new tunnel proposal, or the bound physical interface going down) ends the attempt. The executor's guarded retry then starts a fresh one.

## IKEv2, L2TP and PPTP

In development, written from the RAS documentation. `windows/remote.rs` dials a private phonebook (`%ProgramData%\MasterVPN\ras\session.pbk`) with `RasDialW`, then routes, sets DNS and permits the connection's PPP interface with the same `net.rs` and `wfp.rs` code as the other engines. The profile's own IKEv2 server name, and no other, is pinned in the hosts file for the session. A RAS connection outlives the service, so startup also recovers one dialled from that phonebook. Details: [IKEv2, L2TP and PPTP](remote-access.md#windows).

## Remaining integration work

1. Event Log reporting, if support needs it.
2. OpenVPN dynamic and pending authentication on Windows.
3. Name rules, split DNS and blocking app DNS: an NRPT rule for `.` plus the shared forwarder, with `IP_UNICAST_IF` sockets; then add them to `supportedFeatures`.

## Packaging

`packaging/windows/service-fragment.wxs` adds `mastervpn-service.exe` (run as `windows-service`, LocalSystem, auto start, restart on every failure, depends on BFE and NSI), `wireguard.dll`, `wintun.dll`, `mastervpn_openvpn.dll`, the uninstall restore step and the upgrade refusal to Tauri's WiX v3 MSI through `bundle.windows.wix` in `tauri.conf.json`. Component GUIDs are fixed; never change them.

`packaging/windows/build-installer.ps1` pins WireGuardNT 1.1 (SHA-256 `dceb30a9…8dace`) and Wintun 0.14.1 (SHA-256 `07c25618…ef51`), downloads them, checks the hashes and the WireGuard LLC Authenticode signatures (it never re-signs those DLLs), builds the OpenVPN engine with `build-openvpn.ps1` (vcpkg pinned to release 2026.10.16, triplet `x64-windows-static`) unless `MASTERVPN_OPENVPN_DLL` names one, rejects any of our binaries that imports the Visual C++ runtime DLLs, builds the service and the MSI, and writes `target\release-artifacts\mastervpn-<version>-windows-x64.msi`. It signs our binaries and the MSI only when `MASTERVPN_SIGN_CERT_SHA1` and `MASTERVPN_TIMESTAMP_URL` are set; otherwise the MSI is unsigned, `UNSIGNED.txt` is written beside it, and `release.yml` names the artifact `mastervpn-windows-x64-unsigned`. The release publishes the MSI either way, with a warning when it is unsigned.

At start the service calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, so libraries loaded without explicit flags, Windows' own included, come from System32 only; `dll.rs` and the WireGuardNT loader pass their own flags. There is no Authenticode check at load time: the DLLs sit beside the service executable in a directory only Administrators can write, so whoever can replace one can replace the executable; `build-installer.ps1` checks the upstream signatures.

`scripts/install.ps1` (a release asset, listed in `SHA256SUMS`) installs the latest release's MSI after checking `SHA256SUMS`; it finds none if the Windows build failed for that release. It accepts only `https://` downloads, holds the MSI open against writes from the hash check until msiexec exits, logs to `%TEMP%\mastervpn-install-<guid>.log`, and checks the MSI's Authenticode signer when `$SignerThumbprint` is set (empty while the MSI is unsigned).
