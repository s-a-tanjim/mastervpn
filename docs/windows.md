# Windows controller (unverified)

## Status: unverified — never compiled by the project build, never run

Everything on this page describes code written on a Linux machine with no Windows toolchain, no Windows host, no signing certificate and no WireGuardNT binaries. **Nothing here has been installed, started, connected or leak-tested.** Treat each statement about Windows behaviour as an assumption.

What has actually been checked, on Linux, on 2026-12-11:

- `cargo build --workspace` and `cargo test -p mastervpn-service` pass on Linux after the change; the Windows code is `cfg(windows)` and is not compiled there. The lockfile gained only `windows-service` 0.8.1 and `widestring` 1.2.1.
- The new module was **type-checked once** with `cargo check` and `cargo clippy` (no warnings) for `x86_64-pc-windows-gnu`, in a throwaway harness that used the real `mastervpn-ipc` crate, the real service `lib.rs`/`main.rs`, `windows-sys` 0.61.2, `windows-service` 0.8.1 and tokio 1.54.1, with `mastervpn-core` replaced by a stub of the same signatures. The real core could not be checked because `aws-lc-sys` needs a MinGW C compiler. Type-checking proves API names, signatures and the compile-time struct-layout assertions. It proves nothing about behaviour, linking or the MSVC target.
- The pure authorization rules (`authorization.rs`) ran their three unit tests on the Linux host.

The existing `.github/workflows/check.yml` matrix already includes `windows-latest`, so the first remote CI run will compile this module with MSVC and run its unit tests under `-D warnings`. No remote run has happened yet.

### What must be proven (PLAN.md M0 and M3)

In order of risk:

1. **WireGuardNT packaging on a clean Windows 11 machine.** The signed `wireguard.dll` installs its driver when the service first creates an adapter, and `WireGuardCloseAdapter` removes the adapter. The hand-transcribed `wireguard.h` struct layouts in `wireguard_nt.rs` must be compared with the pinned header. Verify the DLL's Authenticode signer at load time.
2. **Endpoint routing loop.** Full tunnel adds `0.0.0.0/0` and `::/0` on the tunnel with interface metric 0 and relies on WireGuardNT keeping its own UDP socket on the physical route. If it does not, add explicit endpoint host routes through the best non-tunnel route.
3. **WFP enforcement and lifetime.** Capture packets on the physical interface during connect, steady state, tunnel loss, service crash (`taskkill /f`), guarded retry and disconnect, for IPv4, IPv6 and DNS. Check that the endpoint permit matches WireGuardNT's kernel (WSK) socket at the ALE layers. Decide between `Persistence::UntilReboot` (the current default, which mirrors the Linux guard surviving SIGKILL) and `Persistence::Dynamic`, which drops protection with the service.
4. **DNS.** Check that `SetInterfaceDnsSettings` applies on the supported Windows 11 builds, that smart multi-homed name resolution and LLMNR/mDNS do not leak past the port-53/853/5353/5355 blocks, and that DoH configured in the OS is understood. The WFP guard, not resolver ordering, is the leak barrier.
5. **Pipe identity.** `ImpersonateNamedPipeClient` after reading the length header; console-session checks under Fast User Switching, Remote Desktop and a locked screen; the pipe DACL against pipe-instance squatting; the client-side check that the server PID belongs to the `MasterVPN` service.
6. **Service lifecycle.** SCM start/stop, crash restart through the installer's failure actions, pre-shutdown, sleep/wake, and an upgrade while connected (which must be refused or guarded).
7. **Installer.** Clean install, upgrade, uninstall and "Restore networking" removing only MasterVPN-owned objects.

## Design

The Windows service mirrors the [Linux controller](linux-controller.md). It uses the same shared `Controller`, the same envelope, the same authorization shape and the same protection semantics.

| Concern | Linux | Windows |
| --- | --- | --- |
| Process | systemd unit, root | Windows service `MasterVPN`, LocalSystem, own process |
| Transport | `/run/mastervpn/control.sock` | `\\.\pipe\mastervpn-control` |
| Framing | 4-byte big-endian length + JSON (`mastervpn_ipc::frame`) | Same code |
| Identity | `SO_PEERCRED` before reading a message | Client impersonation token after the 4-byte header, before the body |
| Authorization | polkit `allow_active`, root always | Console-session user or LocalSystem; others read Status only |
| Tunnel | kernel WireGuard | WireGuardNT (`wireguard.dll`) |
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
| `crates/service/src/windows/tunnel.rs` | Session adapter with the executor's `Platform` method shapes |
| `crates/service/src/main.rs` | `windows-service` subcommand under `cfg(windows)` only |
| `crates/service/Cargo.toml` | `[target.'cfg(windows)'.dependencies]` only |
| `packaging/windows/service-fragment.wxs` | WiX v3 fragment for Tauri's MSI: service, failure actions, `wireguard.dll` |
| `packaging/windows/build-installer.ps1` | Build and signing outline with placeholder certificate and pins |

### Why WireGuardNT rather than the embeddable tunnel service

PLAN.md names the embeddable tunnel service (`tunnel.dll`). That component runs one extra Windows service per tunnel, reads a configuration file, and configures addresses, routes, DNS and its own firewall. MasterVPN assigns those to its own network-policy module and keeps one controller process. WireGuardNT (`wireguard.dll`) gives the same kernel data path and leaves policy to the caller, which matches the Linux design. The module calls about ten exports through `GetProcAddress`. It does not use the third-party `wireguard-nt` crate: the surface is small, the DLL is loaded only by absolute path, and there is no extra wrapper to audit. If this choice stands, PLAN.md's wording should be updated.

### Authorization

The pipe's DACL is `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)`. Interactive users get data read/write only. They must not get `GENERIC_WRITE`, because on a pipe `FILE_APPEND_DATA` is `FILE_CREATE_PIPE_INSTANCE`, which would let a user add a rogue server instance. The first instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatted name makes the service fail to start. Remote clients are rejected.

For each connection, the server reads the 4-byte header, impersonates the client, opens the thread token, reverts (aborting the process if revert fails), and derives these facts: user SID, session ID, integrity level and AppContainer. `authorization::decide` grants networking commands only to the user at the active console session (same session ID and same SID as `WTSQueryUserToken(WTSGetActiveConsoleSessionId())`) and to LocalSystem. Low-integrity and AppContainer callers are always refused. Everyone else who can open the pipe may read Status. Sessions belong to `SHARED_OWNER`, as on Linux.

`Controller::shared` takes a plain function pointer, so the per-connection decision reaches it through a tokio task-local. `Peer::uid` carries the SID's last sub-authority purely as a log label.

### Traffic guard (WFP)

All objects carry provider key `d12e9fa5-9bd8-42c8-b567-4ee9fbb11994` and live in sublayer `a987ce89-b0f7-49af-bcde-f706308642cd` (weight `0xFFFF`), in the four ALE authorization layers. The highest-weight match in the sublayer decides:

| Weight | Action | Match |
| --- | --- | --- |
| 15 | permit | local interface = tunnel LUID |
| 14 | permit | loopback |
| 13 | permit | UDP to/from each pinned WireGuard endpoint |
| 12 | block | remote port 53, 853, 5353, 5355 (outbound) |
| 11 | permit | DHCPv4, DHCPv6, ICMPv6 neighbor discovery (types 133–137) |
| 10 | permit | local networks the user left off the tunnel |
| 1 | block | protected destinations (split mode, including IPv6 blocked for IPv4-only tunnels) |
| 0 | block | everything (full tunnel) |

Unlike the Linux guard, DHCP is permitted, as the brief for this work required; Linux leaves DHCP unqualified. The guard is armed before the adapter exists. A guarded retry swaps the tunnel permit for the new LUID in one transaction. Reconcile withdraws only the tunnel permit, and only an explicit Disconnect releases the whole guard. If filters from an earlier session are found at arm time, Connect fails (`cleanupIncomplete`) instead of stacking guards. `wfp::remove_owned` is the "Restore networking" primitive. No authenticated command exposes it yet.

## Integration steps (not done)

The service currently serves authenticated **Status only**. Connect returns `networkingUnavailable`, as the Linux read-only `serve` does. To wire the tunnel:

1. Make `crate::executor` portable. Today it is `cfg(target_os = "linux")` because `run_with_network_changes` uses netlink and resolver monitors, and the authentication clock uses `CLOCK_BOOTTIME`. Split those hooks per OS, using `NotifyRouteChange2`/`NotifyIpInterfaceChange` and `QueryUnbiasedInterruptTime` or `QueryInterruptTime` on Windows. Then `impl Platform for WindowsTunnel`. Its methods already have the trait's signatures.
2. Give `Controller` a Windows `Networks` entry and request limit, and a Windows `local_networks()` (`GetUnicastIpAddressTable`).
3. Add a recovery journal under `%ProgramData%\MasterVPN` (SYSTEM-only ACL), equivalent to the Linux schema 6 journal, so a restarted service recovers or releases a retained guard.
4. Port bootstrap DNS for hostname endpoints (currently refused).
5. Event Log reporting. A service has no stderr.
6. The desktop's Windows IPC client in `crates/ipc/src/client.rs`: open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, then verify the server PID belongs to the `MasterVPN` service before sending.

## Packaging

`packaging/windows/service-fragment.wxs` adds `mastervpn-service.exe` (run as `windows-service`, LocalSystem, auto start, restart on failure, depends on BFE and NSI) and `wireguard.dll` to Tauri's WiX v3 MSI through `bundle.windows.wix.fragmentPaths` and `componentGroupRefs`. The repository's `tauri.conf.json` has not been changed. `build-installer.ps1` checks the pinned WireGuardNT archive hash and the WireGuard LLC signature, never re-signs that DLL, signs our binaries and the MSI with a placeholder certificate thumbprint and timestamp URL, and refuses to run while any placeholder is unset. Component GUIDs are placeholders. The upgrade-while-connected guard is not written.
