# Windows controller

The Windows service runs the shared `Controller` with the same protocol and protection rules as the [Linux controller](linux-controller.md) ([ARCHITECTURE.md](ARCHITECTURE.md)). Code: `crates/service/src/windows/`. Every protocol but GlobalProtect and Fortinet is qualified in a Windows 11 VM; see [What must be proven](#what-must-be-proven).

| Concern | Windows |
| --- | --- |
| Process | Service `MasterVPN`, LocalSystem (`mastervpn-service windows-service`) |
| Transport | `\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control`, length-prefixed JSON |
| WireGuard | WireGuardNT (`wireguard.dll`) |
| OpenVPN | OpenVPN 3 Core as `mastervpn_openvpn.dll` over Wintun; offered only when both DLLs load; otherwise status reports `engineNotLoaded` and the app asks for a reinstall |
| IKEv2, L2TP, PPTP, SSTP | RAS; see [remote access](remote-access.md#windows) |
| AnyConnect, GlobalProtect, Fortinet | The bundled [OpenConnect helper](remote-access.md#helper-on-windows-and-macos), a service of its own, over Wintun; status reports `notInBuild` without it, `engineNotLoaded` if it was changed |
| Routes, DNS | IP Helper routes on the tunnel LUID (metric 0), [everything as two halves](#routes); `SetInterfaceDnsSettings` |
| Guard | Owned WFP provider and sublayer |
| Name rules, split DNS, Block app DNS | The shared forwarder (`crates/service/src/names`) on `127.77.77.53`; see [Names](#names) |
| State, log | `%ProgramData%\MasterVPN`: `session.json`, `service.log` (rotated at 4 MiB); a copy in the [Event Log](#event-log) |
| Latency | The Linux probe (`crates/service/src/latency.rs`): a `. NS` query to the session's DNS server every 5 s from a socket bound to the tunnel's interface (`IP_UNICAST_IF`) |
| Sleep and wake | A resume (`SERVICE_CONTROL_POWEREVENT`) runs every session's full check and the standing guard's check at once |

Status reports every feature in `supportedFeatures` but `hostNetwork` and `appRules`. Replacement DNS servers work for OpenVPN and the RAS protocols; WireGuard refuses them, as on every platform. Hostname endpoints are looked up only after the user approves, before the guard. Trusted networks use the Network List Manager ID and the gateway's hardware address, and leave out the session's own interface, which Status names by its LUID (`interfaceLuid`) while connected; where Windows withholds Wi-Fi security without the location permission, Wi-Fi cannot be trusted.

## Authorization

- Pipe DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)`: interactive users get read/write data only, never `FILE_CREATE_PIPE_INSTANCE`. Only Administrators and LocalSystem can create pipes under `ProtectedPrefix\Administrators`, and the first instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`. Remote clients are rejected.
- The caller's impersonation token is read after the 4-byte header. Networking commands: the active console user (`WTSQueryUserToken(WTSGetActiveConsoleSessionId())`, same session and SID) and LocalSystem. Low-integrity and AppContainer callers are refused. Others may read Status. The caller's code is not checked.
- The pipe is served on a thread of its own, and 4 instances listen (`pipe_windows.rs`; replaced after a pause when they keep failing), so "busy" means that as many clients connected in the same moment. Windows gives the token only after a read, so until the header is there a connection counts for the user of the process that opened it, then for the token's; one whose process cannot be read is closed.
- Limits: 16 connections served, 8 per SID, 4 kept for LocalSystem (`slots.rs`), so one ordinary user leaves at least 4 to the others. Until the token is known, LocalSystem's processes get those 4 and beyond them an ordinary user's share, as a service may open the pipe for somebody else; a connection over its share is closed before anything is read. Header within 1 s, request within 5 s; 16 KiB body for Status-only callers.

## Traffic guard (WFP)

Provider `d12e9fa5-9bd8-42c8-b567-4ee9fbb11994`, sublayer `a987ce89-b0f7-49af-bcde-f706308642cd`, in the four ALE authorization layers, for the rule on the tunnel's address the two inbound IP packet layers, and for what this computer forwards the two IP forward layers. The highest-weight match decides:

| Weight | Action | Match |
| --- | --- | --- |
| 15 | permit | connections to port 53 on the tunnel to a session's DNS server inside another VPN's networks |
| 15 | permit | AnyConnect, GlobalProtect and Fortinet: the server's one TCP port, `openconnect-helper.exe` under its own account only |
| 14 | block | anything else on the tunnel to that server |
| 14, receive/accept 15 | block | everything else of the OpenConnect helper's account except loopback, whatever is routed |
| 14 | permit | loopback |
| 14 | block | the server's address on the interface of a dialled VPN or unidentified tunnel |
| 14 | block | connections that begin at the other end of the tunnel (receive/accept layers, by local or arrival interface), loopback excepted |
| 14, last | permit | with "Allow incoming connections", TCP, UDP and echo requests that arrive on the tunnel for one of its addresses; the 64-bit weight `15·2^60 − 1` puts them above the block and below 15. Windows Defender Firewall still decides about each |
| 14 | block | inbound packets for one of the tunnel's addresses on another interface (its index), loopback excepted |
| 13 | permit | connections this computer opens on the tunnel interface |
| 13 | permit | server: WireGuard UDP endpoints and RAS carriers (UDP 500, 4500, 1701, ESP, IKEv2's IP in IP, TCP 1723, GRE), any program; SSTP's TCP port, `svchost.exe` only; OpenVPN server, `mastervpn-service.exe` only |
| 13 | permit | under split DNS, this computer's DNS servers, and the map's direct resolvers, on port 53, `mastervpn-service.exe` only |
| 13 | permit | a reachable VPN's DNS servers on its interface, port 53, `mastervpn-service.exe` only; Tailscale's networks on its interface, port 53, `tailscaled.exe` as LocalSystem only |
| 13 | permit | outbound port 53 to a reachable VPN's DNS servers on its interface, the DNS Client service only, by its service SID; only while Windows asks them [that VPN's names alone](#other-vpn-software) |
| 13 | permit | web sign-in: this network's DNS servers, port 53, `mastervpn-service.exe` as LocalSystem only |
| 12 | block | outbound port 53, 853, 5353, 5355; everything outbound of the DNS Client service, by its service SID; learned tunnel-ruled addresses |
| 11 | permit | DHCPv4, DHCPv6 (ports only), ICMPv6 133–137 |
| 11 | permit | a reachable VPN's interface, to the networks pinned at Connect |
| 10 | block | the interface of every other VPN found |
| 9 | permit | local networks left off the tunnel; learned direct-ruled addresses |
| 9 | permit | web sign-in: outbound TCP 443 to the sites' looked-up addresses, any program |
| 9 | permit | outbound UDP and TCP of `tailscaled.exe` as LocalSystem, while Tailscale is reachable |
| 1 | block | protected destinations (split mode) |
| 0 | block | everything (full tunnel) |
| 0 | block | everything in the IP forward layers, split mode too: a device that uses this computer as its gateway has no network while the guard stands. Whether Mobile hotspot, Hyper-V and WSL2 traffic passes these layers is not verified |

The guard is armed before the adapter exists and released only by Disconnect; retries swap the tunnel permit in one transaction. The blocks for the tunnel's addresses stand before the adapter gets them; a RAS connection's follow as soon as Windows reports them. Router discovery and autoconfiguration are off on the adapter (best effort for RAS), and a check fails on an address or route there that the service did not set. IPv4 redirects have no filter; the route check finds what they change. Leftover filters make Connect fail (`cleanupIncomplete`). Filters use `Persistence::UntilReboot`, so they survive a service stop, crash or upgrade; `Persistence::Dynamic` is the alternative. `wfp::remove_owned` is the restore primitive.

Windows' own DNS over HTTPS may use any port and a server the resolver names, so the guard blocks the connections that service starts, in split mode and on allowed local networks too. Windows' DoH settings are not changed. Where Windows runs the DNS Client in one process with other Network Service services (under 3.5 GB of memory), those are blocked outside the tunnel too. An app's own DoH is not covered. One permit of weight 13 goes before both DNS blocks for that service: port 53 of a reachable VPN's DNS servers, on its interface, while [only its names go there](#other-vpn-software).

The periodic check enumerates our provider's filters and looks for every ID. WFP cannot change an added filter, only delete it, so an ID stands for its content.

Windows gives a LUID out again, so the permits on the tunnel's interface are deleted, and read back as gone, before we close the adapter or hang the connection up (`interface_end.rs`). When Windows or the server ends a RAS connection, they go at the next check: on a reported change, else within 1 s. The blocks for the tunnel's addresses stay until the next tunnel's replace them or the guard is released.

A cleanup that fails, a service stop and a start that finds a guard withdraw the permits on the session's interface and on other VPNs', the DNS Client's and Tailscale's packets included (`left_permits.rs`, `wfp::revoke_left`). After a failed cleanup this is tried again every 5 s and on network changes until Disconnect, with one log record when it starts to fail and one when it succeeds. What stays: every block, and the permits for loopback, the server, DHCP and neighbor discovery, local networks, learned direct addresses, and the service's own lookups of this computer's DNS servers. At a start, a RAS connection that is still up stays up, but protected traffic no longer leaves, not even through it, until Disconnect hangs it up.

The tunnel's DNS servers are read back from the interface list when they are set, and after its interface is closed no interface with its LUID may still list them; otherwise Connect or the cleanup fails.

## Other VPN software

As on [Linux](linux-controller.md#other-vpn-software) unless said here. Code: `windows/other_vpns.rs`, `windows/name_rules.rs`, `crates/ipc/src/network_devices.rs`, decisions in `crates/core/src/other_vpn/windows.rs`.

- **Found:** adapters that are up, not ours (the session's LUID, or our adapters' GUIDs with an installed device), with routes, and either interface type 53 (Wintun, WireGuardNT) or an OpenVPN TAP or DCO driver. The driver comes from the adapter's own device: the present device with a network interface (`GUID_DEVINTERFACE_NET`) whose driver key holds the adapter's GUID (`NetCfgInstanceId`) and LUID (`*IfType`, `NetLuidIndex`), in any setup class. Only administrators create devices or write these keys. Other vendors' Ethernet-type adapters are not recognised and count as ordinary interfaces.
- **Dialled connections:** PPP and RAS (interface type 23), and RAS's own miniports (`SWD\MSRRAS`). Any user can dial one, so it is always blocked and never offered to be kept; naming it gives `otherVpnChanged`. Not so a line to the Internet: a connection that RAS (`RasEnumConnections`) lists on a `PPPoE`, `modem` or `isdn` device, found by its phonebook entry's GUID, which its interface has. It may be this computer's uplink. One that RAS does not list, or lists with another device, counts as a VPN; the log says what was read.
- **This computer's own network** (`windows/uplink.rs`) is never a dialled VPN or an unidentified tunnel, even if Windows routes everything into it: not for direct routes, this computer's DNS servers, the map's direct resolvers, local networks, a web sign-in, lockdown's lookups, or the interface OpenVPN's and OpenConnect's sockets are bound to. WireGuard's and RAS's packets to the server follow Windows' routes, so the guard blocks the server's address on such an interface.
- **Unidentified tunnels:** a type 53 adapter with no such device, with two, or with one that names no driver. Treated as a dialled VPN, as it may be any user's; the log says what was read. An Ethernet-type adapter without a device stays an ordinary interface and is logged too.
- **Tailscale:** the adapter GUID `{37217669-42da-4657-a55b-0d995d328250}` with an installed device. Its outer packets pass only if the `Tailscale` service runs as LocalSystem from `tailscaled.exe` under Program Files; otherwise they stay blocked and the log says so.
- **Any other VPN:** its outer packets have no permit. It stays up if its sockets follow the session's routes into the tunnel; one that binds to the physical adapter, or whose server is a protected destination in split mode, goes silent.
- **Names:** its adapter's DNS suffix and the name resolution policy (NRPT) rules whose servers lie in its networks, if its device is installed. Only rules understood in full count (`NameRules` in the core, next points). A dialled or unidentified tunnel has no names: they follow the map and the session's DNS. Our own NRPT rules send those names to the forwarder, but a more specific rule wins, so does another program's for the same suffix, and with group policy rules present Windows ignores ours. Where the other VPN's rule wins, its resolver answers on its own adapter if that VPN is reachable. If not, the guard drops the DNS Client's query and the name fails after about 13 s: the forwarder never gets it, and nothing leaves on a physical adapter.
- **Lookups by Windows itself:** where the other VPN's rule wins, the DNS Client service asks that VPN's DNS servers directly. The guard permits this (`SystemLookups` in `other_vpns.rs`) from the first full check, which precedes Connected, for the servers pinned at Connect, on that VPN's LUID, port 53 over UDP and TCP. No permit is given between attempts, in a web sign-in or by lockdown.
- **Which names:** a filter sees the server, not the name. NRPT rules decide where ordinary lookups go. A program that names the server itself through the DNS Client (`Resolve-DnsName -Server`) can ask it any name that no NRPT rule covers ([accepted](security.md#accepted-risks)); its own socket to the server stays blocked. On Linux and macOS only the forwarder asks these servers and checks each name; here each full check, every 5 s, reads the rules instead, and withdraws a server's permit if a rule sends it a name that was not pinned at Connect, or is or holds one of the map's, the session's or a third VPN's names, or if any adapter lists the server, since Windows then asks it every name. A rule not understood in full withdraws them all, and the log names its key: understood are version 1 or 2, `ConfigOptions` 8, a list of plain names, a list of addresses, an empty `IPSECCARestriction` and the remarks `Comment` and `DisplayName`. That takes in Tailscale's rules (version 1) and those of `Add-DnsClientNrptRule` (version 2, with the restriction and both remarks). Unproven: which values rules made by group policy hold, and whether name rules or DNS servers exist outside the two NRPT keys and the adapters' lists that are read (a VPN profile's trigger or name-list rules, DNS servers set by policy). The VPN's names then fail unless our rule wins; the log says so. A changed rule or adapter can therefore send other names there for up to 5 s.
- **Rules of dialled connections:** only administrators write the two NRPT keys, but while a connection is up Windows adds a rule for its profile's DNS triggers (`Add-VpnConnectionTriggerDnsConfiguration`), and any user can make such a profile, with any suffix and server. Its key is `VPN_CONNECTION_{GUID}`, and it holds `ProxyType` and `VPNRequired` besides. The key or either value makes a rule not understood: it names no VPN's names and withdraws the DNS Client's permits. The DNS Client still follows it ([accepted](security.md#accepted-risks)).
- **Refused at Prepare:** a Tailscale exit node (`tailscaleExitNode`), a dialled VPN or unidentified tunnel that carries the Internet, half of either family or more (`otherVpnInternet`, in every routing mode: Windows would send direct traffic into the blocked interface), and a `.` rule, understood or not (`tailscaleDns`, `otherDns`). An installed tunnel that carries the Internet is this computer's uplink instead. Any of them appearing while connected ends the session with the same code at the next full check, guard kept.
- **While connected:** each full check, every 5 s and on interface, address or route changes, first withdraws every permit on the LUID of a kept VPN whose own adapter (same GUID and LUID, installed device) is gone, for Tailscale also the one for its outer packets, and verifies the guard. The LUID stays blocked and the session goes on, with the VPN reported as changed; it is reachable again from the next Connect. Changed networks alone are only reported. Then tunnels that were not there are blocked, by LUID. The same withdrawal runs when a retry starts, each second while one waits or an attempt waits for its link, and while a failed session holds the guard.

## Lockdown

"Block traffic without VPN" is a second guard (`wfp/standing.rs`, state in `lockdown.rs`): provider `54120230-cad2-4d45-a52d-44b84dc7217c`, sublayer `2f227dbe-286c-4447-a6a1-8a44ade88e8e`, in the same four ALE and two IP forward layers. A block in either sublayer wins, so while a session's guard is armed the standing guard lets everything through and the session's guard decides alone.

| Weight | Action | Match | Persistent |
| --- | --- | --- | --- |
| 15 | permit | everything, while a session's guard is armed or a pause runs | no, ends with the service's process |
| 14 | permit | loopback | yes |
| 13 | permit | UDP 53 to this computer's DNS servers, `mastervpn-service.exe` running as LocalSystem only | yes |
| 11 | permit | DHCPv4, DHCPv6, ICMPv6 133–137 | yes |
| 10 | permit | attached private subnets, when local networks are allowed | yes |
| 0 | block | everything, and in the IP forward layers everything this computer forwards | yes |

- **Reboot:** the provider, sublayer and persistent filters stay; the Base Filtering Engine enforces them when it starts, before the service. Nothing of ours is enforced before that.
- **The pass at 15** is added through a dynamic engine session that the service keeps open as long as the pass is to stand, and is taken away by closing it. Windows does the same when the service's process ends, so until the service runs again everything is blocked, what a split session sends directly too, and a pause is over. A pass left by an earlier build, which outlives its process, goes in the first transaction at the start.
- **Sessions:** each engine arms its guard and reads it back, then opens the standing guard (`lockdown::arm_session`); on release it closes it first (`lockdown::release_session`). A session found at the service's start gets no pass. A pass whose session guard is gone is dropped at the next check.
- **Checks:** every 5 s the service re-reads local networks and DNS servers and replaces all persistent filters in one transaction if they or the setting changed, or a filter is missing.
- **Server names:** with lockdown on, endpoint names are looked up in the hosts file first (skipping MasterVPN's own session pin), then asked of this computer's DNS servers directly, from sockets bound to each server's adapter (`lockdown::lookup`), not through the DNS Client service, whose queries stay blocked.
- **On or off** is the value `Lockdown` of the [service's record](#lifetime-and-recovery); `lockdown.json` only says whether local networks stay reachable. A file without the value turns nothing on. The value without the file (deleted, or moved aside as not the service's own) blocks everything, local networks too; Status then reports `settingLost`, until an administrator or the user at the screen turns lockdown off or on anew, or `windows-restore-networking` runs.
- **Setting:** `%ProgramData%\MasterVPN\lockdown.json`, inside the protected data directory, opened without following reparse points. Unreadable or invalid counts as on without local networks. One that is not the service's own is moved aside with the rest of a [planted store](#lifetime-and-recovery) and counts for nothing. The service starts lockdown before it recovers any session.
- **Off:** `SetLockdown` off; with the service stopped, `windows-restore-networking` (and so uninstall) removes the setting and the standing guard. The guard goes whatever the state of the data directory. A major upgrade keeps both.

## Routes

- **Everything is two routes,** `0.0.0.0/1` and `128.0.0.0/1`, `::/1` and `8000::/1` (`routes_windows.rs`, for every engine). Beside the default route of a dialled line (PPPoE) Windows ignores a `/0` of ours, even with the lowest metric; a longer prefix wins there too.
- **None ends at an address of this computer:** Windows makes a host route of a route's last address, and IKEv2 and PPTP then send nothing.
- **Followed, not only present** (`windows/route_check.rs`): Connected and each full check require that the routes are on the tunnel, and that `GetBestRoute2` picks the tunnel for one address per family that no other route may rightly take: outside every equal or more specific route of another interface, but an equal half of everything counts as lost. A split tunnel may have no such address and is then not asked. If Windows picks another interface for 2 s, the session ends with `policyVerificationFailed`, the guard stays, and the log names the interface.
- The log says at Connect when this computer reaches the Internet over a dialled line, and of which kind.

## Names

The Linux forwarder runs unchanged ([ARCHITECTURE.md](ARCHITECTURE.md#7-dns-and-domain-rules)); `windows/names.rs` supplies the platform side. In the VM, name rules, split DNS (split and full tunnel, and a resolver change mid-session) and Block app DNS pass for all five protocols (`names-*`, `split-dns*`, `block-app-dns` in [`remote-access-smoke.py`](../scripts/windows/remote-access-smoke.py)).

- **Listener:** `127.77.77.53:53` (all of 127/8 is loopback), set as the tunnel interface's only DNS server.
- **Name sets:** WFP filters marked in their provider data, replaced in one transaction per change (512 addresses per filter); they go with the guard.
- **Routes:** a tunnel-ruled address gets a host route on the tunnel; a direct-ruled one a host route through the lowest-metric default route of [this computer's own network](#other-vpn-software), unless another program has that route already; one that leads elsewhere refuses the address. Direct routes of our own are written to `learned-routes` before they exist, move to the new gateway when that default route changes (checked every 5 s), and are removed on cleanup, at start and by `windows-restore-networking`.
- **Upstream:** sockets bound with `IP_UNICAST_IF`; under split DNS this computer's servers are read from the adapter holding the physical default route. The map's direct resolvers are asked through that adapter too, so one reached only through a second adapter does not answer. Never run with added resolvers.
- **Web sign-in:** rule `{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a04}` sends the page's host and the profile's sites to `127.77.77.53`. A group policy with name rules refuses the sign-in.
- **Cache:** `ipconfig /flushdns` at connect, then the exact ruled names are looked up.

## Lifetime and recovery

- **Start** matches retained filters with `session.json`: both recover the session (Disconnect releases it); filters alone get a fresh session ID; a journal alone is deleted. A RAS connection from the service's phonebook counts as retained.
- **Crash or error stop** restarts the service after 5 s.
- **Web sign-in window:** its filters are dynamic, so they end with the process; its name rule is removed at the next start.
- **OpenConnect helper:** its job ends it with the service. One that is left is stopped when the service starts and before each attempt. The job limits it to one process and 256 MiB. The service's own job allows 512 MiB per process and 32 processes.
- **Install and upgrade** are refused while a session exists: each engine sets the volatile `HKLM\SOFTWARE\MasterVPN\Runtime\SessionActive` when it journals a session, and the MSI reads it.
- **Uninstall** runs `mastervpn-service.exe windows-restore-networking --uninstall`; failure rolls it back. Administrators can run it any time without the option, which only makes it forget the [service's record](#lifetime-and-recovery) altogether.
- **The OpenConnect helper's user profile**, in a package with the helper, exists from the install on, as the installer [runs the helper once](#packaging). It outlasts an uninstall if the helper has started since Windows did, so always one without a restart since the install: Windows keeps the profile loaded until it restarts. What stays is a folder under `%SystemRoot%\ServiceProfiles` and its `ProfileList` key, with nothing of MasterVPN's in them; only SYSTEM, Administrators and the removed service's own SID may write to the folder. A restart before the uninstall avoids it; to remove one that was left, install, restart and uninstall.
- **Data directory** (SYSTEM and Administrators only) is opened without following reparse points. A planted or foreign-owned object is renamed `MasterVPN.untrusted-<uuid>`; after three, the service refuses to start.
- **The service's record** is the registry key `HKLM\SOFTWARE\MasterVPN Service`, which only SYSTEM and Administrators may write: `OwnDirectory` (it has made its data directory) and `Lockdown` (lockdown is on). The service creates it. An upgrade keeps it. An uninstall removes it once nothing else failed. So does `windows-restore-networking`, except that `OwnDirectory` stays if the directory is still there and the next start would have kept it as it was found; if others had been let into it, `OwnDirectory` goes even when a step failed.
- **First start:** without `OwnDirectory` in the record nothing at the data directory's path counts, whoever owns it: it is moved aside as a whole and a new directory is made. That is so too after an uninstall, and after an upgrade from a release without the record (0.2.1 and older, which have no lockdown on Windows).
- **What is the service's own**, the directory and everything in it, at every later start: a plain directory or file with one name, owned by SYSTEM or Administrators, that nobody else may change. Anything else is moved by its handle into a new `MasterVPN.untrusted-<uuid>` directory for SYSTEM and Administrators only, itself unchanged and never listed; in a directory of the service's own, only the foreign parts go.
- **If an administrator let others change it,** a handle opened meanwhile outlives any new access list, so nothing they could have open stays in use. The directory is moved aside, and `lockdown.json` and `learned-routes` are written anew into a new one; in a directory of the service's own, either file is replaced by a new one with its content. `learned-routes` is kept whoever owns the file: its reader takes nothing but host routes, which it deletes.
- **Time limits:** a program can hold a file with an oplock and never answer. The take-over opens files without waiting for that (`FILE_COMPLETE_IF_OPLOCKED`), and what still waits is ended after 10 s. The start then fails and is tried again every 5 s. Each step of `windows-restore-networking` ends after 30 s.
- **Files that every user can hold**, outside the data directory (`public_files.rs`): the libraries beside the service, the OpenConnect helper, `ipconfig.exe` and `sc.exe` are opened the same way first, for about 1 s, and kept open while Windows loads or starts them; one that is held fails what needed it. OpenVPN is loaded at the start only, so it is then unavailable until the service starts again; so is every protocol if `mastervpn-service.exe` or a directory above it was held at the start.
- **The hosts file** is replaced through a file beside it, within 5 s. A program that has it open without sharing its deletion, or holds it with an oplock, fails that: Connect ends as `engineFailed`, and as `cleanupIncomplete` if the line may be there. The session then stays failed with the guard blocking and every permit on an interface withdrawn, and Disconnect tries again; so does the next connection of these protocols, before it looks its server up. A line that stays makes every program on this computer find the server's name at the address it had. If one stays at a start without a session, the service runs, keeps the ended session's record and tries again every minute, except while a connection of these protocols holds a line of its own.
- **Locked objects:** the take-over and `windows-restore-networking` open them with `SeBackupPrivilege` and `SeRestorePrivilege`, enabled on one thread for that time. The service is registered without a list of required privileges, so LocalSystem's token has both. While its owner holds a planted object open, it cannot be renamed and the service does not start; it is tried again every 5 s.
- **A guard whose permits cannot be withdrawn** ends the start with an error. Windows starts the service again every 5 s, without a limit (`service-fragment.wxs`: three restarts, the last one repeated), until it succeeds. The filters keep blocking, the app says that the controller is not running, and `windows-restore-networking` or an uninstall releases them.
- **`windows-restore-networking`** refuses while the service runs, or without elevation. It removes the filters and the record's `Lockdown` before it touches the data directory, then moves what is foreign there aside, and runs every step after a failed one. No permit that could not be withdrawn first fails it: afterwards the filters are counted, and any left of the session's or lockdown's do, as does a RAS connection that is still up. It fails if something else of MasterVPN's own is left, or if a directory the service once had, or its `learned-routes`, cannot be read; not if a planted directory could not be moved.

## Event Log

The records of `service.log`, except debug ones, also go to the **Application** log under the source `MasterVPN`, one event each: the message is `<part>: <text>`, the level Information, Warning or Error.

| Event ID | Part of the service |
| --- | --- |
| 100 | `service`: start, stop, resume from sleep |
| 200 | `session`: connection state changes |
| 300 | `engine`, `tunnel` |
| 400 | `lockdown` |
| 500 | `request`: commands over the pipe |
| 900 | anything else |

- Every signed-in user can read the Application log, and write to it under any source. So IP addresses are replaced with `<address>`, and `service.log`, for administrators only, is the record to trust.
- The MSI registers the source and removes it on uninstall. The service never registers it: without it, as in a run from a build directory, only `service.log` is written.
- A slow or stopped Event Log service costs events, never time: a thread with a queue of 256 records writes them. `service.log` is written the same way, with a queue of 1024.

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MasterVPN' } -MaxEvents 50
```

## OpenVPN

The Linux Core adapter (`experiments/openvpn`), built with MSVC and static OpenSSL, without Core's own Windows TUN. The service binds Core's socket with `IP_UNICAST_IF` to the interface `GetBestRoute2` picks for the server, checks the pushed settings against the selection, creates the Wintun adapter, sets addresses, routes and DNS, permits it, and lends the session to Core. Connected follows a check of guard, [routes](#routes) and binding. A CRV1 challenge is answered as on Linux: the asking handle is joined with its challenge kept, the adapter is removed under the guard, and the answer goes to a fresh handle; failures after a challenge end the session. A reconnect inside the engine ends the attempt; the executor retries.

## Packaging

- `packaging/windows/service-fragment.wxs` adds the service (auto start, restart on failure, depends on BFE and NSI), the three DLLs, the Event Log source, the uninstall restore step and the upgrade refusal to Tauri's WiX v3 MSI. Component GUIDs are fixed; never change them.
- Everything is installed in `C:\Program Files\MasterVPN`, the service in `service\` there. Tauri's template takes `INSTALLDIR` from HKCU, the command line or a dialog, so the fragment gives the service directories of its own, sets `INSTALLDIR` again and skips the dialog. Launch conditions refuse an install for one user (`ALLUSERS=""`, or `ALLUSERS=2 MSIINSTALLPERUSER=1`), which Windows Installer would put below that user's profile. A transform can take all of this out. An upgrade moves an install that is elsewhere but leaves its `Uninstall MasterVPN.lnk`, which no longer works.
- The service checks its place and the access lists there (`installation.rs`) when it starts and before it loads a library or starts the helper. If its own directory fails, it logs `No connection is possible`, and every protocol is unavailable (`engineNotLoaded`) until it starts again from a sound install. A service in a build directory therefore offers none.
- The MSI carries Microsoft's WebView2 bootstrapper, whose signature `build-installer.ps1` checks, and runs it where Windows has no WebView2.
- `packaging/windows/openconnect-fragment.wxs` adds the OpenConnect helper as a service of its own when it was built. The installer runs it once without waiting for it, so that Windows' first check of its files, which may need the network, does not fall into the first Connect.
- `packaging/windows/build-installer.ps1` fetches WireGuardNT 1.1 and Wintun 0.14.1 by SHA-256 and checks their signatures, builds the OpenVPN DLL (`build-openvpn.ps1`, pinned vcpkg, `x64-windows-static`), rejects VC++ runtime imports and an engine whose ABI version is not the service's, and writes `target\release-artifacts\mastervpn-<version>-windows-x64.msi`. It signs only with `MASTERVPN_SIGN_CERT_SHA1` and `MASTERVPN_TIMESTAMP_URL`; otherwise the MSI ships unsigned.
- `packaging/windows/build-openconnect.ps1` builds the [OpenConnect helper](dependencies.md#openconnect-helper-windows-macos) with a pinned MinGW into `target\openconnect-stage`. When that exists, the MSI installs it in `openconnect\` beside the service, as the demand-start service `MasterVPNOpenConnect` (`openconnect-fragment.wxs`: virtual account, `SeChangeNotifyPrivilege` alone, restricted SID, start and change for LocalSystem only). Administrators cannot stop it with `sc`.
- DLLs load only from beside the service (`dll.rs`); other libraries only from System32.
- `scripts/install.ps1` installs the latest release MSI after checking `SHA256SUMS`.
- [`installer-smoke.py`](../scripts/windows/installer-smoke.py) passes in the VM: install, upgrade from the previous release, refusal while connected, upgrade after Disconnect, and uninstall while connected (WireGuard, IKEv2) leaving no service, filters, routes, adapter or RAS connection. A helper's profile that is left passes only while it is loaded and closed to others. So do an install that a user steers to another directory (`steered-*`, `upgrade-from-elsewhere`), one for a single user, which is refused (`refused-*`), and one whose service directory or helper library users may write (`unsafe-directory`). `%ProgramData%\MasterVPN` keeps `service.log` and the empty `ras` directory.

CI runs clippy and unit tests on `windows-latest` in `check.yml`; its `windows-packages` job builds the OpenVPN DLL with its ABI test, the OpenConnect helper and the MSI when the engine or packaging inputs change. Type-check on Linux:

```sh
printf '#!/bin/sh\nexit 0\n' > /tmp/fakecc && chmod +x /tmp/fakecc
CC_x86_64_pc_windows_gnu=/tmp/fakecc AR_x86_64_pc_windows_gnu=/bin/true \
  cargo clippy --workspace --exclude mastervpn-desktop --target x86_64-pc-windows-gnu --locked --all-targets -- -D warnings
```

## What must be proven

In a Windows 11 VM, every protocol but GlobalProtect and Fortinet passes the [qualification](remote-access.md#qualification), IKEv2 and L2TP also behind NAT, and so do web sign-in, [other local users' attacks](../scripts/windows/local-attacks-smoke.py) and a [crash, restart and power cut](../scripts/windows/boot-smoke.py) under lockdown. WireGuardNT installed its driver on first use. OpenVPN connected to public servers over UDP and TCP with a clean capture. Unproven, by risk:

1. Forwarded traffic of WSL2, Hyper-V guests and Mobile hotspot, and forwarded IPv6: [`forward-smoke.py`](../scripts/windows/forward-smoke.py) shows IPv4 between network cards blocked.
2. WFP: full packet captures (the lab checks an echo page and the name-lookup ports); `UntilReboot` or `Dynamic`; Fast Startup keeping filters (`boot-smoke.py arm fast`, not yet run); the tunnel's permits gone before its adapter, with each engine.
3. DNS: OS DoH while Tailscale is kept. The lab captures ports 53, 853, 5353 and 5355 on every adapter.
4. Pipe identity under Fast User Switching, Remote Desktop (`pipe-rdp` in `local-attacks-smoke.py`, not yet run) and lock screen.
5. Sleep and resume (Modern Standby too).
6. Installer: signed packages, SmartScreen, the desktop app's own install and update paths, an install that another user's administrator account approves, and one without WebView2.
7. Other VPN software: full tunnels beside a kept VPN with MasterVPN over anything but WireGuard; Twingate; whether `ipconfig /flushdns` makes the DNS Client reread NRPT rules.
8. Routes: whether Windows shows the tunnel as Internet access without a `/0`; whether lockdown's block at boot leaves one of two default gateways marked dead (seen once in the lab, cause unproven).
9. RAS beyond the lab server: [other server software](remote-access.md#independent-servers), a real NAT router, certificate-chain and DNS variants; see [remote access](remote-access.md#windows).
10. The OpenConnect helper: the relay's throughput, and that a failed upgrade restores the service's settings.
