# MasterVPN implementation plan

Status: implementation started; M0 feasibility and M1 foundation are in progress. Linux now has a networking system controller (`mastervpn-controller` package, `serve-network`) that serves WireGuard and OpenVPN from one service and was qualified on a disposable VM's own networking; desktop builds enable Connect whenever that controller reports an engine. IPv6 is blocked when a selection tunnels only the IPv4 Internet. The packaged controller authorizes through polkit (users at the active local session), starts on install and upgrades itself when idle; a release script and CI job build signed per-distribution APT repositories once a signing key is supplied. Routing maps can now hold domain rules (M7) and send selected destinations around a full tunnel; both pass the Linux WireGuard VM harness. Windows/macOS adapters exist as unverified code. Remaining: a real signing key and hosting, live-server OpenVPN qualification, split DNS with names-only maps (M8), and building, signing and qualifying Windows/macOS.
Updated: 2026-12-12.

### Implementation evidence

- 2026-12-13: Domain rules sized for bundled service lists (Part A of `docs/routing-groups.md`). IPC 19 raises the limit from 256 to 8192 patterns per map; the wire format is unchanged, but a version 18 controller would refuse such a map. The forwarder now finds a query's rule by binary-searching each suffix of the name in the sorted patterns instead of scanning all of them, and a name on both exits is found by merging the two sorted lists; a test checks the new lookup against the old scan over about 2,900 generated patterns and 5,000 names. At connect the controller still flushes resolved's caches but pre-resolves at most 256 exact names, shortest first, because every answer is learned. The journal's record bound rises from 32 KiB to 4 MiB, above the 2 MiB request frame; a record with 8192 patterns of the longest names round-trips. Unit tests only: the WireGuard and OpenVPN VM harnesses were not rerun.
- 2026-12-12: Desktop UI cleanup. One black shield logo for the window, tray and sidebar. The sidebar is navigation only; Overview picks the profile to connect (remembered across launches) and Connections manages profiles in one expandable list, without changing what Connect starts. The traffic card leads with download/upload rates; latency and handshake are inline. An open routing destination collapses on an outside click or Escape, and an untouched new one is dropped. The Downloads support export is replaced by **Copy diagnostics** (one `diagnostics_report` command; no preview token or file). Verified with vitest, Playwright (Chromium) and the desktop crate's Rust tests; the clipboard write was not tried in the packaged WebKitGTK app.
- 2026-12-11: One routing map for every profile (desktop only, no IPC change). Exits are Tunnel (whichever VPN is connected), one per profile, and Direct; a profile with wires of its own uses only those, others follow Tunnel, and a profile not on the map keeps its own routing. Still one active tunnel: wires to a VPN that is not the connected one are ignored. Old per-profile maps migrate on load. Design and rules: `docs/routing-map.md`. Verified with vitest and Playwright only, not in the packaged app.
- 2026-12-12: Domain rules follow CNAME targets. systemd-resolved caches each record of a chain for its own TTL, so once a ruled name's addresses expire while its CNAME is still cached (`api.fast.com`: CNAME 300 s, addresses 60 s) it asks the forwarder for the target by name, which matched no pattern and left any new address on the other exit. The forwarder now ties every name in a ruled answer's chain to that rule's exit for the session (at most 1024 names; a tunnel-ruled answer whose target cannot be remembered fails). Unit tests only: the VM harness was not run and has no case for this yet. The Routing page now says when the running connection is not using the saved map.
- 2026-12-11: Tunnel latency. IPC 17 adds optional `statistics.latency.roundTripMicros`: every 5 s the Linux controller times one DNS query sent through the tunnel device to the session's own DNS server (absent = not measured, `null` = no reply within 2 s). No external service and no guard change. Verified in `mvpn-lab`: full `wireguard-smoke.sh` (asserts a measured value and none outside `connected`) and `openvpn-session-smoke.sh` with `MASTERVPN_SMOKE_ONLY=domains`. The full OpenVPN matrix was not rerun; the Windows draft only compiles the new field in, unbuilt.
- 2026-12-11: Domain rules (M7) and exclude mode on Linux. Routing-map destinations accept hostnames; IPC 16 carries them as `domains`. The controller runs a bounded DNS forwarder on a per-session loopback address (the spike showed a tunnel-address listener cannot tell resolved from the VPN peer by interface), installs answer addresses into the owned table and guard sets before relaying, and reports live counts. Maps that send a few destinations around a full tunnel report `exceptSelected`. The WireGuard VM harness's new `domain-rules-smoke.py` passes all three scenarios (tunnel names, direct names with hostile answers and SIGKILL recovery, exclude mode); building and reviewing it found and fixed the guard's set ordering against real nft output, a retry that drew a new forwarder address, a race where a link deleted mid-verification ended the session instead of retrying, a desktop compiler that sent "everything else" as a hand-wired network, and test clients still on IPC 14. The OpenVPN session harness's new domain cases (both directions, SIGKILL recovery) pass too. Both complete harnesses pass; the OpenVPN direct-rule case was added after the complete OpenVPN run and passed on its own. Windows (WireGuardNT, WFP, named pipe) and macOS (NetworkExtension) code is written but has never been built for its target, signed or run; see [Windows](docs/windows.md) and [macOS](docs/macos.md).
- 2026-12-11: Production packaging for Linux. `serve-network` now checks every change with polkit (`app.mastervpn.network-control`: active local sessions allowed, others need an administrator rule) instead of a configured UID, and shared sessions can be disconnected by any authorized user. The package depends on polkitd, enables and starts its service, and stops an idle controller itself on upgrade or removal while refusing during a connection. IPC 15 adds "Allow access to my local network", which leaves attached private subnets off the tunnel. `scripts/linux/build_release.py` and `.github/workflows/release.yml` build one `mastervpn` package (desktop app and controller, so they always upgrade together) and an APT repository, signed when `MASTERVPN_SIGNING_KEY` is set. See the [package guide](packaging/linux/README.md).
- 2026-12-11: IPv6 no longer bypasses IPv4-only tunnels. A selection that carries the IPv4 Internet but not the IPv6 Internet now blocks IPv6 (except link-local and multicast) with unreachable routes and guard rules, for both engines. In the VM with a simulated IPv6 uplink, IPv6 failed instantly while connected, stayed blocked after SIGKILL and returned after Disconnect; split tunnels left it alone. The WireGuard harness gained an IPv4-only scenario. See [system qualification](docs/linux-controller.md#system-qualification-on-2026-12-11).
- 2026-12-11: the first production path for Linux. One `serve-network` controller hosts both engines (OpenVPN linked through the new `openvpn-native` feature) and lets only one own networking at a time. A hardened `mastervpn-controller` .deb installs it as `mastervpn.service` with only `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`. Installed in the Ubuntu 24.04 VM, it carried the whole VM through VPN Gate (exit address in Japan) and WireGuard, failed closed on AUTH_FAILED, recovered after SIGKILL via systemd restart and user Disconnect, refused package changes while owning networking, and booted clean. That run found and fixed three real-system defects: DHCP search domains rejected by the DNS preflight, a stale socket blocking every restart, and OpenVPN requiring exact route coverage. See [system qualification](docs/linux-controller.md#system-qualification-on-2026-12-11).
- OpenVPN Core profile parsing is now fuzzed through the C ABI with libFuzzer, ASan and UBSan. The first CI-equivalent run found an upstream Core 3.11.8 heap over-read: `Unicode::utf8_length()` bounded multibyte sequences by the whole string instead of the remaining bytes. A hash-checked `unicode.hpp` overlay fixes it, and the crashing input plus truncated-UTF-8 variants are now regression cases in the `openvpn_profile_mutations` CTest. After the fix, 729,041 CI-equivalent and 3,790,695 five-minute executions found nothing; ordinary and sanitizer CTest builds pass. IPC, Rust parser and push-message fuzzing remain pending. See [fuzzing evidence](docs/openvpn-embedding.md#evidence-and-next-gates).
- The 25 Playwright browser scenarios now run and pass in headless Chromium. Their first run fixed one application bug (dialogs opened with `showModal()` dropped React `autoFocus`, so the quit dialog's safe Stay default was not focused) and three test defects. The desktop crate (42 default, 54 `linux-lab` tests) and all other local Rust, frontend, package and harness checks pass on an ordinary Linux host. A Git repository is initialized. Native WebView, visual/accessibility, remote CI and privileged network qualification remain pending; see [development evidence](docs/development.md).

- Offline CycloneDX pre-build inventories now cover the controller, native desktop, frontend and OpenVPN experiment separately, with locked checksums, dependency graphs, declared licenses and pinned Core source evidence. Thirteen fixture checks and repeat generation pass locally. Missing first-party licenses and incomplete native/final-artifact composition remain explicit; schema/consumer validation, notice collection, distribution review and remote CI execution remain pending. See [dependency inventories](docs/dependencies.md).

- WireGuard lab connections now review profile routes or a selected IPv4/IPv6 destination set, independently of peer AllowedIPs. The native desktop and controller validate bounded CIDRs, peer authorization, tunnel address families and profile DNS coverage before setup. Choices bind to the reviewed revision, remain pinned across retries, and do not edit saved profiles. IPC 14 carries the override and a bounded controller-owned routing summary; the dashboard separates active scope from saved settings. Rust/frontend checks pass; the updated browser and privileged traffic scenarios remain unexecuted. See [connection routing](docs/connection-lifecycle.md#connection-routing-selection).
- Linux Diagnostics, first-run guidance and `doctor` now explain blocked controller startup during package maintenance. The shared metadata-only check does not open locks, read private marker contents or change installation/network state. Inspection errors remain unverified; unreachable connection/protection status stays unknown. IPC 13 adds the blocked state, and support reports include only the fixed check identifier and state. The unsigned read-only controller package is rebuilt as `0.1.0~dev4`; desktop and controller peers must match. Six new Rust filesystem checks and two frontend rendering checks pass; real package repair and GUI interaction remain unqualified. See [maintenance diagnostics](docs/diagnostics.md#controller-maintenance-on-linux).
- The read-only controller development package now uses startup coordination protocol 1. Controllers retain a shared kernel lock through joined cleanup; package scripts require the exclusive lock and leave a verified maintenance marker between phases. Interrupted operations keep startup blocked until package repair. The unit preserves the shared inode and marker; migration from the earlier dev1 package requires a stopped, masked old unit on a running systemd host. Sixteen package checks and four new Rust tests pass, including actual shell/kernel lock interoperability and interrupted maintenance. Native systemd/dpkg qualification, signing and cross-platform packaging remain pending; see the [package guide](packaging/linux/README.md).
- The OpenVPN live harness now specifies five additional hostname scenarios: IPv4/IPv6 UDP/TCP, explicit approval and NXDOMAIN, fresh-session lookup, retained-guard server-loss retry, and two dynamic authentication rounds without another lookup. Shared bounded DNS-server counters supplement packet observers and client timeouts. Nineteen OpenVPN and eleven shared DNS/WireGuard offline checks pass. The 36-case privileged matrix remains unexecuted here; see the [qualification harness](docs/openvpn-guard-lab.md#live-server-qualification-harness).
- OpenVPN hostname connections now use explicit per-connection DNS approval in the Linux lab desktop and controller. Approval binds to the reviewed revision and chosen remote, defaults false, and resets when the server changes or the dialog closes. The authenticated system resolver runs only in clean preparation; the first compatible answer stays pinned through retries and dynamic authentication. Failed or cancelled lookup cannot create a native handle or consume a static response. IPC 14 carries the choice, while native ABI 10 independently binds the resolved address to the profile remote. Unit/native checks pass; live DNS, leak, browser and native GUI qualification remain pending.
- OpenVPN's native boundary now accepts hostname profiles without lookup and binds a supplied numeric answer to one exact remote index, port, transport and IP family. ABI 10 refuses unpinned hostname startup, keeps Core on the cached address, and requires the same selection for dynamic authentication continuation. Rust and native checks cover synthetic answers and rejection paths. Controller/desktop bootstrap approval is now integrated; actual OpenVPN DNS/tunnel qualification remains pending; see [the pinning contract](docs/openvpn-embedding.md#exact-transport-selection).
- The isolated WireGuard controller harness now covers denied/approved hostname bootstrap, real NXDOMAIN failure before setup, IPv4/IPv6 UDP/TCP DNS blocking, retained-policy retry without another lookup, and fresh per-session approval. A synthetic DNS server records only fixed query counters so client timeouts alone cannot pass a leak assertion. Eleven offline fixture/assertion tests pass and run before the VM harness in CI; privileged execution and live leak qualification remain pending. See [the controller harness](docs/linux-controller.md#experimental-authenticated-network-controller).
- WireGuard hostname endpoints now have an explicit per-connection bootstrap-DNS review in the Linux lab desktop. The controller independently requires approval, resolves only during clean preparation through the authenticated system resolver, validates bounded unicast answers, and pins one address per peer across retries. Numeric profiles require no lookup. Cancellation, missing approval, stale revisions, invalid answers and retained-policy refusal have local tests. IPC version 14 carries the approval and a sanitized lookup-failure code. Real resolver/bootstrap traffic, address failover and browser/native interaction remain unqualified or pending. OpenVPN now uses the same approved bootstrap resolver for its selected remote.
- Dynamic authentication deadlines now use Linux `CLOCK_BOOTTIME`, so suspended time counts toward the fixed two-minute response window. Missing clock readings refuse prompt/reply access and fail a waiting attempt while retaining protection. Deterministic tests cover long/short suspends, unavailable clocks and one-use replies. The desktop countdown accounts conservatively for elapsed wall time and clears expired input. Actual sleep/wake recovery, browser interaction and live MFA qualification remain pending; see [authentication timing](docs/connection-lifecycle.md#authentication-with-retained-protection).
- Linux session labs and both authenticated lab controllers now use bounded kernel link/address/route/rule and authenticated systemd-resolved notifications to request earlier policy inspections. Signals do not mutate networking, reconnect sessions or replay authentication. Twelve deterministic tests cover sender/path filtering, overflow, coalescing, listener closure and executor races. Resolver replacement ends its observer while kernel notifications and periodic checks continue. Separate real-kernel and private-resolver tests compile and are wired to isolated Linux CI; both remain unexecuted locally. Sleep/wake, endpoint roaming, live DNS/network events and leak qualification remain pending.
- First-run guidance now explains provider files, profile review, storage choices and connection/protection status without requiring an account. It exposes the existing installation/permission checks and links to Diagnostics. Loading or failed profile reads cannot masquerade as an empty store; retry is explicit, and active sessions or retained protection take priority over onboarding. Five new unit/render tests pass. Browser/native interaction and visual qualification remain pending.
- Native tray controls now show connection and protection separately, open the main window, and route profile, cleanup, authentication and quit actions through existing desktop flows. Menu actions bind profile revisions or session IDs, expire if not consumed promptly, and recheck current controller state. Up to eight profiles are shown, prioritizing three recently observed sessions within the current app run. Unit tests pass; native tray visibility, OS event handling, browser interaction and cross-platform behavior remain unqualified.
- Desktop close/quit requests now require a native-owned confirmation. The dialog explains active, waiting, retained-protection and unknown states, offers Stay, and never sends Disconnect implicitly. It defers quitting while an operation is running; native profile/export locks also reject premature confirmation. Early requests survive WebView startup, stale confirmations are refused, and Settings provides an explicit quit entry. Native event-loop, browser and platform qualification remain pending. Closing the window retains explicit quit confirmation; it does not hide the app in the tray.
- The isolated OpenVPN server harness now specifies 36 cases, including seven static/dynamic authentication cases through private IPC: success, rejection, acknowledgement, two challenge rounds and cancellation. Nineteen offline checks pass against real certificate tools, Core profile parsing, OpenVPN option parsing, executable server hooks and scripted IPC transcripts. Live server/TUN execution still requires the qualified Linux VM; see the [harness guide](docs/openvpn-guard-lab.md#live-server-qualification-harness).
- Rust/npm workspaces and a Tauri/React desktop shell now exist. Run instructions are in [README.md](README.md).
- WireGuard import preview, typed configuration, validation, profile metadata, keychain/session storage, rename/delete, and generated Rust/TypeScript contracts are implemented. Non-secret WireGuard settings editing includes native review, persisted revisions, active-session pinning, migration backups, and recoverable credential cleanup; see [settings and storage evidence](docs/profile-settings.md). Preliminary [OpenVPN import](docs/openvpn-import.md) now normalizes a bounded certificate subset, previews metadata, and uses the same storage path. Missing or separately referenced material uses explicit per-role file selection, a native draft token, complete validation, and a fresh review before saving; imported paths are never opened. Schema 3 admits OpenVPN metadata with backups from schema 1 or 2. Local X.509 parsing, certificate usage/dates, and private-key matching are implemented, including preview/save rechecks and management of expired profiles. OpenVPN endpoint/transport editing now uses the same native review/save flow, preserves certificates and keys, rechecks validity dates, and rejects stale revisions and protocol changes. The edited numeric transport variants pass the pinned Core parser and endpoint-pin checks. The opt-in Linux lab desktop now supports OpenVPN server selection, explicit full/split protection routes, and transient password entry against a matching controller. Native trust/server verification, desktop-to-tunnel qualification, native file-picker/editor qualification, and production engine integration remain pending.
- Linux frontend/native compilation and development `.deb` builds passed. Rust tests cover parsing, storage, native commands, IPC, lifecycle decisions, route/DNS planning and inspection, resolver mutations, guard policy/failures, device rollback, journal recovery, helper cancellation, and statistics; frontend tests cover connection presentation, polling races, command recovery, and profile presentation. Clippy, formatting, and Rust/TypeScript contract checks passed.
- Profile-supplied OpenVPN static challenges now reach the lab desktop as labelled plain-text prompts with transient responses. Controller input validates prompt/response requirements, transfers each response once to the native factory, and pins a single-attempt policy through failures and duplicate Connect requests. A hash-checked Core credential overlay prevents internal TLS reauthentication from replaying a challenge response while allowing valid server-issued session tokens. The shared lifecycle/executor now implements owner/session-bound dynamic prompt waiting, fixed expiry, bounded rounds, one-use response dispatch, duplicate-reply recovery, and guarded cancellation. Native ABI 9 now joins terminal challenge owners while preserving private cookies; the shared owning Rust adapter transfers a reply to a fresh profile/endpoint-bound handle without replaying initial credentials. The protected host now suspends initial and connected CRV1 exchanges, joins before tunnel cleanup, verifies retained protection, and resumes with a fresh native handle through the shared executor. Tests cover polling/approval races, cleanup and join failures, cancellation, controller loss and duplicate replies. IPC version 14 now exposes owner/session-bound prompt retrieval and one-use response submission with distinct private replies and typed stale/expired/invalid-response errors. The Linux lab desktop now offers a private dynamic challenge dialog with labelled plain-text prompts, echo/acknowledgement support, expiry, cancellation, discarded stale reads and transient replies. Lost acknowledgements refresh status without resubmitting credentials. Frontend unit/render tests pass; browser interaction, native GUI and live static/MFA qualification remain pending.
- A bounded, versioned Linux status controller, explicit OS-user authorization, read-only prerequisite checks, and desktop Diagnostics integration are implemented. Isolated OS-authorization and WireGuard experiments are written for a disposable VM, but not executed here. The sandbox has no network-administration capabilities or WireGuard tools. See the [Linux controller guide](docs/linux-controller.md).
- The Linux adapter creates tagged WireGuard interfaces, passes validated settings to a trusted `wg` through stdin, and installs authorized full/split routes with marked transport bypass. It suppresses automatic main-table prefix routes and rejects conflicting rules or strict IPv4 reverse-path filtering without changing host settings. An nftables guard arms before setup and retains protected destinations during failures; explicit cleanup releases it after verified DNS/device/route removal. Profile DNS servers must stay within selected routes and are applied through systemd-resolved on the owned interface. Off-tunnel DNS is blocked in both full and destination-split modes; uncertain resolver mutations retain protection for explicit recovery. Staged setup supports in-process retry with a fresh interface under the retained guard. A locked journal records intent and non-secret DNS/guard policy; schema 5 records replacement interface identity, and schema 6 binds the session to its UID and profile revision. The VM harness includes dual-stack traffic, system DNS, unchanged main tables, failure blocking after interface deletion, controlled guarded retry, and explicit crash recovery. Native enforcement and live recovery remain unverified; production controller integration remains pending.
- Connection lifecycle decisions enforce ownership, verification gates, cancellation identities, reconciliation before retry, and bounded backoff. Clean preflight failures preserve their cause with protection Off; retained or uncertain protection still requires recovery. The controller publishes typed snapshots; the desktop distinguishes missing status from Disconnected/Off. The fake network exists only in tests. An asynchronous executor now runs Linux adapters in the isolated session lab, with pinned configuration, cancellation/join, periodic policy checks, and automatic retry timers. An isolated `serve-lab` now accepts authenticated Connect/Disconnect, independently validates profiles, and restores journaled session ownership for explicit cleanup without private keys. The opt-in desktop lab controls load credentials in Rust, poll snapshots, and restore sessions even without local profiles. Production integration and native qualification remain pending; see [lifecycle integration requirements](docs/connection-lifecycle.md).
- WireGuard engine measurements now feed precise session totals, monotonic rates, connected duration, optional WireGuard handshake details, and a five-minute desktop chart. Resets, retries, stale observations, and cancellation are covered by tests; live traffic and visual checks remain pending.
- Diagnostics now shows a bounded controller transition timeline and previews an allowlisted JSON support report before writing a new file in Downloads. Redaction, token expiry/replay, exact output, and file-overwrite protections are tested. Native export and visual qualification remain pending.
- A standalone OpenVPN 3.11.8 embedding experiment compiles upstream Core behind C ABI version 10, with C/C++ tests and a Rust ownership/layout proof. It tests preliminary validation, bounded authentication prompts, statistics, and cancellation with a test-only transport. Dynamic challenge replies transfer once between handles with the same pinned profile while cookies stay native; live server/MFA and dynamic dialog qualification remain pending. A hash-checked build overlay now validates raw server-pushed directives before Core transforms or ignores them, with exact option names, bounded values, continuation tracking, and fatal rejection of unsupported updates. Core's TUN callbacks produce bounded proposals with generation-scoped rejection, timeout, and cancellation. A shared Rust validator now checks explicit route coverage, transport IP, addresses, DNS reachability, and unsupported bypasses; the actual ABI test exercises accepted and rejected policy proposals. Descriptor handoff now has cancellation/rollback ownership tests, including upstream Core reading and closing pipe fixtures. An isolated real-TUN qualification harness is built and wired into CI; its privileged branch has not run here. Explicit kernel TUN attributes now disambiguate the ioctl packet-info/filter flag. Exact numeric transport selection crosses the C ABI: Rust retains typed remotes, native Core independently checks profile membership, and a one-shot pin drives Core's cached remote override across attempts. ABI 6 now adds bounded socket offers and generation-scoped approval: native checks socket identity/family/protocol/namespace, applies a controller-supplied mark, and waits before releasing Core. Rust validates metadata against the independently selected target and namespace. Cancellation, deadline, replay, and ownership tests pass with synthetic socket fixtures. The real-socket lab is built but its privileged path is unqualified. ABI 7 introduced a mutex-protected connected flag and connection generation, with cancellation/interruption handling and validated counters. ABI 8 adds persistent typed failure causes that survive later progress events; non-retryable failures cannot be downgraded to transport errors. The host preserves those causes through socket/TUN polling races, and only transport errors and peer timeouts permit automatic retry. The host reports establishment only after matching a handed-off TUN and freshly verifying policy; hidden native reconnects are refused. Startup is separated into prepare, arm, and start stages. An opt-in session lab now drives these through the shared executor, with verified establishment/counters, guarded retries using fresh native handles, cancellation/join, and explicit release. A native-linked controller now accepts UID-authorized OpenVPN connection commands through IPC version 14, reports protocol capabilities, pins validated configuration, and restores saved ownership for cleanup without credentials or native creation. The Linux lab desktop now submits bounded OpenVPN input through those capabilities, with revision checks, session-only credentials, lost-reply status recovery, and protocol-independent cleanup. Live IPC/traffic, desktop interaction and challenge interoperability qualification remain pending. See [embedding evidence and next gates](docs/openvpn-embedding.md).
- An OpenVPN transport-protection lab now connects the ordinary native adapter to Linux host-policy verification. It persists an owner-bound schema 7 guard, checks exact TCP/UDP endpoint/mark rules and routing before approval, joins before cleanup, and retains recovery evidence on failure. Off-tunnel DNS is blocked before negotiation. An optional negotiated mode now records schema 8 before creating an exclusive nonpersistent TUN, applies validated addresses/routes/systemd-resolved DNS, verifies policy before descriptor approval, and retains protection through joined cleanup and recovery. Its tunnel exception binds index and generated name. The ordinary service can recover either phase without loading Core; older WireGuard records keep their UDP semantics. The native-linked executable now has a bounded hold mode. A thirty-six-case live-server harness and CI step are written for mutual TLS, dual-stack TCP/UDP full/split traffic, DNS enforcement, rejected negotiation, cancellation, and crash recovery; offline certificate/Core/parser checks pass. The matrix includes authenticated connection, unauthorized/stale-session refusal, controller crash, restart, owner-authorized recovery without profile secrets, and typed certificate/push rejection with retained protection and no automatic retry. Privileged execution and live interoperability remain pending. See [transport protection](docs/openvpn-guard-lab.md).
- Browser E2E tests pass locally against mocked native commands. The three-OS CI workflow is written but has not run on a remote repository.
- Actual keychain integration, clean installs, visual/accessibility checks, Windows/macOS builds, protocol interoperability, and leak protection remain unverified. See [development evidence](docs/development.md), [current compatibility](docs/compatibility.md), and [security limitations](docs/security.md).

## 1. Product goal

Build an installable VPN client for Linux, Windows, and macOS with a polished desktop interface. A user imports a provider's configuration, supplies any missing credentials, clicks **Connect**, and can see whether the tunnel and its traffic protection are working.

The client connects to existing VPN servers. Users bring their own provider or company configuration; running a VPN service, selling subscriptions, and provisioning servers are outside the initial scope. Basic use requires no MasterVPN account or cloud backend.

Turn the original requirements into these deliverables:

| Requirement | Planned delivery |
| --- | --- |
| Install on Linux, Windows, and Mac | Native installers, background connection ownership, tray/menu-bar controls, and platform-specific networking adapters. |
| Support all VPN protocols | An extensible set of tested protocol adapters: WireGuard and OpenVPN first, IKEv2 and enterprise protocols later. Publish an explicit compatibility matrix. |
| Import certificates and click Start | Guided configuration import, certificate/key validation, credential prompts, and actionable errors. |
| Desktop GUI with excellent usability | Consistent React UI, native desktop integration, accessible controls, and clear connection/protection states. |
| Split tunneling | Destination IP/subnet rules first; application rules and split DNS follow with separate platform qualification. |
| Connectivity statistics | Live transfer rates, transferred bytes, session duration, tunnel status, and optional reachability checks. |
| Advanced features | A prioritized backlog covering kill switch, reconnection, DNS/IPv6 protection, authentication, diagnostics, and automation. |

“All protocols” and “all advanced features” are long-term directions, not release acceptance criteria. Unsupported profiles must fail clearly rather than silently lose settings or protection. A certificate alone normally does not identify the server, protocol, routing policy, or all authentication requirements.

## 2. Release scope and supported systems

**First development target:** Ubuntu 24.04 LTS, x86-64. Prove the Windows and macOS integration paths during the initial feasibility phase, before investing in the full UI.

**First public release (v1):** WireGuard and OpenVPN, profile import, credential storage, full tunneling, qualified destination-based split tunneling, protection status, kill switch for supported combinations, reconnection, live statistics, diagnostics, and installers on all three operating systems.

Proposed qualification targets, to freeze after the feasibility phase:

| Platform | Initial qualification target | Distribution |
| --- | --- | --- |
| Linux | Ubuntu 24.04 LTS x86-64; systemd, systemd-resolved, and kernel WireGuard available | `.deb` with system service and dependency checks. |
| Windows | Supported Windows 11 releases, x86-64 | Signed installer that installs the service and required signed network drivers. |
| macOS | macOS 14 or later where the selected SDK and dependencies remain supported; Apple Silicon first, Intel after qualification | Developer ID signed, notarized app in a DMG, containing a Network Extension system extension. |

These are product targets, not claims of existing compatibility. Publish the exact OS versions and architectures actually tested. Add Fedora/RPM, other Linux DNS stacks, Linux ARM64, and Windows ARM64 only with their own test results. AppImage/Flatpak packaging is later work because the privileged networking installation still needs a supported integration path.

Limit v1 to one active VPN tunnel per machine. Profiles belong to a user; another user must not inspect its secrets or replace its active tunnel. Simultaneous VPNs, nested tunnels, bridged TAP networks, and router/server mode are deferred.

## 3. Languages and technology choices

| Area | Choice | Reason and constraint |
| --- | --- | --- |
| Desktop shell | Tauri 2 | Rust integration, system tray, native packaging, and a system WebView. VPN privileges belong in a separate process or OS extension. |
| UI | React + TypeScript, Vite | Typed views and a familiar component model for profiles, settings, and live state. |
| Styling | CSS with design tokens; accessible primitives for complex dialogs/menus | Keep the visual system small and consistent. Use one UI primitive library only if native controls are insufficient. |
| Application and networking control | Rust, stable toolchain | Share validation, connection state, policy, and platform interfaces while containing unsafe native integration. |
| Async work and serialization | Tokio and Serde | Event-driven control, cancellation, bounded queues, and typed messages. |
| macOS integration | Swift plus a small Rust/C interface | NetworkExtension lifecycle, entitlements, Keychain integration, and WireGuardKit integration. |
| OpenVPN integration | Upstream OpenVPN 3 Core with a narrow C ABI over its C++ client interface | Reuse the VPN implementation; keep C++ glue and ownership rules isolated. Validate the selected configuration subset. |
| WireGuard integration | Upstream platform implementations | Linux kernel WireGuard, Windows WireGuardNT (`wireguard.dll`, so MasterVPN owns routes, DNS and WFP as on Linux; the embeddable tunnel service would run its own), and WireGuardKit on macOS. The Windows and macOS choices are written but unverified. |
| Local metadata | SQLite through Rust | Profile metadata, settings, schema migrations, and optional connection summaries. No separate database server. |
| Secrets | OS credential storage | Keychain on macOS, Windows Credential Manager/protected storage, Secret Service on Linux. Store references in SQLite. |
| Build tooling | Cargo and npm with lockfiles; CMake for native crypto/OpenVPN; Xcode for Apple integration | Pin the toolchains and native engine revisions once feasibility builds pass. |
| Tests and CI | Rust tests, Vitest/React Testing Library, Playwright for UI flows, native OS test runners | UI tests do not replace real tunnel and packet-capture tests. |

Most product code should be Rust and TypeScript. Swift, C/C++, and upstream Go build dependencies are necessary native integration work, not additional application layers. Do not implement cryptography or VPN packet protocols from scratch.

Tauri uses different WebViews across platforms, so visual and accessibility checks must cover each OS. Restrict frontend commands using capabilities and a strict content security policy. See [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/), [WebView differences](https://v2.tauri.app/reference/webview-versions/), and [capabilities](https://tauri.app/security/capabilities/).

Use the [official WireGuard embedding interfaces](https://www.wireguard.com/embedding/). OpenVPN 3 provides a client library used across desktop platforms; this does not imply that every OpenVPN 2 configuration directive works unchanged. See [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3).

## 4. Architecture

Separate the **control path** from the **packet path**. The UI requests connections and displays state. The operating system and VPN engines transport traffic; packets never pass through React or Tauri IPC.

```mermaid
flowchart TD
    UI[React and TypeScript UI]
    Desktop[Tauri Rust desktop host - ordinary user]
    Store[SQLite metadata and OS secret storage]
    LinuxWindows[Rust system service - Linux / Windows]
    Mac["Swift Network Extension system extension<br/>with shared Rust connection logic - macOS"]
    Core[Connection state, policy validation, recovery]
    Engines[WireGuard / OpenVPN adapters]
    Network[OS routing, DNS, firewall and tunnel interfaces]
    Server[User's VPN server]

    UI -->|typed commands and events| Desktop
    Desktop --> Store
    Desktop -->|authenticated local IPC| LinuxWindows
    Desktop -->|native NetworkExtension control| Mac
    LinuxWindows --> Core
    Mac --> Core
    Core --> Engines
    Core --> Network
    Engines <-->|encrypted tunnel traffic| Server
    Engines <--> Network
```

The shared core is linked into the relevant controller, not deployed as another service. On macOS, the system extension and NetworkExtension lifecycle replace the Linux/Windows service arrangement; do not add a root daemon solely to imitate those systems.

### Modules and ownership

| Module | Responsibility | Small public interface |
| --- | --- | --- |
| Profile store | Import/edit previews, normalized configuration, revisions, metadata, secret references | Preview, save, list, load, update expected revision, delete, retry credential cleanup. |
| Connection manager | Single active session, authentication challenges, cancellation, retries, state and recovery | Connect, disconnect, answer challenge, snapshot, subscribe. |
| Protocol engines | Protocol-specific connection and authentication, counters, negotiated settings | Validate, start, stop, events, capabilities. |
| Network policy | Translate an effective policy into OS routing, DNS and traffic protection; reconcile failures | Check support, apply, inspect, restore owned changes. |
| Secret store | Save and retrieve credentials for the authorized owner | Store, resolve, delete reference. |
| Desktop presentation | Navigation, forms, tray, notifications, charts | Typed commands and read-only state events. |

Keep protocol and operating-system differences behind these interfaces. WireGuard/OpenVPN and Linux/Windows/macOS are real adapter seams; a runtime plugin marketplace or generic dependency-injection framework is unnecessary. Implement these initially as modules, splitting crates only where build or privilege requirements justify it.

### Privileges and IPC

- The GUI always runs as the logged-in user. Installation and initial OS VPN approval may require elevation; connecting should not launch an elevated WebView.
- Linux: root-owned systemd service, restricted Unix-domain socket, peer credential checks, and an explicit authorization policy for network-changing requests. Use polkit where interactive authorization is needed.
- Windows: Windows service, named pipe with restrictive ACLs, verified caller identity, and authenticated ownership of each session. Use upstream signed tunnel/adapter drivers.
- macOS: signed app and system extension, required NetworkExtension entitlements, OS approval, and native configuration/provider messaging. Authenticate any custom XPC interface using the caller's signing identity.
- Use a versioned, bounded request/event envelope: length-prefixed JSON over sockets/pipes, with equivalent typed payloads for native Apple messaging. Authenticate every client and revalidate all configuration in the privileged controller, even if the desktop already validated it.
- Commands name allowed operations. Never expose arbitrary shell execution, arbitrary executable paths, or unrestricted privileged file reads/writes.
- Pass credentials only through protected local channels and keep them out of logs and command-line arguments. Where possible, use OS-protected references readable by the intended controller.
- Include session ID, profile revision, request ID, and event sequence. Ignore stale events; make repeated connect/disconnect requests safe. After reconnecting IPC, fetch a current snapshot.

Tauri capabilities restrict frontend access but do not secure a privileged controller by themselves. Treat imported files, engine callbacks, server-pushed options, IPC payloads, and native FFI as separate validation points.

### Platform networking adapters

| Platform | Planned networking implementation | Qualification requirement |
| --- | --- | --- |
| Linux | Kernel WireGuard; TUN for OpenVPN; netlink routes; app-owned nftables rules; systemd-resolved per-link DNS | Preserve NetworkManager/firewalld ownership, never flush shared firewall rules, detect unsupported resolver stacks. |
| Windows | WireGuardNT driver library (unverified; replaces the embeddable tunnel service); OpenVPN-compatible signed TUN adapter; IP Helper routing; supported DNS configuration; WFP traffic filtering | Prove driver packaging, endpoint reachability, DNS/IPv6 behavior, and service-crash protection. |
| macOS | NetworkExtension packet tunnel provider packaged as a system extension; WireGuardKit/OpenVPN integration; OS tunnel routes and DNS | Prove signing, entitlements, activation, sleep/wake, and every advertised protection mode on real Macs. |

Assign ownership of every route, interface, DNS setting, and firewall rule. An upstream engine may perform some changes; the adapter must record that ownership so it does not compete with the network policy module or another network manager.

Apple recommends NetworkExtension for VPNs and discourages Packet Filter/direct route manipulation as a product integration strategy. Directly distributed packet tunnel providers require system-extension packaging under the current deployment rules. Follow [Apple's VPN integration guidance](https://developer.apple.com/videos/play/wwdc2025/234/), [provider deployment requirements](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment), and [system-extension signing requirements](https://developer.apple.com/documentation/systemextensions/).

## 5. Protocol roadmap and import compatibility

| Protocol/family | Stage | Engine and supported input | Explicit limits |
| --- | --- | --- | --- |
| WireGuard | First working tunnel; v1 | Platform WireGuard implementations; `.conf` profiles | Keys, endpoints, interface addresses, peers, allowed IPs, DNS, MTU, keepalive. Reject executable hooks. |
| OpenVPN | v1 | OpenVPN 3 Core; `.ovpn`, inline credentials, or explicitly selected certificate/key files | Routed TUN over UDP/TCP. Validate each directive; no arbitrary scripts, plugins, TAP bridging, or promise of complete OpenVPN 2 option parity. |
| IKEv2/IPsec | After v1 | Native Windows/macOS VPN facilities; strongSwan through VICI on Linux | Add tested certificate/EAP authentication combinations incrementally. Do not assume identical settings across OSes. |
| AnyConnect-compatible and other enterprise SSL VPNs | Later, based on actual gateway demand | OpenConnect adapter with a tested gateway/authentication matrix | Gateway versions, SSO, MFA, posture checks, and licensing can limit interoperability. |
| SSTP, L2TP/IPsec, specialized vendor protocols | Evaluate individually | Select a maintained engine only when there is a concrete interoperability need | No release promise before feasibility and security review. |
| PPTP and obsolete configurations | Unsupported by default | Explain the incompatibility on import | Do not add insecure fallback merely to claim universal support. |

IKEv2's Linux integration can use [strongSwan VICI](https://docs.strongswan.org/docs/latest/plugins/vici.html), with a restricted local socket. OpenConnect lists its supported protocol families and limitations in its [protocol documentation](https://www.infradead.org/openconnect/protocols.html); that list is not a guarantee that every deployment of those products works.

### Import flow

1. User selects a configuration or drags it into the app. Detect the format from its contents and validate file size/encoding.
2. Parse without executing anything; show protocol, endpoint, requested routes, DNS behavior, authentication needs, and unsupported directives.
3. Resolve inline certificates or ask the user to select missing files. Never let a privileged process follow arbitrary paths from an imported file. Reject recursive includes and unsafe path traversal.
4. For X.509 profiles, check certificate/key match, validity dates, and expected usage. Let the engine verify the server chain and expected server identity during connection; never silently disable verification.
5. Support PEM certificate/key files and, where the engine supports it, encrypted keys and PKCS#12 bundles. Prompt for passwords transiently; storing them is optional.
6. Save normalized settings and protected secret references. Present an editable profile summary, then enable **Connect**.

Reject unknown security-relevant settings with a specific explanation; document any safely ignored cosmetic settings. Treat server-pushed routes and DNS as untrusted input subject to the user's policy. WireGuard `PreUp`/`PostUp` hooks and OpenVPN execution/plugin directives must never run from an import. The [OpenVPN manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) documents why raw configuration files cannot be treated as harmless data.

## 6. Connection lifecycle and failure handling

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Preparing: Connect
    Preparing --> Authenticating: Inputs and policy accepted
    Authenticating --> Connected: Tunnel and policy verified
    Connected --> Reconnecting: Network or tunnel lost
    Reconnecting --> Preparing: Retry after cleanup and backoff
    Preparing --> Disconnecting: Cancel
    Authenticating --> Disconnecting: Cancel
    Connected --> Disconnecting: Disconnect
    Reconnecting --> Disconnecting: Cancel
    Preparing --> Disconnecting: Setup failure; reconcile
    Authenticating --> Disconnecting: Authentication failure; reconcile
    Reconnecting --> Failed: Retry budget exhausted
    Disconnecting --> Disconnected: Cleanup verified
    Disconnecting --> Failed: Failure retained or cleanup incomplete
    Failed --> Preparing: Explicit retry after verified cleanup
    Failed --> Disconnecting: Restore networking
```

Track protection independently: `off`, `enforcing`, `blocking`, or `degraded`. A disconnected tunnel can still have traffic blocked by the kill switch; a connected tunnel is not automatically proof of effective protection.

Connection sequence:

1. Authorize the caller, acquire the machine's active-session lock, validate the profile, and check platform capabilities.
2. Resolve endpoint information and prepare the effective route/DNS/protection policy. Show any required bootstrap-DNS or local-network exceptions.
3. Journal intended network changes without secrets. Install the applicable traffic guard before switching traffic routes; allow only required tunnel transport and declared exceptions.
4. Start the engine and handle password/MFA challenges without blocking the UI. Keep the endpoint reachable outside its own tunnel.
5. Apply negotiated settings through the policy adapter. Verify tunnel establishment, intended routes, DNS configuration, and firewall state before reporting **Connected**.
6. Publish bounded state/statistics events. Observe interface changes, sleep/wake, endpoint changes, and engine exit.
7. On disconnect, stop the engine and remove only owned network changes in a safe order. Release protection only when the selected mode permits it.

For WireGuard, an interface being up is insufficient; distinguish an initial successful handshake from a configured but unreachable peer. Do not treat a quiet tunnel's aging handshake as a failure without considering traffic demand. Private-network profiles can be healthy without internet access.

Use exponential retry backoff with jitter and a cap. Stop automatic retries on invalid credentials, rejected certificates, or unsupported configuration. Cancellation must work during preparation and authentication. Policy edits during a session require an atomic update or a guarded reconnect, never an unprotected intermediate state.

Every failed setup or cancellation must reconcile partial changes and stop abandoned engines. Preserve the required traffic guard until the policy permits releasing it. A retry cannot start until the previous attempt's owned resources are reconciled; incomplete cleanup remains a visible failure requiring recovery.

The service/extension owns the connection when the window closes. Quitting the desktop must state whether the tunnel will remain active. On restart, reconcile the journal with current OS state; never blindly restore a stale global routing or DNS snapshot. Preserve unrelated network changes made since connection.

## 7. Split tunneling, DNS, IPv6, and kill switch

### Routing modes

| Mode | Behavior | Delivery |
| --- | --- | --- |
| Full tunnel | Send eligible IPv4/IPv6 traffic through the VPN, apart from explicit system/endpoint exceptions | v1. |
| Include selected destinations | Only listed IPs/subnets use the tunnel; other destinations use the ordinary connection | v1 where qualified. |
| Exclude selected destinations | Use the tunnel except for listed IPs/subnets | Linux: implemented as a routing map with "everything else" through the tunnel (compiled to at most 256 tunnel prefixes, reported as "All except selected destinations"); WireGuard VM leak test passes. Expose elsewhere only on supported combinations. |
| Application rules | Include or exclude selected applications | Later, separately qualified for each OS. |
| Domain rules | Send traffic for selected hostnames, wildcards, and named groups of them through the tunnel or direct | After destination-split qualification; see [domain rules](#domain-rules). |
| Split DNS | Resolve each name on its exit's path: tunnel names through the VPN's DNS, the rest through ordinary DNS | Linux, M8; see [split DNS](#split-dns). |

Rules must cover IPv4 and IPv6, validate CIDRs, and show the resulting policy before saving. Prefer one include/exclude mode per profile rather than ambiguous mixed rules. Specificity determines nested subnet matches; explicit user policy constrains imported and server-pushed routes. Keep WireGuard peer `AllowedIPs` authorization distinct from the operating system's route selection.

Application rules need actual process-aware routing and enforcement. Windows WFP can identify applications, but filtering alone does not redirect them to a different route; this may require additional native work or a signed driver. Linux may require dedicated network namespaces/cgroups and explicit app launching. macOS needs its own supported NetworkExtension design. Do not sell IP rules as application rules. See [Microsoft's application-aware filtering documentation](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-).

Domain-based routing is also separate work: DNS caching, shared CDN IPs, and application-managed DNS make simple hostname-to-IP lists unreliable. The design below addresses those limits where it can and states the rest.

### Domain rules

A VPN routes IP packets and never sees a URL path, which is inside TLS. "URL rules" therefore mean hostname rules. A pasted URL is reduced to its host and the editor says the path is ignored. Per-path routing would need a TLS-intercepting proxy and is out of scope.

**Mechanism.** The controller runs a small DNS forwarder. systemd-resolved's link DNS points at it, and it relays to the profile's DNS servers through the tunnel. When a queried name matches a rule, the forwarder installs the answer's addresses before it returns the answer, so the first packet already takes the intended exit. Matching on the queried name makes wildcards work without pre-resolving anything. This depends on invariants the Linux adapter already enforces: all DNS uses the tunnel's resolver, off-tunnel DNS is dropped, and DNS-over-TLS on the owned link is refused. [Split DNS](#split-dns) replaces the first with: each query uses the resolver of its exit, chosen before the query is sent, and only the forwarder may reach an ordinary resolver. Passive observation of answers (resolved's monitor API, packet logging) is rejected because the answer can reach the application before the route exists.

**Rule model.**

- `example.com` matches the name and its subdomains; `*.example.com` matches subdomains only. Reject mid-label wildcards and bare top-level domains. Normalize international names to punycode.
- A routing-map destination is already a named group with one exit. Its entries become networks or domains, so a group such as "Streaming" holds several patterns wired to one exit.
- A name that a ruled name's answer points to through CNAME keeps that rule's exit for the session, because a caching resolver later asks for the target by name. A pattern that matches the target itself wins.
- The longest matching suffix wins among domain rules. Explicit CIDR rules always win over domain rules, so a DNS answer cannot move an address out of a network the user wired by hand. Domain rules only redirect addresses otherwise governed by "everything else".
- Bound the input: about 256 patterns per map and about 4096 learned addresses per session.
- Tunnel-ruled (and withheld) learned addresses stay for the whole session: without them the address would leave directly. Direct-ruled ones fall back into the tunnel, so they expire 15 minutes after their answer's TTL and are evicted, least recently answered first, when the session is full; a full session fails a tunnel-ruled query only when nothing can be evicted.

**Enforcement.**

- Tunnel rules add per-address routes to the owned table and add the address to a named nftables set that the guard treats as protected. Those addresses stay blocked if the tunnel fails.
- Direct rules add `throw` routes to the owned table and an accept, by set, ahead of the protected drops. This direction is the riskier one: whoever controls DNS answers for a ruled name can pull an unrelated address out of the tunnel. It ships after the tunnel direction with its own leak tests.
- Route and guard verification accept the static policy plus the controller's current learned set, and nothing else.
- The journal records the rules, not the addresses. Recovery removes the owned tables as it does today. After a guarded retry the controller re-adds routes from its in-memory set once the new interface exists.
- A WireGuard tunnel-rule address outside the peers' `AllowedIPs` cannot be carried. Block it and report it; never let it fall back to direct.
- When the tunnel has no IPv6, strip AAAA answers for tunnel-ruled names so applications fall back to IPv4.
- Handle HTTPS/SVCB address hints the same way as A/AAAA answers.

**Limits to state in the UI.**

- Applications that resolve names themselves, such as browsers using DNS-over-HTTPS, bypass the rules. Answering Firefox's canary domain turns off its default; other applications are not covered.
- Sites sharing a CDN address with a ruled site follow that site's exit.
- Names resolved before connecting are missed until they are resolved again. Flush resolved's cache and pre-resolve exact names at connect to cover most cases.
- Direct-rule names are still resolved through the tunnel's DNS until [split DNS](#split-dns) ships; only the connection goes direct.

### Split DNS

Two problems, shipped together. A map that sends only names through the tunnel is refused: the desktop asks for a tunnel network "such as the profile's DNS servers", and the controller refuses an empty selection, so a user on a server that assigns DNS at connect time has to connect once, find the address and wire it by hand. And every lookup goes to the VPN's resolver, including names whose traffic goes direct, so the VPN operator sees all of them and CDNs answer for the exit's location.

Goal: the simplest map (one name to Tunnel, everything else Direct) connects with no extra wiring, and each name is looked up on the path its traffic takes. Every automatic choice appears on the map and can be overridden.

**Tunnel resolvers are routed implicitly.**

- The controller routes the tunnel's resolvers through the tunnel whether or not the map selects them: OpenVPN's assigned servers at each negotiation (`RoutePlan::with_resolvers`, done in `f3e06c2`), and WireGuard's profile servers at session start, after which `AllowedIPs` is checked again because `with_resolvers` checks nothing.
- The map never stores them: an OpenVPN server can assign different ones on every negotiation.
- A resolver route is a host route, so it wins over a Direct-wired network or the local-network exclusion while connected.
- A selection may be empty when the map has tunnel names. "Nothing is wired to the tunnel" stays for a map with neither networks nor names. The journal's reload checks accept the same shape.
- Resolver routes have their own budget of 16, so an assignment never fails on `MAX_DESTINATIONS`; they stay out of the guard's protected set as today.
- A server that assigns no resolver, or only one of a family the tunnel cannot carry, is refused with a typed cause whose fix is to set a DNS server. OpenVPN profiles gain an optional DNS list that replaces the assigned one and is routed the same way. A WireGuard profile without DNS shows a blocking issue on the Tunnel card with an "Edit profile" fix before connecting.

**Choosing a resolver.** The forwarder decides the exit before sending a query. The first match wins:

1. A name already tied to an exit this session (CNAME chains) uses that exit's resolver.
2. A reverse lookup (`in-addr.arpa`, `ip6.arpa`) follows the route plan for its address. A partial name whose range spans both exits uses the tunnel.
3. Domain rules: the user's patterns, then the automatic patterns below. A user pattern overrides an automatic one with the same name.
4. The "everything else" exit.

Tunnel-exit queries go to the tunnel's resolvers on the tunnel device, as today. Direct-exit queries go to the ordinary resolvers, unless the Direct card is set to **Through the tunnel**, which keeps today's behaviour for anyone who wants the ISP to see nothing.

**Ordinary resolvers.**

- Read from systemd-resolved for each physical link, never the stub: skip loopback addresses and the forwarder's own. Keep link-local IPv6 servers, scoped to their link.
- Each upstream socket carries the session's bypass mark and is bound to its link. An address that is also a tunnel resolver is a separate upstream, told apart by link.
- The tunnel and ordinary lists each keep their own preferred server for the 400 ms hedging. `decide` skips the addresses of both lists.
- With no ordinary resolver, Direct names use the tunnel, and the Direct card says no resolver was found.
- A link, address or resolver change recomputes the list. The guard set is replaced in one nft transaction before the forwarder switches lists; a query in flight to a removed server fails and is retried once on the new list, never on the old one.

**Guard.**

- A `direct_dns` set per family holds the ordinary resolvers. It is accepted on port 53 only for packets that carry the bypass mark and leave through the listed link, ahead of the DNS drops in postrouting and the refusal in the output chain, the same shape as the transport exception. Applications cannot set the mark without `CAP_NET_ADMIN`.
- Verification compares the set with the forwarder's copy, as it does learned sets. Set-element changes do not wake the network watcher.
- The journal records it as a new field that older records lack; recovery removes it with the session's table.

**Automatic patterns.** Two read-only rows on the map, shown only when not empty, each bounded to 64 names and counted apart from the 256 user patterns:

- **From the VPN**, wired to Tunnel: OpenVPN `dhcp-option DOMAIN`/`DOMAIN-SEARCH` and `dns search-domains`, and WireGuard `DNS =` entries that are names (refused today, see [compatibility](docs/compatibility.md)). OpenVPN's are known after negotiation; the row shows them as assigned by the server until then. Top-level domains are refused, as for user patterns. A pushed name is visible here, so a server cannot quietly claim a name the user sends direct.
- **From this network**, wired to Direct: the physical links' search and routing domains. This fixes local names (such as a router or printer) failing while connected.

The user can rewire either row or override a single name with their own pattern.

**Answers that cross exits.**

- A Direct answer whose CNAME chain reaches a tunnel-ruled name: ask for that target again through the tunnel, keep the chain up to it, and return the tunnel's addresses.
- A tunnel answer that reaches a direct-ruled name keeps the tunnel's answer (existing rule: a name both exits lead to uses the tunnel).
- A Direct answer with an address inside a network wired to Tunnel: ask again through the tunnel, so the address suits the tunnel's exit. The ordinary resolver has already seen the name; only **Through the tunnel** prevents that.

**Interface.**

- Tunnel card: a DNS line with the profile's servers, or "Assigned by the server" until connected and the assigned addresses after.
- Direct card: a DNS line with the ordinary resolvers and the choice **This network** (default) or **Through the tunnel**.
- **Block app DNS**, on by default when the map has names: the forwarder answers NXDOMAIN for well-known DNS-over-HTTPS hostnames, as it does for Firefox's canary, so browsers fall back to system DNS.
- The routing breakdown and Diagnostics show lookups and failures per resolver.
- While reconnecting, Direct lookups continue and tunnel lookups fail closed; the Tunnel card's DNS line says so.
- IPC: `SessionRouting` gains the resolvers of each exit; connect commands carry the Direct DNS choice, the block setting and OpenVPN's optional DNS list. Bump the protocol version.

**Other platforms.** The resolver-choice order, reverse-name parsing and pattern sources live in core and are shared. Each platform supplies resolver discovery, binding a socket to a link (`IP_UNICAST_IF` on Windows, `IP_BOUND_IF` on macOS) and pointing system DNS at the forwarder (an NRPT rule for `.` on Windows, match-all DNS settings in the macOS extension). None of this is built outside Linux.

**Limits that remain.**

- The ordinary resolver sees a Direct name before its answer is known, even when that answer lands in a network wired to Tunnel.
- Applications using DNS-over-HTTPS by hard-coded address bypass the forwarder.
- All traffic to a tunnel resolver's address uses the tunnel while connected, which matters when a server assigns a public resolver.

### Protection semantics

- **Off:** disconnection can restore ordinary internet access; communicate that clearly.
- **While connecting/connected:** arm protection before setup and keep it during reconnects or failures. An explicit user disconnect releases it after safe cleanup.
- **Always block outside the permitted policy:** later opt-in mode that persists across disconnects and restarts; requires independently proven boot/login behavior and a recovery mechanism.

In split mode, the protected destination set must stay blocked when the tunnel fails, while explicitly bypassed traffic remains allowed. Provide a policy summary so users know the scope of protection.

On macOS, full-tunnel `includeAllNetworks` enforcement and excluded routes are not freely composable; Apple's documented system exceptions also matter. Qualify each combination independently. If strict protection plus a requested split policy cannot be enforced, reject that combination and explain the supported alternatives. Never silently downgrade to ordinary routing. See [Apple's discussion of full-tunnel enforcement and exceptions](https://developer.apple.com/videos/play/wwdc2025/234/).

### DNS and IPv6 requirements

- Full-tunnel mode uses profile/provider DNS through the VPN and blocks ordinary off-tunnel DNS where the OS permits enforcement. An application using DoH is covered by full traffic routing, not by a claim that all DNS content is inspected.
- If the profile supplies no suitable DNS server, ask the user to choose a DNS policy before connection; do not silently introduce a third-party resolver. Ensure any selected resolver is reachable under the effective routes.
- Split mode explicitly states whether DNS goes through the VPN globally or uses supported split-DNS rules. Do not claim domain privacy for intentionally bypassed traffic.
- Linux initially uses systemd-resolved's per-link configuration. Routing domains influence resolver choice; they do not by themselves constitute a leak-prevention firewall. See [systemd-resolved configuration](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html).
- Tunnel IPv6 when available; otherwise block the IPv6 traffic that the selected policy promises to protect. Do not silently leave full-tunnel IPv6 on the physical interface.
- Account for endpoint hostname resolution, DHCP, neighbor discovery, local network access, captive portals, and OS-required exceptions. Keep exceptions narrow, explicit, and testable.
- Provide an authorized **Restore networking** recovery action through the controller/maintenance path, available even if the main window cannot start. It removes only MasterVPN-owned configuration and explicitly releases protection.

## 8. Local data and security model

Proposed records:

| Record | Main fields |
| --- | --- |
| Profile | ID, owner, revision, name, protocol, endpoints, typed protocol configuration, authentication references, timestamps. |
| Routing policy | Mode, destination rules, DNS policy, IPv6 policy, LAN exceptions, kill-switch mode. |
| Secret reference | Opaque ID, owner, credential kind, OS storage locator; never the secret value. |
| Session snapshot | Session/profile IDs, state, protection state, timestamps, counters, negotiated settings, structured error code. |
| User settings | Theme, tray behavior, notifications, optional login-start setting, update preferences. |
| Recovery journal | Owned OS object identifiers, intended policy, operation stage; no private keys or passwords. |

SQLite is user-scoped metadata storage, not an encrypted vault. Normalized protocol settings must exclude private keys, passwords, tokens, and inline credentials. Keep raw imported profiles only if needed for round-tripping, and protect their secret-bearing content. Avoid duplicating secrets in backups or diagnostics.

If Linux has no working Secret Service, allow session-only credentials with a clear explanation; do not fall back to plaintext. The later auto-connect feature initially targets **after user login and credential unlock**. Pre-login/always-on operation requires a separate machine-credential policy.

Additional requirements:

- Use established certificate/crypto libraries. Keep native FFI ownership, buffers, callback lifetimes, and cancellation rules explicit and tested.
- Use parameterized database queries, transactions, schema versioning, and recoverable migration failures. Profile deletion also removes unreferenced credentials.
- Keep frontend assets local, prohibit remote executable content, and avoid storing credentials in browser local storage or frontend state beyond transient entry.
- Bound file sizes, IPC sizes, retries, event queues, and log growth. Rate-limit requests that can mutate machine networking.
- Default to local diagnostics only. Redact keys, passwords, tokens, usernames, endpoints, and private addresses as appropriate; let the user preview exported diagnostics.
- No browsing-history or packet-content collection. Any crash reporting, external IP lookup, or remote diagnostic request must be explicit and explain the destination.
- Threat model: hostile network/server inputs, malicious profiles, unauthorized local users, frontend compromise, and interrupted updates. A compromised administrator/kernel is outside the protection claim.

## 9. Desktop UX and visual direction

The primary task is connecting reliably. Use a restrained desktop layout with a profile sidebar, a large connection area, clear text status, and compact statistics. Avoid a decorative world map when there is no provider-owned server catalog.

| Screen | Required content |
| --- | --- |
| First run | Short explanation, import action, installation/OS-permission status, and no mandatory account creation. |
| Dashboard | Selected profile, Connect/Disconnect, connection state, protection state, upload/download rates, session duration, and last actionable error. |
| Profiles | Search, favorites, import, rename, edit, duplicate without unintended secret export, and delete. |
| Import preview | Detected protocol, endpoint, certificates, missing information, incompatible settings, and effective routing policy. |
| Profile settings | General, authentication, routing/DNS, and advanced protocol controls supported by that adapter. |
| Diagnostics | Redacted event timeline, installed engine versions, permission/driver checks, and export preview. |
| App settings | Appearance, notifications, login-start, update status, and privacy preferences. |
| Tray/menu bar | Current state, connect/disconnect, recent profiles, open window, and explicit quit behavior. |

Visual requirements: light/dark/system themes; system fonts; a consistent spacing and color token set; readable charts; restrained motion; keyboard navigation; visible focus; screen-reader labels; high-contrast states; reduced-motion support. State must never be communicated through color alone.

Keep advanced controls collapsed until needed. Explain unsupported features beside the relevant setting. Show authentication prompts in context, preserve non-secret form input on errors, and distinguish “server unreachable,” “credentials rejected,” “permission required,” and “traffic blocked for protection.”

## 10. Statistics and diagnostics

Implementation: the isolated Linux controller and opt-in desktop now carry engine counters through session accounting to live rate/total/duration cards, optional handshake details, and a bounded five-minute chart. First samples, counter resets, retries, missing measurements, and overflow have explicit behavior; decimal strings preserve counter precision across IPC. A bounded controller state timeline and previewed local JSON support export are implemented, with an explicit field allowlist and no credential-store access. Unit and presentation checks cover these paths. Real traffic, visual/native export qualification, installed engine versions, detailed policy verification codes, optional probes, and summaries remain pending. See [measurement behavior](docs/connection-lifecycle.md#measurements) and [support report contents and limits](docs/diagnostics.md).

- Collect engine/interface counters approximately once per second while connected. Calculate byte-per-second rates from counter deltas and a monotonic clock; handle reconnect resets and counter changes.
- Show session upload/download totals, duration, protocol, endpoint, tunnel address, reconnection count, and handshake/engine health where meaningful.
- Keep a bounded in-memory chart history, initially the last five minutes. Persist only optional summaries; avoid retaining per-second data by default.
- Reachability and latency probes are optional and target-aware. An ICMP-blocking server is not necessarily down. Label the probe target and distinguish tunnel health from internet reachability.
- Public IP/geolocation requires an external service and reveals a request to it. Make it opt-in and specify whether the request is sent through the tunnel.
- Export a redacted support bundle containing version information, state transitions, capability checks, and relevant network policy diagnostics, excluding secrets and packet payloads.

## 11. Advanced feature backlog

| Priority | Feature | Prerequisite |
| --- | --- | --- |
| v1 | Auto-reconnect, sleep/wake handling, endpoint retries within a profile | Tested lifecycle and guarded network transitions. |
| v1 | Certificate authentication, password prompts, supported OpenVPN challenge responses | Engine capabilities and secure credential flow. |
| v1 | MTU, DNS, keepalive, and supported transport options | Typed validation; no arbitrary command injection. |
| Next | Auto-connect after login, trusted-network rules | Explicit opt-in; do not treat a spoofable Wi-Fi SSID alone as trust. |
| Next | Application split tunneling, split DNS, exclusion rules | Platform routing/enforcement experiments and leak tests. |
| Next | Domain rules: hostnames, wildcards, and groups wired to tunnel or direct | Qualified destination split, the controller DNS forwarder, and leak tests for each direction. |
| Next | Persistent kill switch and unattended startup | Boot-time enforcement, machine credentials, and recovery UX. |
| Next | IKEv2, supported proxy transport, profile backup/export, CLI | Separate capability and authentication tests. |
| Later | Enterprise SSO/MFA, smart cards/PKCS#11, managed configuration | Tested gateway requirements; system-browser sign-in where appropriate. |
| Later | DCO/performance optimization, custom DNS transports, localization | Stable baseline measurements and demonstrated need. |
| Evaluate | Multi-hop, simultaneous tunnels, obfuscation, provider integrations | Actual server support, additional threat model, and clear user demand. |

Features that require cooperation from a VPN server cannot be delivered by adding a client-side checkbox. Encrypted profile export needs a reviewed format and explicit secret-inclusion controls; cloud sync is not part of v1.

## 12. Proposed repository layout

Create directories as their first implementation lands, rather than scaffolding empty packages.

```text
mastervpn/
  PLAN.md
  Cargo.toml                    # Rust workspace
  Cargo.lock
  package.json                  # npm workspace and shared commands
  package-lock.json
  apps/desktop/
    src/                        # React views, UI components, tokens, state
    src-tauri/                  # Unprivileged commands, metadata, secret access
  crates/
    core/src/
      config/                   # Normalized profiles and import validation
      connection/               # State machine, retries, session ownership
      engines/                  # WireGuard and OpenVPN adapters
      network/                  # Policy and platform adapters
    ipc/                        # Versioned messages and shared types
    service/                    # Linux and Windows service entry points
  native/
    macos/                      # Xcode project, Swift system extension, bridge
    openvpn/                    # C ABI glue and pinned upstream build inputs
  packaging/
    linux/
    windows/
    macos/
  tests/
    fixtures/                   # Synthetic profiles and test-only certificates
    integration/                # Tunnel, leak, recovery, and installer tests
    ui/                         # User-facing flows
  docs/
    decisions/                  # Architecture decisions with evidence
    compatibility.md
    development.md
    security.md
  .github/workflows/            # If GitHub is selected for hosting
```

Share typed data contracts between Rust and TypeScript, with a generated or checked schema to prevent drift. Keep the connection state machine out of React. Use the same public interfaces for automated tests and production callers; use fake engines/networks only for deterministic logic tests.

## 13. Testing and release acceptance

| Test level | What it proves |
| --- | --- |
| Unit/property tests | Import validation, policy normalization, counter math, retry/cancellation rules, and state transitions. |
| Fuzzing | Malformed configurations, IPC input, certificate/container parsing boundaries, and native bridge input handling. |
| Controller integration | Authorization, session ownership, fake engine failures, partial policy application, journal recovery, and version mismatch handling. |
| Real VPN integration | Connect to controlled WireGuard and OpenVPN servers with certificate/password cases, UDP/TCP, dual stack, and split routes. |
| Leak/failure tests | Observe physical-interface packets during setup, reconnect, sleep/wake, engine/service crashes, cancellation, and teardown. |
| Desktop tests | Import-to-connect flow, error recovery, credential prompts, keyboard access, dark/light themes, and small-window layouts. |
| Installer/update tests | Clean install, driver/extension approval, restart, upgrade, failed upgrade, uninstall, and networking recovery on real OSes. |

Containers can host test servers, but cannot qualify Windows drivers, Apple extensions, or the desktop OS routing behavior. Use disposable VMs plus real hardware for sleep/wake and Apple signing/extension validation. Never run disruptive network tests against the developer's primary connection by default.

Acceptance gates for v1:

- [ ] WireGuard and the documented OpenVPN profile subset connect on every supported OS without requiring developer tools.
- [ ] Invalid profiles, unsupported options, expired/mismatched certificates, and wrong credentials produce actionable errors without unsafe fallback.
- [ ] Import, connect, cancel, reconnect, and disconnect work through the GUI and tray; closing the window does not corrupt session state.
- [ ] Every advertised routing/protection combination passes IPv4, IPv6, and DNS packet-capture tests, including tunnel and controller failure.
- [ ] Unsupported feature combinations are disabled with a reason, including macOS split/protection combinations that have not passed qualification.
- [ ] Repeated connect/disconnect cycles and interrupted operations leave no orphaned routes, resolvers, interfaces, or firewall objects.
- [ ] An unauthorized local user cannot read credentials or control another user's session; imported files cannot execute code.
- [ ] Fresh install, update, uninstall, and recovery are verified for each published installer/architecture.
- [ ] Diagnostics and release artifacts contain no test secrets, personal credentials, or unredacted sensitive logs.
- [ ] Keyboard/screen-reader smoke tests and native-WebView visual checks pass on each OS.

Initial performance targets are engineering budgets to measure, not advertised guarantees: ready for interaction within three seconds on declared reference hardware; responsive cancellation acknowledgement within one second; roughly one-second statistics refresh; bounded memory/log use; and less than 5% throughput regression against the same engine/configuration without the MasterVPN UI. Measure idle overhead separately and revise budgets using recorded results.

## 14. Packaging, updates, and maintenance

- Build/test native code on Linux, Windows, and macOS runners. Pin Rust/Node/native SDK inputs and VPN engines; retain lockfiles, checksums, build provenance, and a software bill of materials.
- Linux packages install the system service and declared dependencies. Windows installers install the service, required adapter runtime, and signed drivers. macOS builds integrate the Xcode extension target, entitlements, signing, notarization, and activation UX.
- Tauri packaging is only the desktop packaging layer; service installation, driver handling, and extension integration require explicit work and tests. Follow [Tauri distribution](https://tauri.app/distribute/) and [macOS signing](https://tauri.app/distribute/sign/macos/).
- v1 can use signed installer-based upgrades with update notifications. Automated in-app updates come only after coordinating the GUI, controller, engine, and driver/extension versions safely.
- Verify update metadata and artifacts before privilege escalation. Reject incompatible controller versions. Never replace an active networking controller without a guarded disconnect or a proven compatible upgrade path.
- Keep migration backups and a documented recovery/rollback procedure; rollback must remain compatible with stored data and supported security versions.
- Uninstall removes only owned networking objects. Provide a clear choice about deleting profiles/credentials, and explicitly handle any active persistent protection policy.
- Review upstream security releases and test engine updates promptly. Define a vulnerability-reporting contact and supported-version policy before a public release.
- Record licenses for every pinned engine, driver, native dependency, and bundled asset. The [pinned OpenVPN 3 license file](https://github.com/OpenVPN/openvpn3/blob/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef/LICENSE.md) offers AGPLv3 or MPL-2.0 with the stated additional permission; verify the actual selected revision and dependencies rather than assuming every OpenVPN package has the same terms. The [offline inventory generator](docs/dependencies.md) records current build inputs; complete native/artifact inventories, select the project's license and satisfy distribution obligations before release.

## 15. Implementation milestones

Each milestone ends with working evidence. Estimate dates only after the native feasibility work; desktop networking, signing, and interoperability are the main schedule risks.

### M0 — Feasibility and architecture decisions

- [x] Initialize source control. A local Git repository exists on `main`; choosing a remote host and running CI there remain under M1. Developer prerequisites are documented.
- [ ] Build a minimal Tauri window on all three OSes.
- [ ] Prove Linux WireGuard setup/teardown, authenticated service IPC, DNS configuration, and an owned traffic guard. Read-only IPC, experimental device/routing/DNS/guard adapters, and isolated experiments are implemented; native qualification remains pending.
- [ ] Prove WireGuardNT (`wireguard.dll`, the unverified code in `crates/service/src/windows/`) and signed adapter installation on a clean machine.
- [ ] Prove a Developer ID signed macOS packet-tunnel system extension with WireGuard, including activation and teardown.
- [ ] Build an OpenVPN 3 embedding spike and exercise TUN callbacks, authentication events, cancellation, and statistics; establish the macOS packet-flow integration path. The pinned Core compiles behind a C ABI with a Rust caller; preliminary profile/challenge checks, statistics reads, cancellation races, and joined destruction have local tests. Synthetic options exercise Core's real TUN callbacks and a bounded, cancellable proposal/rejection interface, now connected to Rust route/DNS/endpoint policy validation and tested descriptor handoff/cleanup through Core. A compiled, isolated Linux harness covers real device formats and dual-stack kernel/Core echo; only its unprivileged checks have run locally. Actual TUN establishment, authenticated controller policy and protection-gated approval, server-driven authentication/MFA, real traffic, and the macOS packet bridge still need proof. The native experiment remains separate from the desktop/controller.
- [ ] Probe full tunnel, destination split routing, and failure protection on each OS. Record unsupported combinations.
- [ ] Freeze supported OS versions, engine revisions, distribution model, and project licensing; record decisions with evidence.

Exit: an executable tunnel path is demonstrated per OS, native integration blockers are known, and the chosen architecture can be packaged.

### M1 — Desktop foundation and profile management

- [ ] Establish Rust/npm workspaces, formatting, static checks, and CI. Local workspace/checks are implemented; remote CI execution is pending.
- [ ] Implement design tokens, navigation, profile list, import preview, dashboard states, and accessible dialogs.
- [ ] Implement normalized WireGuard/OpenVPN import, metadata persistence, secret storage, and structured validation errors. WireGuard import and non-secret settings editing are implemented, with review tokens, persisted revisions, schema migration backups, and tracked keychain cleanup. OpenVPN inline/separately selected material import, normalization, preview, storage, rename/delete, and schema 3 migration are implemented and locally tested; normalized numeric profiles also pass the pinned native parser. Local certificate parsing, expected usage, validity dates, and key matching are implemented and tested. Explicit file-role selection and draft-to-review token handling are implemented and tested. OpenVPN server endpoint and transport editing is implemented with bounded parsing, native material preservation, preview/save validity checks, revision checks, and backward-compatible reading of older stored warnings. The Linux lab desktop also implements initial username/password entry, certificate-only connection, server/route review, and capability-gated commands; credentials are transient and the controller independently validates the request. Dynamic OpenVPN dialog entry is implemented with transient responses and controller-owned session binding. Native trust/server verification, actual credential-store integration, and native UI/file-picker/editor/migration qualification remain pending.
- [ ] Implement typed desktop/controller messages and a fake engine for UI/state-machine development. Versioned status/snapshot messages and lifecycle tests with a fake adapter are implemented; the executor integrates native Linux execution and authenticated connection commands in separate labs. Desktop command integration is implemented behind the Linux lab build feature. Native GUI and live networking qualification remain pending.

Exit: users can import, inspect, save, edit, and delete profiles; no simulated connection is presented as a real VPN.

### M2 — Complete Linux WireGuard connection

- [ ] Implement the service, caller authorization, single-session ownership, and connection state machine. The read-only Linux service, UID policy, and lifecycle/ownership decisions are implemented. The asynchronous executor and native Linux session lab are implemented. The isolated network controller adds UID-authorized connection commands and saved-session recovery. Live authorization/traffic qualification and production integration remain pending.
- [ ] Integrate WireGuard and full-tunnel route/DNS/IPv6 policy. Typed full/include planning, dual-stack private-table routing, per-link system DNS, and off-tunnel DNS filtering are implemented behind the isolated lab. Bounded link/address/route/rule and authenticated resolver notifications now wake the existing policy verifier in both Linux lab controllers. Explicitly reviewed WireGuard bootstrap DNS is implemented with session-pinned addresses; numeric paths perform no lookup. Live bootstrap/routing, resolver-event and DNS/IPv6 leak qualification, address failover, sleep/wake, endpoint roaming, and production orchestration remain pending.
- [ ] Add traffic protection, cancellation, teardown, recovery journal, counters, and redacted diagnostics. Device/rule/DNS cleanup, a retained full/split nftables guard, staged setup and controlled guarded retry, a locked schema 6 journal with session ownership, bounded/cancellable helpers, and aggregate counters are implemented and locally tested. The session lab now runs automatic lifecycle retries and verification. Session metrics reach the desktop, and a bounded redacted transition timeline feeds previewed local support exports. Authenticated cleanup after controller restart is implemented without requiring saved profile secrets. Native enforcement, live crash recovery, and production integration remain pending.
- [ ] Pass real-server tests and failure/leak tests on the initial Linux target.

Exit: import → connect → observe traffic → disconnect is reliable on Linux, including failure recovery.

### M3 — Windows and macOS WireGuard parity

- [ ] Implement native adapters and platform lifecycle integration using M0 findings.
- [ ] Package the Windows service/driver and macOS system extension with the desktop app.
- [ ] Validate permissions, credentials, DNS/IPv6, network changes, window closing, sleep/wake, crashes, and recovery.
- [ ] Publish the first OS/protection compatibility matrix.

Exit: the same core user flow works through installers on all three platforms.

### M4 — OpenVPN and destination split tunneling

- [ ] Implement the OpenVPN adapter, supported credential formats, authentication challenges, and server-pushed-policy validation. The Linux lab implements static challenge entry with single-attempt controller policy and native replay prevention; dynamic host suspension/resumption is implemented and tested at the native/OS seams. Authenticated dynamic IPC retrieval/reply and native desktop commands are implemented. Dynamic dialog entry is implemented with private prompt retrieval, expiry/cancellation, echo/acknowledgement support and lost-reply recovery. Browser/native GUI qualification, live authentication and production packaging remain pending.
- [ ] Add include-by-CIDR rules, LAN policy, DNS policy explanation, and capability-based setting availability. Both lab protocol dialogs now review per-connection destinations and global tunnel DNS. WireGuard overrides remain separate from peer AllowedIPs and saved profiles; the controller publishes pinned routing scope for the dashboard. Selected/bypassed traffic and native interaction qualification remain pending.
- [ ] Test both protocols against the qualified OS × routing mode × protection mode matrix.
- [ ] Document unsupported directives and incompatibilities with example remediation.

Exit: both protocols and the advertised split-tunneling subset pass interoperability and protection tests.

### M5 — Public v1 hardening and release

- [ ] Complete tray controls, reconnection behavior, diagnostics export, onboarding, and accessible error recovery. First-run guidance, tray actions, explicit desktop quit confirmation and session-ownership explanations are implemented and locally tested; browser, native window-close/quit and platform tray qualification remain pending.
- [ ] Finish signed installers, guarded upgrades, uninstall cleanup, and documentation. The read-only Linux controller now has a separate unsigned development package with deterministic rootless assembly, dependency discovery, preserved UID configuration, shared controller/package startup locking and a retained maintenance marker. Archive/policy/kernel-lock tests pass; live installation/upgrade/removal, maintenance protocol qualification, networking integration and signed cross-platform installers remain pending.
- [ ] Complete security review, dependency/license inventory, performance measurements, and all v1 acceptance gates. Offline controller/desktop/frontend/OpenVPN inventories now record locked graphs and license declarations; complete native/final-artifact composition, schema/consumer validation, notices and distribution review remain pending.
- [ ] Run a small beta with real provider/company profiles; resolve reported compatibility failures before broad release.

Exit: downloadable, tested installers for the declared Linux, Windows, and macOS targets, with an honest support matrix.

### M6 — Broader compatibility and advanced capabilities

- [ ] Prioritize IKEv2, per-app split tunneling, persistent protection, and enterprise protocols using actual user requirements.
- [ ] Require a feasibility result, updated threat model, compatibility tests, and support documentation for each new capability.

### M7 — Domain rules for split tunneling

Linux first. This can start once M4's include-mode destination split is qualified on Linux; it does not wait for M5 or M6. Design: [domain rules](#domain-rules).

- [x] Spike in the isolated VM: prove where the forwarder can listen so that systemd-resolved's per-link socket reaches it (first candidate: the tunnel's own address), and that an address installed before the answer is relayed carries the first packet. Record the result before building further. Result (2026-12-11, `experiments/domain-rules/spike.sh`, Ubuntu 24.04 VM): both the tunnel address and a loopback address work as a per-link server, but on the tunnel address resolved's queries arrive tagged with the tunnel device, exactly like a peer's, so only the source address would separate them. The forwarder therefore listens on a per-session loopback address (`127.77.x.y`), unreachable from other hosts. A route installed before relaying (3–4 ms) carried the first SYN through the tunnel; none reached the uplink.
- [x] Core: a validated domain-rule type and suffix matcher in the policy module, mirrored in the frontend routing-map compiler, with the documented bounds and conflict checks. Replace the editor's "domain rules are not available yet" refusal. (`crates/core/src/domain.rs`, `apps/desktop/src/routing-plan.ts`; a map's `/0` "everything else" entry is never treated as a hand-wired network.)
- [x] IPC: both connect commands carry domain rules beside `destinations`; bump the protocol version and bind the rules to the reviewed profile revision like other per-connection choices. (IPC 16, `DomainSelection`.)
- [x] Controller: the DNS forwarder with a bounded parser for A, AAAA, CNAME, and HTTPS/SVCB hints, upstream relay through the tunnel, and resolver configuration pointing at it. (`crates/core/src/domain/message.rs`, `crates/service/src/wireguard/forwarder.rs`; per-session loopback listener, unit `CAP_NET_BIND_SERVICE`.)
- [x] Domain to tunnel, with everything else direct: learned routes, the protected nftables set, verification of static plus learned state, a journal schema recording the rules, and guarded-retry re-population. (WireGuard VM-verified, including tunnel loss and retry.)
- [x] Domain to direct, with everything else through the tunnel: `throw` routes and the guard accept set, with separate leak tests for hostile answers. (WireGuard VM-verified: an answer naming the tunnel's resolver moves nothing.)
- [x] UI: domain entries in routing-map destinations, a connection-review line, a live count of learned addresses, and the stated limits.
- [x] Qualification in the VM harness with the DNS fixture: ruled names use the intended exit from the first packet, unruled names do not, learned tunnel addresses stay blocked after tunnel loss, and crash recovery removes every owned object. (WireGuard: both directions and exclude mode. OpenVPN: tunnel direction with graceful and SIGKILL endings, and direct names with hostile answers. Exclude mode over OpenVPN uses the same route plan without its own leak test.)
- [ ] Later, with its own evidence: importable or preset domain lists. Split DNS moved to M8.

Exit: both directions pass first-packet, failure-protection, and recovery tests for WireGuard and OpenVPN on the qualified Linux target, and the UI states the remaining limits.

### M8 — Split DNS and names-only maps

Linux first, shipped as one change. Design: [split DNS](#split-dns).

- [x] Core: the resolver-choice order, reverse-name parsing, automatic pattern sources with their bounds, an empty selection allowed when tunnel names exist (`RoutePlan`, OpenVPN configuration, guard, journal), a separate budget for resolver routes, and `with_resolvers` for WireGuard followed by the `AllowedIPs` check.
- [x] Controller: separate tunnel and ordinary upstream lists with their own preferred server; ordinary resolver discovery, link-local scoping and change handling; asking again through the tunnel for crossing answers; OpenVPN's pushed search domains and optional DNS list; WireGuard `DNS =` names; a typed failure when no usable resolver is assigned.
- [x] Guard: the `direct_dns` set in postrouting and the output chain, its verification, the journal field and recovery.
- [x] IPC: resolvers per exit in `SessionRouting`, the Direct DNS choice, Block app DNS and the OpenVPN DNS list; version bump.
- [x] Desktop: remove the names-only refusal, the "DNS must be reached through the tunnel" check and its `tunnelDns` fix; `routingSentence` counts names; DNS lines on both exit cards with the Direct choice; the two automatic rows; Block app DNS; the WireGuard no-DNS issue; per-resolver counts in the breakdown and Diagnostics; remove the "must be inside" copy from both connect dialogs.
- [x] Unit tests: names-only maps valid for both protocols, WireGuard DNS outside `AllowedIPs` still blocked, the resolver-choice order, reverse names, crossing answers both ways, link-local and shared-address upstreams, the resolver budget, and the guard and journal round trip.
- [ ] VM qualification with a logging resolver on the uplink side: no tunnel name reaches it and no direct name reaches the VPN's resolver (and none at all with **Through the tunnel**); a names-only map on both engines; local search domains resolve; the uplink resolver changes mid-session; reconnect and SIGKILL recovery remove every owned object. Then one live VPN Gate connection with a names-only map.
- [x] Docs: `docs/security.md`, `docs/compatibility.md`, `docs/routing-map.md`, and the local-search-domain gap in `docs/linux-controller.md`.

Exit: a names-only map connects on both engines without hand-wiring a resolver, the uplink packet capture shows only direct names, and recovery leaves nothing behind.

Status 2026-12-12: implemented and unit-tested (core 137, service 222, desktop native 60, frontend 147, OpenVPN adapter ctest 5/5); VM qualification not started. Shared-address upstreams (one address both a tunnel and an ordinary server) are told apart by link and mark but have no unit test: they need marked sockets, so the VM run covers them. Where the build differs from the design above:

- Precedence when choosing a resolver: user rules, then automatic names, then names tied by CNAME this session, then reverse names. The design put CNAME ties first; a user rule now wins over a tie, as it does for placement.
- The `direct_dns` exception matches the session's mark, the set and port 53, without an outgoing-interface match: each socket is bound to its server's link, and only `CAP_NET_ADMIN` can set the mark.
- A single-label search domain (such as `lan`) from this computer is accepted only from a fixed list of common local names; the VPN's are never single labels.
- The automatic rows are not rewired; each offers one action that copies its names into an ordinary destination on the other exit, which overrides them.
- OpenVPN: on Linux Core turns `dhcp-option DOMAIN` into split domains of the server (`dhcpSearchDomainsAsSplitDomains`); both those and `dns search-domains` count as the VPN's names. The OpenVPN DNS list and the Direct DNS choice are stored by the desktop beside the map (`mastervpn-routing-dns`), not in it, and apply without saving the map.
- This computer's search domains are also set as route-only domains on the tunnel link, so resolved sends their names to the forwarder as well as to the network's own server (which the guard refuses).

## 16. Decisions and prerequisites still requiring evidence

| Item | Working assumption | Resolution point |
| --- | --- | --- |
| Intended users | Individuals and small teams importing existing configurations | Refine during beta; no cloud control plane assumed. |
| Project license | Undecided; keep the engine integration compatible with the selected distribution model | M0, before distributing builds. |
| Apple credentials/hardware | Apple Developer signing access and a real Mac will be available | M0 macOS feasibility gate. |
| Windows signing/testing | Signing access and clean Windows test machines will be available | M0 packaging proof, finalized before public release. |
| Representative gateways | Controlled WireGuard/OpenVPN test servers plus synthetic profiles initially | Add permissioned real-world interoperability cases during beta. |
| Exact split/protection parity | Platform-specific; no universal promise | M0 experiments, M3/M4 qualification matrix. |
| Release budget/team | Unknown | Estimate after M0 using measured native-integration work. |

The first implementation task is M0: prove one installable, controllable tunnel on each platform and resolve the macOS extension and OpenVPN embedding risks before building the full feature set.
