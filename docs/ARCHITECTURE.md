# MasterVPN architecture

How MasterVPN works, from the Connect button down to the firewall rule. Each section below is one diagram. This document describes the Linux path ([Windows](windows.md) and [macOS](macos.md) have their own); details are in the [Linux controller reference](linux-controller.md).

1. [The pieces](#1-the-pieces)
2. [Pressing Connect](#2-pressing-connect)
3. [What the controller changes, in order](#3-what-the-controller-changes-in-order)
4. [How the code is split up](#4-how-the-code-is-split-up)
5. [Connection states](#5-connection-states)
6. [When the server stops answering](#6-when-the-server-stops-answering)
7. [DNS and domain rules](#7-dns-and-domain-rules)

## 1. The pieces

MasterVPN is two programs. The **desktop app** (Tauri, with a React UI) runs as your ordinary user: it imports and stores profiles and shows status. The **controller** (`mastervpn-service serve-network`) runs as root under systemd and is the only part that touches the network. They talk over one Unix socket, `/run/mastervpn/control.sock`, one request per connection.

```mermaid
flowchart LR
  subgraph desktop["Desktop app · runs as you"]
    ui["React UI<br/><small>apps/desktop/src</small>"]
    tauri["Tauri backend<br/><small>src-tauri</small>"]
    db[("profiles.db<br/><small>metadata</small>")]
    keychain["OS keychain<br/><small>secrets</small>"]
    ui -- "invoke()" --> tauri
    tauri --> db
    tauri --> keychain
  end

  sock["control.sock<br/><small>/run/mastervpn<br/>length + JSON</small>"]
  tauri --> sock

  subgraph root["Controller · root"]
    polkit["polkit<br/><small>network-control action</small>"]
    ctl["Controller<br/><small>peer UID · polkit · dispatch</small>"]
    wg["WireGuard executor"]
    ovpn["OpenVPN executor"]
    ra["IKEv2 · L2TP · PPTP · SSTP · OpenConnect executor"]
    ctl -- "may this process?" --> polkit
    ctl --> wg
    ctl --> ovpn
    ctl --> ra
  end
  sock --> ctl

  subgraph host["This computer"]
    guard["nftables guard<br/><small>drops leaks</small>"]
    link["tunnel link<br/><small>mvpn* · mvpt*</small>"]
    routes["routes + rules<br/><small>own table · netlink</small>"]
    dns["systemd-resolved<br/><small>link DNS · D-Bus</small>"]
    journal["recovery journal<br/><small>/run/mastervpn/…</small>"]
  end
  wg --> guard & link & routes & dns & journal
  ovpn --> guard & link & routes & dns & journal
```

| Part | What it does | Where |
|---|---|---|
| React UI | Views: Overview, Connections, Routing, Traffic, Diagnostics, Settings. Polls status (step 12 below). | `apps/desktop/src`, `bridge.ts` → `invoke()`, `controller.ts` |
| Tauri backend | The desktop's Rust side, running as you: import, profile edits, connect, disconnect, authentication, diagnostics, tray, quit. It never changes the network itself. | `apps/desktop/src-tauri/src/lib.rs` |
| `profiles.db` | SQLite in the app data folder (mode 0700): names, summaries and revision numbers; on a phone also a copy of the window's settings (`saved-settings.ts`). A profile you choose not to save stays in memory only. | `src-tauri/src/store.rs` |
| OS keychain | The private key and the rest of the profile text, under the service `app.mastervpn.profiles`. | `src-tauri/src/store.rs` (keyring crate) |
| `control.sock` | Root-owned folder, socket mode 0666: anyone can connect, and the controller decides whom it answers using the kernel's peer UID. Frames are a 4-byte length plus JSON. | `crates/ipc/src/lib.rs` (`PROTOCOL_VERSION`), `frame.rs` |
| polkit | Answers whether the calling process may change networking. Users in the active local session are allowed without a prompt; others need an admin password. | `packaging/linux/app.mastervpn.network-control.policy`, `crates/service/src/linux/polkit.rs` |
| Controller | Started by systemd as `mastervpn.service` (source: `packaging/linux/mastervpn-network.service`) with a few capabilities and a system-call deny-list ([unit](linux-controller.md#systemd-unit)). Checks each request, then passes it to an executor. | `crates/service/src/linux.rs`, `lib.rs` |
| WireGuard executor | Runs a WireGuard connection with the kernel WireGuard device, the `wg` tool, netlink and nft. | `wireguard/session.rs`, `executor.rs` |
| OpenVPN executor | Runs an OpenVPN connection through the OpenVPN 3 Core C++ library, linked only with the `openvpn-native` feature. | `wireguard/openvpn.rs`, `lib.rs` |
| Remote-access executor | IKEv2, L2TP and PPTP through strongSwan, xl2tpd and pppd, SSTP through our own client, AnyConnect, GlobalProtect and Fortinet through `openconnect` as its own user ([remote access](remote-access.md)). Only one engine may hold a session at a time. | `wireguard/remote.rs` |
| nftables guard | One `inet` and one `arp` table per session. Drops traffic to the tunnel's destinations unless it leaves through the tunnel link, goes to the VPN endpoint, or goes to loopback. Drops off-tunnel DNS (ports 53, 853, 5353, 5355), and packets and ARP requests for the tunnel's own address that another interface brings. | `wireguard/firewall.rs` |
| Tunnel link | WireGuard: a kernel `mvpn…` device configured with `wg`. OpenVPN: a TUN device `mvpt…` whose packets Core reads. | `wireguard/mod.rs`, `openvpn/tun.rs` |
| Routes + rules | A routing table for this session and rules that send traffic into it. The tunnel's own encrypted packets carry a firewall mark so they skip that table. | `wireguard/routing.rs` |
| Link DNS | The DNS servers for the tunnel link, set through systemd-resolved's D-Bus API: the controller's DNS forwarder when it runs, otherwise the profile's servers (see [section 7](#7-dns-and-domain-rules)). | `wireguard/dns.rs` |
| Recovery journal | A file under `/run` recording what the session created, so a restarted controller can clean up after a crash. It is lost on reboot, and so are the routes and links it describes. | `/run/mastervpn/wireguard`, `deployment.rs` |

## 2. Pressing Connect

The desktop loads the profile, checks it and sends it to the controller. The controller checks who is asking before it reads anything, then hands the request to an **executor**: a task that owns one connection and runs one network operation at a time. The reply comes back at once with the phase `preparing`; the real work continues in the background, and the UI follows it by polling status.

```mermaid
sequenceDiagram
  autonumber
  box Your user
    participant UI as React UI<br/>bridge.ts
    participant T as Tauri backend<br/>network.rs
    participant C as IPC client<br/>ipc/client.rs
  end
  box Root
    participant S as Controller<br/>linux.rs · lib.rs
    participant P as polkit
    participant E as Executor<br/>executor.rs
  end
  UI->>T: invoke connect_profile
  T->>T: load + check profile
  T->>C: Command::Connect
  C->>S: frame → control.sock
  S->>S: peer UID · protocol version
  S->>P: CheckAuthorization
  P-->>S: yes
  S->>S: parse · one engine at a time
  S->>E: handle.connect
  E->>E: new session → Prepare
  E-->>UI: snapshot · phase preparing
  loop every 1 s while active, 5 s idle
    UI->>S: Status (through Tauri and IPC)
  end
```

1. **Click Connect.** The UI calls the Tauri command `connect_profile` with the profile id and the options you reviewed: destinations, local network access, incoming connections, domain rules and the DNS choice.
2. **Load and check.** `connect_with_input` loads the profile from `profiles.db` and its secret from the keychain. It refuses if the profile changed since you reviewed it, or if a hostname endpoint needs a DNS lookup you did not allow. An automatic connection sends the choices saved in Settings through the same commands. It then compiles the route and DNS plans, so most bad profiles fail here, before anything reaches root.
3. **Send.** `Command::Connect` carries the whole profile text, private key included, in memory that is wiped when dropped (`Zeroizing`).
4. **Over the socket.** The client connects to `/run/mastervpn/control.sock` and refuses to talk unless the other end runs as root. It writes one frame. The whole exchange must finish within 2 s.
5. **Who is it?** The controller reads the caller's UID from the kernel (`peer_cred`), never from the request. It limits clients, time and message size ([limits](linux-controller.md#wire-format)) and accepts only the current protocol version.
6. **Ask polkit.** Every command except `Status` is checked against the polkit action `app.mastervpn.network-control`, for the exact calling process: its start time is read when the connection is accepted, before any request byte, and must be unchanged after polkit answers.
7. **Authorized.** A refusal returns `permissionDenied`. The log line names the UID, never the request body.
8. **Check again, as root.** At most one connect every 500 ms (`throttle`). The controller parses the profile and compiles the plans itself; it does not trust the desktop's checks. `begin_connect` refuses with `busy` if the other engine already holds a session.
9. **Hand to the executor.** The command goes over a 16-slot channel to the executor task, with a one-shot channel for the reply.
10. **New session.** `connect_with_retry` creates a session with a fresh UUID, sets the phase to `preparing` and returns the first action, `Prepare`. Connect with the same profile while it runs does nothing; a different profile gets `busy`.
11. **Reply at once.** The snapshot travels back to the UI. The executor runs `Prepare` only after it has replied.
12. **Follow along.** `ControllerState` in `controller.ts` asks for `runtime_status` one second after each answer while a session is active, every 5 s when idle, and not while the window is hidden. `controller_watch.rs` reads it every 2 s for the tray and wakes auto-connect, hidden or not. If the controller cannot be reached, the status is cleared and shown as unknown. The last reported session ID is kept in memory, so Overview still offers Disconnect.

Any user may read status. Every session belongs to one shared owner (`SHARED_OWNER`), so any authorized user can disconnect it ([polkit details](linux-controller.md#shared-access-through-polkit)).

## 3. What the controller changes, in order

Before the tunnel exists, a firewall table called the **guard** is installed. It drops traffic to every destination the tunnel will carry. When the tunnel is up, the guard lets that traffic out through the tunnel link only, so if the tunnel breaks, traffic is blocked rather than leaked. The **recovery journal** records each step, so a crashed controller can still clean up after itself.

The grid shows what each action does to each host resource, for WireGuard. OpenVPN uses the same guard and journal, with a TUN device instead of a WireGuard link.

| Resource | Prepare | ArmProtection | StartTunnel | VerifyPolicy | Connected | Disconnect |
|---|---|---|---|---|---|---|
| **VPN endpoint** | resolved, then pinned | · | · | · | · | · |
| **Recovery journal** `/run/mastervpn/wireguard` | written: owner, session | · | + link index | · | · | cleared, the last step |
| **nftables guard** (two tables per session) | checked: no clash | installed: drops tunnel destinations | + rule accepting the tunnel link, + drops for its address elsewhere | · | re-checked every 5 s | blocking, then released |
| **Tunnel link** `mvpn` + 11 hex | name checked: not in use | — | created: `wg`, address, up | handshake? ≤ 45 s, every 250 ms | counters every 1 s, full check every 5 s | deleted by kernel index |
| **Link DNS** (systemd-resolved) | checked: resolved is up | — | servers set on the link | · | re-checked every 5 s | cleared |
| **Routes + rules** (own table + mark) | checked: table free | — | table + rules (netlink) | · | re-checked every 5 s | rules removed, table verified empty |

`·` means the resource is live but this action leaves it alone; `—` means it does not exist yet.

- **Prepare.** Resolve the server's hostname, only if you allowed a system DNS lookup, and pin the addresses for the whole session. Write who owns the session to the journal, and check that the link name, routing table and firewall table are free. Nothing on the network changes yet.
- **ArmProtection.** Install the guard before any tunnel exists. It allows loopback, marked packets to the VPN endpoint's address and port, and IPv6 neighbour discovery. It drops off-tunnel DNS and every destination the tunnel will carry, and refuses the computer's own off-tunnel DNS in an output chain so resolvers fail over at once. Protection is now `blocking`.
- **StartTunnel.** Create the link and record its kernel index in the journal. From here on every change targets that index, not the name, which another program could reuse. Configure it with `wg`, add addresses, start the DNS forwarder if this session needs one, set the link DNS, bring the link up, install routes, then add the guard rule that accepts traffic leaving through this link (`Device::start` in `wireguard/mod.rs`).
- **VerifyPolicy.** Every 250 ms, re-check addresses, routes, guard and DNS, and wait for a WireGuard handshake. With no handshake after 45 s, the attempt fails with `peerUnreachable`, which is retried.
- **Connected.** Every second the executor reads the link's byte counters (one netlink request). Every 5 s (`HEARTBEAT`), and at once when the kernel reports a link, address, route, rule or nftables change or systemd-resolved changes, it repeats the full check of guard, routes, addresses and DNS.
- **Disconnect.** `reconcile` runs in reverse: switch the guard to blocking, clear DNS, remove rules, delete the link and confirm it is gone, confirm the table is empty, then remove the guard and clear the journal. After a failure the guard is *kept* and the journal stays. The next session gets a new random link name.
- **Watchdog.** The process ends as a failure, guard kept, when an executor or the lockdown check panics, when its main thread gives no sign of life for 3 minutes, or when a step takes 10 minutes (3 once told to stop; a sign-in page's time does not count). The service manager starts it again.

### Other VPN software

A session can run beside another program's VPN, such as Tailscale. The request names the interfaces to keep reachable; the controller detects other VPNs itself, refuses a name that is not one, and pins each by interface and networks at Connect. The guard lets traffic out through a reachable one to those networks only, and drops everything through the others.

Tailscale's own encrypted packets then **leave outside the tunnel**, to its peers, relays and control server. The guard requires Tailscale's mark and a root socket together on Linux, the installed `tailscaled.exe` as LocalSystem on Windows, and has no such pass on macOS. Any other VPN's daemon has no exception: its packets go through the tunnel like all other traffic. Rules and limits: [Linux](linux-controller.md#other-vpn-software), [Windows](windows.md#other-vpn-software), [macOS](macos.md#other-vpn-software).

### App rules

On Linux a session can set chosen apps apart: they go direct while everything else uses the tunnel, or they alone use it. The desktop starts them in a systemd slice of the user's; a small BPF program on that slice marks their sockets, and policy rules and the guard go by the mark. The guard also requires the socket's user, so the mark alone opens nothing. Details: [Linux](linux-controller.md#app-rules).

### Lockdown

"Block traffic without VPN" adds a **standing guard**, the nftables table `mvpn_lockdown` (`wireguard/firewall/standing.rs`, driven by `wireguard/lockdown.rs`). Its postrouting chain drops everything except loopback, DHCP and DHCPv6 from root's and systemd-networkd's sockets, IPv6 neighbour discovery, the controller's own server-name lookups (mark `0x6d000000` from root's sockets, UDP port 53; a mark alone proves nothing, since CAP_NET_RAW may set it), and, when local networks are allowed, the private subnets this computer is attached to plus link-scope discovery. The local subnets follow the interfaces: the controller re-checks and, if needed, replaces the table every 5 s.

- **Sessions.** Both base chains must accept a packet, so each session gets an `accept` rule at the top of the standing chain. It is added after the session's guard is armed (`arm_guard`) and removed before that guard is released (`release_guard`), so the session's own guard decides while it exists. A rule whose session table is gone is pruned.
- **Server names.** With lockdown on, endpoint names are not looked up through systemd-resolved. The controller reads this computer's DNS servers from resolved and asks them for A and AAAA records itself, from root's sockets marked `0x6d000000` and bound to each server's link (`SystemLookup::Direct` in `wireguard/bootstrap.rs`).
- **Pause.** `PauseLockdown` (at most 300 s) puts an `accept` rule first. The controller times it and removes the rule when it ends; the pause is not stored, so a restart ends it.
- **Setting.** `/var/lib/mastervpn/lockdown.json`, root-only (`StateDirectory=`). An unreadable or invalid file counts as lockdown on without local networks.
- **Boot.** `mastervpn-lockdown.service` runs `mastervpn-service lockdown restore` before `network-pre.target`, so the table is in place before any network is up. The controller takes it over when it starts.
- **Off.** `SetLockdown` off, or `mastervpn-service lockdown off` (as root it works with no controller running). Package removal runs `lockdown off --offline`. Both refuse while a controller runs.

Changes replace the whole table in one nftables transaction, so there is never a moment without it.

**Windows** builds the same guard from WFP filters in their own provider and sublayer (`windows/wfp/standing.rs`, driven by `windows/lockdown.rs`); see [Windows](windows.md#lockdown). The filters are persistent, so they hold across reboots with no boot step; the session and pause pass is not. Server-name lookups go from the service's own sockets to this computer's DNS servers, which only the service running as LocalSystem may reach. The registry says whether it is on, `lockdown.json` in `%ProgramData%\MasterVPN` whether local networks stay reachable.

**macOS** uses a second pf anchor, `com.apple/251.mastervpn.lockdown` (`macos/guard/standing.rs`, driven by `macos/lockdown.rs`), evaluated after the session's anchor; see [macOS](macos.md#lockdown). Its passes keep no state. The daemon loads it when launchd starts it, so there is a gap after boot. Server-name lookups go from root's sockets to this Mac's DNS servers (`user 0`).

## 4. How the code is split up

Four Rust crates in one workspace, plus the React app. The two programs sit on top and never link each other.

```mermaid
flowchart BT
  core["mastervpn-core<br/><small>crates/core · shared logic</small>"]
  ipc["mastervpn-ipc<br/><small>crates/ipc · socket protocol</small>"]
  service["mastervpn-service<br/><small>crates/service · root controller</small>"]
  desktop["mastervpn-desktop<br/><small>apps/desktop/src-tauri</small>"]
  ui["React UI<br/><small>apps/desktop/src · TypeScript</small>"]
  core --> ipc
  ipc --> service
  ipc --> desktop
  core --> service
  core --> desktop
  desktop --> ui
```

- **mastervpn-core** is shared by both programs: profile parsing for WireGuard and OpenVPN, the route and DNS plans (`policy.rs`), domain rules and resolver choice (`domain.rs`), the types sent to the UI (generated into `apps/desktop/src/bindings/models.ts`), and `ConnectionManager`, the state machine in section 5. Because the logic lives here, the desktop and the controller apply the same checks.
- **mastervpn-ipc** defines `Request`, `Command` (Status, Connect, ConnectOpenVpn, ConnectRemoteAccess, Disconnect, Authentication, AnswerAuthentication, Logs), `Response` and `ErrorCode`, plus length-prefixed frames and the client. Unknown fields are rejected (`deny_unknown_fields`).
- **mastervpn-service** is the root binary: the socket server, polkit, the executor, and on Linux the WireGuard and OpenVPN adapters (netlink, nft, systemd-resolved, the journal and the DNS forwarder). The Windows controller (`src/windows`, behind `cfg(windows)`) is a LocalSystem service; see [Windows](windows.md). The macOS controller (`src/macos`, behind `cfg(target_os = "macos")`) is a root LaunchDaemon with a gotatun WireGuard tunnel, OpenVPN 3 Core on a utun it creates, a pf-anchor guard, SCDynamicStore DNS and the shared DNS forwarder; see [macOS](macos.md).
- **mastervpn-desktop** is the Tauri backend. It stores profiles (SQLite plus keychain), runs imports, keeps the auto-connect choice and trusted networks, builds the tray menu and the diagnostics report, and calls the controller through `mastervpn-ipc`. Connect commands need the `network` feature, which is on by default.
- **The React UI** reaches Rust only through `invoke()` in `bridge.ts`. In a plain browser preview every call returns an empty result or a "desktop only" error, so real credentials never go to a browser.

Where to start reading:

| File | What it does |
|---|---|
| `crates/service/src/main.rs` | Command line: `serve-network`, `status`, `doctor`, and the lab entry points. |
| `crates/service/src/linux.rs` | Socket listener: peer UID check, connection slots (`slots.rs`), deadlines. |
| `crates/service/src/lib.rs` | `Controller`: polkit, protocol version, throttle, one engine at a time. |
| `crates/service/src/executor.rs` | Runs the effects the state machine asks for. Owns timers, cancellation and the health checks. |
| `crates/core/src/connection/mod.rs` | `ConnectionManager`: the state machine, retries, back-off. |
| `crates/service/src/wireguard/mod.rs` | `Device`: prepare, arm, start and reconcile against the kernel. |
| `crates/service/src/wireguard/firewall.rs` | The nftables guard. |
| `crates/service/src/names/` | The DNS forwarder for split DNS and domain rules, and its per-session state, shared by all platforms with name rules; each supplies a `Host` for its guard, routes and sockets. |
| `crates/service/src/mobile/names.rs` | The forwarder behind an address inside the TUN, for [names on Android](android.md#names). |
| `apps/desktop/src-tauri/src/network.rs` | Desktop side of Connect: load, check, send. |
| `apps/desktop/src-tauri/src/store.rs` | Profiles: metadata in SQLite, secrets in the OS keychain. |
| `apps/desktop/src/controller.ts` | UI state: status polling while active, idle or hidden. |
| `apps/desktop/src/auto-connect.ts` | When to connect or disconnect automatically: one pure function. `auto-connect-runner.ts` gathers its facts, acts, and has the backend notify once when only the user can go on. The numbers and what each failure means come from `crates/core/src/auto_connect.rs`, which decides on a phone, where the system connects without a window. |
| `apps/desktop/src-tauri/src/network_identity.rs` | Which network this computer is on, for trusted networks. |
| `apps/desktop/src-tauri/src/host_network.rs` | This computer's own routes, policy rules, DNS servers and other VPNs, for the Routing page. |
| `apps/desktop/src-tauri/src/apps.rs`, `apps/` | Installed apps, their slices and drop-ins, and opening one in its slice (Linux). |
| `crates/service/src/wireguard/app_rules.rs` | The program that marks the sockets of apps set apart (Linux). |
| `crates/core/src/other_vpn.rs`, `other_vpn/` | How other VPN software is recognised, for the controller and the desktop. |

## 5. Connection states

The state machine in `ConnectionManager` never touches the network. It takes an event (for example "tunnel started") and returns the next action. The executor performs that action and reports the result as the next event. Each stage maps to a **phase**, which is what the UI shows.

```mermaid
stateDiagram-v2
  direction LR
  Idle --> Preparing: Connect
  Preparing --> Arming: Prepared
  Arming --> Starting: ProtectionArmed
  Starting --> Verifying: TunnelStarted
  Verifying --> Connected: Verified
  Verifying --> AwaitingAuthentication: AuthenticationRequired
  AwaitingAuthentication --> Verifying: answer accepted
  Preparing --> Cleaning: Failed(code) or Disconnect
  Arming --> Cleaning: Failed(code) or Disconnect
  Starting --> Cleaning: Failed(code) or Disconnect
  Verifying --> Cleaning: Failed(code) or Disconnect
  Connected --> Cleaning: Failed(code) or Disconnect
  AwaitingAuthentication --> Cleaning: expired or Disconnect
  Cleaning --> WaitingRetry: retryable, fewer than 5 retries
  WaitingRetry --> Preparing: RetryDue
  WaitingRetry --> Cleaning: guard lost, Disconnect
  Cleaning --> Failed: no retry left
  Failed --> Cleaning: Disconnect
  Failed --> Preparing: Connect, same profile
  Cleaning --> Idle: cleaned up after Disconnect
```

| Stage | Phase shown | What happens |
|---|---|---|
| Idle | `disconnected` | No session; protection `off`. `Connect` creates one and asks for `Prepare`. With lockdown on, the standing guard blocks traffic; the status reports it separately as `lockdown`, and the UI shows the tag **Blocking**. |
| Preparing | `preparing` | Checks the profile and the computer: endpoints resolved, journal written, link name, routing table and firewall table free. Nothing on the network changes. |
| Arming | `preparing` | Installs the guard. On `ProtectionArmed`, protection becomes `blocking`. The controller always connects with the mode `WhileActive`, so this stage is never skipped. |
| Starting | `authenticating` | Creates and configures the tunnel. |
| Verifying | `authenticating` | Tunnel, routes, DNS and IPv6 must all check out, and protection must be `enforcing`; anything else fails with `policyVerificationFailed` (`Verification::satisfies`). An OpenVPN server may ask for a one-time code here, or later while connected. |
| Connected | `connected` or `reconnecting` | Protection `enforcing`. Counters update every second; the full check runs every 5 s. A failed check (for example `peerUnreachable` or `protectionLost`) moves to Cleaning, as does Disconnect. While OpenConnect reconnects to a lost server by itself, the phase shown is `reconnecting`; the checks and the guard stay as they are. |
| AwaitingAuthentication | (OpenVPN only) | The server asked for a code. The engine is stopped, the guard kept, and the UI shows the prompt until its two-minute deadline (at most five prompts per session). The deadline uses a clock that keeps running while the computer sleeps (`CLOCK_BOOTTIME`), so an answer typed after wake-up is still rejected if it is too late. |
| Cleaning | `disconnecting` or `reconnecting` | Runs `CancelAndReconcile`: stop the running operation, wait for it to finish, then remove what the session created. After a failure the guard is kept (`release_protection: false`); after Disconnect it is removed. If cleanup fails, the session goes to Failed with `cleanupIncomplete`. |
| WaitingRetry | `reconnecting` | Protection `blocking`. Sleeps through the back-off and checks every second (`GUARD_CHECK`) that the guard is still there. A missing guard is `protectionLost`. |
| Failed | `failed` | Protection stays `blocking`: the guard is kept so nothing leaks. Disconnect removes it. Connect with the same profile starts again from Prepare, but only if cleanup finished and the session allows retries. The guard is read every 5 s. If it is damaged, Linux cleans up again, which restores it; elsewhere protection becomes `degraded` and only Disconnect is left. While it is `degraded`, Windows and macOS keep withdrawing the permits on interfaces until none is left. |

## 6. When the server stops answering

Only two failures are retried on their own: `transport` and `peerUnreachable`. On a retry the tunnel is torn down but the guard stays, so traffic is blocked while it waits. Each wait is about twice as long as the one before, with some randomness, and there are at most five retries. After the last one the session stays `failed` and keeps blocking until you disconnect.

**Scenario A: the server comes back on the first retry.** (Time axis is a sketch.)

```
time        0s          10s                     55s  57s      60s            75s
phase       | connected | connected (silent)     | reconnecting | preparing → authenticating | connected
protection  | enforcing | enforcing              | degraded → blocking | blocking              | enforcing
retry count | 0                                   | 1
```

1. **The server stops answering.** Nothing changes yet. The full check every 5 s reads the received bytes and whether the latency probe got a reply. A live server answers any packet within 10 s, so the app waits for 45 s of silence (`SILENCE` in `wireguard/stats.rs`).
2. **45 s of silence.** No byte received and every probe unanswered, so the check fails with `peerUnreachable`. A tunnel that keeps sending with keys older than 210 s (`HANDSHAKE_EXPIRY`) for 20 s (`REKEY_GRACE`) fails the same way. The phase becomes `reconnecting`, the retry count 1, and protection `degraded` while cleanup runs.
3. **Tunnel removed, guard kept.** Cleanup ran with `release_protection: false`, so traffic is blocked, not leaked. The wait for retry 1 is 0.5 to 1 s.
4. **Retry 1.** Prepare again. The endpoint address pinned at the start is reused, with no new DNS lookup. The guard already exists, so it is checked rather than installed again.
5. **Connected again.** Handshake seen, all checks pass, protection `enforcing`. The retry count goes back to 0 only if this connection lasts 60 s before the next failure (`STABLE_CONNECTION`).

**Scenario B: the server is gone.**

```
phase       connected ─45s silence─▶ [reconnecting ▸ wait ▸ preparing ▸ authenticating 45s] × 5 ─▶ disconnecting ─▶ failed
protection  enforcing                  degraded ▸ blocking ............................... blocking      degraded        blocking
retry count 0                          1 … 5
```

1. **The server stops answering.** The session still shows `connected` while the app waits for 45 s of silence.
2. **Silence confirmed.** Retry 1 is scheduled. The guard stays in place for every retry that follows.
3. **45 s without a handshake.** Each retry's verify gives up with `peerUnreachable`. That is retryable, so cleanup runs again and the guard is kept.
4. **Back-off.** The wait before retry *n* is drawn at random from ½·2<sup>n−1</sup> to 2<sup>n−1</sup> seconds (`retry_delay`), so retry 5 waits 8 to 16 s. Waiting does not mean unguarded: the guard is checked every second.
5. **No retries left.** After the fifth retry (`MAX_RETRIES` = 5) the session is cleaned up toward `failed`, still keeping the guard.
6. **Failed, still blocking.** Nothing reaches the network outside the tunnel until you press Disconnect, which removes the guard. This is the kill switch.

## 7. DNS and domain rules

The controller runs a small DNS forwarder on a loopback address in `127.77.0.0/16`. When a session uses it, systemd-resolved's only DNS server for the tunnel link is the forwarder (`GuardPolicy::link_dns`). It runs when the connection has domain rules, split DNS or Block app DNS; the desktop sends split DNS and Block app DNS on by default. Without it, the link DNS is the profile's servers and every lookup goes through the tunnel. macOS runs the same forwarder on the lo0 alias `127.77.77.53` with pf tables and host routes in place of nft sets and the policy table ([macOS](macos.md#names)).

```mermaid
flowchart LR
  app["Application"] --> resolved["systemd-resolved"]
  resolved --> fwd["Forwarder<br/><small>127.77.x.y:53</small>"]
  fwd --> pick{"Which exit?<br/>Which resolver?"}
  pick -- "Tunnel" --> vpn["VPN's resolvers<br/><small>through the tunnel</small>"]
  pick -- "Direct" --> isp["This network's resolvers<br/><small>marked socket, bound to its link</small>"]
  pick -- "Wired" --> own["The map's resolver<br/><small>through the tunnel or direct</small>"]
  pick -- "Blocked" --> none["NXDOMAIN"]
  vpn & isp & own --> place["Place answer's addresses:<br/>host routes + guard sets"]
  place --> resolved
```

- **Choosing the exit.** The first match wins: the user's domain rules, then automatic names (the VPN's search domains go to the tunnel, this network's go direct; a VPN's domain wins over a longer one of this network), then names tied to an exit through a CNAME earlier in the session, then reverse lookups by the route plan for their address, then the map's "everything else" exit (`domain.rs`). A CNAME target is tied to Direct only by an answer from the tunnel's resolvers. The target of an HTTPS or SVCB record is followed like a CNAME.
- **Choosing the resolver.** The exit's own, unless the map wires the name to another (`domain/lookup.rs`): the VPN's, this network's, one the user added, or none (NXDOMAIN). "Everything else" can be wired too, for names nothing above decides. The exit still places the answer's addresses. A wired name is asked at its resolver only: if that fails the reply is SERVFAIL.
- **What an answer may place.** Domains an OpenVPN server pushes place only local addresses (private, CGNAT, link-local, unique-local) into the tunnel, and so do their CNAME targets; public answers follow the selection. A Direct rule never takes a local address out of the tunnel. One answer adds at most 64 new addresses.
- **Answers that cross exits.** A Direct answer whose CNAME chain reaches a tunnel name, or whose address falls inside a network wired to the tunnel, is asked again through the tunnel. With a wired resolver nobody else is asked: the answer it gave is placed in the tunnel.
- **Placing before answering.** When a name matches a rule, the forwarder installs the answer's addresses as host routes and guard set elements *before* it returns the answer, so the application's first packet already takes the intended exit.
- **Resolvers.** The tunnel's resolvers are always routed through the tunnel, whether or not the map selects them. This network's resolvers are read per link from systemd-resolved; the guard's `direct_dns` sets hold them and the map's direct resolvers, and accept only port 53 from root's sockets with the session mark. The map's tunnel resolvers get host routes into the tunnel and no pass outside it.
- **Block app DNS.** The forwarder answers NXDOMAIN for well-known DNS-over-HTTPS hostnames (as it does for Firefox's canary), so browsers fall back to system DNS.

Design and limits: [routing map](routing-map.md), [edits of this computer's network](host-network.md), [routing groups](routing-groups.md), [security](security.md), [compatibility](compatibility.md).
