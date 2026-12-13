# OpenVPN host protection lab

The standalone `openvpn_guard_lab` now links the ordinary native OpenVPN adapter to the service's Linux firewall, routing inspection, and recovery journal. It queues one transport approval after verifying host policy, joins the engine, and explicitly removes its guard. With `--negotiate-tun`, it continues through the first validated server proposal, configures an owned Linux TUN with routes and DNS, and queues descriptor approval before joined cleanup. `--hold-tunnel` keeps the negotiated session under policy checks until SIGINT, failure, or a two-minute deadline. Approval events only report queued permissions; hold mode emits `tunnel-established` after native connection, descriptor handoff, and policy checks. Live interoperability remains unqualified. The opt-in `--serve` mode now accepts authenticated OpenVPN commands through the shared controller transport. The Linux lab desktop now provides initial credential and server/route review controls. Native GUI-to-tunnel and live IPC/traffic qualification remain pending.

The executable builds locally. Unit tests cover policy binding, setup ordering, failed approval, cancellation, retained protection, and cleanup. The transport and live-session qualification scripts are written and included in CI, but their privileged paths have not run in this environment. No successful server handshake, encrypted traffic, or live leak protection is claimed.

## Architecture and ordering

```mermaid
sequenceDiagram
    participant Lab as Rust lab / owning session
    participant Journal as Locked journal
    participant Policy as Linux routes and nftables
    participant Core as Native OpenVPN
    Lab->>Policy: Check standard rules and empty reserved table
    Lab->>Journal: Persist owner, profile revision and exact guard
    Lab->>Policy: Arm guard and inspect it
    Lab->>Core: Start pinned, credentialed handle
    Core->>Core: Hold socket callback pending approval
    Lab->>Core: Read offer from this owning handle
    Lab->>Policy: Reinspect routing and exact owned guard
    Lab->>Core: Approve generation with owned mark
    Core->>Core: Recheck socket/namespace and apply mark
    opt Negotiated TUN mode
        Core->>Lab: Bounded pending TUN proposal
        Lab->>Lab: Validate exact selected routes, addresses, endpoint and DNS
        Lab->>Journal: Persist schema 8 DNS/route intent
        Lab->>Policy: Create exclusive nonpersistent TUN; record index
        Lab->>Policy: Set addresses, DNS and private routes; permit owned TUN
        Lab->>Policy: Verify device, addresses, routes, DNS and guard
        Lab->>Core: Approve generation with borrowed TUN descriptor
    end
    Lab->>Core: Stop and join
    Lab->>Policy: Block TUN; clear DNS/rules; close owned descriptor
    Lab->>Policy: Verify device/routes/DNS absence; release guard
    Lab->>Journal: Clear after verified cleanup
```

`mastervpn_service::openvpn::GuardedTransport` owns the native engine and the journal lock. Its implementation reuses the Linux adapters currently housed in `wireguard/`; it does not create a WireGuard device or invoke `wg`. Startup internally separates durable preparation, verified guard arming, and engine start. Preparation binds the supplied session identity without starting the worker or mutating policy; startup rechecks the guard before calling Core. `--session` now drives these stages through the shared lifecycle executor, including connection verification, statistics, cancellation, periodic inspection, bounded retry, and cleanup. It accepts one immutable input and factory for fresh native handles. The related `--serve` mode validates IPC input independently and pins each accepted session in the same executor. A successful Disconnect permits another profile with a fresh device identity and newly compiled policy. The executor and control future are joined on the caller's thread, so the native handle requires neither `Send` nor a detached worker task. The engine implementation must be a fresh, ready handle with credentials and its numeric endpoint already pinned. Only an implementation of `TunnelEngine` can receive TUN approval, and all offers and approvals must address that same owned handle. The lab's native wrapper keeps host commands on one thread, checks ABI 8, and calls joined destruction before allowing journal recovery. An impossible native shutdown failure terminates the process with the guard retained rather than returning ownership prematurely.

The user supplies destination networks explicitly; there is no implicit acceptance of routes from a server. The guard has one exact numeric endpoint, its TCP/UDP protocol and port, and the journal-derived nonzero mark. It blocks ordinary off-tunnel DNS even before a negotiated resolver exists. The bootstrap phase has no tunnel-interface exception. After verified setup, the exception requires both the recorded index and the generated device name, so ordinary index reuse after a crash cannot inherit it. Existing loopback and narrowly scoped IPv6 neighbor-maintenance exceptions are inherited from the Linux guard.

Routing inspection requires standard policy rules and an empty reserved table. This prevents an existing custom policy from redirecting marked transport through an unreviewed private table. It does not prove that the endpoint is reachable, choose a physical gateway, or install VPN routes during bootstrap. `RoutePlan::from_destinations` represents explicit OS destinations only; WireGuard still requires its separate peer-authorization checks.

Every pending offer is read from the engine owned by this guard. Rust matches its target and namespace to the independently selected profile target and journal scope, and the host reinspects policy before calling native approval. A failed review or policy check joins the engine, attempts to restore the blocking guard, and retains recovery evidence. If scope or guard ownership changed, foreign objects are not modified. Successful native approval means permission was queued; Core can race subsequent cancellation, so protection remains until stop/join. `ObservedEngine` reads the same native handle, and `observe()` combines its validated connection generation with current host verification. A connected observation requires the same proposal generation in `HANDED_OFF`, not merely `APPROVED`. Policy loss, terminal engine states, inconsistent handoff, or a second native connection generation join the engine and retain protection. Statistics may be unavailable independently of connection state.

## Negotiated TUN setup

`approve_tunnel()` compiles the proposal against the independently selected destinations and pinned remote. Unsupported proposals, missing or unreachable DNS, extra routes, unsupported topology, and subsequent renegotiation are refused. The current route adapter uses direct raw-IP TUN routes; the accepted subnet gateway or net30 peer is validated but no Ethernet neighbor or gateway route is needed.

After resolver preflight, schema 8 is durable before opening `/dev/net/tun`. Creation uses `IFF_TUN_EXCL`, raw IP without packet headers, a single queue, and no persistence. The adapter verifies namespace, generated name, ownership alias, and explicit netlink TUN attributes. The kernel index is durable before address, resolver, or route mutation. Addresses suppress automatic main-table prefix routes; address readiness has a bounded wait. Existing adapters apply systemd-resolved settings and private marked routing. Only verified device/MTU, addresses, routes, DNS, and firewall state permit native descriptor approval.

The host retains its descriptor until Core joins. Core borrows it only for the native duplication/handoff contract; the host never reads or writes packets. Nonpersistent devices disappear after all descriptors close, as described in the [Linux TUN documentation](https://docs.kernel.org/networking/tuntap.html). A setup error joins Core, attempts to restore the blocking guard, and leaves the device and journal owned until explicit cleanup or owner destruction. Dropping the owner closes its descriptor after joining and before unlocking the journal; process exit also closes descriptors. Recovery still checks policy rules and resolver disappearance before releasing protection.

## Journal and cleanup

Schema 7 describes only the OpenVPN transport phase: owner/session/profile revision, boot/network-namespace identity, guard destinations, one endpoint and its explicit transport protocol. It permits no interface identity/index, route installation, or DNS configuration. It contains no profile text, certificates, private keys, passwords, or challenge replies. Guard endpoint metadata remains private in the root-owned journal directory.

Schema 8 extends the same OpenVPN record with validated DNS, route intent, and an optional TUN index. It describes one setup attempt, preserves the owner and endpoint, and rejects WireGuard recovery/retry semantics. An in-process OpenVPN retry keeps schema 8 until the old engine is joined and link, routes, and DNS are verified absent under a blocking guard. Only then may preparation durably return the same owner/endpoint to schema 7 and create a fresh native handle. The guard is never released between these attempts. A failed journal commit prevents startup. A restarted process still requires explicit recovery; it does not automatically retry a saved record. A crash before index commit cannot have authorized address, route, or DNS mutations. Adding DNS to the bootstrap policy preserves exactly the same blocking firewall objects.

The journal lives at `/run/mastervpn-openvpn-transport-lab`. It uses the existing bounded, locked, atomic journal writer. The WireGuard reader rejects schemas 7–8; the OpenVPN reader rejects WireGuard records. Schemas 1–6 retain their previous serialization and UDP semantics. Namespace identity is read from `/proc/thread-self/ns/net`.

Dropping the owner joins the engine and retains the guard. An approval error also retains it. `finish()` joins, restores blocking policy, reverts owned DNS, removes owned policy rules, and closes its nonpersistent TUN. It verifies device, reserved table/rules, and resolver absence before releasing the guard and clearing the journal. The executor also supports cleanup with protection retained. It verifies the blocking guard after resource removal and checks it again before resetting recovery metadata. Uncertain DNS mutations prevent automatic retry until explicit recovery. The generated TUN name may be reused within this joined session because every descriptor belongs to Core or the host and the device is nonpersistent; no old helper may survive into the next attempt. Cleanup errors leave the journal for recovery. Recovery takes the exclusive lock and checks the recorded owner, boot, and namespace; it cannot run alongside a live owner.

The ordinary service can recover either phase without loading OpenVPN Core:

```sh
# Inside the same disposable lab namespaces, after the previous owner stopped:
mastervpn-service openvpn-transport-lab --recover --owner 1000
```

The lab binary also accepts `--recover --owner 1000`. Recovery explicitly releases protection. A journal from another boot or namespace is refused. If a TUN still exists without the recovering process owning its descriptor, recovery retains protection and refuses to delete it. Foreign replacements or changed ownership are also refused.

## Build and qualification

Build using the [embedding instructions](openvpn-embedding.md); leave `MVP_OVPN_RUST_TEST` enabled. CMake also builds `openvpn_guard_lab`, linked to `libmastervpn_openvpn`, alongside the separate test transport library. The added Rust service dependencies are locked in the experiment's own Cargo workspace.

On a disposable Linux VM:

```sh
sudo bash scripts/linux/openvpn-guard-smoke.sh target/openvpn/openvpn_guard_lab
```

The script checks privilege and namespace isolation before mutations, mounts a private `/run`, and uses public synthetic certificate/password data. It exercises IPv4/IPv6 TCP/UDP approval, verifies joined cleanup and removal of the journal, and compares routing/firewall state afterward. It creates no server or TUN. Any transport connect attempt has no configured route to the documentation addresses. Its success criterion is verified host-policy approval and cleanup, not a handshake. Native socket/TUN-format qualification remains a separate [test script](../scripts/linux/openvpn-tun-smoke.sh).

For a manual lab, input is bounded JSON on stdin with `profile`, `destinations`, and optional `remote` index, `username`, `password`, and static-challenge `response`. Profile and credential buffers are wiped on drop where owned by Rust; the native secret-copy limits still apply. Unknown fields and oversized input are rejected. Do not put credentials in command arguments. No input text, target, username, password, or raw engine log is printed. Success emits `transport-approval-queued` and `protection-released`; negotiated mode also emits `tun-approval-queued`, and hold mode emits `tunnel-established` after the verified native observation. Approval being queued does not prove Core consumed the descriptor or exchanged encrypted traffic.

To probe negotiated setup, run inside a disposable isolated network/mount namespace with a reachable test VPN server, `/dev/net/tun`, and a private system bus/systemd-resolved in that same namespace:

```sh
openvpn_guard_lab --negotiate-tun --owner 1000 --profile-id UUID --revision 1 < private-input.json
```

Use a real generated UUID and a protected input file or pipe. The transport smoke script intentionally has no server or resolver. Setup has a 20-second polling deadline; individual operations are bounded and native offers enforce their own deadline. `--hold-tunnel` allows up to two minutes after TUN approval and continues verifying policy. SIGINT in that mode joins, cleans up, emits `protection-released`, and exits successfully. A deadline or policy failure retains the guard for recovery. No privileged execution has occurred here.

The native-linked session mode is invoked with `--session` in place of `--negotiate-tun`. It has a two-minute overall deadline; SIGINT/SIGTERM requests Disconnect and waits for reconciliation. It prints structured connection snapshots and a final `stopped` event after verified release. Transport timeouts and observed connection loss can retry through the shared backoff policy. Static challenges require an initial response and pin a single-attempt session: any failure requires explicit Disconnect and fresh credentials, including failures before host protection was installed. Validated dynamic CRV1 challenges suspend under retained protection and require an explicit response; AUTH_PENDING/waiting remains unsupported. The standalone session lab does not print or answer private prompts, so use the authenticated --serve mode and lab desktop for interactive entry, or cancel the session. Persistent native failure codes now distinguish credentials, certificates, unsupported settings, policy failures, engine failures, transport errors and peer timeouts. Only transport errors and peer timeouts in sessions without a static response or accepted dynamic exchange allow automatic retry. Dynamic authentication is wired through the host, authenticated IPC and lab desktop. Browser/native GUI, live authentication and reconnect qualification remain pending.

Unit tests cover valid setup and repeated-offer rejection, stage failures, failed journal commits, joined descriptor lifetime, absent-device recovery, live-device refusal, schema 7/8 compatibility, and explicit TUN attribute checks. Shared-executor tests additionally cover native connection loss after offers close, fresh-handle retry, pending-handshake cancellation, controller loss, authentication refusal, guarded cleanup failure, retry journal commit failure, preflight cancellation, and owner/guard changes. Controller tests also exercise unauthorized input before native creation, protocol mismatch, rate limits, idempotent configuration pinning, a new profile after Disconnect, native-construction refusal, and saved-owner recovery without credentials. Interactive authentication, typed failures and desktop OpenVPN commands are implemented. Live-server qualification and browser/native GUI interaction remain the next gates. This lab is excluded from normal desktop packaging.


## Authenticated controller mode

Inside the disposable lab's isolated network and mount namespaces, start the native-linked controller as root:

```sh
openvpn_guard_lab --serve --owner 1000
```

It reads no startup profile or credentials. The selected ordinary UID can use the separately built service CLI through `/run/mastervpn/control.sock`:

```sh
mastervpn-service connect-openvpn --profile-id UUID --revision 1 < private-controller-input.json
mastervpn-service status
mastervpn-service disconnect --session SESSION_UUID
```

Replace the IDs with real UUIDs. The private JSON input contains `source` (the inline profile text), `remote` (a zero-based index into its remotes), and explicit CIDR `destinations`. For a selected hostname, explicitly set `allowBootstrapDns: true` to approve system DNS before protection; omitted/false approval refuses that selection. The controller resolves only during clean preparation, pins the first usable answer matching the selected transport family, and performs no lookup on retry or authentication continuation. Direct setup/session probes remain numeric-only. Optional `username` and `password` are required when the parsed profile requests password authentication. This input uses `source`; the older direct setup probes use `profile`. For a profile containing `static-challenge`, supply a nonempty `response` (at most 4096 UTF-8 bytes, no NUL). Supplying a response to a profile without a challenge is refused. The response transfers once into the native factory and disables automatic retry and explicit restart of the failed session. Disconnect before submitting fresh credentials. Unknown fields, file/script directives, unapproved hostname selections, invalid/expired material, missing credentials, oversized credentials and invalid destinations are refused before a session is created. Native Core independently parses and pins each fresh handle before it can start.

IPC version 14 exposes private `authentication` and `answerAuthentication` commands alongside the shared `awaitingAuthentication` phase and `authenticationExpired` failure. It retains the optional static `response` field from version 8, `connectOpenVpn` and `supportedProtocols` from version 6, and `engineFailed` from version 7. Dynamic CRV1 exchanges use joined native suspension and fresh continuation handles; AUTH_PENDING/waiting remains unsupported. Prompt retrieval requires the owning session; replies additionally require the current challenge ID. Duplicate accepted replies return status without forwarding credentials again. Both peers must use this version. The controller authenticates the kernel peer UID before reading a frame, applies bounded framing and Connect rate limits, and validates input independently of the desktop. Status and errors contain no raw profile, credential, prompt or endpoint. Executor configuration stays pinned across idempotent Connect and retries. A later session gets a fresh device identity and policy only after the previous session has completed explicit cleanup.

A matching saved journal restores Failed/Degraded with `cleanupRequired`; startup creates no native handle and needs no profile secrets. Only the saved owner and exact session identity may request Disconnect. Other owners cannot start this controller against the record. Controller shutdown closes request handlers and awaits engine cancellation and reconciliation while retaining protection. Use Disconnect for release; restarting the controller permits authenticated recovery. The ordinary service's `openvpn-transport-lab --recover` also remains available without Core. Live IPC authorization, packet protection, and crash recovery are specified in the matrix below but have not run here.

## Desktop lab controls

The desktop built with `linux-lab` now recognizes the controller's protocol capabilities. Run the ordinary-user app in the same isolated network namespace and private `/run` view as this controller, with its configured owner UID. The controller remains a separate native-linked executable; default desktop builds keep all connection commands disabled. The native window and complete GUI-to-tunnel path have not run here.

For a saved OpenVPN profile, **Connect** first reads non-secret connection options from native storage. Review its revision, select a server, and choose all IPv4/IPv6 traffic or 1–256 protected CIDRs. A hostname shows an unchecked approval box explaining that system DNS lookup occurs before protection, may leave the ordinary connection, and sends no credentials or profile keys. Changing servers or closing the dialog clears approval. Numeric selections need no lookup. Full mode requires both families; split mode must include the provider's proposed tunnel networks and DNS servers. Server proposals that exceed or omit the selected policy are rejected. These choices apply to one connection and are not saved as profile preferences.

Password profiles request a username and password; certificate-only profiles use their stored material without unused credential fields. The form clears credentials after submission, preserves server/route choices on errors, and requires fresh credential entry for a new attempt. JavaScript string erasure is not guaranteed. Native input uses zeroizing storage, sends profile material only through authenticated IPC, and never writes entered credentials to the profile database or keychain. The controller pins credentials for the active session and its allowed retries. Profiles with a static challenge show a labelled, untrusted plain-text prompt and a required response field; the profile echo flag chooses visible or masked entry. The response is cleared after submission and used once. These sessions cannot retry automatically or restart after failure; restore networking and connect again with a fresh response. Dynamic server challenges open a separate private dialog with expiry, cancellation, visible or masked input, acknowledgement support and status recovery after a lost reply. The native Core overlay also refuses a second TLS authentication using the same challenge response; a server-issued session token can be used for later authentication while valid.

Submission rechecks controller support, saved revision, certificate dates, server membership, routes, and credential bounds; the controller repeats validation independently. A changed revision requires reopening the options. A lost reply triggers a status refresh; an already accepted same-profile session is returned without replacing its configuration or loading credentials again. Cancel, Disconnect and Restore networking use the controller-owned session identity and work independently of the selected profile or its local existence. Once armed, protection remains until verified release.

Rust command tests use real parsing and storage with a fake controller, and frontend tests cover capabilities, forms and credential-reference cleanup. A browser scenario covers route rejection, preserved choices, cleared credentials and corrected submission; it is written and discoverable but has not executed in this environment. These checks do not establish server authentication, traffic delivery, real keychain behavior or native accessibility.

## Live server qualification harness

Build the ordinary service as well as the native experiment, then run on a disposable Ubuntu 24.04 VM:

```sh
cargo build -p mastervpn-service --locked
python3 scripts/linux/test_openvpn_session.py target/openvpn/libmastervpn_openvpn.so
sudo bash scripts/linux/openvpn-session-smoke.sh target/openvpn/openvpn_guard_lab target/debug/mastervpn-service
```

The [shell entry point](../scripts/linux/openvpn-session-smoke.sh) refuses ordinary users and checks fresh network/mount namespaces before changes. Private `/run` and an `/etc` overlay contain the resolver configuration and ephemeral credentials. Separate client/server network namespaces communicate over a veth pair. A private bus, systemd-resolved, and the existing synthetic DNS fixture avoid host services. The resolver setup follows the WireGuard lab's isolation pattern. The [runner](../scripts/linux/openvpn-session-smoke.py) generates a temporary CA and separate client/server EC certificates, runs an OpenVPN server with mutual TLS, and passes the inline client profile through stdin.

The server configurations target the supported subnet TUN subset documented in the [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/). DCO is disabled to exercise the ordinary TUN implementation. A client-specific configuration removes the legacy `tun-ipv6` compatibility push rather than weakening the client's directive allowlist. This harness does not broaden accepted product profiles.

Thirty-six cases are specified:

| Cases | Required live evidence |
| --- | --- |
| IPv4/IPv6 × UDP/TCP × full/split (8) | A verified native establishment event plus actual echo replies through the owned TUN, correct route selection, unchanged main tables, working system DNS, blocked off-tunnel DNS on TCP/UDP 53/853/5353/5355, and graceful cleanup. |
| Process kill in full/split mode (2) | A retained schema 8 journal/guard, blocked protected destinations despite working plaintext fallback routes, and successful recovery using the ordinary service without Core. |
| Cancellation before handshake (1) | Server-side transport blocking ensures no TUN proposal can complete; SIGINT must release verified bootstrap protection. |
| Untrusted issuer, unsupported push, extra unselected routes (3) | No TUN approval, retained schema 7 protection, blocked selected destinations, and explicit recovery. |
| Shared executor: full/split success, bootstrap cancellation, split process kill (4) | Connected/Enforcing snapshots followed by actual TUN traffic and the same DNS/leak checks; joined signal cleanup or credential-free crash recovery. |
| Authenticated IPC: full/split × normal/crash (4) | Ordinary-UID ConnectOpenVpn/Status/Disconnect, protocol capabilities, actual traffic and DNS checks, unauthorized/stale-session refusal, and saved-owner cleanup after controller restart without resubmitting credentials. |
| Authenticated IPC: untrusted issuer / unsupported push (2) | `certificateRejected` / `policyVerificationFailed`, zero retries, verified Blocking protection, no TUN, no selected plaintext or off-tunnel DNS, and owner-authorized release. |
| Static challenge: accepted / rejected response (2) | SCRV1 authentication with mutual TLS; accepted input establishes actual dual-stack traffic, rejected input retains verified Blocking protection with zero retries; the server observes exactly one credential exchange. |
| Dynamic challenge: accepted / rejected response, acknowledgement, two rounds, cancellation (5) | CRV1 through private IPC with owner/session/token checks, bounded decreasing lifetime, correct display flags, no private data in Status, no TUN while waiting, retained blocking, fresh challenge IDs and one-use replies. A duplicate accepted reply must not reach the server; cancellation refuses late responses. Successful replies require actual tunnel traffic and DNS checks. |
| Hostname bootstrap: IPv4/IPv6 × UDP/TCP (4) | Missing/false approval refuses lookup; approved NXDOMAIN fails with protection Off and no owned resources. Fresh approved connections resolve through the private system resolver and preserve the selected port, transport and family. UDP cases use full routes; TCP cases use split routes. Both require live dual-stack TUN traffic, blocked DNS probes and fresh approval after disconnect. IPv4 UDP additionally stops/restarts the owned server and requires a new TUN under the same session, address and retained policy without another lookup. |
| Hostname bootstrap with two dynamic challenge rounds (1) | The same approved address survives both CRV1 continuations and duplicate-answer handling, with no further endpoint query and no DNS probe escaping during the authentication wait or connected operation. |

A separate nftables table counts selected plaintext and off-tunnel DNS after the guard's hook. Numeric cases require both counters to remain zero. Hostname cases allow the approved bootstrap query before protection: at the first observed Connected or AwaitingAuthentication state, they capture the DNS counter and require no further increase across protected probes, authentication continuation and retry. The plaintext counter must remain zero. This baseline does not establish precise packet timing between guard installation and that first protected-state observation.

The shared synthetic DNS fixture also records bounded counters for endpoint queries, leak probes and other queries; it stores no query names or packet bodies. Dedicated IPv4/IPv6 UDP/TCP 53 probes must time out **and** leave the server's probe counter unchanged. Endpoint counts must increase for fresh approved sessions and stay unchanged during protected authentication/retry. The private resolver disables caching; its bootstrap DNS configuration on the harness-owned `lan0` is reverted during cleanup. The retry case drops server-side UDP 1194 while the exact owned server is stopped, preventing immediate ICMP refusals from exhausting retries before the blocking checks finish. It removes that drop after restarting the server.

Baseline probes prove that fallback routes and the DNS fixture work before testing blocking. The observer table must survive cleanup. Removed TUN indices must also disappear from the live resolver. Joined subprocess cleanup and Linux parent-death signals limit orphaned test processes.

Authentication cases use IPv4 UDP with dual-stack split routes. The trusted [server hook](../scripts/linux/openvpn_auth_fixture.py) follows OpenVPN's [challenge wire formats](https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt) and [via-file authentication contract](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/). It checks fixed synthetic credentials, consumes each challenge cookie once, and counts exchanges without recording passwords or responses. Its state, cookies, temporary credential files and private server logs live only in the harness's disposable `/run` mount. It is test infrastructure, not a production authentication provider. Client profiles still forbid executable hooks. The server retains mandatory client certificate validation.

Nineteen [offline fixture checks](../scripts/linux/test_openvpn_session.py) passed locally: generated certificate chains and purposes; numeric and hostname transport/routing profiles and four authentication profiles accepted by actual Core without starting it; supplied hostname answers pinned through the actual ABI 10 entry point; server option parsing through OpenVPN's `--show-ciphers` exit path; executable hook vectors for SCRV1/CRV1, acknowledgement, repeated rounds, wrong credentials, replay and malformed input; scripted private IPC approval/NXDOMAIN/authentication flows; counter evidence that rejects a false client timeout; immutable DNS baselines; retry policy and partial-cleanup rejection; explicit full/split tunnel-verifier scope; bounded event parsing; and child shutdown ownership. Eleven shared DNS/WireGuard fixture checks also pass after extracting the common bounded counter reader/writer. The installed parser was OpenVPN 2.7.0 with OpenSSL 3.5.5. These checks do not initialize a server, resolve a name or prove a handshake. Shell/Python syntax, help and ordinary-user refusal checks also passed. The privileged matrix and CI execution remain unverified. Live expiry, connected-session reauthentication, authentication on other transports, TCP retry, sleep/wake and production desktop/controller behavior need further coverage.
