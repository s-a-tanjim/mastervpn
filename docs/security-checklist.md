# Security checklist

What must hold for MasterVPN on Linux, Windows and macOS, for every protocol engine. An agent cross-checks the code against it on request. [Security status](security.md) records accepted risks and where each safeguard is described; this page lists only the requirements.

## Cross-checking

- Scope is the whole tree unless a diff, platform or protocol is named. Judge each item once per platform and engine it applies to.
- Evidence is code, packaging and CI configuration. A statement in a document is not evidence.
- Verdicts: `PASS`, `FAIL`, `ACCEPTED` (listed under [accepted risks](security.md#accepted-risks)), `N/A`, `UNVERIFIED` (reading cannot settle it; it needs a run on that OS).
- `PASS` and `FAIL` cite `file:line`. `FAIL` adds the scenario: which attacker, what they send, what they gain.
- Report `FAIL` first, most severe first, then `UNVERIFIED`, then counts for the rest. Change nothing unless asked.
- Sections are independent, so one agent per section works.

Attackers: another local user or unprivileged program; the network path; the VPN server; a profile file; the build and release chain.

## 1. IPC boundary

Look in `crates/ipc`, and in `crates/service/src`: `lib.rs`, `linux.rs`, `linux/polkit.rs`, `unix_socket.rs`, `slots.rs`, `windows/pipe.rs`, `windows/authorization.rs`, `macos/authorization.rs`.

- **IPC-1** The caller's identity comes from the kernel (peer credentials, pipe impersonation token, audit token) before the request body is read, never from the request.
- **IPC-2** Every command except Status is authorized per request, and any error or timeout refuses. Status carries no profile name, server address, key or credential, but during a web sign-in the page's host; its network change counter is a bare number, and lookups are counted per resolver, never named.
- **IPC-3** A decision is bound to the calling process (PID with start time, or token), so a reused PID cannot borrow it. Sandboxed and low-integrity callers are refused.
- **IPC-4** A user cannot squat or replace the socket or pipe, and the client checks that the server is root or the installed service before it sends a secret.
- **IPC-5** Frames are length-bounded, deadline-bound and strictly parsed (unknown fields and other protocol versions refused). Connections are capped per user with a reserve for root/LocalSystem, and no caller input ends the listener or the service. Status fits the client's reply limit whatever a server, a network or another program supplies, and Disconnect is sent without reading Status first.
- **IPC-6** The service trusts nothing the desktop checked: it reparses the profile, recompiles the route and DNS plans, and rechecks consents and the profile revision.
- **IPC-7** A request about apps with their own exit names a mode and nothing else: no path, unit, app or user. The controller takes the user from the peer credentials and builds the cgroup path itself, and root is refused. A session's app rules can be ensured only by the user it was started for.

## 2. Privileged process

Look in `crates/service/src` and `packaging/`.

- **PRV-1** Least privilege: the Linux unit keeps its sandbox (capability set, `NoNewPrivileges`, `ProtectSystem=strict`, device, address-family and syscall filters), and each capability has a stated need. `CAP_BPF` serves only LNX-4, `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` serve only `openconnect` (PRV-10), `CAP_SYS_PTRACE` only reads namespace links, and `CAP_SETPCAP` only takes capabilities from helpers (PRV-9).
- **PRV-2** Helpers and bundled engines (`wg`, `nft`, `ip`, `pfctl`, `route`, charon, `pppd`, `xl2tpd`, `pptp`, `openconnect`) run from fixed absolute paths checked as root-owned and not writable by others, with argument arrays (no shell), a cleared environment, deadlines and bounded output.
- **PRV-3** No string from a profile, caller or server reaches a command line, ruleset, helper configuration, phonebook or hosts file without validation that rules out newline, quote and directive injection.
- **PRV-4** Privileged state (journals, session directories, logs) is in root/SYSTEM-only directories. Paths are opened without following symlinks, junctions or reparse points, owner and mode are checked, and a planted object is refused or moved aside.
- **PRV-5** The privileged side never executes, loads or reads a path an unprivileged caller chose. Libraries load by absolute path from the install or system directory only.
- **PRV-6** Installers and package scripts run nothing from a user-writable path as root/SYSTEM (install, repair, upgrade, uninstall), and installed binaries, units and plists are writable by administrators only.
- **PRV-7** The app's only listeners are the IPC endpoint and the loopback DNS forwarder. Helpers are configured to accept nothing unsolicited from other hosts.
- **PRV-8** No bundled library has a default path a user could create: OpenSSL's configuration, engine and module directories, and each engine's plugin and configuration directories, lie inside the install directory or are disabled. Check the built binary, not only the build script.
- **PRV-9** (Linux) No helper holds `CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL` or `CAP_SETPCAP`: before exec the child takes them from its bounding, permitted, effective, inheritable and ambient sets. `nft`, `ip` and `wg` keep `CAP_NET_ADMIN` alone. A seccomp filter then denies every helper `bpf(2)`, `ptrace(2)`, reading or writing another process's memory, taking its file descriptors, `io_uring`, every call of another architecture, and every change of user or group to any but root's; `nft`, `ip`, `wg`, `xl2tpd` and its `pppd` also get no `AF_UNIX` socket, so they cannot reach the system bus or systemd. All of them start through `process::command`, and one that cannot be confined does not start.
- **PRV-10** On Linux `openconnect` and its relay run as `mastervpn-openconnect`, a user the package creates for them alone, with no capability, no supplementary group and `no_new_privs`. The child shrinks its bounding set first, which needs the capabilities a change of user takes, then drops its groups, group and user, then gets the filter of PRV-9 and the parent-death signal, which a change of user would clear. A missing user, or one that is root, makes the protocols unavailable; they never fall back to root. Neither holds the TUN: packets cross one socket pair the controller made, and the relay is a fixed root-owned program that configures nothing. The browser sign-in's listener is on `[::1]` only.

## 3. Secrets

Look in `apps/desktop/src-tauri/src` (`store.rs`, `network.rs`), `crates/core/src`, and each engine adapter.

- **SEC-1** Keys, pre-shared keys, passwords and full profiles persist only in the OS credential store (Secret Service, Keychain, DPAPI vault), with no plaintext fallback. Each is written as one line of printable ASCII, which no keyring file format can split; on Windows a sign-in too long for that is UTF-16. SQLite holds metadata only, in an owner-only directory. Session-only profiles never reach disk.
- **SEC-2** Secrets are held in zeroizing types with no `Debug` output, and are serialized only into the IPC request to the service. They never appear in logs, errors, Status, diagnostics, journals, process arguments, environment variables or anything returned to the WebView.
- **SEC-3** A helper gets its secrets over stdin or a private socket. Where a file is unavoidable it is owner-only, in the session directory, and deleted once used, at cleanup and by crash recovery.
- **SEC-4** Sign-ins are remembered only when the user opts in. One-time codes and challenge responses are never stored or sent twice.
- **SEC-5** No tool that prints secrets is run (`wg showconf`, `wg show dump`), and raw engine or helper output is never forwarded.
- **SEC-6** The service and the desktop app turn core dumps off first thing in `main`, and their child processes inherit it: `RLIMIT_CORE` 1 on Linux, which also stops dumps piped to a crash handler, and 0 on macOS, with the same limit in the units and the plist. On Windows both turn the fault dialog off, keep the heap out of reports and exclude themselves from Windows Error Reporting. MasterVPN uploads no crash report.

## 4. Profiles and other untrusted input

Look in `crates/core/src` (`import.rs`, `wireguard.rs`, `openvpn/`, `remote_access/`, `domain/`) and `crates/ipc/src/frame.rs`.

- **INP-1** Every parser is size-bounded and allow-list based. An unknown directive is refused, not skipped, apart from the documented ignored set.
- **INP-2** Import executes nothing, opens no path named in the file and resolves no name. Hooks, scripts, plugins, management interfaces and nested configurations are refused.
- **INP-3** Errors do not echo input; an OpenVPN refusal names an option only from the app's own list. Names and prompts shown in the window, tray or logs are length-bounded and free of control and bidirectional characters.
- **INP-4** An edit revalidates the whole profile. Review tokens are single-use and expire. A consent (legacy crypto, DNS lookup) covers only the profile revision it was given for; the standing lookup approval (APP-6) covers its server names instead. The desktop shows the DNS-lookup consent ticked; clearing it blocks Connect.
- **INP-5** Parsers of attacker-reachable bytes cannot panic, loop or allocate without bound. IPC frames, the routing map of a connect request, edits of this computer's connections, profiles, certificates and keys, DNS messages, domains claimed by a server, a network or another VPN, other VPNs' interfaces and routes, pushed options, engine records, web sign-in pages, VICI packets, PPTP, PPP and SSTP each have a fuzz target whose corpus and regressions the ordinary tests replay ([Fuzzing](development.md#fuzzing)); reports and logs of helpers (pppd, charon, wg) have malformed-input tests. A parser added here gets a target.
- **INP-6** A profile that names a proxy password, a proxy sign-in file or Basic proxy sign-in gets none of them: the password is asked for, the file is never opened, and Basic waits for the user's consent. OpenVPN's advanced settings pass the import allowlist on every save.
- **INP-7** A sign-in page a server names is parsed by one function, again in the desktop before the browser opens it: `https`, port 443, a public DNS name in ASCII form, bounded, no user part, control or non-ASCII characters. What is opened is rebuilt from the checked parts, so its host is the one shown.
- **INP-8** What `openconnect`'s relay reports is untrusted server input: one pure function in `crates/core` checks it, with one size limit, a fixed set of names, bounded counts, and a fuzz target. A second or malformed report ends the attempt. Its output is read with bounds and matched to fixed phrases.

## 5. Hostile server

- **SRV-1** Settings a server supplies (routes, DNS servers, domains, addresses, MTU) are checked against the user's selection. A server cannot widen what enters the tunnel, exempt traffic from it, or take over DNS for public names.
- **SRV-2** Pushed options are allow-listed, and an unknown or unsupported one ends the attempt.
- **SRV-3** Server text (prompts, banners, errors) is bounded, escaped, shown as the server's, kept out of logs and Status, and never decides retry policy. `openconnect` prints form text among its own messages, so once a server is reached no message of its makes an attempt retryable, and neither does silence, until the tunnel is reported.
- **SRV-4** `Connected` is reported only after the service itself has verified the guard, routes, DNS and tunnel, never on the engine's word.
- **SRV-5** What a server can reach through the tunnel is a stated decision in security.md, and the guard matches it: unsolicited connections to this computer's services, and packets it would forward to its other networks.
- **SRV-6** An HTTP proxy is as untrusted as a server: its replies are bounded in size, count and time, redirects are not followed, its words never reach logs, Status or retry policy, and it cannot be a loopback address.
- **SRV-7** A server that changes its settings mid-session (`PUSH_UPDATE`) ends the attempt; the immediate retries this causes are bounded and count as retries.
- **SRV-8** A server can ask for a web sign-in only of a profile that allows it. It chooses the page, never what else is reachable: a host outside the profile's sites needs the user's approval, bound to the session and that host, and is kept as that host alone, without the names under it. Only the user who started the session can approve it or get the page's address, whoever else may control the connection. One page per attempt, and no automatic retry.
- **SRV-9** An OpenConnect server's forms get at most the user name, password and one code, then end of input. The password goes only into a password field and is answered once; a form whose connection closed unanswered may be posted once more. After a server was reached, an attempt that brings no tunnel up is not repeated, so a refused password is not sent again. A code is never sent in a second attempt, host scans and other programs the server names are never run, and another host it redirects to is not reached. Its routes are counted and never applied, and its proxy script and banner are not used.

## 6. Server identity and cryptography

- **CRY-1** Each protocol proves the server before any credential or traffic is sent, as in the table below. No setting skips it.
- **CRY-2** Always refused: null ciphers, DES, Blowfish, CAST, MD5 (except inside a proxy's Digest sign-in), MODP-768 and below, IPsec algorithms outside the app's list, compression (framing without compression is accepted), TLS below 1.2, PPP sign-in weaker than MS-CHAPv2, NTLM to a proxy. Only with stored per-profile consent and a tag: AES-CBC and SHA-1 (OpenVPN, and the DTLS of AnyConnect), 3DES and MODP-1024 (IPsec), MPPE (PPTP), Basic sign-in to an HTTP proxy.
- **CRY-3** VPN credentials go only to the proven, pinned server, also through a proxy. Proxy credentials are separate, go only to the pinned proxy and only after it asks: as Digest, or as Basic with consent.
- **CRY-4** The endpoint is pinned for the session: at most one lookup, only with approval, before protection and without search domains; the same address on every retry. Behind an HTTP proxy the proxy is the endpoint, and the server's name is never looked up here. A random server is chosen before the lookup, and a random name label is made by the controller; the approval covers the names in the profile. Approval is given per connection, or stands for the one auto-connect profile until it is dropped (APP-6).
- **CRY-5** Certificates are checked at connection time (chain, dates, usage, name). Authorities given in a profile replace the system's for that profile.
- **CRY-6** No home-made cryptography. Session IDs, marks, interface names and tokens come from the OS random generator.

| Protocol | Server proven by | Never |
| --- | --- | --- |
| WireGuard | peer public key | hooks (`PreUp` to `PostDown`), `SaveConfig` |
| OpenVPN | CA chain with `remote-cert-tls server` or the server EKU, plus `verify-x509-name` when given | static-key mode, `cipher none`, `auth none`, scripts, plugins, management interface |
| IKEv2 | certificate matching the server name or `remoteId`, or a mutual pre-shared key | `%any`, wildcard, network or range IDs, or a form that can hide one; EAP without a server certificate |
| L2TP/IPsec | IPsec pre-shared key or certificate | L2TP outside the SA; PAP, CHAP, MS-CHAPv1 |
| PPTP | nothing beyond MS-CHAPv2, so consent and the **Insecure** tag, always | MPPE below 128-bit or off |
| SSTP | TLS certificate for the server's name, or address when it has none, against the system's roots, or (not on Windows, which refuses such a profile) against the profile's own CA in their place, or the one certificate whose SHA-256 the profile pins in place of a chain, still for that name; TLS 1.2 or later. Only Windows checks revocation: Linux and macOS accept a revoked certificate. MS-CHAPv2 inside, its keys binding the certificate with SHA-256 | a sign-in before the certificate is proven; a crypto binding without the sign-in's keys, or with SHA-1; a CA and a pin together; `NoCertRevocationCheck`; a fallback to another protocol; PAP, CHAP, MS-CHAPv1; a profile setting that turns any of these off |
| AnyConnect, GlobalProtect, Fortinet (Linux) | TLS certificate for the server's name against the system's authorities or the profile's own in their place, or the one public key the profile pins in place of chain, name and dates; TLS 1.2 or later with AEAD ciphers, forward secrecy and no SHA-1 signature. DTLS (AnyConnect) is off; with consent the server chooses its cipher, AES-CBC with SHA-1 included. Revocation is not checked | an interactive "accept this certificate"; a CA and a pin together; a pin of fewer than 32 bytes; host scan or any program the server names; a sign-in or cookie sent before the certificate is proven |
| TLS-based, not built (SoftEther, Trojan, VLESS) | TLS certificate for the server name against system or profile authorities, or a pinned key | any "skip verification" switch; running programs or scripts the server sends |
| Shared-secret proxies, not built (Shadowsocks) | AEAD key | non-AEAD ciphers; a listener beyond loopback |
| IKEv1/XAuth, not built | certificate, hybrid, or group key | aggressive mode with a pre-shared key, unless consented as legacy |
| Mesh, not built (Tailscale-style, Nebula) | node keys or CA-signed host certificates; the coordinator by TLS | routes, exit nodes or DNS from the coordinator beyond the user's selection |
| Browser sign-in for OpenVPN (Linux) | the VPN server as above, before it names a page; the page by the system browser, HTTPS only. The server learns the result from its provider, so there is no callback to this computer | sign-in inside the app's WebView; a browser opened without the user's press; the page's address in Status, logs or journals |
| Browser sign-in for AnyConnect (Linux) | the VPN server as above, before it names a page; the page by the system browser, HTTPS only; the callback on `[::1]`, its token encrypted to a key made for that attempt | sign-in inside the app's WebView; the embedded-browser form, whose cookie would have to be captured; the page's address or the token in Status, logs or journals |
| Browser sign-in, not built (other protocols) | system browser, HTTPS only, loopback callback bound to a one-time state value | sign-in inside the app's WebView; tokens handled outside section 3 |

## 7. Leak guard

Look in `crates/service/src`: `wireguard/firewall.rs`, `windows/wfp.rs`, `macos/guard.rs`, `guard_macos.rs`, `executor.rs`; and `crates/core/src/policy.rs`.

- **GRD-1** The guard is installed and verified before any tunnel device, engine or helper starts. Only an explicit Disconnect releases it, after verified cleanup.
- **GRD-2** Fail closed: tunnel loss, engine or service crash or kill, retry, failed cleanup, sleep/wake and network change all leave protected destinations blocked.
- **GRD-3** Exceptions are exact: loopback, the pinned endpoint by address, port and protocol (tied to the service's mark or program where the OS allows), neighbour discovery, and DHCP where the platform needs it. No established-connection or mark-only pass. Other VPN software: GRD-17. Web sign-in: GRD-19. Apps with their own exit: GRD-20.
- **GRD-4** A selected address family the tunnel cannot carry is blocked, never sent direct.
- **GRD-5** Tunnel permits, ours and other VPNs', name the device by kernel index (Linux) or LUID (Windows), not by name alone. pf on macOS knows interfaces by name only, so there the permit for our link is withdrawn before the link closes, on every way out and by a restarted controller, and states on the link are bound to it; what that leaves for another VPN's link is MAC-3. The guard is re-verified on a timer and on change events, and an unexplained change is `protectionLost`.
- **GRD-6** Inner cleartext cannot leave: GRE and other carriers pass only to the pinned server. On Linux L2TP passes only through its IPsec SA; on Windows and macOS the guard passes UDP 1701 to the pinned server, and that it is encrypted rests on the system's own IPsec policy.
- **GRD-7** The app touches only its own firewall objects (its table, provider and sublayer, anchor) and never flushes anyone else's. A leftover guard at arm time fails Connect.
- **GRD-8** "Allow local network access" exempts only private and unique-local subnets this computer is attached to at connect, never a public range the network hands out (TunnelCrack). DNS blocks and endpoint rules still apply.
- **GRD-9** Routes the local network pushes (DHCP option 121, router advertisements) cannot take protected traffic off the tunnel: it is dropped, not sent direct (TunnelVision, CVE-2024-3661).
- **GRD-10** A packet addressed to the tunnel's address that arrives on another interface is dropped (CVE-2019-14899): by the guard's input chain on Linux, by an inbound block per address in the session's pf anchor on macOS, and by a WFP block on inbound IP packets on Windows, whatever the interfaces' weak-host setting. On Linux, so is ARP that asks for that address there.
- **GRD-11** Lockdown ("Block traffic without VPN") is a standing guard in its own table, filters or anchor. Outside a session it passes only loopback, DHCP, neighbour discovery, the controller's own server-name lookups (on Linux the exact mark from root's sockets, since CAP_NET_RAW may also set a mark; on Windows the service's program as LocalSystem; on macOS root's sockets; DNS port), and attached private subnets when local networks are allowed. At boot it is in place before any network comes up (Linux), from the start of the Base Filtering Engine (Windows, persistent filters), or when launchd starts the daemon (macOS, documented gap).
- **GRD-12** A session's exemption from the standing guard is added only after the session's own guard is verified, and removed before that guard is released, also for a session recovered after a restart. An exemption whose session guard no longer exists is dropped. A standing guard that cannot be built blocks everything it may block, never keeps an older pass, and Status reports it not enforced.
- **GRD-13** The lockdown setting is root/SYSTEM-only and read without following links. A setting that cannot be read or parsed blocks. A pause is at most 300 seconds, timed by the service on a clock that counts sleep and looked at every second, so after a sleep it is over within a second of waking. It is never stored, and ends with a restart or when the clock cannot be read.
- **GRD-14** Never locked out: root or an administrator can turn lockdown off with no service running (`lockdown off`, `windows-restore-networking`, `macos-restore-networking`), and package removal turns it off and removes the standing guard, or fails and leaves the package installed.
- **GRD-15** On Windows the standing guard has its own provider and sublayer, so releasing or restoring a session's guard never removes it. Only its pass for a session or a pause is not persistent, so a reboot never leaves it open; the service starts it before recovering any session.
- **GRD-16** On macOS the standing anchor sorts after the session's under `com.apple/`, so the session's `quick` rules always decide first. Its passes keep no state, except root's lookups, so a pause or a split session leaves no state that outlives it. Nor do the session's passes for local networks, direct names and other VPNs' networks; those that keep state are the server's, root's lookups and the tunnel's (bound to its link), and release also ends the server's and the tunnel's, logging a failure. It holds its own pf reference, taken again by each daemon run so a token from before a reboot never stands in for it.
- **GRD-17** Another VPN passes the session's guard only if the user left it reachable, the request names its interface and the controller itself recognises it as another program's tunnel; an unrecognised name refuses Connect. It passes only on that interface and to the networks pinned at Connect; everything else through any other VPN found at Connect is dropped, in split mode too; one started later gets no pass. A Tailscale whose routes add up to an eighth of either family's Internet refuses Connect as an exit node does, and no other VPN with that much, or with more than 1024 networks, can be reachable. Only Tailscale's outer packets pass outside the tunnel, never to DNS ports, and not on macOS; they include its DNS over HTTPS for names the tailnet claims. What refuses Connect (an exit node, on macOS any VPN that carries the Internet, or software that answers every name) also ends a running session, guard kept. Other changes while connected are reported and widen nothing, and the standing guard has no exception. What "found" and the passes match: LNX-3, WIN-5, MAC-3.

- **GRD-18** A switch between the Linux packages keeps lockdown on. When dpkg replaces the package itself, the standing guard holds throughout. apt removes the old package first, so removal turns lockdown off (GRD-14), and only a package configured in the same run of apt puts the setting and guard back; no later installation does.
- **GRD-19** The web sign-in window (Linux) opens only on the user's request, from a verified blocking guard, and passes only TCP 443 to addresses its own resolver found for the page's host and the profile's sites, and that resolver's DNS queries. Whether another VPN took the Internet is checked every second. It passes nothing over another VPN found at Connect, and what refuses Connect (GRD-17) ends it. It lasts at most 5 minutes, counted through suspend; its passes also expire in the kernel, in time spent awake, it is never journaled, and the ordinary guard is verified again before the tunnel is negotiated and after every other end, a crash included.
- **GRD-20** (Linux) A direct app passes the session's guard only with the direct mark and the session's own connection mark, which is set only on packets of the direct mark from a socket of the session's user. The pass comes after the DNS drops and every other-VPN rule, never applies on the tunnel, and is there only in a session that asked for it and only while its tunnel is up: before that, during a web sign-in (GRD-19) and while reconnecting the app is blocked like everything else. The mark alone opens nothing.
- **GRD-21** (Linux) A tunnel-only app's packets leave through the tunnel, or to attached private networks when local networks are allowed, or not at all: also when the tunnel is down or lacks the address family, during a web sign-in, and after a crash of the controller. Never through another VPN, a reachable one included: routing may pick its interface, for Tailscale's networks always, and the guard then drops the packet before that VPN's passes. The standing guard has no pass for apps of either kind.
- **GRD-22** OpenConnect's passes (Linux) name its user, the pinned address and the port: the profile's TCP port, and UDP 443 only for AnyConnect with DTLS turned on. A DTLS port or a host the server names gets no pass.

## 8. DNS

Look in `crates/service/src/names` (`forwarder.rs`, `state.rs`), `crates/service/src/wireguard/dns.rs`, `crates/core/src/domain.rs`, and each platform's `net.rs` or `dynamic_store.rs`.

- **DNS-1** While connected, DNS outside the tunnel is blocked on ports 53, 853, 5353 and 5355, TCP and UDP, both families, in every routing mode. Only the service's own sockets reach direct resolvers, this network's or the map's: root's with the session mark on Linux (the mark alone opens nothing), the service's application ID on Windows, root's on macOS. While Tailscale is reachable, any root process (Windows: its verified `tailscaled.exe` as LocalSystem) may ask those inside its pinned networks, on its interface; on macOS any root process may ask any reachable VPN's own servers there. (macOS passes mDNS to Bonjour's groups when local network access is on.)
- **DNS-2** The tunnel's resolvers are always routed through the tunnel. One inside a reachable VPN's networks gets port 53 there and nothing else. DNS settings go only on the owned interface or entry, are read back when set, and their removal is verified at cleanup (on Windows: no interface with the tunnel's LUID lists them).
- **DNS-3** The forwarder listens on loopback, answers local sources only, parses with fixed bounds, and bounds its tables, TCP connections and waits.
- **DNS-4** A DNS answer cannot move traffic beyond the user's rules: a CNAME target inherits Direct only from the tunnel's resolvers, Direct never takes a private, CGNAT, link-local or unique-local address out of the tunnel, and server-pushed domains place only such local addresses.
- **DNS-5** Under lockdown, the service looks up a server name first in this computer's hosts file (Windows and macOS: fixed path, at most 16 MiB, lines over 1 KiB and MasterVPN's own session pin skipped; a name found there is never sent to DNS), then only at this computer's configured resolvers, from its own sockets (marked on Linux, root's on macOS) bound to each resolver's link, with bounded waits and answers. On Windows the guard admits only those resolvers' addresses. On Linux the lookup never uses the hosts file, with or without lockdown.
- **DNS-6** Names of another VPN's domains go only to that VPN's own servers, on its interface and inside its pinned networks, or fail; no other name is sent there. Tailscale, as such a server, may ask its tailnet's resolvers outside the tunnel (GRD-17). Names on the user's map come first, then those the profile or our server assigned; no claim takes either, so they never reach it. Registry names such as `co.uk` cannot be claimed, and Status counts the names each VPN answers. Software that answers every name refuses Connect. On Windows and macOS the claimed names are routed to the forwarder ahead of the other VPN's own rule or entry (NRPT rules of fixed keys; match domains in our DNS entry), and where that rule still wins the guard drops the query.
- **DNS-7** A resolver the map wires to a name is chosen after the name's exit and never moves its traffic: DNS-4 holds whoever answers, and only a resolver asked through the tunnel ties a CNAME target to Direct.
- **DNS-8** Added resolvers are at most 8 with 16 unicast literals each, on port 53. One asked through the tunnel lies in the tunnel's routes and has no pass outside it; one asked directly is neither a tunnel server nor in a network wired to the tunnel. The controller refuses the rest itself.
- **DNS-9** A name wired to a resolver is asked nowhere else: failure is SERVFAIL, and a name wired to Blocked is NXDOMAIN and leaves the computer by no path.
- **DNS-10** A learned tunnel address is given up only when the session's table is full and its TTL and grace are over. Its route goes, the guard still blocks it outside the tunnel, and an answer that names it routes it again.
- **DNS-11** The local network cannot stop or break a session by advertising search or routing domains, a catch-all included. On Linux a link is the local network's by what the kernel says it is, never by its name. Its catch-all is no conflict, its domains also go on the tunnel's link (at most 256, those of other VPNs first), and its resolver gets no lookup but the forwarder's (DNS-1); under split DNS those are the names of its domains, never of a top-level one. On Windows and macOS what it advertises becomes neither an NRPT rule nor a match domain. A catch-all of another VPN still refuses Connect (DNS-6).
- **DNS-12** During a web sign-in only the page's host and the profile's sites are looked up, at this network's DNS servers. Private and local addresses are never let through, and a name another VPN claims (DNS-6) is asked only there. A domain the local network advertises adds no name and takes none away: below a listed site its lookups come here too, and the guard refuses those sent to the network's own link.

## 9. Routing

- **RTE-1** Routes never exceed the profile's authorization and the user's selection, and plans are bounded.
- **RTE-2** Only the engine's own transport to the pinned endpoint bypasses the tunnel (mark, bound interface or host route).
- **RTE-3** Only the app sets routes, DNS and firewall rules. Engines and OS clients are configured not to (no remote default gateway in RAS, `install_routes = no`, Core's own TUN setup not compiled in).
- **RTE-4** On Linux, policy rules of other software are accepted only when they match a recognised set exactly (priority, mark, mask, table, action, no other condition); before Connect the set must be complete. Any other rule refuses Connect and fails a running session. Everywhere, networks handed to another VPN are the ones pinned at Connect, and the session installs no route inside them but for its own DNS servers.
- **RTE-5** (Linux) App marks and their table lie outside the session range, Tailscale's bits and Mullvad's mark. Their policy rules match the whole mark, exist only during a session that asked for them, and are verified with the session's: a missing or altered one fails the check. A direct app without a route gets an error, not the tunnel.
- **RTE-6** The policy rule that takes `openconnect` outside the tunnel matches its user and the pinned address exactly, is verified with the session's other rules, and is removed with them. No other rule of that shape is accepted, and none at all with another engine.

## 10. Lifecycle and recovery

Look in `crates/core/src/connection`, and in `crates/service/src`: `executor.rs`, `session_journal.rs`, each platform's `store.rs`.

- **LIF-1** Intent is journaled before each change. The journal is owner-only, versioned and free of secrets, and an invalid or foreign record blocks recovery.
- **LIF-2** After a service crash or restart the session returns as failed, with protection kept until Disconnect. The service never starts a session by itself.
- **LIF-3** Cleanup removes only what the session created, found by index, LUID, request ID, marker or UUID. A host route is recorded only if the session made it: another program's that leads the same way is used and left, one that leads elsewhere is never changed and the address is refused; a route that could not be removed stays recorded. A recorded helper is stopped only if its PID, start time and program (on Linux the file it runs, by device and inode) still match.
- **LIF-4** One session at a time, bound to its owner and profile revision. Stale callbacks are dropped, and a failed cleanup stops retries.
- **LIF-5** Retries are bounded with back-off and never resend credentials after a rejected sign-in. Prompt deadlines count suspended time.
- **LIF-6** Install and upgrade are refused while a session or retained guard exists. Uninstall restores networking first, removes only MasterVPN's objects, and deletes nothing if the restore fails.
- **LIF-7** A resume from sleep runs the full check (guard, routes, DNS, tunnel) at once on Windows and macOS, and within the periodic check's 5 s on Linux. It changes nothing itself: a failed check takes the usual path, with the guard kept.
- **LIF-8** The two Linux packages that carry the controller replace each other only while no session is journaled. A package takes over only files dpkg knows as another MasterVPN package's and the unit mask such a package left; a hand-made unit, override or binary, or an administrator's mask, is refused. Removing or purging the replaced package touches nothing of the one in use.
- **LIF-9** (Linux) Disconnect, also of a session recovered after a crash, takes the app program, rules and table away. Until the guard's release has succeeded the program stays attached. A slice made anew is found by the full check or on request, and Status says so while it is not, also after a restart of the controller.
- **LIF-10** The OpenConnect cookie exists only in the `openconnect` process of its session and is never stored or logged. A session signed in with a one-time code or a browser gets one attempt. `openconnect` and its relay end with the controller, however it ends.

## 11. Desktop app

Look in `apps/desktop/src-tauri` (`tauri.conf.json`, `capabilities/main.json`, `src/lib.rs`) and `apps/desktop/src`.

- **APP-1** Capabilities grant named commands to the bundled main window only: no shell, filesystem, HTTP or opener access. The CSP allows no remote origin, inline script or `eval`, and release builds have no devtools.
- **APP-2** The WebView loads no remote content. Profile and server text is rendered as text, never as HTML.
- **APP-3** No telemetry, crash upload, update ping or public-IP lookup leaves the computer.
- **APP-4** Tray actions, second-instance arguments, file associations and links cannot connect, disconnect or save without the in-window review. `--hidden` only hides the window. An automatic connection uses only saved choices: the profile, traffic, local network and lookup from Settings, the routing map, the DNS settings, and the other VPNs the window has shown and the user left reachable. Any other VPN, one that is too wide (GRD-17), and an unknown one on a `utun`, `ipsec` or `ppp` link, whose number macOS gives out again, stays blocked, and a damaged list of blocked VPNs blocks all, on Connect too.
- **APP-5** An unreachable controller shows as unknown, never as disconnected or protected. Disconnect stays available for the session last reported, by its ID, held in memory only. Auto-connect keeps the ID of its own session in `localStorage`, to know it again after the app restarts; the ID is public (IPC-2).
- **APP-6** The standing lookup approval is kept by the backend in `profiles.db`, for one profile and the exact server names shown when it was given. It is dropped when auto-connect is turned off, another profile is marked, or the profile is deleted or saved with other names, and compared with the current names on every read.
- **APP-7** This computer is on a trusted network only when every physical link with a default route, or routes to most of the Internet, in either family matches a saved entry in kind (wired or Wi-Fi), system identifier and gateway hardware address; anything unknown is untrusted. Links of MasterVPN and recognised VPNs do not count, nor do tunnels on macOS. Wi-Fi needs a system identifier and WPA security with a password or certificate: from NetworkManager on Linux, from the Network List Manager and the WLAN service on Windows, never on macOS. A wired network may lack an identifier, but its gateway address must not be one redundant routers share. The backend stores and matches entries and shows the window names only. Lockdown overrides trusted networks.
- **APP-8** Auto-connect never ends a session the user started, stops after a user's disconnect until the next app start or another network, makes a bounded number of attempts, and does not drop the guard of a session that had connected while lockdown is off. The user is notified once when it gives up, when it cannot act for about 30 s, and when a trusted network ends a session.
- **APP-9** The reader of this computer's routes, rules and DNS servers runs as the user, changes and sends nothing, and bounds every count and text. Interface and domain names lose control and bidirectional characters, and damaged kernel or registry data is skipped. Only the main window receives the result, as text; it enters no log, diagnostics report or stored file.
- **APP-10** (Linux) The WebView names an app by its desktop entry's ID. Only the backend turns an installed entry into a command: an argument list, never a shell, run by the user's own systemd as that user. It writes only its own drop-in file, for Flatpak and Snap scopes, and opens an app only after the controller has confirmed the slice. An icon is a PNG or SVG file of at most 512 KiB from the icon theme directories, or from a package's directory if the entry names a path; the WebView shows it only as an image.
- **APP-11** A profile that needs a one-time code or a browser sign-in is never connected automatically: the app says a sign-in is needed.

## 12. Logs and diagnostics

- **LOG-1** Logs and the diagnostics report are built from an allow-list: no secret, raw profile, request body or server prompt.
- **LOG-2** Service log files are readable by root or Administrators only, rotated, and written with control characters in untrusted text neutralised.
- **LOG-3** Lab and debug entry points (`serve-lab`, `*-lab`, `--allow-uid`, test transports) are unreachable over IPC, and no package, unit or installer starts them.
- **LOG-4** The Windows Event Log, which any signed-in user can read, gets the same records without IP addresses, each as one insertion string of a lone `%1` message with nothing left in it to expand. Only the installer registers the source, under a key that administrators and SYSTEM alone can write; writing events never delays the service.

## 13. Build and release

Look in `.github/workflows`, `scripts/`, `packaging/` and `experiments/openvpn`.

- **REL-1** No job that runs npm, cargo or third-party build code can read a signing key. Workflows pin actions by commit, declare least `permissions`, and give pull-request code no secret.
- **REL-2** Each platform's artifacts are signed (APT repository and `SHA256SUMS`; Authenticode; Developer ID, hardened runtime, notarization) or labelled unsigned. The install scripts' signer checks (fingerprint, team ID, thumbprint) and the macOS client requirement are set.
- **REL-3** Install scripts and any updater use HTTPS only, verify a signature or checksum before running anything, hold the file between check and install, and refuse downgrades.
- **REL-4** Bundled third-party code (WireGuardNT, Wintun, OpenVPN Core, strongSwan, OpenSSL, vcpkg) is pinned by version and hash, with upstream signatures checked and an entry in [dependencies.md](dependencies.md). Every patch to OpenVPN Core, the key-renewal one included, is listed under [Overlays](linux-controller.md#openvpn-engine) and applies only to the upstream file with the recorded hash.
- **REL-5** Builds use the committed lockfiles (`--locked`, `npm ci`). `cargo audit` of the three Cargo lockfiles and `npm audit --omit=dev` are clean, or each finding is reviewed in [dependencies.md](dependencies.md#known-advisories); CI fails on one that is not.
- **REL-6** Every `unsafe` block and FFI call states its invariant, bounds lengths and owns handle lifetimes (join before free). Native code is built with the platform's hardening flags.
- **REL-7** No real key, credential, capture or address is in the repository, fixtures or CI logs. A key in a fixture was generated for the tests and is used nowhere else. Tests use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- **REL-8** A vulnerability-reporting contact is published (`SECURITY.md`).

## 14. Platform specifics

**Linux**

- **LNX-1** The polkit action for connecting allows only the active local session without a prompt; inactive and remote sessions need administrator authentication.
- **LNX-2** D-Bus calls of the service and the desktop app use the fixed system-bus socket with no environment override. The service also verifies the peer's UID, unique name and network namespace.

- **LNX-3** Another VPN is a TUN device or WireGuard interface with routes in the main table, or Tailscale's in table 52. TAP, PPP, GRE, IP-in-IP and IPsec interfaces are not listed and count as ordinary interfaces, as does a tunnel that carries the Internet. Passes and drops name the interface by index and by name. Tailscale's outer packets are TCP or UDP with its mark from any root process.
- **LNX-4** The BPF program is a constant in the controller: it sets one of two marks and allows the socket. It is attached only to the two slices of the session's user, through directories opened without following links and checked for cgroup v2 and that owner. Another program found there is replaced or reported. No other program is loaded, and nothing is pinned.

**Windows**

- **WIN-1** The service path is quoted, and the install directory and `%ProgramData%\MasterVPN` are writable by SYSTEM and Administrators only.
- **WIN-2** The pipe's DACL gives users no create-instance right, remote clients are rejected, and impersonation is always reverted (abort if that fails). The client opens the pipe at identification level only.
- **WIN-3** WFP filters sit in the app's own provider and sublayer at all four ALE layers, for both families, and persist across a service crash.
- **WIN-4** A RAS entry never takes the remote default gateway, never skips the server-name check, names one protocol with no fallback, requires maximum encryption and stores no Windows credentials. IKEv2 and SSTP dial the name the certificate must carry. SSTP's permit is one TCP port at the pinned address, for `svchost.exe` only. The hosts pin names only the profile's own server and is removed by its marker.
- **WIN-5** Another VPN is an adapter with an installed device (administrators only) that is a virtual tunnel (interface type 53) or an OpenVPN TAP or DCO adapter. A PPP or RAS connection, or a tunnel without a device, may be any user's: it is always blocked, and naming it refuses Connect. Filters match the LUID. Tailscale is its adapter's fixed GUID; its outer packets pass only for the full path of the `Tailscale` service's `tailscaled.exe` under Program Files, running as LocalSystem, never for a program name.
- **WIN-6** Our name resolution rules have fixed keys, exist only while a session does and are removed by Disconnect, recovery and restore.
- **WIN-7** A learned direct route is recorded before it exists and follows the physical default route: after a change of gateway or network it never keeps pointing at the old one.

**macOS**

- **MAC-1** Callers are identified by audit token and authorized by console audit session, plus a code requirement with hardened runtime when the build sets one.
- **MAC-2** Only the app's pf anchor is loaded and `pf.conf` is never edited. pf is enabled by reference token and the token is returned. The anchor is verified against pf's own listing.
- **MAC-3** Another VPN is any `utun`, `ipsec` or `ppp` link with routes that the session did not create, but for a `ppp` link whose every service System Configuration, which only root changes, lists as PPPoE or a modem; one it cannot tell counts as a VPN. A name says nothing about its owner, so none is taken for Tailscale's and no outer packets of another VPN pass; one that carries the Internet refuses Connect. Rules match the interface name and the pinned networks.

## 15. Adding a protocol

- **NEW-1** It plugs into the shared controller, state machine, guard, routing, DNS and journal, with no path around them.
- **NEW-2** Its profile parser lives in `crates/core` and meets section 4. `unsupported_on` gives one answer that the desktop and the controller both enforce.
- **NEW-3** It gets a row in the section 6 table, guard exceptions for exactly its transport, and a note of what it sends before the tunnel is up (names, identities, SNI).
- **NEW-4** A third-party engine that MasterVPN bundles is pinned and hash-checked; one from the distribution (strongSwan, `xl2tpd`, `pppd`, `pptp`, `openconnect`) is checked for its path and root ownership (PRV-2) and, where they matter, its version and build features. Either runs with the least privilege that works, takes its configuration from a private directory or socket, and has its output discarded or classified by fixed patterns.
- **NEW-5** security.md gains a pointer to where its safeguards are described and its accepted risks, and this page gains the items specific to it.

## 16. Host configuration

Edits of this computer's own connections ([host-network.md](host-network.md), Linux only). Look in `crates/core/src/host_edit.rs`, `crates/service/src/host_network/`, `crates/service/src/private_file.rs`, `apps/desktop/src-tauri/src/host_edit.rs` and the polkit policy.

- **HST-1** Every command except Unlock and Lock, reading included, needs an unlock of the calling process (PID with start time), and asks polkit again. The caller must be at its own, active, local session, whatever a polkit rule says; every failure to ask refuses. Windows and macOS refuse the command.
- **HST-2** An unlock lasts at most 5 minutes on a clock that runs through sleep. It ends on Lock, window hide, process exit, leaving the session and a controller restart. One password entry unlocks one process, once.
- **HST-3** Only routes, never-default, metric, DNS servers, ignoring announced DNS and search domains are written, into the connection's current settings. No request carries a settings blob, and nothing creates, deletes or activates a connection.
- **HST-4** VPN, WireGuard, TUN, port, unsaved and external connections, and interfaces of MasterVPN, other VPNs, Docker and libvirt, are never edited, nor is a connection that names such an interface or is in use on one. This is checked again at every write; Restore original reports such a connection as not restored and keeps the backup.
- **HST-5** Secrets are never requested, stored or logged. Settings outside the allow-list pass through in a type without `Debug` or serialization.
- **HST-6** The controller validates every value: bounded counts, parsed networks and addresses, a gateway on the connection's own networks, metrics in range, valid hostnames; no default, loopback, link-local or multicast route. Names from connections are bounded and lose control and bidirectional characters.
- **HST-7** Apply takes only the ID of a review the controller made for that process. It is used once, and refused when an editable setting or the interface changed since.
- **HST-8** The previous values are synced to disk before the first write. Without Keep the change reverts after 30 s: with the app gone, after a crash or reset, and when the controller stops. An unreadable journal stops edits until a restore.
- **HST-9** No change is made while a session, its guard or its recovery exists, and Connect and a change exclude each other. While a revert fails, Connect waits a bounded time, and no revert runs beside a session.
- **HST-10** The original settings are saved before the first edit from an allow-list of keys, and an entry is never overwritten. The files are root's, 0600 in a 0700 directory, bounded, and opened without following links.
- **HST-11** NetworkManager and logind are reached on the fixed system bus at the unique name of a root process, and NetworkManager must share the controller's network namespace. polkit is reached by its name, which the bus policy reserves for its daemon.
- **HST-12** The log has a line per applied, kept, reverted and restored change, with the connection's UUID and the kinds of settings, never their values or names.
- **HST-13** Edited routes add no pass to the session guard or lockdown. Edited DNS servers and search domains are trusted exactly as the ones a network announces, no further.
- **HST-14** Removing the Linux package reverts a change nobody kept, or says where its previous settings are. Kept edits stay, and purge then leaves only root's `host-network` directory with their originals. A later installation uses it only if the directories and files are root's alone, regular and without a second name; originals that are not are refused and left alone, and an unsafe pending change stops edits (HST-8).
