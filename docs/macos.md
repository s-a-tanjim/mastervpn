# macOS controller

`mastervpn-service macos-service` runs as the root LaunchDaemon `com.mastervpn.controller` (`/Library/PrivilegedHelperTools/mastervpn-service`) and serves the same JSON protocol as the [Linux controller](linux-controller.md); see [ARCHITECTURE.md](ARCHITECTURE.md) for the shared design. Code: `crates/service/src/macos/`.

| Concern | Mechanism |
| --- | --- |
| WireGuard | [gotatun](https://crates.io/crates/gotatun) 0.11.0 (userspace) on a `utun` device, on a thread of its own |
| OpenVPN | OpenVPN 3 Core as `libmastervpn_openvpn.dylib` on a utun the controller creates; see [OpenVPN](#openvpn) |
| IKEv2, L2TP, PPTP, SSTP | Bundled strongSwan charon; System Configuration L2TP; our own PPTP and SSTP clients (`crates/pptp`, `crates/sstp`) on a utun. See [IKEv2, L2TP, PPTP and SSTP](remote-access.md#macos) |
| AnyConnect, GlobalProtect, Fortinet | The bundled [OpenConnect helper](remote-access.md#helper-on-windows-and-macos) as the user `_mastervpnoc`, on a utun the controller owns. AnyConnect: CI only |
| Addresses and routes | `/sbin/ifconfig`, `/sbin/route`; endpoint host routes re-pointed at the default route after network changes |
| DNS | `State:/Network/Service/com.mastervpn.tunnel/DNS` in SCDynamicStore, `SupplementalMatchDomains` `[""]` |
| Name rules, split DNS, Block app DNS | The shared forwarder (`crates/service/src/names`) on the lo0 alias `127.77.77.53`; see [Names](#names) |
| Guard | pf anchor, see [Guard](#guard) |
| Network changes | `AF_ROUTE` socket; wake detected by comparing monotonic and wall clocks |
| Socket | `/var/run/mastervpn/control.sock`, mode 0666, root-owned 0755 directory |
| State | `/Library/Application Support/MasterVPN` (root, 0700): journal, guard files, endpoint routes |
| Logs | `/Library/Logs/MasterVPN` (root:admin, 0750), `service.log` rotated; panics and start errors included |

Status reports every feature in `supportedFeatures` but `hostNetwork` and `appRules`. Replacement DNS servers work for every protocol but WireGuard, which refuses them, as on Linux. A map of names only is refused for IKEv2, whose selectors are the selected networks. Hostname endpoints are looked up only after the user approves, before any guard exists. Only wired networks can be trusted, by the gateway's hardware address; the Wi-Fi name would need the Location permission. Connection slots and request limits are shared with Linux (`crates/service/src/slots.rs`).

A root daemon was chosen over a NetworkExtension: it runs in CI without Apple entitlements, pf blocks without `includeAllNetworks` exceptions, and split routing follows the Linux rules. The cost is root attack surface and pf and route changes Apple discourages. The unfinished extension sources stay in `native/macos` (never compiled, signed or run, not shipped).

## OpenVPN

CI only: the `protocols` job in `macos-smoke.yml` builds the engine and connects to a local OpenVPN 2 server; never run on a real Mac.

- **Engine:** the Linux Core adapter (`experiments/openvpn`), built by [`build-openvpn.sh`](../packaging/macos/build-openvpn.sh) with static OpenSSL, LZ4 and Asio from the vcpkg pin Windows uses (`arm64-osx`). The controller loads it at start from beside itself (`dylib.rs`). It loads only if the file and its directory are root's and writable by no one else. Without it OpenVPN is not offered: status reports it as `notInBuild` when the file is absent, otherwise `engineNotLoaded`.
- **Transport:** before any tunnel route exists, the controller asks `route get` which interface reaches the server, refuses a tunnel (`utun`, `ipsec`, `ppp`; not a PPPoE or modem line), and binds Core's socket to it with `IP_BOUND_IF`. The guard passes the server's address, port and protocol (UDP or TCP) from any process. A full check reconnects if that interface disappears, or if it carried the default route and no longer does.
- **Tunnel:** the controller checks the pushed settings against the selection and creates a utun (`utun.rs`). It sets addresses, MTU, routes and the pushed DNS, permits the utun, and lends Core a duplicate of its descriptor. Core adds and strips the utun's 4-byte family header. On disconnect, the engine is joined and the permit withdrawn before the utun closes.
- **CRV1 challenge:** as on Linux. The asking engine is joined with its challenge kept, the tunnel is removed under the retained guard, and the prompt is published; the answer goes to a fresh engine handle without credentials. After a challenge, failures end the session instead of retrying.
- **Web sign-in:** as on [Linux](linux-controller.md#web-sign-in). While the page is open the anchor also passes TCP 443 to `<mvpn_sign_in>` without state, and a DNS entry sends only the sites' names to `127.77.77.53`. A thread of its own empties the table at the deadline. The ordinary guard is verified again before the tunnel is set up. CI only.
- **Not built:** a reconnect inside the engine, which ends the attempt for the executor to retry.

## Names

The Linux forwarder runs unchanged ([ARCHITECTURE.md](ARCHITECTURE.md#7-dns-and-domain-rules)); `macos/names.rs` supplies the platform side. CI only, and without direct resolvers on the map.

- **Listener:** the lo0 alias `127.77.77.53:53`, published as the tunnel's only DNS server. Queries are answered only from a loopback source.
- **Learned addresses:** pf tables `<mvpn_tunnel>` (blocked off the tunnel) and `<mvpn_direct>` (passed outside it) first, then host routes: into the utun for tunnel-ruled addresses, through the physical default gateway for direct-ruled ones. Direct routes are recorded in `learned-routes` and removed after a crash. The tables are refilled after every anchor load and compared on each full check, with a `netstat -rn` route check.
- **This Mac's resolvers (split DNS):** the primary service's DNS entry in SCDynamicStore, re-read on each full check. A tunnel's service is skipped (IPv4's primary service, then IPv6's); with none left, a name that only follows its traffic is asked through the tunnel, and one wired to them fails. Queries to them leave by the physical interface (`IP_BOUND_IF`); the guard passes them to `<mvpn_dns>` port 53 for root only (`user 0`).
- **The map's resolvers:** direct ones join `<mvpn_dns>` and are asked on the physical default route's interface, so one behind a second interface does not answer, nor any while a tunnel holds that route; the pass comes before the block of `<mvpn_tunnel>`, which may hold the same address. Tunnel ones get a host route into the utun.
- **At connect:** `dscacheutil -flushcache`, `killall -HUP mDNSResponder`, then a lookup of each exact ruled name.
- **Per engine:** WireGuard knows what the tunnel carries from its peers; OpenVPN, PPTP and SSTP from the assigned addresses; IKEv2 from its selectors. L2TP routes into its ppp link.

## Authorization

- Status: any local user who can open the socket.
- Connect, Disconnect, prompt answers: root, or a caller whose audit token (`LOCAL_PEERTOKEN`) has the console audit session in `State:/Users/ConsoleUser`, for the same UID. SSH sessions are refused.
- With `MASTERVPN_MACOS_CLIENT_REQUIREMENT` set at build time, non-root callers must also match that code requirement, which keeps programs of other signers out. The kernel's flags for the process must show a valid signature with the hardened runtime, not made by the linker, without `get-task-allow` or a debugger, which keeps injected code and debuggers out. Not yet run with a signed client. Without the variable the console session alone decides.

  The controller builds only with a requirement that holds `anchor apple generic` and a team ID, joined by `and` alone. For a release, with the certificate fields of Developer ID, which leave out the team's development builds:

  ```text
  anchor apple generic and identifier "app.mastervpn.desktop" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "<team ID>"
  ```

  `build-pkg.sh` refuses a signed package without it, one whose app does not satisfy it, and one whose app has an entitlement that lets other code in (`disable-library-validation`, `allow-dyld-environment-variables`, `get-task-allow`).

## Guard

The anchor `com.apple/250.mastervpn` is loaded with `pfctl`; the stock `anchor "com.apple/*"` rule evaluates it, so `/etc/pf.conf` is never edited. pf is enabled by reference token (`pfctl -E` / `-X`), so it returns to its earlier state. Rules and tables reach `pfctl` on its standard input. `guard.rules` only records them for the next daemon: before a change that opens something, after one that blocks more. The guard is armed before the tunnel, read again before each attempt creates anything, and blocks everything except:

- the tunnel interface;
- peer endpoints, from any user; for OpenConnect, from `_mastervpnoc` only, whose other TCP and UDP is dropped directly after, whatever is routed;
- DHCP (ports only) and neighbour discovery;
- loopback;
- local networks the user allowed;
- a reachable VPN's pinned networks on its link ([below](#other-vpn-software));
- with names, the tables above;
- during a web sign-in, TCP 443 to `<mvpn_sign_in>`, and port 53 to `<mvpn_dns>` for `user 0`.

Before each tunnel's pass, `block drop in quick on ! utunN inet to <address>` (`inet6` for IPv6) drops packets for each of its addresses that arrive on another link; loopback has passed before. pf looks for a state before it reads rules, so the tunnel's own passes end in `keep state (if-bound)`: a floating state would let in a forged packet that fits an open connection. The address rules stand before the link gets its address and until the next link or release; IKEv2's and L2TP's follow as soon as the address is known. `block drop in quick on utunN all` keeps out what begins beyond the tunnel; with "Allow incoming connections", `pass in quick` rules before it let in TCP, UDP and echo requests for the tunnel's own addresses while the tunnel is permitted, and end pf's evaluation, so a `block in` of the user's own does not apply to those; replies and ICMP errors fit the state of what this Mac sent. A check fails on an address or route on the link that the controller did not set; on L2TP's, foreign routes are deleted and fail it only if they stay. The rules are the same for a utun, where CI loads them, and for L2TP's ppp link, where they have never run. XNU itself drops packets for a `utun` address on another interface unless forwarding is on, but not for a ppp link, and answers ARP only for the receiving interface's own addresses.

The passes for local networks, direct names and other VPNs' networks are `no state`: a state would outlive the guard and keep a connection open under lockdown. Replies need no pass, since the anchor blocks nothing else inbound outside the tunnel; a `block in` of the user's own in `/etc/pf.conf` does stop them. pf names links, not their index, so the tunnel's pass is withdrawn before its link closes. A cleanup that fails and a daemon that stops or finds a guard take out the passes on every tunnel (`guard::withdraw_permits`, `revoke_left`); after a failed cleanup this is tried again every 5 s and on network changes until Disconnect. A daemon that finds a guard takes a pf reference of its own and checks that pf is on and the main ruleset reaches the anchor. If that or the withdrawal fails it ends with an error, never reporting protection, and launchd starts it again, at most every 5 s; what is loaded stays, and `macos-restore-networking` or `uninstall.sh` releases it. If pf does not list the anchor at a start, a recorded guard counts as loaded and is loaded again; a start that finds no guard removes the records; one whose record is lost is replaced by one that blocks everything until Disconnect. On release the controller ends the states bound to each link it used (`pfctl -i utunN -F states`) and those to the server (`pfctl -k`); a failure is only logged. CI only.

With tunnel DNS it also blocks off-tunnel ports 53, 853, 5353 and 5355. With local network access, mDNS to `224.0.0.251` and `ff02::fb` passes, so AirPlay, AirPrint and `.local` work; AirDrop (`awdl0`) does not. After loading, the controller checks the anchor against pf's listing, that pf is enabled, and that the main ruleset still evaluates `com.apple/*`.

## Other VPN software

As on [Linux](linux-controller.md#other-vpn-software) unless said here. Never run. Code: `macos/other_vpns.rs`, decisions in `crates/core/src/other_vpn/macos.rs`.

- **Found:** every `utun`, `ipsec` (macOS' own IKEv2) and `ppp` link (its L2TP) with routes in `netstat -rn` that is not the session's. macOS does not say whose it is, so each is **Other VPN (utunN)**, Tailscale's included. A `ppp` link whose network service System Configuration lists as type `PPP`, sub-type `PPPoE` or `PPPSerial`, is this Mac's line to the Internet and no VPN; without a service, or if it cannot be read, it counts as one. Such a line is no local network: its other end is the provider.
- **Guard:** per VPN, in this order: DNS ports dropped, `pass out quick on utunN inet to <network> no state` for each pinned network of a reachable one, then `block drop out quick on utunN all`. Before them, port 53 to its DNS servers for `user 0`, which is the forwarder and any other root process.
- **Outer packets:** no pass. pf cannot match a program, and `user 0` would open every root process. A VPN whose sockets follow the routing table goes through the tunnel; one that binds to the physical interface, as Tailscale does, goes silent under a full tunnel and works beside a split one.
- **Names:** resolver entries of its network service, told by the interface, and `/etc/resolver` files and entries without an interface whose servers lie in its networks. Our DNS entry claims the same names with `SupplementalMatchOrders` 1, so they reach the forwarder; mDNSResponder is not root, so its own queries to another VPN's servers are dropped.
- **Refused at Prepare:** a link that carries the Internet (`otherVpnInternet`), and one that is the primary service or claims every name (`otherDns`). Either one appearing while connected ends the session with the same code at the next full check, guard kept.
- **IKEv2:** the selectors leave out a reachable VPN's networks. If nothing is left, Connect is refused.
- **While connected:** each full check, every 5 s and on `AF_ROUTE` messages, first takes the passes of a kept VPN whose own interface is gone out of the anchor, and verifies it. The interface is the same with the same name, index and, since macOS 14, creation count (`SIOCGIFGENERATIONID`, a private request): XNU gives a new utun the lowest free number and often the index of the one before. The name stays blocked and the session goes on, with the VPN reported as changed; it is reachable again from the next Connect. Changed networks alone are only reported. Then links that were not there are blocked. The same withdrawal runs when a retry starts, each second while one waits or an attempt waits for its link, and while a failed session holds the guard.

## Lockdown

"Block traffic without VPN" is a second anchor, `com.apple/251.mastervpn.lockdown` (`guard/standing.rs`, state in `lockdown.rs`), with its own pf reference token, taken afresh by each daemon run. `anchor "com.apple/*"` evaluates anchors in name order and the first `quick` match ends evaluation, so the session's anchor always decides first. The lockdown anchor passes:

- everything, as its first rule, while a session's guard is armed or a pause runs;
- loopback, DHCP and neighbour discovery;
- UDP 53 to this Mac's DNS servers (the primary service's), for `user 0` only;
- with local network access, mDNS to Bonjour's groups and the attached private subnets;

then blocks everything outbound. Every pass but the lookups is `no state`, so nothing let through during a pause or a split session keeps flowing after it.

- **Boot:** pf forgets rules at a reboot; the daemon loads the anchor first thing when launchd starts it, before it recovers a session. Until then nothing of ours is enforced.
- **Server names:** with lockdown on, endpoint names are looked up in `/etc/hosts` first, then asked of this Mac's DNS servers directly, from root's sockets bound to the primary interface, not through mDNSResponder, whose queries stay blocked.
- **Checks:** every 5 s the daemon re-reads local networks and DNS servers and reloads the anchor if they or the setting changed or if pf's listing differs, and turns pf on again if it is off. If the rules cannot be loaded, everything but loopback, DHCP and neighbour discovery is blocked.
- **Pause:** at most 300 s of a clock that counts sleep, looked at every second.
- **Setting:** `/Library/Application Support/MasterVPN/lockdown.json`, root-owned, mode 0600, opened without following links. Unreadable counts as on without local networks.
- **Off:** `SetLockdown` off, or `macos-restore-networking` (and so uninstall), which removes the anchor and then the setting, and fails if the setting stays. CI covers on, pause, a session, SIGKILL and off in [`smoke.py`](../scripts/macos/smoke.py).

## Recovery

The journal and the retained guard survive SIGKILL; after a restart the controller keeps protection until Disconnect. Host routes are recorded before they exist (`endpoint-routes`, `learned-routes`), and only those the controller makes: `route get` is asked first, another program's route that fits is used and left, one that leads elsewhere refuses the server or the name. One that cannot be removed stays recorded. No step of a cleanup keeps the others from being tried; the guard is released only when all succeeded. A start that finds no guard logs what it could not remove and goes on. The records hold gateway, interface and boot (`kern.bootsessionuuid`): a route that leads elsewhere by now is left, and a record of another boot is dropped. Root commands:

- `macos-restore-networking` removes both anchors (with their tables) and their pf references first, then the lockdown setting, any IKEv2/L2TP leftovers in `remote-access.json`, any OpenConnect helper, endpoint and learned routes, the forwarder's lo0 alias, DNS entry and journal. It tries every step and names those that failed. It refuses while the daemon runs (`controller.lock`, waited for up to 10 s).
- `macos-session-active` exits 0 when idle, 1 when a session or guard exists, other codes when unknown.

## Packaging

[`packaging/macos/build-pkg.sh`](../packaging/macos/build-pkg.sh) builds one package with the app (`/Applications/MasterVPN.app`) and the controller. Signing and notarization use `MASTERVPN_INSTALLER_IDENTITY` and `MASTERVPN_NOTARY_PROFILE`; without them the package is unsigned and Gatekeeper rejects it from the Finder.

- **preinstall** refuses while `macos-session-active` reports a session or cannot tell. **postinstall** bootstraps the daemon.
- **uninstall.sh** (sudo) stops the daemon, waits up to 30 s for it to end, and runs `macos-restore-networking`; if that fails it deletes nothing. Otherwise it removes everything except the user's profiles.
- `MASTERVPN_BUNDLE_STRONGSWAN=1` adds the component `com.mastervpn.strongswan` ([`build-strongswan.sh`](../packaging/macos/build-strongswan.sh)). The script fails when what it built names a path of the build tree or a home directory, or loads a library from outside the system and its own directory. Without the component IKEv2 is not offered, and status reports `notInBuild` (`engineNotLoaded` if charon is installed but not trusted).

- `MASTERVPN_BUNDLE_OPENVPN=1` adds `libmastervpn_openvpn.dylib` beside the controller (`build-openvpn.sh`). Without it OpenVPN is not offered.
- [`build-openconnect.sh`](../packaging/macos/build-openconnect.sh) builds the [OpenConnect helper](dependencies.md#openconnect-helper-windows-macos) into `target/openconnect-stage`. When that exists, the package gets the component `com.mastervpn.openconnect` (`/Library/PrivilegedHelperTools/mastervpn-openconnect`), whose postinstall creates the hidden user and group `_mastervpnoc` with the first number free for both, from 499 down to 401. Without it AnyConnect, GlobalProtect and Fortinet are reported as `notInBuild`.

`release.yml` builds an Apple silicon package only and attaches `mastervpn-<version>-macos-arm64.pkg` if its install tests pass. [`install.sh`](../scripts/install.sh) installs it as root with `installer`, which accepts unsigned packages, from a copy that root made and checked.

CI (`macos-smoke.yml`) runs [`smoke.py`](../scripts/macos/smoke.py) under `sudo` against a WireGuard peer on `127.0.0.1` whose DNS server answers inside the tunnel; it covers split DNS, Block app DNS, a tunnel rule, a retry after the peer goes silent that routes learned names again, and a direct rule across SIGKILL. Then [`package-smoke.sh`](../scripts/macos/package-smoke.sh) (install, update, uninstall). Its `protocols` job builds the dylib and its ABI test, loads it from the controller, and runs [`openvpn-smoke.py`](../scripts/macos/openvpn-smoke.py) against an OpenVPN 2 server on an lo0 alias: UDP and TCP, guard, pushed DNS, a wrong password, SIGKILL recovery, disconnect, a CRV1 challenge answered with `answer-authentication`, and web sign-in: the page before, while and after it is open, refusal, deadline and SIGKILL. On one host the server's tunnel address is local, so data is shown by packet counters, not a round trip. The same job then runs [`pptp-smoke.py`](../scripts/macos/pptp-smoke.py) against the crate's test peer on an lo0 alias, which answers pings through the tunnel itself: guard, DNS from IPCP, a ping, SIGKILL recovery, reconnect, disconnect and a wrong password. It builds the OpenConnect helper and runs [`openconnect-smoke.py`](../scripts/macos/openconnect-smoke.py) against `anyconnect-sso-peer.py` on an lo0 alias. Last, it builds charon with `build-strongswan.sh`, installs it, and runs [`ikev2-smoke.py`](../scripts/macos/ikev2-smoke.py) against Homebrew's strongSwan on an lo0 alias with EAP-MSCHAPv2: selectors, guard, pushed DNS, data by packet counters on both ends, SIGKILL recovery, reconnect with replacement DNS, a wrong password and an untrusted CA.

## Must still be proven on a real Mac

Everything so far ran only on CI runners.

1. Sleep and wake, Wi-Fi changes, endpoint route repair (a loopback peer never needs one).
2. Packet captures of every state for IPv4, IPv6 and DNS leaks; DNS through the tunnel.
3. Console-session check for ordinary users with fast user switching; the code-signature requirement with a signed client.
4. A signed, notarized package through Gatekeeper; upgrade while idle, refusal while connected.
5. Reboot with a retained guard, and with lockdown on (how early launchd starts the daemon); macOS updates.
6. Other software that loads pf rules or changes routes.
7. Split routing with protection; the mDNS passes.
8. Names: that learned routes follow network changes. CI shows mDNSResponder using the forwarder and pf's `user 0` passing only the controller's direct queries.
9. IKEv2, L2TP, PPTP and SSTP: see [IKEv2, L2TP, PPTP and SSTP](remote-access.md#macos).
10. Other VPN software: detection, the pf rules and the order of DNS entries, beside Tailscale, the WireGuard app and macOS' own IKEv2 and L2TP; stopping a kept one and starting another under its number. A PPPoE uplink: Connect with every engine, the server's route through it, an L2TP VPN over it, and no `ppp` network under **Allow local network**.
    Host routes: `route get` flags for a route of another program's, and what `route delete` says for a missing one.
11. The tunnel address rule: from a second host on the LAN, packets for the tunnel's address (IPv4 and IPv6, a TCP connection open through the tunnel among them) and ARP for it get no answer, with Internet Sharing on too. The Mac's own traffic to the address is not dropped: macOS hands it to the `utun`, IPv6 too although its route names `lo0`, so only the server could return it. Open connections survive a reconnect that keeps the same `utun` number.
    No connection to a local network, a direct name or another VPN's network outlives Disconnect under lockdown, and they work without state.
12. OpenVPN: everything above against a real server, IPv6 transport, and a network change while the socket is bound. CI builds the dylib and connects over UDP and TCP to a local OpenVPN 2 server.
13. Web sign-in: a real provider in Safari and Chrome, IPv6, sleep during the window, a network change during it; that opening stays within its 6 s on real networks. CI shows mDNSResponder using the DNS entry.
14. The OpenConnect helper, most doubtful first: a session under launchd, with its change of user; pf's `user _mastervpnoc` match for IPv6 (CI shows it for IPv4); throughput with the channel's datagram buffers; `IP_BOUND_IF`; the browser sign-in with the helper's `[::1]:29786`.
