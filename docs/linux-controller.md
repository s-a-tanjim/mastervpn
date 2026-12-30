# Linux controller

Reference for `mastervpn-service` on Linux. Read [ARCHITECTURE.md](ARCHITECTURE.md) first: it covers the pieces, Connect, the order of host changes, states, retries and the DNS forwarder. This file adds the details.

## Commands

| Command | Purpose |
|---|---|
| `serve-network [--lab] [--allow-uid <uid>]` | The networking controller the [package](../packaging/linux/README.md#networking-controller-in-mastervpn-or-mastervpn-controller-alone) runs. `--lab` restricts it to isolated namespaces. |
| `serve --allow-uid <uid>` | Read-only controller (Status only) for the `mastervpn-controller-dev` package. |
| `serve-lab --allow-uid <uid>` | WireGuard controller for isolated namespaces. |
| `doctor` | Unprivileged host checks (tools, WireGuard module, resolved, maintenance state). |
| `status`, `logs [--follow]`, `disconnect --session <uuid>` | Client commands. |
| `lockdown on [--allow-lan]`, `lockdown off` | Block traffic without VPN, or stop. As root, `lockdown off` also works with no controller running. |
| `lockdown pause <seconds>` | Let traffic through for at most 300 seconds; 0 blocks again. |
| `restore-host-network` | Root only: puts back the connection settings from before the first [edit](host-network.md#original-settings). |
| `restore-host-network --unkept` | Root only, with no controller running: reverts only the change nobody kept. Package removal runs it. |
| `lockdown restore`, `lockdown off --offline` | Root only: the boot unit puts the saved guard back; package removal turns lockdown off, and refuses while a controller runs. |
| `connect` / `connect-openvpn --profile-id <uuid> --revision <n>` | Connect; the WireGuard profile or OpenVPN JSON `configuration` comes on stdin. |
| `--build-info` | Version, IPC version, `networkProtocols`, maintenance protocol. |
| `wireguard-lab [--retry\|--recover]`, `wireguard-session-lab`, `openvpn-transport-lab --recover` | Labs for the VM harnesses. |

`openvpn_guard_lab` (from `experiments/openvpn`) adds `--serve`, `--session`, `--negotiate-tun`, `--hold-tunnel` and `--recover` for isolated namespaces.

## Authorization and protocol

- Socket `/run/mastervpn/control.sock`, mode `0666`, in a root-owned directory; an unsafe directory stops startup. The kernel peer UID decides access.
- The listener holds `/run/mastervpn/control.lock`. The kernel releases it on any exit, so a second controller fails early and the next one replaces a stale socket.
- Never delete `/run/mastervpn/startup.lock`: package maintenance uses it.
- `--allow-uid <uid>` admits one non-root UID; others, root included, are dropped before any byte is read.
- The client refuses a server whose peer UID is not root.

### Shared access through polkit

Without `--allow-uid` (the packaged unit), access works like NetworkManager:

- Any local user may read Status ([what it shows](security.md#accepted-risks)).
- `hostNetwork` has [its own action and unlock](host-network.md#unlock).
- Every other command is checked against polkit action `app.mastervpn.network-control` for the calling process (peer PID, UID and start time). The start time is read before any request byte, only if `/proc/<pid>/status` shows the peer UID as effective UID, and again after polkit answers. A reused PID cannot inherit a decision.
- Default policy: active local session yes, others need an administrator. The controller never prompts, so SSH and inactive users are refused. Root is always allowed.
- No polkit, no PID, or more than 1 s means refusal. The log records the UID only.
- Sessions belong to `SHARED_OWNER` (`(uid_t)-2`): any authorized user can disconnect or answer a prompt, and a restarted controller recovers any journaled session.

To allow a group:

```js
// /etc/polkit-1/rules.d/50-mastervpn.rules
polkit.addRule(function (action, subject) {
  if (action.id == "app.mastervpn.network-control" && subject.isInGroup("mastervpn")) {
    return polkit.Result.YES;
  }
});
```

### Wire format

Version: `PROTOCOL_VERSION` in `crates/ipc/src/lib.rs` (43). All peers must match, else `unsupportedVersion`.

| Item | Limit |
|---|---|
| Frame | 4-byte big-endian length + UTF-8 JSON, one request per connection, unknown fields rejected |
| Request | 2 MiB (16 KiB on read-only `serve`); profile text 256 KiB |
| Reply | 128 KiB; `logs` 256 KiB. The largest Status fits, whatever a server or another VPN supplies |
| Connections | 16, 8 per UID, 4 kept for root |
| Time | 1 s to send, 5 s to answer; client 2 s in total |
| Connect | one per 500 ms (`rateLimited`) |

Request `{"protocolVersion":43,"requestId":42,"command":{"type":"status"}}`; the reply echoes both and holds `result`, `{"Ok":{"type":…,"data":…}}` or `{"Err":"<code>"}`. Commands and fields: `Command` in the same file.

- Status carries `supportedProtocols`, `supportedFeatures` (`nameRules`, `splitDns`, `blockAppDns`, `dnsServers`, `lockdown`, `otherVpns`, `dnsRoutes`, `hostNetwork`, `webSignIn`, `appRules`, `incomingConnections`), host checks, the session snapshot and `lockdown` (`enabled`, `allowLan`, `pausedSeconds`, `enforced`). `networkChanges` counts link, address and route changes since the controller started.
- The three connect commands take `otherVpns`: at most 4 interface names of other VPN software to keep reachable ([below](#other-vpn-software)), and `appRules`: `direct`, `tunnelOnly` or nothing ([below](#app-rules)). `apps`, the packages of [Android](android.md#apps), is refused here. They also take `allowIncoming`, which lets in connections from the VPN's side ([guard](#traffic-guard)); Status answers with `routing.incomingAllowed`.
- `setLockdown {enabled, allowLan}` and `pauseLockdown {seconds}` (≤300; 0 ends a pause) are authorized like Connect and reply with the snapshot.
- `hostNetwork {request}` ([requests](host-network.md)): `state`, `unlock`, `lock`, `preview {connections}`, `apply {review}`, `keep {change}`, `revert {change}`, `restoreOriginal`. Replies with `hostNetwork`, or `hostPreview` for a preview; the client waits 6 s.
- Connect replies with a `preparing` snapshot; poll Status. The same profile and revision returns the pinned session; another gets `busy`. After a timeout, read Status before retrying.
- `authentication` returns the prompt (≤1024 bytes) and the time left of a fixed 2-minute deadline; `answerAuthentication` takes ≤4096 bytes, no NUL, and acknowledges repeats without resending. Prompts and answers never reach Status, logs or journals.
- `openSignIn {sessionId, host, approve}` opens the [sign-in window](#web-sign-in) and, once it is open and Status says so, returns the page's address, which is never in Status, logs or journals. It names the host that Status showed; one the profile does not list needs `approve`.
- `logs`: 2,000 records kept, ≤500 or 128 KiB per reply, also on stderr with syslog priorities (`journalctl -u mastervpn -p warning`). No secrets.

Errors: `permissionDenied`, `unsupportedVersion`, `networkingUnavailable`, `invalidProfile`, `busy`, `staleSession`, `staleChallenge`, `signInNotApproved`, `challengeExpired`, `invalidAuthenticationResponse`, `recoveryRequired`, `rateLimited`, `administratorRequired`, `locked`, `staleReview`, `invalidHostChange`, `hostChangePending`, `hostChangeFailed`, `appRulesUnavailable`, `appSliceMissing`, `appRulesOtherUser`.

## Engines

`serve-network` runs a WireGuard executor, an OpenVPN executor (with `openvpn-native`) and a remote-access executor for IKEv2, L2TP, PPTP, SSTP and OpenConnect ([remote-access.md](remote-access.md)). Only one engine may own networking; the others return `busy`.

## Routing

- `crates/core/src/policy.rs` compiles full, profile or selected routes: at most 256 prefixes, all inside the peers' `AllowedIPs`, with a tunnel address per family.
- A selection carrying most of public IPv4 but little of `2000::/3` also blocks IPv6 (all but `fe80::/10` and `ff00::/8`) with unreachable routes and guard drops, so apps fall back to IPv4.
- Selected IPv4 that the tunnel does not carry is routed to the tunnel, where the guard refuses it. An unreachable route would make the kernel's source check (`rp_filter=2`) drop the VPN server's own IPv4 packets and the gateway's ARP. The cost: UDP `connect()` succeeds and the first send fails, and `getaddrinfo` may sort IPv4 first when the tunnel has only a unique-local IPv6 address.
- Routes go into a per-session table with one inverted-mark rule per family at priority 10000. Encrypted tunnel packets carry the mark and use the main table, which is never edited. Addresses use `NOPREFIXROUTE`.
- Preflight refuses policy rules it does not recognise exactly (`RECOGNISED_RULES` in `crates/core/src/other_vpn.rs`: an idle strongSwan and Tailscale), a non-empty table and, when any IPv4 is routed to the tunnel, strict `rp_filter`.
- `wg setconf <name> /dev/stdin`; helpers (`wg`, `nft`) get 5 s, bounded output, a clean environment and a parent-death signal.
- OpenVPN: the user's selection alone decides routing; server routes neither widen nor narrow it. A family the server gives no route for, while routing the other, is blocked.

## Traffic guard

One guard per session (`wireguard/firewall.rs`): an nftables `inet` table and an `arp` table of the same name, always made, checked, replaced and removed together. Before the first guard, `nft --check` has the kernel judge, and discard, a table of each family and one rule with `fib` and `ct` matches; a kernel or nft without them (modules `nft_ct`, `nft_fib_inet`, `nft_fib_ipv4`, `nft_fib_ipv6`, not loadable with `kernel.modules_disabled=1`) refuses Connect as `unsupportedConfiguration`, and the log names what is missing. In the `inet` table, unless noted:

- Postrouting chain, priority 300: allows loopback, marked packets to the exact endpoint address/port/protocol, ICMPv6 133/135/136 with hop limit 255, and (after setup) the tunnel's interface by kernel index and name. Drops protected prefixes (interval sets) and off-tunnel TCP/UDP 53, 853, 5353, 5355.
- Output chain `local_dns`, priority 300: refuses the host's own off-tunnel DNS so resolvers fail over at once: TCP 53 and 853 with a reset, the rest with ICMP port unreachable. Only a packet from one of this computer's addresses (`fib saddr type local`) is refused, so the refusal goes over `lo` and nothing reaches the link; one from a foreign address (`IPV6_FREEBIND`) is left to the postrouting drop.
- Both chains, `resolver` rules, after the session's own transports and before loopback is allowed: packets of systemd-resolved's sockets (`meta skuid`, the user that owns its D-Bus name at Connect) pass to the VPN's resolvers on port 53 of the tunnel's link, or with split DNS or domain rules only to port 53 of the forwarder's address on `lo`, and during a web sign-in to that of the window's resolver. Everything else it sends is refused at once, on any link and port, the tunnel's and `lo` included: resolved also asks the resolvers of other links and of `resolved.conf`, over TCP the routes choose the link, and an address of this computer can be named too, so it asks no other DNS server that runs here. An address that both the network and the VPN name is the VPN's. Its answers as a server (source ports 53, 5353 and 5355) are left to the other rules; one from a `DNSStubListenerExtra=` with another port is refused. Another program's query to the network's resolver (`dig @…`) goes into a tunnel that covers the address and is refused outside it. If the resolver runs as root, Connect is refused.
- In a remote-access session without an adopted link (connecting, reconnecting, a sign-in window), the first postrouting rule, `unadopted`, drops everything that leaves by the session's link name: pppd raises the link, with a route to the address the server named, before the controller has checked it.
- With `openconnect`, `helper` rules directly after the transports: its user may answer on `[::1]:29786` to who connected there (`ct direction reply`), and everything else it sends is dropped, on any link and by any protocol, counted by `helper_dropped`. Over an uplink that is itself a WireGuard or IPsec tunnel of the kernel's, the encrypted packets can still name that user and are then dropped, so `openconnect` may not connect there.
- Prerouting chain `tunnel_address`, priority -300, before connection tracking, from before the link has an address until it is gone: drops packets to each of the tunnel's addresses (at most 64) unless they arrive on the tunnel's kernel index or on `lo`. Only the tunnel delivers to the tunnel's address: a container, a bridge or another VPN cannot reach a service on it either. A web sign-in window has the same rule for its own link's address.
- `arp` table, input chain `tunnel_address_arp`: drops ARP for the tunnel's IPv4 addresses under the same conditions, since Linux answers ARP for any of its addresses on every interface. IPv6 needs none: a neighbour solicitation is answered only for the receiving interface's own addresses.
- Prerouting chain `tunnel_arrivals`, priority -150, after connection tracking, by the link's name: until the tunnel is admitted it drops everything from the link; then ICMP redirects, and everything that is no answer to what this computer sent (`ct direction reply`). So the server opens no connection to this computer or through it, and its router advertisements and IPv6 redirects, which belong to no flow, change nothing. ICMP errors about this computer's packets pass. Traffic that other software marks `notrack` gets no answers. With `allowIncoming` it accepts, before that last drop, what has the direction of whoever began the flow (`ct direction original`) and is for one of the tunnel's addresses: TCP, UDP, echo requests, and ICMP errors about this computer's answers. The checks then also fail if another link has one of these addresses.
- Forward chain `tunnel_forwarded`, priority 0, only with `allowIncoming`: drops what begins beyond the tunnel. NAT gives a packet for a container's published port its destination after `tunnel_arrivals`.
- Output chain `tunnel_source`, priority 300, while the tunnel is admitted: what this computer sends on the tunnel's kernel index must have one of the tunnel's addresses as its source. Anything else is refused: TCP with a reset, the rest with ICMP port unreachable, so a socket bound to the uplink's address or older than the tunnel ends at once; a source that is not this computer's is dropped without an answer. A program that means to send through the tunnel from another address, or a masquerade rule for this computer's own traffic, does not work. Forwarded packets (containers, virtual machines) do not pass this chain: they are masqueraded by the host's own rules, or enter the tunnel with their own address. The session's own transports pass first, by the same matches as in the postrouting chain: an output chain sees the interface chosen before xl2tpd's and pptp's packets were marked and routed again, which in a full tunnel is the tunnel's.
- Postrouting chain `tunnel_sent`, priority 300, from before the link has an address until it is gone: holds the tunnel's link and its addresses together, for the interface a packet really leaves by and after source NAT. On the tunnel's kernel index it drops what this computer sends from another address, whatever `tunnel_source` saw, and forwarded packets with any other address of this computer as their source (`fib saddr type local`): a published container's answer, to which NAT has given the uplink's address again. It drops every other answer from behind a published port as well (`ct direction reply`, `ct status dnat`): its address may be one this computer has lost since, which is no longer local. One asked through the tunnel has the tunnel's address and passed before. Other forwarded packets (`iif != 0`) may keep their own address. On any other interface but `lo` it drops every packet with one of the tunnel's addresses as its source, forwarded ones too, which would show the local network an address that belongs to the VPN account. So a program bound to the tunnel's address reaches nothing that is routed elsewhere, a local network or another VPN included, and a container published on that address cannot answer around the tunnel. IKEv2 plaintext passes when the session's SA is about to encrypt it, since it already names the uplink there.
- Set `uncarried4`, while the tunnel is admitted: the IPv4 prefixes routed to the tunnel without being carried. `tunnel_source` refuses them, whatever the source, and the postrouting chain drops them on the tunnel's kernel index, which stops forwarded packets. When the link goes, its routes go with it, and the drops of the protected or blocked prefixes hold alone.
- The counters `arrivals_dropped`, `unasked_dropped` (by `tunnel_arrivals` and `tunnel_forwarded`), `sources_refused`, `sources_dropped` and `addresses_dropped` (by `tunnel_sent`: from another address into the tunnel, from the tunnel's elsewhere), `uncarried_refused`, `uncarried_dropped` (forwarded) and, in the `arp` table, `requests_dropped` count what these rules turned away.
- `count_sent`/`count_received` count traffic outside the tunnel (`statistics.direct`).
- Flowtables are refused. Each change is one `nft` JSON transaction (5 s, 2 MiB, 4096 objects). Verification reads only the session's tables and compares rules exactly; a tampered or missing one is replaced by the blocking guard. A check fails on any address on the session's link, or route over it in any table, that the controller did not set, except the kernel's own for those addresses. nft lists a link that is gone by its number; one that goes during a check is a lost tunnel, not a changed guard, and another link with the tunnel's index is a changed guard. In a remote-access session the same holds for every step and check on the link (addresses, routes, DNS): once the link is gone and the guard, the policy rules and the remaining routes are as they were set, the session blocks and retries.

## Other VPN software

Prepare detects other VPNs itself (`crates/core/src/other_vpn.rs`, `other_vpns.rs`, `wireguard/routing.rs`), and pins them by interface index and networks in the guard policy, which the journal and every retry keep.

| | Tailscale | Any other tunnel |
|---|---|---|
| Recognised by | Its complete policy rules (5210, 5230, 5250 with mark `0x80000/0xff0000`; 5270) and routes in table 52 | A WireGuard or TUN link, not ours, with unicast routes in the main table |
| Named in `otherVpns` | Its rule 5270 comes before the session's, so routing needs no change | The session's table gets a `throw` route per pinned network and leaves out the tunnel's routes inside it, except the session's own DNS servers |
| Pinned | The routes in table 52 at Connect, not all of `100.64.0.0/10` | Its routes in the main table at Connect |
| Outer packets | Pass outside the tunnel: TCP or UDP, `meta mark & 0xff0000 == 0x80000` **and** `meta skuid 0`, never DNS ports. That is everything tailscaled sends itself: to peers, relays and its control server, and port mapping requests to the local gateway (UDP 5351, 1900) | No exception: they follow the session's routes |

- A name in `otherVpns` that is no such tunnel or has no networks refuses Connect with `otherVpnChanged`; one with more than 1024 networks, or an eighth of public IPv4 or of `2000::/3`, with `otherVpnTooWide`. The desktop applies the same limits and never asks for those. A tunnel that carries half of either is this computer's uplink and is not listed. TAP, PPP, GRE, IP-in-IP and IPsec interfaces are not listed either: the guard still drops what the session protects on them.
- Guard, after the DNS drops: `accept` for `oif <index> oifname <name>` to the set `other_vpn<n>_4/6` of a reachable VPN, then `drop` for `oifname <name>` and for `oif <index>` of every detected one, in every routing mode: an interface made anew or renamed stays blocked.
- DNS: only the forwarder's marked sockets reach a reachable VPN's own servers, on its interface. Tailscale's daemon may also ask servers inside its pinned networks (`skuid 0`), for split DNS of a tailnet. Port 53 only. A DNS server of the session's own inside a reachable VPN's networks gets port 53 through the tunnel; the rest to that address is dropped.
- Names: those another VPN's link claims, up to 128, except registry names (`co.uk`). The user's map and the names our VPN assigned come first. Status lists them in `routing.otherVpns` (`nameCount`; `names`, 4 KiB for all VPNs, without reverse zones).
- Refused at Prepare, before the server's name is looked up, and a failure while connected: an eighth or more of either family's Internet in table 52, a default route included (`tailscaleExitNode`), and `~.` on another link (`tailscaleDns` on Tailscale's, `otherDns` on any other), unless it is a local network's.
- The health check compares each pinned VPN with what is there. New or changed networks, a new interface index or a missing tunnel set `changed` in `routing.otherVpns` and log one line; nothing new is let through before the next Connect. A VPN started during a session is not pinned: the guard blocks what the session protects, and the rest is ordinary direct traffic. Stopping tailscaled removes its policy rules, which the session tolerates; started again it has a new interface index. An unrecognised policy rule still fails the session.
- Lockdown's standing guard has no such exception.

## App rules

Apps with an exit of their own (`crates/core/src/app_rules.rs`, `wireguard/app_rules.rs`), with every engine. A session has one mode:

| `appRules` | Meaning | Slice | Mark |
|---|---|---|---|
| `direct` | Chosen apps go direct | `mastervpn-direct.slice` | `0x6e000001` |
| `tunnelOnly` | Chosen apps use the tunnel and nothing else | `mastervpn-tunnel.slice` | `0x6e000002`, also its routing table |

An app counts by the systemd slice it runs in, in the user's own manager: `user.slice/user-<uid>.slice/user@<uid>.service/mastervpn.slice/<slice>`. The desktop starts apps there. The request names a mode only; the UID is the caller's, from the socket.

- **Marking.** A constant four-instruction `cgroup/sock_create` program, loaded with `bpf(2)`, sets the mark on every socket made in the slice or below. A socket keeps the mark it was made with, so a running app keeps its exit until it is restarted. The slice is opened one directory at a time without following links, and must be on cgroup v2 and owned by that user.
- **Rules, both families.** `direct`: 9990 looks up the main table, 9991 is unreachable, so an app without a route gets an error and not the tunnel. `tunnelOnly`: 9992 looks up a table of its own with a default route to the tunnel and an unreachable default behind it, which stays when the link goes.
- **Guard.** The chain `app_flows` (output, -150) sets a connection mark, `0x6e` and 24 bits of the session's own, on flows whose packets have the direct mark *and* belong to a socket of the session's user. The postrouting chain drops the direct mark on the tunnel, and accepts it elsewhere only with that connection mark, after the DNS drops and other VPNs' rules, and only while the session has its tunnel: before that, during a [web sign-in](#web-sign-in) and between attempts, a direct app is blocked like everything else. Packets with the tunnel-only mark go through the tunnel, or to attached private networks when local networks are allowed, or are dropped, during a web sign-in too: a browser among these apps cannot load the page. To a local network they pass only on a link that is one (`meta oifkind`: none, or a bridge, bond, VLAN and the like) and not into another program's IPsec. They are dropped on every other VPN's interface before that VPN's passes: Tailscale's rules come before 9992, so packets to its networks are routed there and end at the guard.
- **IPv6.** Where the tunnel has none, a direct app uses the uplink's and a tunnel-only app has none.
- **DNS** follows the map, not the app: systemd-resolved sends the lookups of every app. A direct app's own queries to port 53 are dropped like any other's.
- **A slice made anew** (stopped, or the user signed in again) has no program. Status then says `attached: false`. Each full check attaches it again, and so does `ensureAppRules`, which the desktop sends before it starts an app; from another user it is `appRulesOtherUser`.
- **Crash.** The program is attached without flags, so it stays when the controller dies, as the guard, rules and routes do: tunnel-only apps stay closed. Disconnect takes it off once the guard is released, also after a restart; if the release fails it stays. Without a session's rules a mark means nothing.
- **Lockdown** has no exception for apps. Without a session they are blocked like the rest.
- **Reported** as `appRules` in `supportedFeatures` only if the program loads at start and cgroup v2 is the only hierarchy. A user without the slice gets `appSliceMissing`. Strict `rp_filter` refuses Connect, since it would drop the replies.

## Lockdown

"Block traffic without VPN": the table `mvpn_lockdown` (`wireguard/firewall/standing.rs`, `wireguard/lockdown.rs`), described in [ARCHITECTURE](ARCHITECTURE.md#lockdown).

- Postrouting chain, priority 310, rules in order: one `accept` per session whose guard is armed, `accept` while paused, loopback, the controller's lookups (mark `0x6d000000` and `meta skuid 0`, UDP 53), DHCP 68→67 and DHCPv6 546→547 from root's sockets and, where it exists, the `systemd-network` user's, ICMPv6 133/135/136 with hop limit 255, with local networks the sets `local4`/`local6` (attached private subnets, at most 64, and link-scope discovery), then `drop`.
- The attached private subnets are those of real Ethernet and Wi-Fi adapters and of bridges, bonds, VLANs and the like (`lan_link` in `crates/core/src/other_vpn.rs`), never of a tunnel or a PPP link.
- Checked every 5 s and replaced whole in one transaction when it differs; `enforced` is false while it is missing or wrong; with lockdown off, true once the table is gone. Flowtables count as not enforced.
- Server names are looked up at this computer's DNS servers (from systemd-resolved) by the controller itself: A and AAAA over UDP from sockets marked `0x6d000000` and bound to the server's link, 2 s per server, at most 64 addresses.
- Setting: `/var/lib/mastervpn/lockdown.json`, root-owned, mode 0600, at most 1 KiB, opened without following links. A file that cannot be read counts as on without local networks, and the log says how to end that. Off removes the guard first and then the file; a file that cannot be removed is an error and blocks again at the next start. The pause is kept in memory only.

## DNS

Link DNS goes through systemd-resolved's D-Bus API (`wireguard/dns.rs`):

- 1 to 16 profile servers inside the tunnel routes; no fallback resolver.
- Only `/run/dbus/system_bus_socket`, with root peer checks; bus daemon and resolved must share the controller's namespaces (hence `CAP_SYS_PTRACE`: the kernel shows another user's `/proc/<pid>/ns` links to no less).
- Preflight needs resolved in `stub` or `static` mode, no DNS-over-TLS and no foreign catch-all `.` domain. Other domains on other links are no conflict, nor is a catch-all on a local network's link, as a router advertisement can cause: Ethernet framing (Wi-Fi's too) and either no link kind or one that passes a network on (`LAN_KINDS` in `crates/core/src/other_vpn.rs`).
- The owned link gets the servers or forwarder, the `~.` route-only domain, the domains of other VPNs and of local networks' links, route-only (256 in all), default route, and no LLMNR/mDNS. resolved asks every link whose domain matches a name equally well and takes the first answer; the guard refuses the others' queries, whichever way they are routed, so a name that does not exist is "not found" as soon as each has failed, in well under a second. If a local network's link came up again after the tunnel's, resolved reports that link's failure instead: `resolvectl` shows an error, and programs that ask its stub wait out their own timeout (`getent` 20 s). Calls have 5 s; an uncertain write at Connect requires recovery (Disconnect).
- resolved completes a single word with a link's search domains alone, and asks only that link. It does so on a local network's own link in every mode, whose settings are not ours, and the guard refuses the lookup. A local network's search domain is one on the tunnel's link only while split DNS sends every name under it to this computer's own DNS servers (`left_to_the_network` in `names/state.rs`): not when it lies in, is or holds a domain ruled into the tunnel or another VPN's, is or holds one of the VPN's, is wired to another resolver, or is a top-level or registry name (`com`, `co.uk`; `lan`, `home` and the like may be one). Without split DNS none is, so a single word is not found through resolved.
- Neither a restart of resolved (`dns/current.rs`), which a package upgrade causes, nor one that answers nothing for a while ends a session. The next full check finds the new one on the bus, with the checks above, sets the link's settings again unless it kept them, and reads them back. Meanwhile lookups fail behind the unchanged guard. After 30 s without an answer or the settings the check fails and the session ends blocked, as it does at once if resolved now runs as another user than the guard names, or has settings on the link that are not ours. Settings that changed without a restart get no such wait, nor does Connect: it reports a connection only after it read them back.
- Names under a local network's search domain, typed in full or completed by a program from `/etc/resolv.conf`:

  | Session | Who is asked |
  |---|---|
  | Without split DNS | The VPN's resolver |
  | Split DNS, domain left to the network | The network's resolver, by the forwarder |
  | Split DNS, any other domain | The resolver the map or the VPN's names decide |

Hostname endpoints need `allowBootstrapDns`. Prepare resolves once with `ResolveHostname` (no search expansion), before the guard; 1 to 64 usable addresses, first one pinned with the profile port for the whole session; 5 s per lookup, 10 s total; failure is `endpointResolutionFailed`. OpenVPN resolves only the selected remote.

### Domain rules

Hostname destinations (`example.com` and subdomains, `*.example.com` subdomains only) arrive as `domains` and are compiled by `crates/core/src/domain.rs`. [ARCHITECTURE.md section 7](ARCHITECTURE.md#7-dns-and-domain-rules) explains the flow.

| Limit | Value |
|---|---|
| Patterns | 8192 |
| Learned addresses per session | 4096 |
| New addresses per answer | 64 |
| Remembered CNAME targets | 1024 |
| Remembered addresses of tunnel names | 4096 |
| Names pre-resolved at connect | 256 |
| Direct-rule expiry | TTL + 15 min |
| Tunnel-rule expiry, when the session's addresses are full | TTL + 15 min |
| Expired tunnel addresses the guard keeps blocking | 4096 |

- The forwarder listens on `127.77.x.y:53` and accepts only loopback sources from `lo` or the tunnel device. Upstream: 2 s per server, next one after 400 ms. Status counts a server as failed for each query it refused or left unanswered for its 2 s; one given up because another answered first is not counted.
- Tunnel rules: host routes plus `domain_tunnel4/6`; an address the tunnel cannot carry is removed from the answer. Direct rules: `throw` routes plus `domain_direct4/6`, still subject to the DNS-port drops.
- Precedence: hand-wired and local networks, then the user's rules, longest name first, then the VPN's domains, before any domain of the local network, however long, then "everything else". A learned address keeps its placement, except that a tunnel-ruled name takes one back from Direct.
- WireGuard `DNS =` search domains place every address; OpenVPN-pushed ones only local addresses.
- The journal stores the rules, not learned addresses. An address that names on both exits share uses the tunnel.

### Split DNS

`dns.split` (desktop default **This network**) or `dns.blockAppDns` starts the forwarder without rules.

- Order: user rules (exit and resolver), VPN-assigned names (tunnel), other VPNs' domains (their own servers or no one), this computer's search domains (direct), CNAME targets, reverse names by route plan, "everything else".
- Own servers come from resolved's `DNSEx` for every other link except other VPNs' (port 53, no loopback). Direct queries use sockets bound to that link with the session mark; `direct_dns4/6` admit only marked queries from root's sockets.
- The map's resolvers (`dns.resolvers`, `dns.assignments`, `dns.fallback`; `crates/core/src/domain/lookup.rs`): direct ones join `direct_dns4/6` and are asked on the link of the main table's best route, never another VPN's; tunnel ones get a host route. One that another VPN's networks hold is not asked.
- Block app DNS refuses the 16 hosts in `APP_DNS_HOSTS`.
- OpenVPN may swap the server's DNS for up to 16 of the user's (`dns.servers`); none usable is `dnsMissing`.

## Health checks

- Kernel link/address/route/rule, nftables and resolved signals trigger the full check at once (at most 4 per second); otherwise it runs every 5 s, with counters every second.
- Latency: a `. NS` query to the session's DNS through the tunnel every 5 s, 2 s timeout.
- Silence rules: [ARCHITECTURE.md section 6](ARCHITECTURE.md#6-when-the-server-stops-answering); OpenConnect's own: [Sessions](remote-access.md#openconnect).

## Journals and recovery

| | WireGuard | OpenVPN | Remote access |
|---|---|---|---|
| System | `/run/mastervpn/wireguard` | `/run/mastervpn/openvpn` | `/run/mastervpn/remote-access` |
| Lab | `/run/mastervpn-wireguard-lab` | `/run/mastervpn-openvpn-transport-lab` | `/run/mastervpn-remote-access-lab` |

- On `/run`, because the kernel objects they describe die at reboot.
- Intent is committed before each mutation, the kernel index before addresses. Atomic write: synced temp file, rename, directory sync. Locked, owner-only, 4 MiB, no keys or profile text.
- Cleanup verifies the link and table are gone before releasing the guard. Link DNS goes with the link: resolved is asked to revert it before and to confirm after, 5 s each, and if it does not answer, or the link had settings that are not ours, cleanup goes on and logs it. On failure the guard and journal stay, and the log says why.
- A restarted controller shows a saved session as Failed with cleanup required and never reconnects. Disconnect cleans up without secrets. Other boots, namespaces or owners are refused.
- SIGTERM removes the tunnel and keeps the guard. Lab recovery: `wireguard-lab --recover`, `openvpn-transport-lab --recover --owner <uid>`.

## systemd unit

`packaging/linux/mastervpn-network.service`, installed as `mastervpn.service` ([package rules](../packaging/linux/README.md)).

- Capabilities: `CAP_NET_ADMIN`, `CAP_SYS_PTRACE` (reads namespace links), `CAP_NET_BIND_SERVICE` (forwarder), `CAP_NET_RAW` (PPTP GRE), `CAP_BPF` ([app rules](#app-rules): loads and attaches one constant program), `CAP_SETUID` and `CAP_SETGID` (start `openconnect` as its own user, which has none of these), `CAP_KILL` (signal that process: root needs it for another user's, for the parent-death signal too), `CAP_SETPCAP` (only to take capabilities from helpers).
- No `User=`: a system service is root without it. With it, `NoNewPrivileges=` and any setting that systemd enforces with seccomp, systemd 255 and newer take `CAP_SETUID` from the service although the unit lists it.
- At start the controller logs each of these capabilities that its effective set lacks. A protocol that needs one is unavailable as `missingCapabilities`: AnyConnect, GlobalProtect and Fortinet need `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` and `CAP_KILL`, PPTP needs `CAP_NET_RAW`.
- Helpers start through `wireguard/process.rs`, which confines the child before exec; what it starts inherits that.

  | Helper | Capabilities kept (its bounding set) | `AF_UNIX` sockets |
  | --- | --- | --- |
  | `nft`, `ip`, `wg` | `CAP_NET_ADMIN` | No |
  | `xl2tpd` and its `pppd` | `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW` | No |
  | charon; PPTP's `pppd` and `pptp` | The same | Yes: VICI, and pptp's call manager |
  | `openconnect` and its relay | None | No: their channel is inherited |

  Permitted and effective start as the bounding set, inheritable and ambient empty. charon gives up all but `CAP_NET_ADMIN` itself and makes that one inheritable, so it and its hook show less than the table.

  A seccomp filter also refuses, with `EPERM`: `bpf`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, `kcmp`, `io_uring_setup`, calls of another architecture, and every `set*uid`, `set*gid` and `setgroups` call that names a user or group but root. An `openconnect` child is given its user and group before the filter, which leaves it and its relay only `AF_INET`, `AF_INET6` and `AF_NETLINK` sockets of the default protocol, TCP or UDP, and no TCP upper layer (`TCP_ULP`): the kernel sends for MPTCP and SMC from sockets that `meta skuid` may not match. `socketpair` stays, since `openconnect` hands its packets to the relay on one; such a datagram socket can still send to a local program's datagram address, such as the log's.
- Devices: `/dev/net/tun`, `/dev/ppp`, `/dev/ptmx`, `char-pts`. `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6`, `NoNewPrivileges`.
- Native system calls only; `@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap` fail with `EPERM` for the controller and its helpers.
- `RuntimeDirectoryPreserve=yes`, `Restart=on-failure` without a start limit, `KillMode=mixed`, `TimeoutStopSec=45`, `MemoryMax=256M`, `TasksMax=256`. Records are written by a thread with a queue of 1024; a full or slow journal loses them.
- `StateDirectory=mastervpn` (0700) holds the lockdown setting and the [edits' files](host-network.md#original-settings).
- Stopping while connected keeps the guard until start and Disconnect, or reboot.
- `mastervpn-lockdown.service`: oneshot `lockdown restore`, `DefaultDependencies=no`, before `network-pre.target`, wanted by `sysinit.target`; `CAP_NET_ADMIN` only, `AF_UNIX AF_NETLINK`, same system call deny-list. Does nothing while lockdown is off. The network waits for it, at most 90 s: it tries four times, the later ones without local networks. If it still fails, the unit is failed, the journal says that traffic is not blocked, and the network is open until the controller starts and tries again.

## OpenVPN engine

`experiments/openvpn` wraps OpenVPN 3 Core in a C ABI (`libmastervpn_openvpn`, ABI 17 in `crates/core/src/openvpn/abi.rs`). The controller links it with `openvpn-native` (`wireguard/openvpn/native.rs`). At start it compares the library's ABI version with its own; if they differ it logs both, does not offer OpenVPN and reports it as `engineNotLoaded`. The phone apps have a static build with other ways to approve a socket and hand over packets ([Android](android.md#openvpn)).

- **Pin**: [3.11.9](https://github.com/OpenVPN/openvpn3/tree/268396ca6762d0fbc29f3a5fa619765c3a664fa1), commit `268396ca6762d0fbc29f3a5fa619765c3a664fa1`, archive SHA-256 `ecf34812eca6f5b87a955e0b545c5d195d77a9808dfc985f0856ee32b1b4ecf6`.
- **Overlays**: [`core_overlay.cmake`](../experiments/openvpn/core_overlay.cmake) patches seven headers. A changed upstream hash stops the build. The patched copies are build outputs, written again when that file or an upstream header changes, and each carries that file's hash as a marker: [`core_overlays.hpp`](../experiments/openvpn/core_overlays.hpp) stops the compiler on a copy that is stale, unpatched or missing. A new overlay goes into `overlay_headers` and `core_overlays.hpp`.
  - `cliproto.hpp`: runs the push allowlist on decrypted control text. Core's pull filters match prefixes and rewrite `PUSH_UPDATE` first, so they cannot do this.
  - `clicreds.hpp`: a challenge response serves one TLS authentication; later ones need a server auth token.
  - `httpcli.hpp`: acts on a proxy's refusal once its header is complete, never offers NTLM, and replaces the proxy's words with fixed texts.
  - `proto.hpp`: when the server starts the next renewal, a key that is negotiated but still waiting takes over at once. Core alone keeps sending with the old one for 60 s, which a server that renews more often has dropped. The retired key, which Core also keeps, never returns. A server's requests for a renewal are taken at most every 2 s.
  - `reply.hpp`: refuses an HTTP version or status code above 999, whose digits upstream sums until an `int` overflows. Found by fuzzing.
  - `hwaddr.hpp`: returns no hardware address, so `push-peer-info` cannot send one.
  - `unicode.hpp`: fixes a heap over-read in `utf8_length()` on truncated UTF-8, found by fuzzing.
- **Boundary**: no C++ objects, exceptions or free text cross it. Sockets and the TUN descriptor are approved by the host only after it verifies the guard, routes and DNS; the TUN is raw-IP, single-queue, non-persistent.
- **Authentication**: password and certificates; static challenges (session not retried); dynamic CRV1 under the kept guard, continued on a fresh handle without resending the password. `AUTH_PENDING`: [web sign-in](#web-sign-in).

| Native failure | Code | Retried |
|---|---|---|
| Transport / peer timeout | `transport` / `peerUnreachable` | Yes |
| Proxy unreachable / server changed its settings | `proxyUnreachable` / `serverSettingsChanged` | Yes; the latter at once, up to three times a session |
| Proxy sign-in / proxy refusal | `proxyAuthenticationRejected` / `proxyRefused` | No |
| Credentials / certificate | `authenticationRejected` / `certificateRejected` | No |
| Web sign-in | `signInDisabled`, `signInUnsupported`, `signInPageRefused`, `signInTimedOut`, `signInRejected` | No |
| Setting / host policy | `unsupportedConfiguration` / `policyVerificationFailed` | No |
| Other | `engineFailed` | No |

### Web sign-in

The window on [Windows](windows.md#names) and [macOS](macos.md#openvpn) follows the same rules. A profile that allows it announces `IV_SSO=webauth,openurl`. On `AUTH_PENDING` the session waits up to 10 s for the page, which `crates/core/src/openvpn/web_sign_in.rs` checks, then shows its host in Status until `openSignIn` (`openvpn/session/web_sign_in.rs`).

- **Window** (`wireguard/sign_in.rs`): one transaction replaces the session's table with the same rules plus passes for TCP 443 to the sites' addresses and for port 53 to the network's DNS servers, the latter only for root's sockets with the session mark. The passes come after the drops for other VPNs. Under lockdown the session's own guard decides, as in any session.
- **Names**: a temporary TUN link `mvpw…` (192.0.0.8, no routes) holds systemd-resolved's routing domains for the sites. Its resolver (`names/sign_in.rs`) asks this network's DNS servers for the listed names only and adds an address to the guard before it answers; other names get SERVFAIL. Domains the local network advertises below a listed site go on this link too, since resolved asks only the longest match. Private and local addresses are dropped, and a name another VPN claims stays with that VPN.
- **End**: the ordinary guard is installed and verified before the tunnel is negotiated, and after a failure, timeout or Disconnect. The window is never journaled: its elements also carry a kernel timeout, and a controller that starts after a crash replaces a leftover table before it answers on its socket. Once the time is up, suspend included, the attempt ends as `signInTimedOut`, whatever the server said since.
- **Limits**: 512 addresses. It needs a DNS server on a network link, and fails with systemd-resolved's `DNSSEC=yes`.
- After the sign-in Core renews keys with the server's `auth-token`; without one the server asks again on the next connection.

Push allowlist ([`push_policy.hpp`](../experiments/openvpn/push_policy.hpp)); anything else halts the session. `PUSH_UPDATE` ends the attempt, and the retry fetches the new settings:

| Category | Accepted |
|---|---|
| Interface | `topology subnet`/`net30`, `ifconfig`, `ifconfig-ipv6`, `route-gateway`, `tun-mtu` 576–9000 (above 1600 lowered to it) |
| Routes | `route`, `route-ipv6`, `route-metric`, `redirect-gateway def1 ipv6 !ipv4` |
| DNS | `dhcp-option DNS/DNS6/DOMAIN/DOMAIN-SEARCH` or `dns server N address`; `block-outside-dns` |
| Crypto | AES-GCM, CHACHA20-POLY1305; SHA256/384/512; `key-derivation tls-ekm`; `protocol-flags`; `peer-id`; `ping`, `ping-restart`; `comp-lzo no`, `compress stub`/`stub-v2` |
| Auth | `auth-token`, `auth-token-user`, `push-continuation` |

Limits: 32 KiB per message, 128 KiB, 64 chunks and 512 options per negotiation. Profiles: inline material only, up to 8 remotes, no scripts or TAP; CBC/SHA1 only with [legacy consent](openvpn-import.md#legacy-encryption).

Build and test (cmake, g++, libasio-dev, liblz4-dev, libssl-dev, Rust):

```sh
cmake -S experiments/openvpn -B target/openvpn -DCMAKE_BUILD_TYPE=Debug
cmake --build target/openvpn --parallel 2
ctest --test-dir target/openvpn --output-on-failure
```

Sanitizers: a separate build with `-DMVP_OVPN_RUST_TEST=OFF` and `-fsanitize=address,undefined`. Fuzzing: `-DMVP_OVPN_FUZZ=ON` with Clang builds `openvpn_profile_fuzz` (Core's profile parser), `openvpn_push_fuzz` (`push_policy.hpp`, seeds in `fuzz-push-corpus`), `openvpn_proxy_fuzz` (Core's reader of HTTP proxy replies, `fuzz-proxy-corpus`) and `openvpn_packet_fuzz` (control packets up to TLS and data packets, `fuzz-packet-corpus`); CTest runs mutations of their seeds with any compiler. Linking the controller: [package guide](../packaging/linux/README.md#networking-controller-in-mastervpn-or-mastervpn-controller-alone).

License: Core is MPL-2.0 or AGPL-3.0 with an OpenSSL exception ([LICENSE.md](https://github.com/OpenVPN/openvpn3/blob/268396ca6762d0fbc29f3a5fa619765c3a664fa1/LICENSE.md)); keep its notices.

## VM smoke harnesses

Root on a disposable Ubuntu VM only. Each harness checks for private mount/network namespaces before changing anything.

```sh
sudo apt-get install wireguard-tools nftables systemd-resolved dbus iproute2 iputils-ping util-linux procps python3
cargo build -p mastervpn-service --locked
```

| Script (`scripts/linux/`) | Covers |
|---|---|
| `controller-smoke.py <service>` | IPC and authorization only |
| `wireguard-smoke.sh [service] [tests]` | WireGuard routes, guard, DNS leaks, retry, recovery, IPC, domain rules (`MASTERVPN_SMOKE_ONLY=domains`), desktop (`MASTERVPN_DESKTOP`) |
| `openvpn-session-smoke.sh <guard_lab> <service>` | OpenVPN against a local server: families, transports, challenges, bootstrap, domain rules, profile options and HTTP proxy (`MASTERVPN_SMOKE_ONLY=advanced`), web sign-in (`MASTERVPN_SMOKE_ONLY=sign-in`; its lockdown case needs a service built with `openvpn-native`) |
| `openvpn-live-smoke.sh <guard_lab> profile.ovpn` | A real OpenVPN server |
| `host-network-smoke.py run`, then `arm-reboot`, `after-reboot`, then `purge DEB` | [Edits of this computer's network](host-network.md) on a test link, against the installed package; needs NetworkManager and an SSH server |
| `remote-access-smoke.py` with `remote-access-peer.sh up` | Every protocol against servers in namespaces: leaks, split DNS, a NAT router, changing uplinks, a frozen controller ([cases](remote-access.md#qualification)) |
| `remote-access-smoke.py --server chr --router openwrt` with `independent-peer.py up` | The same against [servers and a router that are not ours](remote-access.md#independent-servers) |
| `openvpn-guard-smoke.sh`, `openvpn-tun-smoke.sh` | Socket approval; real TUN through Core |
| `desktop-lab.sh <controller> [desktop]` | Interactive lab desktop in a NAT'd namespace |

## System qualification on 2026-12-11

Packaged builds on Ubuntu 24.04, Ubuntu 26.04 and Debian 13 VMs:

- WireGuard and OpenVPN (VPN Gate) connected with DNS through the tunnel and the LAN reachable.
- IPv4-only selections blocked IPv6 at once; split tunnels left it alone.
- `AUTH_FAILED`, SIGKILL and `systemctl stop` all kept the guard until Disconnect.
- polkit refused SSH users and allowed the local user and a group rule.
- Upgrade while connected was refused; reboot started clean.

## Known gaps

- Without split DNS, local search-domain names are asked at the VPN's DNS, which rarely knows them.
- Blocked IPv6 also blocks IPv6 LAN hosts; an IPv6-only selection does not block IPv4.
- With `arp_filter=1` and local networks routed to the tunnel, Linux stops answering the gateway's ARP requests, so the connection can stall.
- Local network access covers networks attached at connect time.
- Apps with their own DNS-over-HTTPS bypass domain rules.
- No harness covers a real sleep: the `suspend` [case](remote-access.md#qualification) has not run.
- No endpoint re-resolution.
- No release signing key or repository hosting.
