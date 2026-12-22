# Per-app routing on Linux: proposed design

Written before the VM run. "Expected" statements come from source: Linux 6.8 and 7.0, nftables 1.0.6 to 1.1.7, Flatpak main, snapd 2.63. The [results table](README.md#results) decides.

## Recommendation

Keep the two slices. Replace the marking mechanism.

| Step | Planned | Proposed |
|---|---|---|
| Mark | nft marks packets of the slice, the kernel reroutes them | A `cgroup/sock_create` BPF program on the slice marks each new socket |
| Source address | Wrong without masquerade: chosen by `connect()` from the session's route | Right: the first lookup already carries the mark |
| Recognised in the guard by | `socket cgroupv2` | Mark, socket user and flow |

Reasons, all to be confirmed by the run:

1. `ip_route_me_harder` keeps the source address, so the planned design needs NAT for both families and conntrack.
2. Where the tunnel has no IPv6, `connect()` fails on the session's `unreachable` route before a packet exists, so an output chain never sees it.
3. An open connection switches exits when a packet rule is loaded, and dies. A socket's mark is set once.
4. `socket cgroupv2` is allowed only in prerouting, input and output (`nft_socket_validate`), and the guard is a postrouting chain. It would see only the mark in any case.
5. nft's JSON cannot express `socket cgroupv2` (`json_parse_socket_expr`), and its listing omits the level (`socket_expr_json`). The controller writes and verifies everything through JSON.
6. nft pins a cgroup by number. `other_vpn_rules` in `firewall.rs` already avoids cgroup matches for that reason.

The price is one more capability, `CAP_BPF`, and a small wrapper around `bpf(2)`. No group that the unit's system call filter denies contains `bpf`.

If the maintainers refuse `CAP_BPF`, the fallback is the nft design with masquerade. It needs a separate table written and verified in nft's native syntax, and has the limits of items 2 and 3.

## Slices

systemd nests slices at dashes: `mastervpn-direct.slice` is `mastervpn.slice/mastervpn-direct.slice`. The path is

```
user.slice/user-<uid>.slice/user@<uid>.service/mastervpn.slice/mastervpn-direct.slice     (level 5)
```

A slice that was started stays when its last app ends. Stopping it or logging out removes it, and a new one has a new ID. What that means differs by kind:

| Slice no longer matched | Direct app | Tunnel-only app |
|---|---|---|
| Effect | Uses the tunnel | **Goes direct in a split session** |
| Verdict | Safe | A leak |

So a tunnel-only app starts only after Status reports its slice in force, and the controller checks slices on its 5 s round and on cgroup removal. Between a removal and that check, apps started by other means are not covered. The UI must not call tunnel-only a kill switch.

## Rules

Marks: `0x6e000001` direct, `0x6e000002` tunnel-only. Rules compare all 32 bits, as the session's do; other software's marks stay masked.

| Software | Mark (mask) | Clash |
|---|---|---|
| MasterVPN session, lookups | `0x6d000000`–`0x6dffffff` | None: another high byte |
| Tailscale | `0x80000`, `0x40000` (`0xff0000`) | None: those bits are 0 in ours |
| wg-quick | `0xca6c` | None |
| NetworkManager's WireGuard | From `0xca6c` up, chosen per connection | None in practice |
| Mullvad | `0x6d6f6c65`, connection mark `0xf41` | None with ours. **Its mark and table lie inside the session's range** |
| kube-proxy | `0x4000`, `0x8000` (single bits) | It may add a bit to ours; the exact match then fails and the packet is blocked |
| Calico | `0xffff0000` by default | Overwrites ours; blocked |
| Docker | Marks inside its own namespaces only | None |

Policy rules, both families, protocol 253, before the session's rule at 10000 and after Tailscale's 5210–5270:

```
9990:  from all fwmark 0x6e000001/0xffffffff lookup main
9991:  from all fwmark 0x6e000001/0xffffffff unreachable
9992:  from all fwmark 0x6e000002/0xffffffff lookup 0x6e000002
10000: not from all fwmark M/0xffffffff lookup M                 (today)

table 0x6e000002:  default dev <tunnel> metric 100
                   unreachable default metric 4294967295
```

- 9991: without it, a direct app with no uplink route falls through into the tunnel.
- Tunnel-only needs its own table. The session's holds only the split networks, and a miss there continues in the main table.
- The unreachable default stays when the tunnel link goes, so the app gets an error and nothing goes direct.
- `foreign_rules` and `owns_rule` in `routing.rs`, and the desktop's `host_network.rs`, must know these rules.

In the session's guard table (`M` session mark, `U` the user's UID; additions marked `+`):

```
+ chain app_flows {
+   type filter hook output priority -150; policy accept;
+   meta mark 0x6e000001 meta skuid U ct mark set 0x6e000001
+ }
  chain egress {                                   # postrouting, 300
    loopback, transport, ipsec, neighbour discovery
+   meta mark 0x6e000001 oif <tunnel> drop
    tunnel accept
    DNS accepts and drops
    other VPNs: accepts and drops, Tailscale transport
+   meta mark 0x6e000001 ct mark 0x6e000001 accept
+   meta mark 0x6e000002 drop
    domain_direct, protected, domain_tunnel, blocked
  }
```

- After the DNS drops, so a direct app cannot send DNS outside the tunnel either.
- After the other VPNs' drops, so a blocked VPN stays blocked for it.
- The mark alone opens nothing (GRD-3): any holder of `CAP_NET_RAW` may set one. `meta skuid` alone would lose the data the kernel still sends after an app closes its socket; the flow mark keeps it. The packet needs both marks, and only a socket of `U` can start such a flow.
- Everything here can be written and listed in nft's JSON.

If `user+flow` fails in the run, use `user`, and state that transfers may be cut off at close.

## Answers per question

| | If as expected | Otherwise |
|---|---|---|
| **a** Rerouting | Sockets marked by BPF | See Recommendation |
| **b** Binding | Attach by directory descriptor after checking owner and file system. Compare the ID on each health check; attach again when it changed | If IDs were reused, detach on removal before anything else |
| **c** Levels | Everything below the slice counts, nothing beside it | Stop |
| **d** Sockets | An app keeps the exit its sockets were created with. "Restart the app" in the UI | If bpf moved open connections, drop the feature for running apps |
| **e** Trust | The boundary is the user, see below | A forged mark from another user that gets out: stop |
| **f** Launchers | One drop-in per chosen app, see below | Offer only what works; disable the rest in the picker |
| **g** IPv6 without a tunnel address | A direct app uses the uplink's IPv6, as it does without a VPN | Keep it blocked |
| **g** Replies | No mark on arriving packets is needed: the controller already refuses strict `rp_filter` | Restore the mark in prerouting from `ct mark` |
| **g** DNS | Follows the map, not the app. systemd-resolved sends the query, not the app | The same |
| **h** Lockdown without a session | A direct app is blocked. The standing guard gets no rule for apps | Stop |
| **h** Lockdown with a session | The session's guard decides, so a direct app gets out | Refuse app rules under lockdown |
| **i** Detection | Load the program and close it, load the rules with `nft --check`; report `appRules` only if both work | Also require a kernel version |
| **j** Cost | Not a factor. A route chain looks up again only packets whose mark, addresses or TOS it changed; with bpf none | The same |

What DNS following the map means: a direct app may get an address meant for the VPN's side (split-horizon names, CDN choice), and the VPN's resolver sees the names it looks up. The feature needs the line "Names are looked up as the map says".

## Flatpak and Snap

`flatpak run` always moves itself to `app-flatpak-<id>-<instance>.scope`; `snap run` moves itself to `snap.<snap>.<app>-<uuid>.scope` unless it is in one already. Neither names a slice, so both land in `app.slice`.

| Way | Verdict |
|---|---|
| A drop-in `<unit prefix>-.scope.d/*.conf` with `Slice=` in the user's runtime unit directory | Preferred. It also covers starts from the desktop's own menu |
| Moving the scope after start | Loses the first connections |
| Starting in a scope of the right name | Snap only |
| The controller matching scopes by name | No: any program of the user can take any name, and there is a race at each start |

Ordinary apps started from GNOME or KDE get `app-<desktop>-<id>-*.scope` or `app-<id>@*.service`, so the same drop-in can cover them. That needs its own check on both desktops.

## Versions

| | Kernel | nftables |
|---|---|---|
| `socket cgroupv2` | 5.13; correct inside a cgroup namespace since 6.11 | 0.9.9 |
| Setting the mark from `cgroup/sock_create` | 4.14 | No minimum of its own |
| `CAP_BPF` | 5.8 | |
| Route chains in the `inet` family | Used today (`mark_helpers`) | |

| Distribution | Kernel | nftables |
|---|---|---|
| Ubuntu 22.04 | 5.15 | 1.0.2 |
| Ubuntu 24.04 | 6.8 | 1.0.9 |
| Ubuntu 26.04 | 7.0 | 1.1.6 |
| Debian 12 | 6.1 | 1.0.6 |
| Debian 13 | 6.12 | 1.1.3 |
| Fedora 43, 44 | 7.3 (updates) | 1.1.3, 1.1.6 |

All of them carry both mechanisms. A system on cgroup v1 or the hybrid layout has neither, and must not report `appRules`.

## IPC

- `supportedFeatures` gains `appRules`.
- The three connect commands gain `appRules: { direct: bool, tunnelOnly: bool }`. No app name, unit name, path, UID or mark crosses the wire. Which apps those are stays in the desktop.
- `routing.appRules` in Status: for each kind `active` or `sliceMissing`. No app names.
- A new refusal, `appSliceMissing`, when a requested slice is not there at Connect.

The desktop starts both slices, connects, waits for `active`, and then starts apps.

## What the controller checks itself

1. The UID comes from the socket's peer credentials and is pinned for the session. UID 0 and system users cannot have app rules.
2. It builds the slice's path from that UID and fixed names.
3. It opens the directory without following links, on a cgroup2 file system, and requires that UID as its owner.
4. It attaches to that descriptor and keeps the cgroup's ID. The journal records the UID and kinds, nothing else.
5. Rules, table and guard additions are part of the session's plan: armed, verified, retried and removed with it.
6. It attaches the program without flags: the cgroup then holds only that one, a second attach replaces it, and it is detached without a descriptor. After a crash it keeps marking, which is what a tunnel-only app needs, and recovery replaces or removes it. Finding a `BPF_F_ALLOW_MULTI` program again would need `CAP_SYS_ADMIN`; a BPF link would vanish with the controller. The mark opens nothing without the session's rules.

## Threat model

| Attacker | Gains |
|---|---|
| Another local user | Nothing: cannot create or enter a cgroup in the slice, has another path, and its sockets have another UID |
| Another user's program with `CAP_NET_RAW` | Can set the mark, and is still blocked by the UID condition |
| A malicious program of the same user | **Can join the direct slice and bypass the VPN without anyone noticing**, while a session with direct apps runs. Today it could only disconnect, which shows |
| A compromised WebView | Can turn on app rules at the next Connect and start installed apps in a slice, if the desktop offers that as a command. It cannot name a path or command line |
| The VPN server, the local network | Nothing new. Direct apps are exposed to the local network's routes (TunnelVision), as without a VPN |
| Root | Out of scope |

User namespaces change nothing: an app in one keeps its cgroup, and `SO_MARK` needs a capability over the host's network namespace. A sandbox with its own network namespace has other sockets doing its traffic (`pasta`, `slirp4netns`), and those count by the cgroup they run in. Containers that run as subordinate UIDs on the host's network fail the UID condition and stay blocked. Members of the `docker` group are root.

The slices carry no rule unless the user chose at least one app of that kind. This keeps the third row away from everyone else.

## Checklist items to add

- **GRD-19** App rules open the guard only for packets with the direct mark in flows that a socket of the session's user began, after the DNS and other-VPN drops. The mark alone opens nothing. A direct app never uses the tunnel, and a tunnel-only app's packets leave only through it.
- **GRD-20** Lockdown's standing guard has no pass for apps.
- **IPC-7** A connect request says only whether each kind of app rule is wanted. The controller derives user and cgroup from the peer credentials and checks owner and file system.
- **RTE-5** App marks and their policy rules are the controller's own, exact, and verified with the session's.
- **LNX-4** The BPF program is constant, built into the controller, attached only to the two slices of the session's user, and detached at cleanup. `CAP_BPF` has no other use.
- **APP-10** Only the desktop's backend turns a chosen app into a command, from installed entries. The WebView passes an entry's ID.
- **PRV-1** names `CAP_BPF`. **GRD-3** names the flow mark. `security.md` accepts that programs of the same user can join a slice.

## Unknown until the run

- Everything marked "not yet run", first of all `a.bpf.*`, `g.bpf.user+flow.*` and `f.*.slice-by-drop-in`.
- Whether `bpf(2)` works under the unit's real sandbox. The harness runs as plain root.
- Sessions of the other engines, real Tailscale, and a whole-family guard.
- Drop-ins for apps started from GNOME and KDE menus, and D-Bus activated apps, whose first process may already run elsewhere.

## Decisions needed

1. `CAP_BPF` in the unit, or the nft design with its limits?
2. Is a silent bypass by the user's own programs acceptable while direct apps are in use?
3. A direct app under lockdown with a session: allowed, as direct destinations are today?
4. A direct app when the tunnel has no IPv6: uplink IPv6, or blocked?
5. A tunnel-only app after Disconnect: direct like everything else, or refused to start?
6. A tunnel-only app and the local network: through the tunnel, or as "Allow local network" says?
