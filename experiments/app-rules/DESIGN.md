# Per-app routing on Linux: design

Why the feature is built as it is. The measurements are in the [results](README.md#results); what the product does is in [linux-controller.md](../../docs/linux-controller.md#app-rules).

## Mechanism

| Step | Rejected: nft | Chosen: bpf |
|---|---|---|
| Mark | nft marks packets of the slice, the kernel reroutes them | A `cgroup/sock_create` BPF program on the slice marks each new socket |
| Source address | Wrong without masquerade: chosen by `connect()` from the session's route | Right: the first lookup already carries the mark |
| Recognised in the guard by | `socket cgroupv2` | Mark, socket user and flow |

Reasons, all measured:

1. `ip_route_me_harder` keeps the source address, so nft needs NAT for both families.
2. Where the tunnel has no IPv6, `connect()` fails on the session's `unreachable` route before a packet exists, so an output chain never sees it.
3. An open connection switches exits when a packet rule is loaded, and dies. A socket's mark is set once.
4. nft's JSON cannot express `socket cgroupv2`, and its listing omits the level. The controller writes and verifies everything through JSON.
5. nft pins a cgroup by number. `other_vpn_rules` in `firewall.rs` avoids cgroup matches for that reason.

The price is one more capability, `CAP_BPF`, and a small wrapper around `bpf(2)`. No group that the unit's system call filter denies contains `bpf`.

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

So the desktop asks the controller to ensure the slice before every start (`EnsureAppRules`), the controller looks for it at every full check (5 s, polled: an inotify watch would only shorten a wait the desktop never has), and Status compares the slice's ID live. Between a removal and the next check, apps started by other means are not covered.

Attaching to an ancestor that survives (`user-<uid>.slice`) with a program that compares the ancestor's ID to a map entry was rejected: the map entry goes stale exactly when the attachment would, and the program, its map and their checks are larger.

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

table 0x6e000002:  default dev <tunnel> metric 100      (and attached private networks, if allowed)
                   unreachable default metric 4294967295
```

- 9991: without it, a direct app with no uplink route falls through into the tunnel.
- Tunnel-only needs its own table. The session's holds only the split networks, and a miss there continues in the main table.
- The unreachable default stays when the tunnel link goes, so the app gets an error and nothing goes direct.
- A session has one mode, since the kinds are opposites: direct apps make sense where everything else is tunnelled, tunnel-only ones where it is not. Only that mode's rules exist.

In the session's guard table (`M` session mark, `U` the user's UID, `F` = `0x6e000000` with the session's own 24 bits; additions marked `+`):

```
+ chain app_flows {
+   type filter hook output priority -150; policy accept;
+   meta mark 0x6e000001 meta skuid U ct mark set F
+ }
  chain egress {                                   # postrouting, 300
    loopback, transport, ipsec, neighbour discovery
+   meta mark 0x6e000001 oif <tunnel> drop
    tunnel accept
    DNS accepts and drops
    other VPNs: accepts and drops, Tailscale transport
+   meta mark 0x6e000001 ct mark F accept                      (while the tunnel is up)
+   meta mark 0x6e000002 <attached private network> accept     (if allowed)
+   meta mark 0x6e000002 drop
    domain_direct, protected, domain_tunnel, blocked
  }
```

- After the DNS drops, so a direct app cannot send DNS outside the tunnel either.
- After the other VPNs' drops, so a blocked VPN stays blocked for it.
- The mark alone opens nothing (GRD-3): any holder of `CAP_NET_RAW` may set one. `meta skuid` alone would lose the data the kernel still sends after an app closes its socket; the flow mark keeps it. The packet needs both marks, and only a socket of `U` can start such a flow. `F` differs per session, so a flow of an earlier one passes nothing.
- Everything here can be written and listed in nft's JSON.

## Behaviour

| Case | Decision |
|---|---|
| Open sockets | An app keeps the exit its sockets were created with: "Restart needed" |
| Direct app, tunnel without IPv6 | Uses the uplink's IPv6, as without a VPN |
| Tunnel-only app, tunnel without IPv6 | No IPv6 |
| Tunnel-only app and the local network | As "Allow local network" says |
| DNS | Follows the map, not the app: systemd-resolved sends the query |
| Lockdown without a session | Apps are blocked like the rest; the standing guard knows none |
| Lockdown with a session | The session's guard decides, so a direct app gets out |
| Until the tunnel is up, and while reconnecting | A direct app is blocked like the rest, during a web sign-in too |
| After Disconnect | A tunnel-only app goes direct, unless lockdown is on |
| Replies | No mark on arriving packets is needed. Strict `rp_filter` would drop them, so the controller refuses it |
| Containers | Not covered. Podman's network helper (`slirp4netns`, `pasta`) stays where podman was started, and its sockets count by that: outside the slice they use the tunnel |
| Detection | The program loads at start, and cgroup v2 is the only hierarchy. `nft --check` proves nothing: it accepts what the kernel refuses |

What DNS following the map means: a direct app may get an address meant for the VPN's side (split-horizon names, CDN choice), and the VPN's resolver sees the names it looks up.

## Flatpak and Snap

`flatpak run` always moves itself to `app-flatpak-<id>-<instance>.scope`; `snap run` moves itself to `snap.<snap>.<app>-<uuid>.scope` unless it is in one already. Neither names a slice, so both land in `app.slice`.

| Way | Verdict |
|---|---|
| A drop-in `<unit prefix>-.scope.d/mastervpn.conf` with `Slice=` in `~/.config/systemd/user` | Chosen. It also covers starts from the desktop's own menu |
| Moving the scope after start | Loses the first connections |
| Starting in a scope of the right name | Snap only |
| The controller matching scopes by name | No: any program of the user can take any name, and there is a race at each start |

Ordinary apps started from GNOME or KDE get `app-<desktop>-<id>-*.scope` or `app-<id>@*.service`. They are not redirected: the desktop opens them itself, as a transient service in the slice, and uses those names only to notice an app that runs outside it.

Chromium and its relatives move themselves into a scope of their own and name the slice they were started in for it (`components/dbus/xdg/systemd.cc`), so they stay covered. That is from source, not measured.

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

- `supportedFeatures` has `appRules`.
- The three connect commands have `appRules`: `direct`, `tunnelOnly` or none. No app name, unit name, path, UID or mark crosses the wire. Which apps those are stays in the desktop.
- `EnsureAppRules` has no fields.
- Status has the mode and whether the slice is attached. No app names.
- Refusals: `appRulesUnavailable`, `appSliceMissing`, `appRulesOtherUser`.

## What the controller checks itself

1. The UID comes from the socket's peer credentials and is pinned for the session. UID 0 cannot have app rules.
2. It builds the slice's path from that UID and fixed names.
3. It opens the directory one step at a time without following links, on a cgroup2 file system, and requires that UID as its owner.
4. It attaches to that descriptor and keeps the cgroup's ID. The journal records the UID, the mode and the attached networks, nothing else.
5. Rules, table and guard additions are part of the session's plan: armed, verified, retried and removed with it.
6. It attaches the program without flags: the cgroup then holds only that one, a second attach replaces it, and it is detached without a descriptor. After a crash it keeps marking, which is what a tunnel-only app needs, and Disconnect removes it. Finding a `BPF_F_ALLOW_MULTI` program again would need `CAP_SYS_ADMIN`; a BPF link would vanish with the controller. The mark opens nothing without the session's rules.

## Threat model

| Attacker | Gains |
|---|---|
| Another local user | Nothing: cannot create or enter a cgroup in the slice, has another path, and its sockets have another UID |
| Another user's program with `CAP_NET_RAW` | Can set the mark, and is still blocked by the UID condition |
| A malicious program of the same user | **Can join the direct slice and bypass the VPN without anyone noticing**, while a session with direct apps runs. Today it could only disconnect, which shows |
| A compromised WebView | Can turn on app rules at the next Connect and start installed apps in a slice. It cannot name a path or command line |
| The VPN server, the local network | Nothing new. Direct apps are exposed to the local network's routes (TunnelVision), as without a VPN |
| Root | Out of scope |

User namespaces change nothing: an app in one keeps its cgroup, and `SO_MARK` needs a capability over the host's network namespace. A sandbox with its own network namespace has other sockets doing its traffic (`pasta`, `slirp4netns`), and those count by the cgroup they run in. Containers that run as subordinate UIDs on the host's network fail the UID condition and stay blocked. Members of the `docker` group are root.

No app rules exist unless the user chose at least one app. This keeps the third row away from everyone else.

The requirements are GRD-20, GRD-21, IPC-7, RTE-5, LIF-9, APP-10 and LNX-4 in the [security checklist](../../docs/security-checklist.md).

## Not measured here

- `bpf(2)` under the unit's sandbox, the other engines, and a whole-family guard: [`app-rules-smoke.py`](../../scripts/linux/app-rules-smoke.py) runs the real controller over WireGuard.
- Real Tailscale beside app rules; only its policy rules were present.
- `f.podman.network-private-outside`, ping, and user namespaces under AppArmor.
