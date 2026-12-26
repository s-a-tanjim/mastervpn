# Per-app routing on Linux: the spike

Throwaway measurements for the feature "this app goes direct, that app always uses the VPN"; not product code. `spike.py` answers the questions below in a disposable VM. [DESIGN.md](DESIGN.md) is the design that followed.

**Outcome:** BPF, with the guard's `user+flow` condition. It is the only combination that passes every row about a direct app.

Run in a VM with Ubuntu 24.04.5 (snapd 2.78, Flatpak 1.14.6, podman 4.9.3): 136 PASS, 27 FAIL, 32 INFO, no harness error. The "Expected" column was written before, from kernel, nftables, Flatpak and snapd source. Bold results are failures or differ from it.

## Method

Two mechanisms are compared, because reading the source already casts doubt on the planned one:

- **nft**, the plan: `socket cgroupv2` in a route-type output chain marks the packets of a slice, and the kernel looks the route up again. The app's `connect()` has already chosen its source address by then, so a NAT rule has to replace it.
- **bpf**: a four-instruction `cgroup/sock_create` program attached to the slice sets the mark on the socket when the app creates it. The first route lookup already sees the mark, so nothing is rerouted or translated.

The harness builds, in the VM's own network namespace (that is where a user's apps run):

- Two exits in namespaces, a veth link ("uplink") and a WireGuard tunnel over that link ("tunnel"). Both hold the same four server addresses. A server answers with its exit's name and the source address it saw.
- The session's guard, table and rules, in the shape and order of `wireguard/firewall.rs`, `firewall/standing.rs`, `wireguard/routing.rs` and `core/src/other_vpn.rs`. They are cut down to four documentation networks that stand for the Internet, so the VM stays reachable.
- Two users with lingering managers. Apps are services and scopes of those managers, started with `systemd-run --user`.

Evidence is what the server saw plus packet sockets on both links, which show every probe that left and its source address.

Not reproduced: whole-family drops, OpenVPN, IKEv2, L2TP and PPTP, the domain-rule sets, and a real Tailscale. Exclude mode compiles to tunnel prefixes like a split session, so the split rows cover it.

The guard can recognise a direct app's packet in several ways, which are compared too. The second part of some row names says which:

- **cgroup**: the output chain matches `socket cgroupv2` and drops anyone else's packet with the app marks; the guard then accepts the mark.
- **user**: the guard accepts the mark from sockets of the session's user.
- **user+flow**: the output chain notes the flow (`ct mark`) when a socket of the session's user sends a marked packet; the guard accepts the mark on noted flows.

## Running it

Root, in a VM without a MasterVPN session, lockdown or another VPN. On Ubuntu 24.04:

```sh
sudo apt-get install -y nftables wireguard-tools iproute2 iputils-ping util-linux systemd-resolved python3 libpam-systemd dbus-user-session
sudo apt-get install -y flatpak busybox-static file bubblewrap podman uidmap passt   # optional, for sections f and e
sudo python3 spike.py run            # add --download-base to let the Snap check fetch a base snap
sudo python3 spike.py clean          # only after a crash; a run cleans up by itself
```

Each line is `PASS`, `FAIL` or `INFO`, the question, and its evidence. `FAIL` is an answer, not an error. Exit status 2 means the harness itself broke, and the sections it names have no complete answer. `run binding guard` runs single sections; `list` names them.

The harness refuses to start outside a VM, beside a `mvpn_` table, an unknown policy rule, or routes in its test networks. It creates the users `apprules1` and `apprules2`, the links `arsup0` and `arswg0`, the namespaces `arsuplink` and `arstunnel`, two nftables tables, its own policy rules, and a Snap named `app-rules-spike`, and removes them all.

## Results

`<m>` stands for both mechanisms, `nft` and `bpf`. Rows ending in v4 and v6 are asked for each family.

### a. Rerouting (`reroute`)

| Question | Expected | Result |
|---|---|---|
| `control.plain-app-uses-tunnel` | PASS | PASS |
| `a.nft-without-nat.{tcp,udp}` | FAIL: leaves the uplink with the tunnel's address (`ip_route_me_harder` keeps `saddr`) | **FAIL**: left the uplink with the tunnel's address, timed out |
| `a.nft.{tcp,udp,udp-unconnected,ping,raw}` with masquerade | PASS | PASS; ping unmeasured (`EACCES`, the VM's `ping_group_range` is empty) |
| `a.bpf.{tcp,udp,udp-unconnected,ping,raw}` | PASS | PASS; ping unmeasured, as above |
| `a.*.others-keep-tunnel` | PASS | PASS |

### b. What the rule is bound to (`binding`)

| Question | Expected | Result |
|---|---|---|
| `b.loads-before-slice-exists` | FAIL: nft resolves the path with `stat` while parsing | **FAIL**: `cgroupv2 path fails: No such file or directory` |
| `b.slice-outlives-its-last-app` | PASS: seen with systemd 259 on a desktop | PASS: the same id |
| `b.<m>.fresh-rule-matches` | PASS | PASS |
| `b.<m>.recreated-slice-not-direct` | PASS: a stale id matches nothing | PASS |
| `b.<m>.stale-rule-is-visible` | PASS: nft lists a number in place of the path | PASS |
| `b.<m>.reload-matches-again` | PASS | PASS |
| `b.<m>.new-login-not-direct` | PASS | PASS |
| `b.<m>.recreated-tunnel-only-slice` | FAIL: for a tunnel-only app "matches nothing" means direct | **FAIL** for both: left by the uplink |
| `b.socket-of-a-removed-slice` | INFO: still matched, since the socket holds its cgroup | Still matched |
| `b.ids-are-not-reused` | PASS | PASS: 3000 ids for 3000 cgroups |

### c. Levels (`levels`)

| Question | Expected | Result |
|---|---|---|
| `c.slice-path` | INFO: `…/mastervpn.slice/mastervpn-direct.slice`, level 5 | As expected |
| `c.<m>.includes-{service,nested-slice,scope}` | PASS | PASS |
| `c.<m>.excludes-{common-prefix,parent-slice,other-user,same-tail}` | PASS | PASS |

### d. Sockets (`sockets`)

| Question | Expected | Result |
|---|---|---|
| `d.<m>.process-can-move-in` | PASS | PASS |
| `d.<m>.socket-from-before-the-move` | INFO: tunnel; a socket keeps the cgroup it was created in | Tunnel |
| `d.<m>.socket-from-after-the-move` | PASS | PASS |
| `d.<m>.inherited-over-exec` | PASS | PASS |
| `d.<m>.passed-out-of-the-slice`, `passed-into-the-slice` | INFO: uplink, tunnel | Uplink, tunnel: the creator's exit |
| `d.<m>.open-connection-stays-put` | nft FAIL: it switches exits and dies; bpf PASS | nft **FAIL** (`ECONNRESET`); bpf PASS |
| `d.<m>.no-tunnel-address-on-uplink` | bpf PASS; nft depends on whether conntrack already knew the flow | PASS for both |

### e. Who gets matched (`trust`)

| Question | Expected | Result |
|---|---|---|
| `e.other-user-cannot-{make-a-cgroup-in-it,move-itself-in,move-others}` | PASS | PASS (`EACCES`) |
| `e.slice-owner` | INFO | The user |
| `e.nft.cgroup.forged-mark-*`, `e.bpf.{cgroup,user,user+flow}.forged-mark-*` | PASS | PASS |
| `e.ping-can-set-the-mark` | INFO: varies with the ping version | No, with Ubuntu 24.04's ping |
| `e.<m>.{unshare,bwrap}-in-the-slice-stays` | PASS, or INFO where AppArmor forbids user namespaces | Unmeasured: AppArmor forbade the user namespace |
| `e.<m>.{unshare,bwrap}-outside-cannot-mark` | PASS: `SO_MARK` needs a capability over the network namespace | Unmeasured, for the same reason |

### f. Flatpak, Snap, containers (`launchers`)

The Flatpak app and its runtime are built on the spot around busybox; nothing is downloaded. The Snap is built on the spot too and needs a base snap (`core24`, `core22`, `core20` or `core18`).

| Question | Expected | Result |
|---|---|---|
| `f.flatpak.started-in-the-slice` | FAIL: `flatpak run` always makes its own scope | **FAIL**: `app.slice/app-flatpak-….scope` |
| `f.flatpak.own-scope-of-its-name` | FAIL | **FAIL** |
| `f.flatpak.attached-after-start` | PASS for connections made after the move | PASS: the earlier connection stayed in the tunnel |
| `f.flatpak.slice-by-drop-in` | PASS | PASS |
| `f.snap.started-in-the-slice` | FAIL | **FAIL**: `app.slice/snap.….scope` |
| `f.snap.own-scope-of-its-name` | PASS: `snap run` keeps a scope that carries its name | PASS |
| `f.snap.attached-after-start` | PASS for connections made after the move | PASS: the earlier connection stayed in the tunnel |
| `f.snap.slice-by-drop-in` | PASS | PASS |
| `f.podman.network-host` | FAIL: podman makes its own scope | **FAIL**: tunnel |
| `f.podman.network-private` | FAIL: podman makes its own scope | **Differs**: uplink. Podman's network helper stays in the slice, and its sockets carry the traffic |
| `f.podman.network-private-outside` | PASS: tunnel | Not measured: added after the run |
| `f.scope-ids-in-a-set` | PASS | PASS |

If a launcher is reported as `INFO`, check by hand: start the app with `systemd-run --user --slice=mastervpn-direct.slice flatpak run <app>` (or `snap run <app>`) and read `/proc/<pid>/cgroup` of its process.

### g. Today's guard and routing (`guard`)

| Question | Expected | Result |
|---|---|---|
| `g.<m>.guard-drops-without-accept` | PASS: the `protected` rule drops it | PASS |
| `g.<m>.v6-when-tunnel-has-none` | nft FAIL: `connect()` meets the session's unreachable route before any packet exists; bpf PASS | nft **FAIL** (`EHOSTUNREACH`); bpf PASS |
| `g.<m>.v6-of-others-stays-blocked` | PASS | PASS |
| `g.<m>.own-dns-refused-{tcp,udp}` | PASS | PASS |
| `g.<m>.lookup-by-mark` | INFO | Uplink, with the uplink's address |
| `g.<m>.direct-app-to-split-net` | PASS | PASS |
| `g.<m>.split.plain-app-direct`, `tunnel-only-app`, `tunnel-only-udp`, `direct-app` | PASS | bpf PASS. nft **differs**: `tunnel-only-app` and `tunnel-only-udp` left by the tunnel and timed out, v4 and v6 |
| `g.<m>.split.outside-allowed-ips` | PASS: an error, nothing direct | PASS (`EHOSTUNREACH`) |
| `g.<m>.split.tunnel-only-without-tunnel` | PASS: an error, nothing direct | PASS |
| `g.<m>.direct-while-tunnel-is-down` | PASS | PASS |
| `g.<m>.cgroup.data-after-close` | PASS | PASS |
| `g.<m>.user.data-after-close` | FAIL: a closed socket has no owner to match | **FAIL** for both: the server never got the end |
| `g.bpf.user+flow.data-after-close` | PASS | PASS |
| `g.<m>.cgroup.inbound-to-a-direct-app` | FAIL: a SYN-ACK has no full socket, and `socket cgroupv2` needs one | **FAIL** |
| `g.nft.user.inbound-to-a-direct-app` | FAIL: the SYN-ACK is never marked | **FAIL** |
| `g.bpf.{user,user+flow}.inbound-to-a-direct-app` | PASS: `meta skuid` looks through to the listener | PASS |
| `g.<m>.<auth>.reset-without-a-socket` | INFO: only bpf with user+flow sends it out by the uplink | As expected |
| `g.<m>.rp_filter-{2,1}` | INFO: works; replies dropped | As expected |
| `g.no-route-does-not-mean-tunnel` | PASS | PASS |
| `g.dns-follows-the-map`, `g.then-connects-direct` | PASS; INFO | PASS: systemd-resolved is the sender; uplink |

### h. Lockdown and other marks (`lockdown`)

| Question | Expected | Result |
|---|---|---|
| `h.<m>.lockdown-without-session` | PASS: blocked | PASS |
| `h.<m>.lockdown-with-session` | PASS: the session's guard decides | PASS |
| `h.<m>.beside-tailscale-rules`, `tailscale-rules-others` | PASS | PASS |
| `h.marks-do-not-collide` | PASS | PASS |

### i. Versions and detection (`floor`)

| Question | Expected | Result |
|---|---|---|
| `i.versions` | INFO | Ubuntu 24.04.5, kernel 6.8.0-155, nftables 1.0.9, systemd 255 |
| `i.check-accepts` | PASS | PASS |
| `i.check-asks-the-kernel` | PASS: `socket` is refused in postrouting | **FAIL**, which differs: accepted. `--check` cannot detect support |
| `i.check-changes-nothing` | PASS | PASS |
| `i.json-writes-the-match` | FAIL: nft's JSON parser has no `cgroupv2` key | **FAIL**: `Invalid socket key value` |
| `i.json-writes-the-flow-mark` | PASS | PASS |
| `i.json-lists-the-level` | FAIL | **FAIL**: the level is missing |
| `i.bpf-loads` | PASS | PASS |

### j. Cost (`cost`)

| Question | Expected | Result |
|---|---|---|
| `j.nft.lookups-of-matched-packets` | INFO: at least one per datagram | 100 for 50 datagrams |
| `j.nft.lookups-of-other-packets`, `j.bpf.*` | INFO: none beyond the first | None |

## What each outcome means

| Outcome | Consequence |
|---|---|
| `a.bpf` and `d.bpf` pass | Mark sockets, not packets. No NAT, no rerouting, no exit change under an open connection. |
| `a.bpf` fails, `a.nft` passes | The plan works only with masquerade, and with the limits of the nft rows in d and g. |
| Both fail | No feature on this design. |
| A `forged-mark` row fails | That way of recognising packets in the guard is out, whatever else it passes. |
| `b.<m>.recreated-slice-not-direct` or an `excludes` row fails | Stop: traffic of something else would go direct. |
| `b.<m>.recreated-tunnel-only-slice` fails | Tunnel-only apps may start only after the controller confirms the slice, and need a watch on it. |
| `i.json-writes-the-match` fails | The controller cannot write or verify a `socket cgroupv2` rule through its JSON path. |
| `f.*.slice-by-drop-in` passes | One mechanism covers apps started from any menu, Flatpak and Snap included. |
| `f.*` all fail for a launcher | The app picker disables apps of that kind. |
| `h.<m>.lockdown-without-session` fails | Stop. |
