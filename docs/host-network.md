# Editing this computer's network

On Linux with NetworkManager, **This computer** on the routing page can edit this computer's own connections: static routes, metric, "never default", DNS servers and search domains, each for IPv4 and IPv6. The controller makes every change (`crates/service/src/host_network/`); types, limits and checks are in `crates/core/src/host_edit.rs`. Feature: `hostNetwork`.

## What can be edited

Active connections of type Ethernet, Wi-Fi, mobile broadband, bond, bridge and VLAN, with the methods `auto`, `dhcp` and `manual`. Never edited: ports of a bond or bridge, VPN, WireGuard and TUN connections, unsaved and externally created ones, and interfaces of MasterVPN, recognised VPNs, Docker and libvirt.

| Setting | Limit |
|---|---|
| Connections listed, and changed at once | 16 |
| Static routes | 32 per IP version. No default route or large part of one, loopback, link-local or multicast. A gateway must be on the connection's own networks |
| Metric | 1 to 65535, or automatic |
| DNS servers, search domains | 8 and 16 per IP version |

Routes with options MasterVPN does not edit are listed read-only and kept. More than 64 routes in one IP version make it read-only.

## NetworkManager settings

Settings are read with `GetSettings`, which leaves secrets out; `GetSecrets` is never called. An edit starts from the current settings, changes the keys below, and passes everything else back untouched, so NetworkManager keeps the secrets it has.

| | Keys |
|---|---|
| Read | `connection`: `id`, `uuid`, `type`, `master`, `controller`, `slave-type`, `port-type`. `ipv4`, `ipv6`: `method`, `gateway`, `address-data`, and the written ones |
| Written | `ipv4`, `ipv6`: `route-data`, `never-default`, `route-metric`, `dns-data` or `dns`, `dns-search`, `ignore-auto-dns`. The old spellings `routes`, `addresses` and `dns` are dropped where the new one is present |

The saved connection is written with `Update`, and the device takes it over with `Reapply`, without going down.

## Unlock

- polkit action `app.mastervpn.host-network`: `auth_admin_keep` at the active local session, `no` elsewhere. The desktop shows the password dialog; the controller never prompts.
- The controller asks polkit and logind on every command. It requires the caller's own, active, local session whatever a polkit rule says. Root needs neither.
- An unlock belongs to one process (PID and start time) and lasts 5 minutes. It ends on Lock, when the window hides, when the process exits, when the session is left and when the controller stops. One password entry unlocks one process, once: used ones are kept for an hour in `/run/mastervpn/host-network`, also across a controller restart.
- Everything but Unlock and Lock is refused without it, reading included.

## Review, apply, keep

1. **Preview** validates the wanted settings and answers with the lines that change and a review ID.
2. **Apply** takes only that ID. It works once, for the process it was given to, and is refused (`staleReview`) when an editable setting or the interface changed since, and when less than 35 s of the unlock are left.
3. The previous values are on disk before the first write. A change to several connections applies to all or none.
4. **Keep** within 30 s, or the controller reverts: also with the app closed, and after a crash, restart or reset of the computer, when it starts again. Stopping the controller reverts at once. A connection changed only in memory meanwhile (`nmcli connection modify --temporary`) is still reverted while it holds what was written, which also saves its other in-memory changes; otherwise it is named as not restored, keeps its original, and the change ends.

One change waits at a time. No change is made while a session, its retained guard or its recovery exists (`busy`). Connect is refused (`hostChangePending`) while a change waits, and for up to 30 s while a revert fails; the controller goes on trying after that, but not beside a session.

## Original settings

Before a connection's first edit the controller saves its addresses and editable settings. The file also holds the computer's routes and rules from when it was made, for reference. An entry is never overwritten. It goes when an unkept change is reverted and the connection has its original settings again.

**Restore original** puts the editable settings back, as a change to keep. `sudo /usr/lib/mastervpn/mastervpn-service restore-host-network` does it at once, with or without a running controller. Where nothing differs from the original, both change nothing and succeed. Both name the edited connections that no longer exist, [cannot be edited](#what-can-be-edited) any more, or have an IP version switched off that the saved originals hold; if there are none, the command also deletes the saved originals, and refuses until there is a new edit. Without a controller it first reverts a change nobody kept; if that was the only edit, it is done.

| File in `/var/lib/mastervpn/host-network` (0700) | Holds |
|---|---|
| `pending.json` (0600) | The previous values of an unkept change |
| `original.json` (0600) | The edited connections' settings from before their first edit |

An `original.json` of version 1, which only unreleased builds wrote, may hold every connection of the computer. Which of them were edited cannot be told, so all count as edited.

Removing the package reverts an unkept change and keeps the other edits. Purging it keeps them too, with this directory, and says where it is: install MasterVPN again and run the command above to undo them. They are used only if they are root's alone.

## With the guard and lockdown

- A session's routes are in their own table, looked up before the main one, so a static route does not take traffic out of the tunnel.
- Lockdown's local networks come from the interfaces' addresses, not from routes, so an edited route opens nothing in it. Edits are allowed while lockdown is on.
- DNS servers set here are this computer's DNS servers. Lockdown lets the controller look up VPN server names at them, and split DNS sends direct names to them, exactly as with servers DHCP announces. Search domains count as names of this network under split DNS.

## Windows and macOS

View-only: the controller answers `networkingUnavailable` and does not report the feature.
