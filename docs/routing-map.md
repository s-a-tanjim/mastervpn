# Routing map

One map serves every VPN profile. It lives in the desktop app (`apps/desktop/src/routing-plan.ts`, `views/Routing.tsx`, `views/RoutingGraph.tsx`); on Connect the app compiles it for the chosen profile and sends networks and domain rules to the controller. How the controller applies domain rules: [ARCHITECTURE.md, section 7](ARCHITECTURE.md#7-dns-and-domain-rules).

## Exits and destinations

- **Exits:** **Tunnel** (whichever VPN is connected), one exit per profile, and **Direct**.
- **Destinations** hold CIDRs, hostnames and [groups](routing-groups.md), and are wired to one exit or left unwired. **Everything else** is wired to an exit too.
- `example.com` matches the name and its subdomains; `*.example.com` matches subdomains only. A URL is read as its hostname and the path is ignored, with a note. A single label is refused except a brand top-level domain such as `microsoft` (every `*.microsoft` name; list in [routing groups](routing-groups.md)).
- One controller session runs at a time, so the map only decides what each profile gets when it is the one connected.

## What a profile gets

`projectMap(map, profileId)` turns the map into one profile's plan:

1. **Own wires.** If any destination or Everything else is wired to this profile, it uses only those wires plus Direct. Wires to Tunnel or to other profiles are ignored.
2. **Tunnel's wires.** Otherwise, if anything is wired to Tunnel, the profile takes Tunnel's wires plus Direct.
3. **Not on the map.** Otherwise the profile connects with its own routing.

Wires to a deleted profile are ignored; deleting a profile unwires them and moves Everything else to Direct if it pointed there.

## Apps

On Linux and Android, **Add app** puts chosen apps on the map as one row (`views/RoutingApps.tsx`, `RoutingMap.apps`). They leave the other way than Everything else: **Direct** while it uses a VPN, **Tunnel** while it goes direct. The row comes before every destination. How it is enforced: [Linux](linux-controller.md#app-rules), [Android](android.md#apps).

On Linux:

- Only apps opened with **Open** in the row are covered, and what they start. The exit is that of the saved map. Flatpak and Snap apps are covered however they are opened: saving writes a systemd drop-in for each to `~/.config/systemd/user`, and removing the app removes it.
- **Restart needed**: the app runs outside its slice. **Not applied**: the controller cannot find the slice. The desktop starts it and asks again at once and then every 5 s; the tag shows only if the first try did not help.
- An app that hands its work to a process that already runs (a single-instance app, a service started over D-Bus) is not covered while that process runs elsewhere. Entries that only do this, or need a terminal, cannot be opened here and are disabled in the list.
- Rootless containers (Podman, Docker) are not covered: they make their own units.
- DNS follows the map, not the app.

On Android apps need no start from here. While Everything else goes direct, a rule wired to a VPN is an error, and the profile's own routing applies to the apps.

On both:

- The row counts for every profile on the map, also for one that takes only the networks wired to it. Without `appRules` from the controller there is no **Add app**, the row of a map with apps only lets them be removed, and such a map is not offered on Connect ("App rules unsupported").

## This computer

The Direct exit opens into **This computer**: the default route and every network that leaves another way, each with its owner as a tag (kernel, DHCP, router, NetworkManager, static, Tailscale, Twingate, Docker, libvirt, unknown). Nothing is imported into the map. The list is read by `host_network.rs`; on Linux with NetworkManager, **Unlock** makes this computer's own connections [editable](host-network.md).

- **Source.** Linux: every routing table and policy rule, and systemd-resolved, else `/etc/resolv.conf`. Windows: the routing table, adapters and name resolution policy. macOS: the routing table and the dynamic store. Read without privileges.
- **Refresh.** When the page opens, on every network or session change, and when the window gains focus.
- **Left out.** Link-local, multicast and loopback networks, and a session's own entries. macOS does not say which tunnel is whose: a session's routes there show as unknown. Windows and macOS list the route to a session's server as an ordinary one.
- **Incomplete** means a limit was reached (2048 routes, 256 rules, 128 resolvers, 32 other VPNs) or something was unreadable.

**When you connect** compares each destination of the profile's plan now and after Connect (`host-routes.ts`). Rules are followed as the system does: by priority, then the longest prefix, then the metric. The lookup is that of ordinary application traffic: rules for marked traffic, or for a source address, an interface, another user or a port, are passed over. Networks of this computer that connecting moves have rows of their own; changed rows come first.

- On Linux a session's routes come before the main table, so an attached network inside a tunnelled one uses the tunnel. On Windows and macOS its own, longer route still wins and the guard blocks it. Either way, **Allow local network** keeps attached private networks as they are.
- A Linux rule with a priority below 10000 is tried before a session's, so what it decides does not change.
- A hostname shows its exit only. Nothing is looked up.

## Other VPNs

A VPN another program runs is an exit of its own, named after the program (**Tailscale**, **Twingate**, else **Other VPN (interface)**) with **Managed by …** under the name (`other-vpns.ts`, `views/OtherVpns.tsx`). Its networks are a read-only row above the map's destinations, because the system applies them first; opened, it lists them and the names its DNS answers, which the exit counts. Neither can be wired or edited.

- **Reachable while connected** is on by default and remembered per program, or per interface for an unknown one (`pyxis.blockedVpns`). Off, the exit is tagged **Blocked while connected**. At most 4 are kept reachable. One with more than 1024 networks, or an eighth of either family's Internet, is blocked: its switch is disabled and the tag says **Too wide**.
- An automatic connection keeps reachable only a VPN whose switch the window has shown and that was left on; never an unknown one on macOS, where the next VPN may get the same interface number. **New** tags one the first time it is shown; one that is too wide is not recorded until it no longer is.
- While connected the tags show what the session holds; a changed switch, or **Routes changed**, takes effect with the next connection.
- **When you connect** lists its networks with their own exit or Blocked. A blocked unknown VPN's networks follow the map where it sends them to the tunnel. The row's badge and wire say where most of its networks go, from the same rows.
- A Tailscale exit node, or other software that answers all DNS, claims Everything else: the row says what to turn off, **When you connect** shows only that, and Connect is disabled with the same sentence. So does any VPN that carries the Internet on macOS.
- Without `otherVpns` from the controller there is no switch, and the exits are tagged **Blocked while connected**.

## On a phone

The same map is drawn as areas (`views/phone/`): each exit is a box with its items as chips, and one wire per exit leaves "This phone". A tap picks a chip and a tap on another area moves it; "Edit" opens the item's sheet, and "Order" shows the order of the destinations. Both graphs share `use-routing-board.ts` and `use-routing-page.ts`. Connections, Settings and the dialogs are the desktop's.

## DNS lens

**Traffic | DNS** above the graph switches what the wires show; the choice is kept in `localStorage` (`pyxis.routingLens`). The DNS lens keeps the destinations and puts resolvers on the right (`dns-lens.ts`). A dashed wire follows the traffic: names in the tunnel are asked at the VPN's DNS, the others at this network's. A solid one was set by dragging its dot to a resolver, or with **Look up with** in the row's editor; dropped elsewhere, it follows the traffic again. The wires are saved with the map (`MapRule.resolver`, `RoutingMap.fallbackResolver`) and never change where traffic goes.

- **Resolvers:** the DNS of each VPN exit in use, this network's DNS (what the controller would use for names sent direct), **Blocked**, and other software's resolvers with the names they take, read-only. While connected, each server shows its lookups.
- **Add resolver** adds DNS servers of your own (`RoutingMap.resolvers`), asked through the tunnel or directly: IP addresses, port 53. Removing one lets its names follow their traffic.
- Names wired to **Blocked** do not exist. If a wired resolver fails, the lookup fails; no other one is asked.
- Automatic names and other software's names cannot be wired. A name on the map comes before other software's.
- **Block app DNS** is a row that applies to every connection. It is not part of the saved map, and is hidden when the controller does not report `blockAppDns`.
- **Lookup outside tunnel** tags a row whose traffic uses the tunnel but whose names are looked up outside it. **Lookup through the tunnel** tags the opposite.
- Without `dnsRoutes` from the controller the lens is read-only and draws every wire as following its traffic, which is what that controller does. A map with set wires is tagged **DNS routes unsupported** once, beside its saved state.
- A destination of networks only is dimmed; its tag says who answers reverse lookups for its addresses.

## Where does this go?

The search icon above the graph, or Ctrl+F, opens a field that takes a hostname, an address or a URL, lights its row, wire and exit or resolver in the lens in use, and prints the matching row, the resolver and the exit (`where-it-goes.ts`). Escape closes it and clears the question. For an address it adds what the computer does without the VPN. Nothing is looked up.

It answers for the connected VPN if that is on the map, else for the selected one. The order is the controller's: Block app DNS, the map's longest name (its resolver, and separately its exit), names the VPN assigned, other VPNs' names, this network's, then Everything else. `tests/fixtures/domain-routing.json` holds cases that this code and `crates/core/src/domain.rs` must both pass. A name that reaches a ruled name through a CNAME can differ in a session.

## Saving and connecting

`checkMap` compiles the map for every profile. A map can be saved when:

- no destination has a blocking problem (unreadable entry, the same entry typed on two exits or wired to two resolvers, a removed resolver, a limit exceeded);
- each resolver in use can be asked: through the tunnel, its servers lie in what the profile's tunnel carries; directly, they are neither the profile's DNS servers (or the ones that replace them) nor in a network wired to the tunnel;
- every profile with its own wires fits the map;
- if any profile follows Tunnel, at least one of them fits;
- at least one profile is on the map.

A profile fits when it has a tunnel address for each routed family, the networks lie inside its `AllowedIPs` (WireGuard), and for WireGuard its DNS servers are usable. A Tunnel follower that does not fit, while another does, just connects with its own routing.

On Connect, a map that names hostnames cannot be started when the controller does not report `nameRules`: the review shows "Name rules unsupported" and Connect is disabled until other traffic is chosen. The same goes for set resolvers without `dnsRoutes` ("DNS routes unsupported"), except a map that only sends every lookup through the tunnel. A map of networks only is still offered.

## Limits

| Limit | Value |
| --- | --- |
| Destinations on the map (`MAX_RULES`) | 48 |
| Destination or group name (`MAX_NAME`) | 40 characters |
| Text in one destination (`MAX_NETWORKS_TEXT`) | 4096 characters |
| Networks after compiling (`MAX_DESTINATIONS`) | 256 |
| Hostname patterns across both exits, and across resolvers (`MAX_PATTERNS`) | 8192 |
| Apps (`MAX_APPS`) | 64 |
| Added resolvers (`MAX_RESOLVERS`) | 8 |
| Servers per added resolver (`MAX_RESOLVER_SERVERS`) | 16 |

## Storage

- The map is saved in `localStorage` under `pyxis-routing-map`, on a phone also in `profiles.db`, as its web view writes to disk late. It holds no secrets. Unreadable data is ignored, never repaired.
- With nothing saved, the page shows a default map that reproduces each profile's own routing.
- An older per-profile record (`pyxis-routing`) is migrated once and removed on the next save. Several old plans become one map whose rules keep their profiles; their Direct rules then apply to every profile.
- The older setting for names sent direct (`direct` in `pyxis-routing-dns`) becomes wires to the VPN's DNS on the saved map, once. With no saved map it shows on the default one until a map is saved or removed.
- A map applies when a connection starts. The app records what each session was sent (`pyxis-routing-applied`). If the saved map now offers something different, the page says the profile is connected without this map.

Tests: `apps/desktop/src/routing-plan.test.ts`, `host-routes.test.ts`, `host-routing.test.tsx`, `other-vpns.test.tsx`, `routing.test.tsx`, `dns-lens.test.ts`, `where-it-goes.test.ts`, `tests/ui/routing.spec.ts`.
