# Routing map

One map serves every VPN profile. It lives in the desktop app (`apps/desktop/src/routing-plan.ts`, `views/Routing.tsx`); on Connect the app compiles it for the chosen profile and sends networks and domain rules to the controller. How the controller applies domain rules: [ARCHITECTURE.md, section 7](ARCHITECTURE.md#7-dns-and-domain-rules).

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

## Saving and connecting

`checkMap` compiles the map for every profile. A map can be saved when:

- no destination has a blocking problem (unreadable entry, the same entry typed on two exits, a limit exceeded);
- every profile with its own wires fits the map;
- if any profile follows Tunnel, at least one of them fits;
- at least one profile is on the map.

A profile fits when it has a tunnel address for each routed family, the networks lie inside its `AllowedIPs` (WireGuard), and for WireGuard its DNS servers are usable. A Tunnel follower that does not fit, while another does, just connects with its own routing.

On Connect, a map that names hostnames is not offered when the controller does not report `nameRules` (Windows, macOS); the review shows "Name rules unsupported". A map of networks only is still offered.

## Limits

| Limit | Value |
| --- | --- |
| Destinations on the map (`MAX_RULES`) | 48 |
| Destination or group name (`MAX_NAME`) | 40 characters |
| Text in one destination (`MAX_NETWORKS_TEXT`) | 4096 characters |
| Networks after compiling (`MAX_DESTINATIONS`) | 256 |
| Hostname patterns across both exits (`MAX_PATTERNS`) | 8192 |

## Storage

- The map is saved in `localStorage` under `mastervpn-routing-map`. It holds no secrets. Unreadable data is ignored, never repaired.
- With nothing saved, the page shows a default map that reproduces each profile's own routing.
- An older per-profile record (`mastervpn-routing`) is migrated once and removed on the next save. Several old plans become one map whose rules keep their profiles; their Direct rules then apply to every profile.
- A map applies when a connection starts. The app records what each session was sent (`mastervpn-routing-applied`). If the saved map now offers something different, the page says the profile is connected without this map.

Tests: `apps/desktop/src/routing-plan.test.ts`, `routing.test.tsx`, `tests/ui/routing.spec.ts`.
