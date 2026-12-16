# Routing map: one map for every VPN profile

Status: implemented 2026-12-11 in the desktop frontend. No controller, IPC or Rust change. Checked with the unit and browser tests only; not yet tried in the packaged app.

## Why

Today each profile has its own routing map (`localStorage["mastervpn-routing"]`, keyed by profile id). A user with several profiles must redraw the same map for each, and the map cannot say "this network goes through Work, everything else through Japan".

After this change there is **one** map. Its exits are the generic **Tunnel** (whichever VPN is connected), **one exit per profile**, and **Direct**.

## Not in scope

- Two VPNs connected at the same time. The controller serves one session: v1 is limited to one active VPN tunnel per machine. The map is drawn so it can describe that later; this change only decides what each profile gets when it is the one connected.
- Any change to `compileRouting`'s routing maths, to connect requests, or to the controller.

## Model

`apps/desktop/src/routing-plan.ts`

```ts
export const TUNNEL = "tunnel"; // generic: whichever VPN is connected
export const DIRECT = "direct";
/** TUNNEL, DIRECT, or a profile id (a UUID, so it never equals the other two). */
export type ExitId = string;

export type MapRule = { id: string; name: string; networks: string; exit: ExitId | null };
export type RoutingMap = { fallback: ExitId; rules: MapRule[] };
```

`RoutingPlan`, `RoutingRule`, `Exit` (`"tunnel" | "direct"`) and `compileRouting(plan, summary)` stay as the **per-profile** form. A `RoutingPlan` is already a valid `RoutingMap`, which is what makes a single old saved plan migrate unchanged.

### What a profile gets (projection)

`projectMap(map, profileId): { via: "profile" | "tunnel"; plan: RoutingPlan } | null`

1. **Own wires.** If any rule's `exit`, or `fallback`, is this profile's id, the profile uses only its own wires: its id becomes `tunnel`, `DIRECT` stays `direct`, unwired rules stay unwired, rules wired to `TUNNEL` or to another profile are dropped, and `fallback` is `tunnel` only when it is this profile's id, otherwise `direct`. `via: "profile"`.
2. **Generic wires.** Otherwise, if any rule or `fallback` is wired to `TUNNEL`: `TUNNEL` becomes `tunnel`, `DIRECT` stays, unwired stay, rules wired to any profile are dropped, `fallback` is `tunnel` only when it is `TUNNEL`. `via: "tunnel"`.
3. **Not on the map.** Otherwise `null`: the profile connects with its own routing, exactly as a profile without a saved map does today.

The rule users are told: *Tunnel applies to every VPN that has no wires of its own. A destination wired to a VPN that is not the connected one is ignored.*

Exits that name a profile which is not in the profile list are treated as unwired (dropped in every projection); nothing is rewritten because of them.

### Checking the whole map

`checkMap(map, profiles): MapCheck`

```ts
export type ProfileUse =
  | { kind: "own" } // not on the map: the profile's own routing
  | { kind: "map"; via: "profile" | "tunnel"; plan: RoutingPlan; compiled: CompiledRouting };
export type MapIssue = RoutingIssue & { profile?: string }; // profile id, on fit problems
export type MapCheck = { issues: MapIssue[]; uses: Record<string, ProfileUse>; valid: boolean };
```

Issues are collected from:

1. A pass over every rule, whatever it is wired to: empty, unreadable entry, URL path note. Extract this from `compileRouting` into a helper both use, so `compileRouting` keeps emitting the same issues in the same order.
2. `compileRouting` of each on-map profile's projection. `compileRouting` marks profile-fit problems with a new `fit: true` on `RoutingIssue`: no tunnel address for a family, outside AllowedIPs, "Nothing is wired to the tunnel" (only when the tunnel has neither networks nor names), and for WireGuard "This profile has no DNS server" or a DNS server outside AllowedIPs or without a tunnel address of its family. A names-only map is valid: the controller routes the tunnel's DNS servers itself. Fit issues get `profile: <id>`; an issue targeted at `"tunnel"` from a `via: "profile"` compile is retargeted to that profile's id (its exit card). Everything else is deduplicated by target and message.
3. A non-blocking note on a node whose exit names a missing profile: "Its VPN profile was removed. Wire it to another exit."
4. A non-blocking note on `TUNNEL` when something is wired to it but every profile has its own wires: "No VPN uses this. Each one has its own wires."

Saving (`valid`) requires:

- no blocking issue that is not a fit problem;
- every `via: "profile"` profile compiles valid (the user wired it on purpose, so it must work);
- if any profile is `via: "tunnel"`, at least one of them has no blocking fit problem;
- at least one profile is on the map ("Nothing is wired to the tunnel" otherwise).

A map that names domains is not offered on Connect when the controller does not report `nameRules` (Windows, macOS): sending it without them would move traffic. The connect dialog and the Routing page's "When you connect" card show the tag "Name rules unsupported"; a map of networks only is still offered. Editing and saving the map do not depend on the controller.

A fit issue's `blocking` in `MapCheck.issues` says whether it blocks saving under these rules. A `via: "tunnel"` profile that does not fit while another does is not blocking: that profile is simply not offered the map and connects with its own routing (the connect dialog already says so).

### Other functions

- `defaultMap(profiles)`: the map that reproduces every profile's own routing, shown while nothing is saved. One profile: `defaultPlan(summary)` unchanged. Several: each split WireGuard profile gets a rule `"<name> networks"` (cut to `MAX_NAME`) wired to its own id; `fallback` is `TUNNEL` when any profile is full tunnel, else `DIRECT`.
- `connectRouting(map | null, profile)`: `null` without a saved map or when the profile is not on it; `{ destinations: null, domains: null }` when its projection does not compile valid; otherwise the compiled destinations and domains. The connect dialogs keep their `ConnectRouting` prop.
- `applyFix(map, fix)`: `directFamily` adds a rule wired to `DIRECT` as now; `editProfile` returns the map unchanged, and the Routing view opens the profile editor instead ("Edit profile").
- `withoutProfile(map, id)`: rules wired to `id` become unwired, a `fallback` of `id` becomes `DIRECT`; returns the same object when nothing changes.
- `sameMap`, `newRule` as now. `MAX_RULES` becomes 48 (it is a UI limit; the controller limits are `MAX_DESTINATIONS` and `MAX_PATTERNS`).

### Storage and migration

- New key `mastervpn-routing-map` holds the one map. `loadMap(): RoutingMap | null`, `storeMap(map | null): boolean`. Unreadable data is ignored, never repaired, as now. An exit is any string of at most 64 characters or `null`.
- `storeMap` also removes the old key `mastervpn-routing`, so a removed map is not migrated back.
- When the new key is absent, `loadMap` migrates the old per-profile record:
  - no plans: `null`;
  - one plan: that plan, unchanged (its `tunnel` is now the generic Tunnel, so it applies to every profile it fits);
  - several: every rule is kept, `tunnel` becoming that plan's profile id; a plan whose `fallback` was `tunnel` gets a rule "All traffic" (`0.0.0.0/0`, `::/0`) wired to its profile id; the map's `fallback` is `DIRECT`; Direct rules with identical text are kept once; rule ids are made unique. If that needs more than `MAX_RULES` rules, migrate nothing (`null`). Direct rules now apply to every profile on the map; that is the one behaviour change and the connect review shows it.

## Interface

`apps/desktop/src/views/Routing.tsx`, `App.tsx`, `RoutingMapReview.tsx`, `views/Settings.tsx`

- **App**: one `routingMap` (from `loadMap`) and one `routingDraft` instead of records keyed by profile. Deleting a profile applies `withoutProfile` to both (and stores the saved one). `Routing` receives `profiles`, `selected`, `saved`, `draft`, `connectedId`, `onSelect`, `onImport`, `onDraft`, `onSave`.
- **Header**: title "Routing map"; the profile select and protocol badge leave the header. State tags (`.routing-state`): "Unsaved changes" / "N problems" (also for a saved map that has stopped being valid) / "Saved" / "Saved" with "In use" / "Saved" with "Not in use yet" / "No saved map". Buttons unchanged; removing the map says "Saved map removed. Each VPN uses its profile's own routing." The section's accessible name is "Routing map". A map applies when a connection starts. The app stores what each session it starts was sent (`mastervpn-routing-applied`: session id, destinations, domain rules) and compares it with what the saved map offers the connected profile. If they differ, or the session was started elsewhere, a warning under the header says "<profile> is connected without this map. Disconnect and connect again to use it."
- **Exits column**, top to bottom:
  - **Tunnel** (`data-exit="tunnel"`). With one profile that has no wires of its own it looks exactly as today (profile name, Server / Peers allow / DNS facts). Otherwise the subtitle is "Whichever VPN is connected" and one line lists who takes it, "Used by" and a tag per profile (only the profiles it fits).
  - **One card per profile** (`data-exit="<id>"`), shown when there are two or more profiles or the profile is specifically wired. Name, protocol, and its state as tags: "Only what is wired here" (`via: "profile"`), "Follows Tunnel", "Own routing" (not on the map), or "Does not fit" with "Own routing". Facts are shown only for `via: "profile"` cards. With more than six profile cards, show the wired ones and the selected profile, plus a "Show all VPNs" button.
  - **Direct**, as now.
- **Wires**: every exit is a drop target. Wires to any VPN exit keep the tunnel style, Direct keeps the hollow style. Each exit gets its own lane, spread between the two lanes used today, so wires do not overlap.
- **Destination and "Everything else" editors**: "Send through" lists Tunnel, the shown profiles by name, Direct, and "Not connected" (destinations only). Keep the toggle group when there are no profile exits; use a select when there are. The badge on a node shows the exit's label.
- **Issues** stay on the node or exit they concern (field problems under the field). When there is more than one profile, fit problems are prefixed with the profile names they concern, identical messages grouped: "Work: …".
- **"When you connect" card**: with several profiles it carries the profile select (label "Profile") and shows the result for that profile: the existing breakdown when it is on the map and fits; "<Name> is not on the map. It connects with the profile's own routing."; or "The map does not fit <Name>, so it connects with the profile's own routing." with that profile's problems. The connected-now note names the connected profile.
- **Connect dialogs**: copy only. "From your routing map: these destinations use the tunnel and everything else goes direct. Change the map on the Routing page." and "Your routing map does not fit this profile, so it is not offered here. Open Routing to fix it."
- **Settings**: "Split tunneling is set on the Routing page."
- Copy stays minimal: no reassurance text, each fact once.

## Groups

A destination can attach reusable groups of names and networks: custom ones saved in the map (`RoutingMap.groups`, `MapRule.groups`) and read-only built-ins for common services. When two destinations on different exits hold the same entry, a typed entry beats one from a group, and between groups the destination higher on the map wins; the "When you connect" card lists what was applied. See [Routing groups](routing-groups.md).

## Tests

- `routing-plan.test.ts`: existing `compileRouting` tests keep passing (add `fit: true` where asserted). New: projection (own wires, generic, not on the map, other profile's rules ignored, missing profile); `checkMap` validity (specific misfit blocks, generic misfit blocks only when no profile fits, grouping and retargeting); `defaultMap`; `connectRouting`; `withoutProfile`; `applyFix` exits; storage and migration (none, one, several, over the limit, unreadable, removal clears the old key).
- `routing.test.tsx`: new props; one-profile rendering unchanged in substance; several profiles: exit cards and states, prefixed issues, the outcome for an own-routing profile and for a misfit.
- `tests/ui/routing.spec.ts`: update names and storage; add two profiles, wire a destination to one of them, save, and check that each profile's connect dialog offers what the map says (and that the other gets the generic part).
- Any other test using `loadPlans`, `storePlans` or the old `connectRouting` signature.

Checks: `npm run check`, `npm test`, `npm run format:check`, `npx playwright test`.
