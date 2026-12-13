# Routing groups: reusable lists of names and networks

Status: Part B (desktop) implemented 2026-12-13; Part A (controller) is a separate change and its checks are not reported here. Run for Part B: `npm run check`, `npm test`, `npm run format:check` and `npm run groups:check` pass; `npx playwright test` passes all of `tests/ui/routing.spec.ts` (7 tests, also 3 times over), while 8 tests in `tests/ui/connection.spec.ts` fail; an export of the unchanged commit fails the same tests (9, with tray and first-run tests varying between runs). Not run: the Rust checks, the VM harnesses, the packaged app.

## What the user gets

- A **group** is a named, reusable list of hostnames and CIDRs. A destination on the routing map can attach any number of groups next to the entries typed into it, and sends all of them through its exit.
- **Built-in groups** for common services (Microsoft, Google, Netflix, …) come with the app, read-only, including the CDN and sign-in names those services use.
- **Custom groups** are made by the user and saved with the map.
- When two destinations on different exits list the same entry, one of them is applied and the page says which, and why.

## Findings that shape the plan

Measured on 2026-12-13 against `v2fly/domain-list-community` at `51adeaf86cb21c3a32963d9f4a42e2e3d29f7f9c` (MIT), names already covered by a broader name in the same list removed:

| List | Names |
| --- | --- |
| google (includes youtube, android, firebase, …) | 867 |
| microsoft (includes github, azure, bing, xbox, …) | 642 |
| meta (facebook, instagram, whatsapp, …) | 552 |
| youtube | 177 |
| disney | 222 |
| netflix, spotify, twitch, discord, telegram, slack, zoom, … | 3 to 65 each |

So a real service list does not fit today's bounds:

1. `MAX_PATTERNS` is 256 per map (`crates/core/src/domain.rs`, mirrored in `routing-plan.ts`). One Google group is three times that.
2. `DomainRules::exit_for` scans every pattern per DNS query and `DomainRules::new` compares every tunnel pattern with every direct one.
3. The session journal caps a record at 32 KiB (`crates/service/src/wireguard/journal.rs`) and the record holds the rules.
4. `forwarder::prime` looks up every exact ruled name at connect, one after another, and each answer is learned. Thousands of names would take minutes and fill `MAX_LEARNED` (4096) before the user opens anything.
5. `checkMap` runs on every render and compiles the map once per profile, parsing every entry each time.
6. The controller refuses a name wired to both exits (`DomainError::Conflict`), so the desktop must settle every conflict before it sends rules. The controller already applies longest-suffix among names and longest-prefix among networks.

## Decisions

- **Groups live in the map**, not in a separate store, so draft, save, discard, validity and "connected without this map" all keep working unchanged.
- **Built-ins are generated, not hand-written**, from the pinned commit above by a script, and committed as JSON. Nothing is fetched at build time or at run time.
- **Built-ins are names only.** The source has no networks. Custom groups take both.
- **A list offered as its own group is taken out of its parent**: Google does not contain YouTube's names, Microsoft does not contain GitHub's. Otherwise "Google direct, YouTube through the tunnel" would start with 177 conflicts.
- **Applied rule**, strongest first:
  1. Longest match, as today: the longer suffix among names, the longer prefix among networks, and a hand-wired network over any name. Not a conflict.
  2. The same entry on two exits: an entry typed into a destination beats one that came from a group.
  3. Both from groups: the destination higher on the map wins. Destinations get **Move up** and **Move down**.
  4. Both typed: still a blocking problem, as today.
- **Pattern limit becomes 8192.** Learned addresses stay at 4096 per session (see [Risks](#risks)).

## Not in scope

- Importing lists from a URL or file, or updating built-ins without an app update.
- Network (CIDR) built-ins.
- Raising `MAX_LEARNED` or `MAX_DESTINATIONS`.
- The layout break tracked separately in `TODO.md` (the open editor under the exits column).
- Windows and macOS drafts beyond keeping them compiling in principle; they are unbuilt.

## Part A: controller (Rust)

Files: `crates/core/src/domain.rs`, `crates/service/src/wireguard/{journal.rs,forwarder.rs}`, `crates/ipc/src/lib.rs`, `scripts/linux/*.py`, `PLAN.md`.

1. `MAX_PATTERNS = 8192`. `DomainError::PatternLimit`'s text names the constant instead of "256".
2. `DomainRules::exit_for`: `tunnel` and `direct` are already sorted by `(name, subdomains_only)`. Walk the query name's suffixes from the whole name down to two labels and binary-search each list; the first suffix found decides, with the same result as today in every case (`*.example.com` does not match `example.com` itself; equal names cannot be on both exits). Keep the public signature.
3. `DomainRules::new`: find a name on both exits with a merge over the two sorted lists (or a set), not a nested scan.
4. `forwarder::prime`: flush as now, then look up at most `MAX_PRIMED = 256` exact names, shortest first, then alphabetical. A map within the old limit behaves exactly as before.
5. `journal::MAX_RECORD_BYTES = 4 MiB`, above the 2 MiB IPC frame, so any request the frame accepts can be journaled.
6. `PROTOCOL_VERSION` 18 to 19: the wire format is unchanged, but a version 18 controller refuses a request this desktop considers valid. Update `scripts/linux/ipc_client.py`, `controller-smoke.py` and any test that pins the number.
7. Look for other per-pattern work or mirrored `256` bounds (`AutomaticNames`, `domains.rs`, Python harness assertions, the Tauri `network.rs` `domain_selection`) and fix what assumes a small list.

Tests: existing `domain.rs` tests keep passing; a property-style test comparing the new `exit_for` with a brute-force reference over a few thousand generated patterns and names; a rules value with 8192 patterns compiles, and one with 8193 is refused; a journal record holding 8192 patterns round-trips; `prime`'s selection (count and order) as a pure function.

Checks: `cargo fmt --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`, `python3 scripts/linux/test_*.py` offline tests. The root VM harnesses are not part of this change's checks; say so in the status line.

## Part B: desktop

### B1. Built-in catalog

- `scripts/domain-groups.mjs` (Node 24, no dependency): `--source <dir>` reads a checkout of the source repo's `data/`; without it, fetches each needed list from `raw.githubusercontent.com` at the pinned commit. `--check` regenerates and compares, like `scripts/types.mjs --check`. Add `npm run groups` and `npm run groups:check` (the check needs the network or `--source`; it is not part of `npm run check`).
- Reading a list: strip comments and `@attributes`; follow `include:`; `full:` and plain entries become a name; `regexp:` and `keyword:` are skipped and counted in the script's output. Lowercase, drop anything our pattern rules refuse (single label, bad label), drop names covered by a broader name in the same group, sort.
- Output `apps/desktop/src/domain-groups.json`:

  ```json
  { "source": { "repository": "…", "commit": "…", "license": "MIT" },
    "groups": [ { "id": "builtin:netflix", "name": "Netflix", "category": "Streaming", "entries": ["netflix.com", "…"] } ] }
  ```

- Recipe, in the script (`lists` are unioned, `without` are subtracted by exact name):

  | Category | Group | Lists | Without |
  | --- | --- | --- | --- |
  | Office | Microsoft | microsoft | github, linkedin |
  | Office | Google | google | youtube |
  | Office | GitHub | github | |
  | Office | Zoom, Slack, Atlassian, Notion, Dropbox | same name | |
  | Streaming | Netflix, YouTube, Spotify, Disney+, Prime Video, HBO, Hulu, Twitch | netflix, youtube, spotify, disney, primevideo, hbo, hulu, twitch | |
  | Social | Meta | meta | |
  | Social | X, TikTok, Discord, Telegram, Reddit, LinkedIn | twitter, tiktok, discord, telegram, reddit, linkedin | |
  | AI | OpenAI, Anthropic | openai, anthropic | |

- The MIT notice of the source goes in `apps/desktop/src/domain-groups.LICENSE` and is named in `docs/dependencies.md`.
- `domain-groups.test.ts`: every entry reads as a name through `readEntry` and equals its normalized form; ids and names are unique; no entry is covered by another in its group; no group is empty; the whole catalog is under `MAX_PATTERNS`.

### B2. Model (`routing-plan.ts`)

```ts
export type MapGroup = { id: string; name: string; entries: string };   // custom; entries as typed
export type MapRule = { id; name; networks; exit; groups?: string[] };  // group ids, custom or "builtin:…"
export type RoutingMap = { fallback; rules; groups?: MapGroup[] };
export type RoutingPlan = { fallback; rules; groups?: MapGroup[] };     // projectMap passes groups through
```

- Empty `groups` are omitted, so a map without groups is byte-identical to today's and `sameMap` keeps working.
- Limits: `MAX_GROUPS = 32` custom groups, `MAX_GROUP_TEXT = 16384` characters each, `MAX_RULE_GROUPS = 16` per destination, `MAX_PATTERNS = 8192`. `readMap` validates all of them and that custom ids are unique and do not start with `builtin:`; anything unreadable is ignored as today.
- `builtinGroups()`, `groupLabel(map, id)`, `newGroup(name)`, `withoutGroup(map, id)` (detaches it from every destination), `moveRule(map, id, -1 | 1)`.

### B3. Compiling

- Parse a group once: a module cache keyed by the entries text (custom) or id (built-in, trusted: no re-validation). A compile then only walks parsed entries.
- A custom group's unreadable entry is a blocking issue with target `group:<id>` and `field: "entries"`, reported once per group whether or not it is attached. A destination naming a group that no longer exists skips it and gets a non-blocking note.
- `compileRouting` takes the plan's groups. Two passes over wired destinations, in map order:
  1. typed entries, exactly as today (same entry on two exits: blocking);
  2. group entries, in attach order. Entry already placed on the same exit: nothing. On the other exit: record an override and keep the earlier placement.
- New on `CompiledRouting`:

  ```ts
  type Placed = { rule: string; group?: string; exit: Exit };
  overrides: Array<{ entry: string; applied: Placed; ignored: Placed }>;
  ```

- The losing destination gets one non-blocking issue per winning destination, for example `12 entries of “Google” are also in “Streaming”, which is applied.` `checkMap` already merges identical issues across profiles.
- A destination whose entries all come from groups is not "empty".
- Pattern and destination limit messages use the constants.
- `Routing.tsx` memoizes `checkMap` and `connectRouting` on their inputs.

### B4. Interface (`views/Routing.tsx`, new `views/RoutingGroups.tsx`)

Copy stays minimal: each fact once, no reassurance text.

- **Destination editor**: one field, "Networks, names and groups", holds everything a destination matches (see "One field" under "As built"). **Move up** and **Move down** sit beside "Remove destination".
- **Destination card face**: group names lead the summary line (`Netflix, YouTube +3`).
- **Groups sheet** (`components/ui/sheet.tsx`), opened by a "Groups" button in the header: custom groups with name, entries field, the destinations using each, delete, and "New group"; built-ins by category, read-only, each expandable to its names. Edits change the draft map and are saved by "Save routing".
- **"When you connect" card**: an "Applied where destinations overlap" list for the selected profile, shown only when there are overrides: entry, the destination and exit applied, the destination ignored, and the reason ("typed here" or "higher on the map"). First 14, then "and N more".
- Group problems show in the sheet under the group's field; the header's problem count includes them and the "Groups" button is marked when a group has one.
- New selectors follow the existing `data-*` conventions so the browser tests can find them.

### B5. Tests and docs

- `routing-plan.test.ts`: storage round-trip and rejection of each limit; a map without groups is unchanged; group expansion; typed beats group; map order decides between groups and `moveRule` flips it; typed against typed still blocks; longest suffix is not reported as an override; missing group; invalid custom group; `withoutGroup`; projection carries groups; compile of the whole catalog stays valid for an OpenVPN profile.
- `routing.test.tsx`: attach and detach a group, the sheet's create/edit/delete, move up and down, the overlap list.
- `tests/ui/routing.spec.ts`: attach a built-in to a destination, save, and check the connect dialog's domain line counts its names.
- `docs/routing-map.md` gets a short section pointing here; this file's status line is updated with what was and was not run.

Checks: `npm run check`, `npm test`, `npm run format:check`, `npx playwright test`.

## Risks

- **Learned addresses.** A session keeps tunnel-ruled addresses until it ends and holds 4096. A large tunnel-ruled group (Google, Meta) on a session that runs for days can reach that; tunnel-ruled lookups then fail. The page already shows the live count. Raising the bound changes the nftables sets and the owned route table and needs a VM soak first.
- **Coverage.** The source is community-maintained. Names it expresses only as regular expressions are skipped (a handful, mostly cloud load balancer names), and a service can add names before the next app update.
- **Unverified on a VM.** The matcher and priming changes are covered by unit tests only until the WireGuard and OpenVPN harnesses are rerun in `mvpn-lab`.

## As built

- **Recipe.** `disney` includes `hulu` at the pinned commit, so Disney+ is built `without: hulu`, by the rule above. Every other list in the table exists; no group was dropped. 25 groups, 2704 names.
- **Subtraction** removes a name equal to or under a name of a `without` list, not only equal ones. At the pinned commit that also takes `redirector.c.youtubeeducation.com` out of Google.
- **Reading lists.** `include:x @a @-b` keeps only rules with `@a` and without `@b`, as upstream does; attributes on rules are otherwise ignored. A list using an affiliation (`&list`) stops the script, because rules affiliated from lists it never reads would be missed; none are used at the pinned commit. The JSON is formatted with the repository's Prettier so `format:check` and `--check` agree.
- **Same exit.** A group entry on the exit where the entry is already placed is still added (the set keeps one copy), so a group's `example.com` still covers the apex next to a typed `*.example.com`.
- **Empty custom group**: a non-blocking issue in `checkMap`; the sheet shows it as "Empty" in the group's row, not as a warning.
- **Groups sheet** (reworked 2026-12-13). Custom and built-in groups are the same kind of row: name, the destinations using it, entry count. One row is open at a time; a custom row opens to its editor, a built-in to its names (48, then "Show all") and "Copy to your groups". A group that blocks saving is marked in its row and is the one open when the sheet opens. "New group" sits in the section heading and opens the new group with its name focused. A search box above the list finds groups by name or by entry; a full hostname finds the group whose entry covers it, and a search that leaves one group opens it. A name another group already has is noted under the Name field and does not block saving. Deleting a group that destinations use asks once.
- **Interface.** Move up and Move down are icon buttons with those names. Overlap reasons read "Typed" and "Higher on the map". `Issues` moved to `views/RoutingIssues.tsx` so the sheet can use it.
- **One field (2026-12-13).** A destination's CIDRs, names and groups go in one input (`views/RoutingEntries.tsx`), each shown as a chip: groups first with their entry count, then typed entries as they are read (network, name, or unreadable in red). Enter, a comma or leaving the field adds the typed text, and pasted commas or lines add each part. Typing lists the unattached groups named like the text or holding the name it reads as; Enter takes the first suggestion only when the text is not itself a network or a name, and a group's exact name attaches it on a comma or paste too. The arrow button lists every unattached group. Backspace in the empty input, or a click on an entry, puts that entry back in the input to change it. Escape closes the suggestions first, then the card. The map's shape is unchanged: `networks` text and `groups` ids.
- **Extra helpers**: `withGroup`, `withRuleGroups` (omits an empty list so `sameMap` holds), `groupSize`, `groupTarget`, `BUILTIN`.
- **Tests.** `routing.test.tsx` renders static markup only and the repository has no DOM test library, so attach, detach, create, edit, delete and move are exercised in `tests/ui/routing.spec.ts`; the unit tests cover the rendered states and the map functions.
