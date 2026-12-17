# Routing groups

A group is a named list of hostnames and CIDRs. A destination on the [routing map](routing-map.md) can attach groups beside its typed entries and sends all of them through its exit. Code: `apps/desktop/src/routing-plan.ts`, `views/RoutingGroups.tsx`, `views/RoutingEntries.tsx`.

## Built-in groups

Read-only, names only (no networks), shipped in `apps/desktop/src/domain-groups.json`: 25 groups, 2704 names. Nothing is fetched at build or run time.

| Category | Groups |
| --- | --- |
| Office | Microsoft, Google, GitHub, Zoom, Slack, Atlassian, Notion, Dropbox |
| Streaming | Netflix, YouTube, Spotify, Disney+, Prime Video, HBO, Hulu, Twitch |
| Social | Meta, X, TikTok, Discord, Telegram, Reddit, LinkedIn |
| AI | OpenAI, Anthropic |

`npm run groups` (`scripts/domain-groups.mjs`) generates the file from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) at a pinned commit (MIT; notice in `domain-groups.LICENSE`, see [dependencies](dependencies.md)). `npm run groups:check` regenerates and compares; it needs the network or `--source <data dir>`.

- `include:` lines are followed, with their `@attribute` filters. `full:` and plain entries become names. `regexp:` and `keyword:` entries are skipped. A list using `&` affiliation stops the script.
- Names are lowercased; invalid names and names covered by a broader name in the same group are dropped.
- A list offered as its own group is taken out of its parent, together with names under it: Microsoft without GitHub and LinkedIn, Google without YouTube, Disney+ without Hulu. So "Google direct, YouTube through the tunnel" has no conflicts.

## Custom groups

Saved in the map (`RoutingMap.groups`; destinations list group ids in `MapRule.groups`), so draft, save and discard work as for the rest of the map. Empty group lists are omitted.

| Limit | Value |
| --- | --- |
| Custom groups (`MAX_GROUPS`) | 32 |
| Text per group (`MAX_GROUP_TEXT`) | 16384 characters |
| Groups per destination (`MAX_RULE_GROUPS`) | 16 |

- Custom ids are unique and never start with `builtin:`.
- An unreadable entry in a custom group blocks saving, whether or not the group is attached. An empty group is a non-blocking note.
- A destination that names a missing group skips it, with a note.

## Overlaps

When the same entry lands on two exits, the first rule that applies decides:

1. **Longest match.** The longer name suffix or network prefix wins, and a hand-wired network beats any name. Not an overlap.
2. **Typed beats group.** An entry typed into a destination beats the same entry from a group.
3. **Higher on the map.** Between two groups, the destination higher on the map wins. **Move up** and **Move down** reorder destinations.
4. **Typed on both.** Blocks saving.

The "When you connect" card lists overrides under "Applied where destinations overlap" (first 14, then "and N more"). The losing destination gets one note per winning destination.

## Interface

- **Destination field** ("Networks, names and groups"): one input showing each entry as a chip, groups first with their entry count. Enter, a comma, paste or leaving the field adds text. Typing suggests unattached groups by name or by a name they cover. Clicking a chip or Backspace in the empty input puts it back for editing.
- **Groups sheet** (the "Groups" button in the header): custom and built-in groups in one list with the destinations using each and the entry count. Search finds a group by name or by an entry; a full hostname finds the group that covers it. Built-ins show their names (48, then "Show all") and "Copy to your groups". Deleting a group that destinations use asks first. A group that blocks saving is marked and opens first.

## Controller limits

| Limit | Value | Where |
| --- | --- | --- |
| Hostname patterns per map (`MAX_PATTERNS`) | 8192 | `crates/core/src/domain.rs` |
| Learned addresses per session (`MAX_LEARNED`) | 4096 | `crates/core/src/domain.rs` |
| Names looked up at connect (`MAX_PRIMED`) | 256, shortest first | `crates/service/src/wireguard/forwarder.rs` |

Tunnel-ruled addresses are kept until the session ends. A large tunnel-ruled group (Google, Meta) on a session that runs for days can fill the learned set; further tunnel-ruled lookups then fail rather than leave directly.

## Known gaps

- Names the source lists only as regular expressions are missing, and a service can add names before the next app update.
- No CIDR built-ins, and no importing lists from a URL or file.

Tests: `apps/desktop/src/domain-groups.test.ts`, `routing-plan.test.ts`, `tests/ui/routing.spec.ts`.
