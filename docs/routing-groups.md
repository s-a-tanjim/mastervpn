# Routing groups

A group is a named list of hostnames and CIDRs. A destination on the [routing map](routing-map.md) can attach groups beside its typed entries and sends all of them through its exit. Code: `apps/desktop/src/routing-plan.ts`, `views/RoutingGroups.tsx`, `views/RoutingEntries.tsx`.

## Built-in groups

Read-only, names only (no networks), shipped in `apps/desktop/src/domain-groups.json`: 92 groups, 6963 names (6671 distinct). Nothing is fetched at build or run time.

| Category | Groups |
| --- | --- |
| Office | Microsoft, Google, Apple, Zoom, Slack, Webex, Atlassian, Notion, Dropbox, Salesforce, Adobe, Figma, Canva, Proton, Bitwarden |
| Developer | GitHub, GitLab, Docker, JetBrains, Stack Overflow |
| Cloud | AWS, Azure, Google Cloud, Oracle Cloud, DigitalOcean, Hetzner, Vultr, Vercel, Netlify, Heroku, Fly.io, Alibaba Cloud, Tencent Cloud, Huawei Cloud |
| CDN | Cloudflare, Akamai, Fastly |
| Streaming | Netflix, YouTube, Spotify, Disney+, Prime Video, HBO, Hulu, Twitch, Vimeo, SoundCloud, Deezer, Tidal, DAZN, BBC |
| Gaming | Steam, Epic Games, EA, PlayStation, Nintendo, Xbox, Riot Games, Blizzard, Roblox |
| Social | Meta, WhatsApp, Instagram, X, TikTok, Discord, Telegram, Reddit, LinkedIn, Pinterest, Snapchat, Bluesky, Signal, LINE, KakaoTalk |
| Shopping | Amazon, PayPal, Shopify, Stripe |
| AI | OpenAI, Anthropic, Gemini, Perplexity, DeepSeek, xAI, Hugging Face, Cursor, Groq, Poe, ElevenLabs |
| Web | Wikipedia, DuckDuckGo |

Cloud and CDN groups hold the providers' shared hosting domains (`amazonaws.com`, `cloudfront.net`, `akamaized.net`, ...), so they carry many unrelated sites.

`npm run groups` (`scripts/domain-groups.mjs`) generates the file from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) at a pinned commit (MIT; notice in `domain-groups.LICENSE`, see [dependencies](dependencies.md)). `npm run groups:check` regenerates and compares; it needs the network or `--source <data dir>`.

- `include:` lines are followed, with their `@attribute` filters. `full:` and plain entries become names. `regexp:` and `keyword:` entries are skipped. A list using `&` affiliation stops the script.
- Names are lowercased; invalid names and names covered by a broader name in the same group are dropped.
- A whole brand top-level domain (`microsoft`, `google`, `hbo`, ...) is kept as a single label. Rules accept only the 36 in `BRAND_TOP_LEVEL` (`crates/core/src/domain.rs`, mirrored in `routing-plan.ts`); `com` and other public ones stay refused, as do single labels a VPN server or local network adds. Such a rule matches names under the domain, never a lookup of the bare label (a local host named `apple`). The tests fail if the groups and the list disagree.
- A recipe's `extra` adds names the source lacks: Microsoft gets 27: names from Microsoft's 365 endpoint list (`onmicrosoft.com`, `lync.com`, `spoprod-a.akamaihd.net`, ...) and other Microsoft services (`dynamics365.com`, `clipchamp.com`, ...). Certificate revocation hosts and pre-production names are left out. CDN hosts reached through a CNAME of a group name need no entry: the forwarder gives them the name's exit.
- A list offered as its own group is taken out of its parent, together with names under it: Microsoft without GitHub and LinkedIn, Google without YouTube, Disney+ without Hulu, Amazon without AWS and Prime Video. So "Google direct, YouTube through the tunnel" has no conflicts.
- Except a part of a group that existed first, marked `within` (also in the JSON): Azure and Xbox stay in Microsoft, Google Cloud and Gemini in Google, WhatsApp and Instagram in Meta, so those groups still cover everything they did. Between the two, the destination higher on the map wins (see [overlaps](#overlaps)). Google Cloud has no source list and is built from `extra`; `googleapis.com` and `gstatic.com` stay in Google only, since every Google product shares them.
- Not offered: eBay and Yahoo (mostly defensive registrations), IBM (brings the `.weather` TLDs), China-only clouds (Volcengine, UCloud, Kingsoft, Qiniu, Baishan, QingCloud), and lists already covered by a parent (Firebase, iCloud, npm, Hotstar).

## Custom groups

Saved in the map (`RoutingMap.groups`; destinations list group ids in `MapRule.groups`), so draft, save and discard work as for the rest of the map. Empty group lists are omitted.

| Limit | Value |
| --- | --- |
| Custom groups (`MAX_GROUPS`) | 32 |
| Text per group (`MAX_GROUP_TEXT`) | 16384 characters |
| Groups per destination (`MAX_RULE_GROUPS`) | 32 |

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

Tunnel-ruled addresses are kept until the session ends. A large or shared tunnel-ruled group (Google, Meta, Cloud, CDN) on a session that runs for days can fill the learned set; further tunnel-ruled lookups then fail rather than leave directly.

## Known gaps

- Names the source lists only as regular expressions are missing, and a service can add names before the next app update.
- No CIDR built-ins, and no importing lists from a URL or file.

Tests: `apps/desktop/src/domain-groups.test.ts`, `routing-plan.test.ts`, `tests/ui/routing.spec.ts`.
