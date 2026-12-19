// Generates the routing map's built-in groups from a pinned commit of
// v2fly/domain-list-community (MIT). Usage:
//   node scripts/domain-groups.mjs [--source <data dir>] [--check]
// Without --source each list is fetched from raw.githubusercontent.com at the
// pinned commit. List contents are untrusted data: they are only parsed.
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { domainToASCII } from "node:url";
import { format } from "prettier";

const REPOSITORY = "https://github.com/v2fly/domain-list-community";
const COMMIT = "51adeaf86cb21c3a32963d9f4a42e2e3d29f7f9c";
const OUTPUT = "apps/desktop/src/domain-groups.json";
const MAX_LIST_BYTES = 1 << 20;

/**
 * `lists` are unioned; names in `without` (or under one of them) are taken
 * out, so a list offered as its own group never also sits in its parent.
 * `extra` adds names the source lacks. `within` names a group that keeps
 * this one's names too, for a part of a group that already existed (Azure
 * in Microsoft): taking it out would change what that group routes. `id`
 * replaces the first list as the id when there is no list.
 */
const RECIPE = [
  {
    category: "Office",
    name: "Microsoft",
    lists: ["microsoft"],
    without: ["github", "linkedin"],
    // Names the source lacks: Microsoft 365 endpoints (endpoints.office.com,
    // worldwide) and other Microsoft services. Left out: certificate
    // authorities' revocation hosts, shared by every site, and pre-production
    // names. Shared CDN domains are added by exact host only.
    extra: [
      "acompli.net",
      "assets-yammer.com",
      "azure-apim.net",
      "azurerms.com",
      "clipchamp.com",
      "cortana.ai",
      "dynamics365.com",
      "fluidframework.com",
      "getmicrosoftkey.com",
      "halowaypoint.com",
      "lync.com",
      "microsoftcasualgames.com",
      "microsoftonline-p.net",
      "microsoftusercontent.com",
      "msappproxy.net",
      "msauthimages.net",
      "msftidentity.com",
      "mstea.ms",
      "onmicrosoft.com",
      "outlookmobile.com",
      "phonefactor.net",
      "powerapps.com",
      "powerplatform.com",
      "spoprod-a.akamaihd.net",
      "sway-extensions.com",
      "typescriptlang.org",
      "yammerusercontent.com",
    ],
  },
  {
    category: "Office",
    name: "Google",
    lists: ["google"],
    without: ["youtube"],
  },
  { category: "Office", name: "Apple", lists: ["apple"] },
  { category: "Office", name: "Zoom", lists: ["zoom"] },
  { category: "Office", name: "Slack", lists: ["slack"] },
  { category: "Office", name: "Webex", lists: ["webex"] },
  { category: "Office", name: "Atlassian", lists: ["atlassian"] },
  { category: "Office", name: "Notion", lists: ["notion"] },
  { category: "Office", name: "Dropbox", lists: ["dropbox"] },
  { category: "Office", name: "Salesforce", lists: ["salesforce"] },
  { category: "Office", name: "Adobe", lists: ["adobe"] },
  { category: "Office", name: "Figma", lists: ["figma"] },
  { category: "Office", name: "Canva", lists: ["canva"] },
  { category: "Office", name: "Proton", lists: ["protonmail"] },
  { category: "Office", name: "Bitwarden", lists: ["bitwarden"] },
  { category: "Developer", name: "GitHub", lists: ["github"] },
  { category: "Developer", name: "GitLab", lists: ["gitlab"] },
  { category: "Developer", name: "Docker", lists: ["docker"] },
  { category: "Developer", name: "JetBrains", lists: ["jetbrains"] },
  { category: "Developer", name: "Stack Overflow", lists: ["stackexchange"] },
  { category: "Cloud", name: "AWS", lists: ["aws"] },
  { category: "Cloud", name: "Azure", lists: ["azure"], within: "microsoft" },
  // No source list: Google Cloud and Firebase hosts. googleapis.com and
  // gstatic.com stay in Google only; every Google product shares them.
  {
    category: "Cloud",
    name: "Google Cloud",
    id: "googlecloud",
    lists: [],
    within: "google",
    extra: [
      "apigee.com",
      "apigee.net",
      "appsheet.com",
      "appspot.com",
      "bc.googleusercontent.com",
      "cloud.google",
      "cloud.google.com",
      "cloudfunctions.net",
      "cloudshell.dev",
      "firebase.com",
      "firebase.google.com",
      "firebaseapp.com",
      "firebaseio.com",
      "firebasestorage.app",
      "firebasestorage.googleapis.com",
      "gcr.io",
      "hosted.app",
      "looker.com",
      "pkg.dev",
      "run.app",
      "storage.googleapis.com",
      "web.app",
    ],
  },
  { category: "Cloud", name: "Oracle Cloud", lists: ["oracle"] },
  { category: "Cloud", name: "DigitalOcean", lists: ["digitalocean"] },
  { category: "Cloud", name: "Hetzner", lists: ["hetzner"] },
  { category: "Cloud", name: "Vultr", lists: ["vultr"] },
  { category: "Cloud", name: "Vercel", lists: ["vercel"] },
  { category: "Cloud", name: "Netlify", lists: ["netlify"] },
  { category: "Cloud", name: "Heroku", lists: ["heroku"] },
  { category: "Cloud", name: "Fly.io", lists: ["flyio"] },
  {
    category: "Cloud",
    name: "Alibaba Cloud",
    lists: ["aliyun", "alibabacloud"],
  },
  { category: "Cloud", name: "Tencent Cloud", lists: ["qcloud"] },
  { category: "Cloud", name: "Huawei Cloud", lists: ["huaweicloud"] },
  { category: "CDN", name: "Cloudflare", lists: ["cloudflare"] },
  { category: "CDN", name: "Akamai", lists: ["akamai"] },
  { category: "CDN", name: "Fastly", lists: ["fastly"] },
  { category: "Streaming", name: "Netflix", lists: ["netflix"] },
  { category: "Streaming", name: "YouTube", lists: ["youtube"] },
  { category: "Streaming", name: "Spotify", lists: ["spotify"] },
  {
    category: "Streaming",
    name: "Disney+",
    lists: ["disney"],
    without: ["hulu"],
  },
  { category: "Streaming", name: "Prime Video", lists: ["primevideo"] },
  { category: "Streaming", name: "HBO", lists: ["hbo"] },
  { category: "Streaming", name: "Hulu", lists: ["hulu"] },
  { category: "Streaming", name: "Twitch", lists: ["twitch"] },
  { category: "Streaming", name: "Vimeo", lists: ["vimeo"] },
  { category: "Streaming", name: "SoundCloud", lists: ["soundcloud"] },
  { category: "Streaming", name: "Deezer", lists: ["deezer"] },
  { category: "Streaming", name: "Tidal", lists: ["tidal"] },
  { category: "Streaming", name: "DAZN", lists: ["dazn"] },
  { category: "Streaming", name: "BBC", lists: ["bbc"] },
  { category: "Gaming", name: "Steam", lists: ["steam"] },
  { category: "Gaming", name: "Epic Games", lists: ["epicgames"] },
  { category: "Gaming", name: "EA", lists: ["ea"] },
  { category: "Gaming", name: "PlayStation", lists: ["playstation"] },
  { category: "Gaming", name: "Nintendo", lists: ["nintendo"] },
  { category: "Gaming", name: "Xbox", lists: ["xbox"], within: "microsoft" },
  { category: "Gaming", name: "Riot Games", lists: ["riot"] },
  { category: "Gaming", name: "Blizzard", lists: ["blizzard"] },
  { category: "Gaming", name: "Roblox", lists: ["roblox"] },
  { category: "Social", name: "Meta", lists: ["meta"] },
  { category: "Social", name: "WhatsApp", lists: ["whatsapp"], within: "meta" },
  {
    category: "Social",
    name: "Instagram",
    lists: ["instagram"],
    within: "meta",
  },
  { category: "Social", name: "X", lists: ["twitter"] },
  { category: "Social", name: "TikTok", lists: ["tiktok"] },
  { category: "Social", name: "Discord", lists: ["discord"] },
  { category: "Social", name: "Telegram", lists: ["telegram"] },
  { category: "Social", name: "Reddit", lists: ["reddit"] },
  { category: "Social", name: "LinkedIn", lists: ["linkedin"] },
  { category: "Social", name: "Pinterest", lists: ["pinterest"] },
  { category: "Social", name: "Snapchat", lists: ["snap"] },
  { category: "Social", name: "Bluesky", lists: ["bluesky"] },
  { category: "Social", name: "Signal", lists: ["signal"] },
  { category: "Social", name: "LINE", lists: ["line"] },
  { category: "Social", name: "KakaoTalk", lists: ["kakao"] },
  // AWS hosts stay out: Amazon shopping should not pull them along.
  {
    category: "Shopping",
    name: "Amazon",
    lists: ["amazon"],
    without: ["aws", "primevideo"],
  },
  { category: "Shopping", name: "PayPal", lists: ["paypal"] },
  { category: "Shopping", name: "Shopify", lists: ["shopify"] },
  { category: "Shopping", name: "Stripe", lists: ["stripe"] },
  { category: "AI", name: "OpenAI", lists: ["openai"] },
  { category: "AI", name: "Anthropic", lists: ["anthropic"] },
  {
    category: "AI",
    name: "Gemini",
    lists: ["google-gemini"],
    within: "google",
  },
  { category: "AI", name: "Perplexity", lists: ["perplexity"] },
  { category: "AI", name: "DeepSeek", lists: ["deepseek"] },
  { category: "AI", name: "xAI", lists: ["xai"] },
  { category: "AI", name: "Hugging Face", lists: ["huggingface"] },
  { category: "AI", name: "Cursor", lists: ["cursor"] },
  { category: "AI", name: "Groq", lists: ["groq"] },
  { category: "AI", name: "Poe", lists: ["poe"] },
  { category: "AI", name: "ElevenLabs", lists: ["elevenlabs"] },
  { category: "Web", name: "Wikipedia", lists: ["wikimedia"] },
  { category: "Web", name: "DuckDuckGo", lists: ["duckduckgo"] },
];

const args = process.argv.slice(2);
const check = args.includes("--check");
const sourceAt = args.indexOf("--source");
const source = sourceAt >= 0 ? args[sourceAt + 1] : null;
if (sourceAt >= 0 && !source) {
  console.error("--source needs the path of the source's data directory.");
  process.exit(2);
}

// Upstream list names; anything else could leave the data directory.
const LIST_NAME = /^[a-z0-9][a-z0-9!.-]*$/;

class MissingList extends Error {}

const texts = new Map();
async function listText(name) {
  if (!LIST_NAME.test(name) || name.includes(".."))
    throw new Error(`Refusing list name ${JSON.stringify(name)}.`);
  if (texts.has(name)) return texts.get(name);
  let text;
  if (source) {
    try {
      text = readFileSync(path.join(source, name), "utf8");
    } catch (error) {
      if (error.code === "ENOENT") throw new MissingList(name);
      throw error;
    }
  } else {
    const url = `https://raw.githubusercontent.com/v2fly/domain-list-community/${COMMIT}/data/${name}`;
    const response = await fetch(url, { redirect: "error" });
    if (response.status === 404) throw new MissingList(name);
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    text = await response.text();
  }
  if (Buffer.byteLength(text) > MAX_LIST_BYTES)
    throw new Error(`List ${name} is larger than expected.`);
  texts.set(name, text);
  return text;
}

/** Rules of one list with its inclusions followed, as { type, value, attrs }. */
async function expand(name, trail = []) {
  if (trail.includes(name))
    throw new Error(`Inclusion loop: ${[...trail, name].join(" > ")}`);
  const rules = [];
  for (const raw of (await listText(name)).split("\n")) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    const [head, ...rest] = line.split(/\s+/);
    const attrs = rest.filter((token) => token.startsWith("@"));
    if (rest.some((token) => token.startsWith("&")))
      // Affiliations add a rule to another list, which this reader would
      // miss for lists it never reads; none are used where this was written.
      throw new Error(`List ${name} uses an affiliation: ${line}`);
    if (head.startsWith("include:")) {
      // Attributes on an inclusion select rules: @a needs a, @-a refuses a.
      const want = attrs.filter((attr) => !attr.startsWith("@-"));
      const refuse = attrs
        .filter((attr) => attr.startsWith("@-"))
        .map((attr) => `@${attr.slice(2)}`);
      for (const rule of await expand(head.slice(8), [...trail, name]))
        if (
          want.every((attr) => rule.attrs.includes(attr)) &&
          !refuse.some((attr) => rule.attrs.includes(attr))
        )
          rules.push(rule);
      continue;
    }
    const typed = /^(domain|full|keyword|regexp):(.*)$/.exec(head);
    rules.push(
      typed
        ? { type: typed[1], value: typed[2], attrs }
        : {
            type: head.includes(":") ? "unknown" : "domain",
            value: head,
            attrs,
          },
    );
  }
  return rules;
}

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/**
 * A name in its normal form, or null. A single label is a whole top-level
 * domain; the map takes only the brand ones (BRAND_TOP_LEVEL in
 * crates/core/src/domain.rs), which the tests check.
 */
function readName(value) {
  const name = domainToASCII(value.toLowerCase().replace(/\.$/, ""));
  if (!name || name.length > 253) return null;
  // All digits reads as an address or a malformed network, not a name.
  if (/^[\d.]+$/.test(name)) return null;
  return name.split(".").every((label) => LABEL.test(label)) ? name : null;
}

/** Whether `name` is `cover` or one of its subdomains. */
const under = (name, cover) => name === cover || name.endsWith(`.${cover}`);
const covered = (name, names) => {
  for (let at = name.indexOf("."); at >= 0; at = name.indexOf(".", at + 1))
    if (names.has(name.slice(at + 1))) return true;
  return false;
};

async function names(lists, counts) {
  const found = new Set();
  for (const list of lists)
    for (const rule of await expand(list)) {
      if (rule.type === "regexp" || rule.type === "keyword") {
        counts[rule.type] += 1;
        continue;
      }
      const name = rule.type === "unknown" ? null : readName(rule.value);
      if (name) found.add(name);
      else counts.refused += 1;
    }
  return found;
}

const built = [];
const dropped = [];
for (const recipe of RECIPE) {
  const id = `builtin:${recipe.id ?? recipe.lists[0]}`;
  const counts = { regexp: 0, keyword: 0, refused: 0, without: 0 };
  let entries;
  try {
    const found = await names(recipe.lists, counts);
    for (const value of recipe.extra ?? []) {
      const name = readName(value);
      if (!name) throw new Error(`${recipe.name}: unusable extra ${value}`);
      found.add(name);
    }
    const removed = [...(await names(recipe.without ?? [], { ...counts }))];
    entries = [...found].filter((name) => {
      const out = removed.some((cover) => under(name, cover));
      if (out) counts.without += 1;
      return !out;
    });
  } catch (error) {
    if (!(error instanceof MissingList)) throw error;
    dropped.push(`${recipe.name}: list ${error.message} does not exist`);
    continue;
  }
  built.push({ recipe, id, counts, entries: new Set(entries) });
}
// A child's names join its parent, so the parent stays whole.
for (const child of built) {
  if (!child.recipe.within) continue;
  const parent = built.find(
    (group) => group.id === `builtin:${child.recipe.within}`,
  );
  if (!parent || parent.recipe.within)
    throw new Error(`${child.recipe.name}: no group ${child.recipe.within}`);
  for (const name of child.entries) parent.entries.add(name);
}
const groups = [];
for (const { recipe, id, counts, entries } of built) {
  const kept = [...entries].filter((name) => !covered(name, entries)).sort();
  if (kept.length === 0) {
    dropped.push(`${recipe.name}: no usable names`);
    continue;
  }
  groups.push({
    id,
    name: recipe.name,
    category: recipe.category,
    ...(recipe.within ? { within: `builtin:${recipe.within}` } : {}),
    entries: kept,
  });
  console.log(
    `${recipe.name}: ${kept.length} names; skipped ${counts.regexp} regexp, ${counts.keyword} keyword, ${counts.refused} unusable, ${counts.without} in ${recipe.without?.join(", ") || "-"}`,
  );
}
for (const line of dropped) console.log(`Dropped ${line}`);

const catalog = {
  source: { repository: REPOSITORY, commit: COMMIT, license: "MIT" },
  groups,
};
const content = await format(JSON.stringify(catalog), { parser: "json" });
if (check) {
  if (readFileSync(OUTPUT, "utf8") !== content) {
    console.error(
      "Built-in groups differ from the source. Run npm run groups.",
    );
    process.exit(1);
  }
  console.log("Built-in groups match the source.");
} else {
  writeFileSync(OUTPUT, content);
  console.log(`Generated ${OUTPUT}`);
}
