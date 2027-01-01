import type {
  AppMode,
  ControllerFeature,
  DnsChoice,
  DomainRulesInput,
  ProfileRecord,
  ProfileSummary,
} from "./bindings/models";
import catalog from "./domain-groups.json";
import { carriesIpv6 } from "./profile";
import { saveSettings } from "./saved-settings";

/**
 * A routing map is a small longest-prefix routing table drawn as a graph:
 * destinations wired to the tunnel or to the ordinary connection. It compiles
 * to the tunnel destination list a connection request already carries, plus
 * domain rules for the controller's DNS forwarder. The checks here mirror the
 * controller's so problems show while editing; native validation remains
 * authoritative.
 */
export type Exit = "tunnel" | "direct";

/**
 * One map serves every profile. Its exits are the generic Tunnel (whichever
 * VPN is connected), one exit per profile, and Direct. Each profile gets a
 * per-profile `RoutingPlan` projected from it; see `projectMap`.
 */
export const TUNNEL = "tunnel";
export const DIRECT = "direct";
/** TUNNEL, DIRECT, or a profile id (a UUID, so it never equals the other two). */
export type ExitId = string;

/**
 * A reusable list of names and networks, saved with the map. Built-in groups
 * (ids starting with BUILTIN) ship with the app and hold names only.
 */
export type MapGroup = { id: string; name: string; entries: string };
export type BuiltinGroup = {
  id: string;
  name: string;
  category: string;
  entries: string[];
  /** The group that also holds every name of this one. */
  within?: string;
};
export const BUILTIN = "builtin:";

/** This computer's own DNS servers. */
export const NETWORK_DNS = "network";
/** Nobody: the name does not exist. */
export const BLOCKED = "blocked";
/**
 * Who answers names: TUNNEL (the DNS of the VPN that is connected),
 * NETWORK_DNS, BLOCKED or a `MapResolver` id. The controller's ids.
 */
export type ResolverRef = string;
/** DNS servers the user added, asked through the tunnel or around it. */
export type MapResolver = {
  id: string;
  name: string;
  /** IP addresses, as `readResolverServers` returns them. */
  servers: string[];
  exit: Exit;
};

/**
 * An installed app, by its desktop entry's ID or its package on Android; the
 * name is what it was called.
 */
export type MapApp = { id: string; name: string };

export type MapRule = {
  id: string;
  name: string;
  networks: string;
  exit: ExitId | null;
  /** Attached group ids, custom or built-in; omitted when there are none. */
  groups?: string[];
  /** Who answers its names; omitted when that follows their traffic. */
  resolver?: ResolverRef;
};
export type RoutingMap = {
  fallback: ExitId;
  rules: MapRule[];
  /** Custom groups; omitted when there are none. */
  groups?: MapGroup[];
  /** Added resolvers; omitted when there are none. */
  resolvers?: MapResolver[];
  /** Who answers every other name; omitted when that follows its traffic. */
  fallbackResolver?: ResolverRef;
  /** Apps that leave the other way than everything else; see `appMode`. */
  apps?: MapApp[];
};

export type RoutingRule = {
  id: string;
  name: string;
  /** Raw text as typed: CIDRs and hostnames separated by commas or lines. */
  networks: string;
  /** Null while the destination is not wired to an exit. */
  exit: Exit | null;
  groups?: string[];
  resolver?: ResolverRef;
};

export type RoutingPlan = {
  fallback: Exit;
  rules: RoutingRule[];
  groups?: MapGroup[];
  resolvers?: MapResolver[];
  fallbackResolver?: ResolverRef;
};

export type RoutingFix =
  | { kind: "directFamily"; family: 4 | 6; label: string }
  /** Lets the names of a rule, or of FALLBACK, follow their traffic again. */
  | { kind: "followTraffic"; target: string; label: string }
  /** Asks an added resolver the other way. */
  | { kind: "resolverExit"; resolver: string; exit: Exit; label: string }
  /** Changes the profile, not the map: `applyFix` leaves the map as it is. */
  | { kind: "editProfile"; label: string };

export type RoutingIssue = {
  /** A rule id, "fallback", "tunnel", "plan", "group:<id>" or "resolver:<id>". */
  target: string;
  message: string;
  /** Blocking issues keep the map from being saved or offered on connect. */
  blocking: boolean;
  /** Set when the issue is about what a destination's or group's text holds. */
  field?: "networks" | "entries";
  fix?: RoutingFix;
  /** About whether the profile can carry the map, rather than the map itself. */
  fit?: true;
  /** About where traffic goes; it says nothing about who answers names. */
  traffic?: true;
};

/** Where an entry was placed: a destination, and the group it came from. */
export type Placed = { rule: string; group?: string; exit: Exit };
/** The same entry on both exits, settled for `applied`; see `compileRouting`. */
export type Override = { entry: string; applied: Placed; ignored: Placed };

/** Where a name was wired to a resolver. */
export type Looked = { rule: string; group?: string; resolver: ResolverRef };

/** A wired network or name, and the destination it is listed in. */
export type WiredEntry = Placed & { value: string };

export type CompiledRouting = {
  destinations: string[];
  /** Networks wired direct inside tunnel traffic: the exceptions of exclude mode. */
  direct: string[];
  /** Hostname patterns per exit and every wired network; null without names. */
  domains: DomainRulesInput | null;
  /** Where "everything else" goes for each family, after whole-family rules. */
  defaults: { ipv4: Exit; ipv6: Exit };
  /** Every entry as wired, in map order. */
  wired: { networks: WiredEntry[]; names: WiredEntry[] };
  /** Every hostname pattern sent, and where it was placed; see `matchName`. */
  patterns: ReadonlyMap<string, Placed>;
  /** Hostname patterns wired to a resolver; the others follow their traffic. */
  looked: ReadonlyMap<string, Looked>;
  fallbackResolver?: ResolverRef;
  /** The added resolvers something is wired to. */
  resolvers: MapResolver[];
  /** Group entries left out because an earlier placement took the other exit. */
  overrides: Override[];
  full: boolean;
  /** IPv6 outside the tunnel is blocked while connected; see `ipv6Blocked`. */
  ipv6Blocked: boolean;
  /**
   * Names no rule matches are looked up through the tunnel. Mirrors
   * RoutePlan::everything_else_tunneled in crates/core/src/policy.rs.
   */
  restTunneled: boolean;
  issues: RoutingIssue[];
  valid: boolean;
};

/** The part of a connection's DNS choice that the map decides. */
export type DnsLookups = Pick<
  DnsChoice,
  "split" | "resolvers" | "assignments" | "fallback"
>;

/** Lookups that follow their traffic. */
export const NO_DNS_ROUTES: Omit<DnsLookups, "split"> = {
  resolvers: [],
  assignments: [],
  fallback: null,
};

/**
 * What a connection review needs; `offersMap` says whether the saved map fits.
 * Null destinations with app rules are the profile's own.
 */
export type ConnectRouting = {
  destinations: string[] | null;
  domains: DomainRulesInput | null;
  /** Absent when every lookup follows its traffic. */
  lookups?: DnsLookups;
  /** Set when the map sets apps apart from everything else. */
  appRules?: AppMode;
  /** Their packages, where the system goes by them (Android). */
  apps?: string[];
  /** Set when the map is not offered because it needs this feature. */
  unsupported?: keyof typeof UNSUPPORTED;
};

/** What a map needs and the controller does not build. */
export const UNSUPPORTED = {
  nameRules: "Name rules unsupported",
  dnsRoutes: "DNS routes unsupported",
  appRules: "App rules unsupported",
  /** On a phone, whose routes do not change while a session runs. */
  directNames: "No direct names in a full tunnel",
};

const NO_EFFECT = "Not connected, so it has no effect.";
/** Said of an unwired destination where wires can be dragged. */
export const DRAG_TO_WIRE = "Drag its dot to an exit.";

export const FALLBACK = "fallback";
export const MAX_DESTINATIONS = 256;
/** A UI limit; the controller limits are MAX_DESTINATIONS and MAX_PATTERNS. */
export const MAX_RULES = 48;
export const MAX_NAME = 40;
export const MAX_NETWORKS_TEXT = 4096;
/** Domain patterns across both exits, as in crates/core/src/domain.rs. */
export const MAX_PATTERNS = 8192;
export const MAX_GROUPS = 32;
export const MAX_GROUP_TEXT = 16384;
export const MAX_RULE_GROUPS = 32;
/** The controller's limits, as in crates/core/src/domain/lookup.rs. */
export const MAX_RESOLVERS = 8;
export const MAX_RESOLVER_SERVERS = 16;
/** As in apps/desktop/src-tauri/src/apps.rs. */
export const MAX_APPS = 64;

export type Family = 4 | 6;
export type Prefix = { family: Family; bits: bigint; length: number };

const width = (family: Family) => (family === 4 ? 32 : 128);

function parseV4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return null;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

function parseV6(text: string): bigint | null {
  let head = text;
  let embedded: bigint | null = null;
  if (text.includes(".")) {
    const cut = text.lastIndexOf(":");
    if (cut < 0) return null;
    embedded = parseV4(text.slice(cut + 1));
    if (embedded === null) return null;
    head = `${text.slice(0, cut + 1)}0:0`;
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : [];
  const given = left.length + right.length;
  if ([...left, ...right].some((group) => !/^[0-9a-f]{1,4}$/i.test(group)))
    return null;
  if (halves.length === 1 ? given !== 8 : given > 7) return null;
  let value = 0n;
  for (const group of [
    ...left,
    ...Array<string>(8 - given).fill("0"),
    ...right,
  ])
    value = (value << 16n) | BigInt(parseInt(group, 16));
  return embedded === null ? value : value - (value & 0xffffffffn) + embedded;
}

/** A bare address is read as a single host; host bits are cleared. */
export function parsePrefix(text: string): Prefix | null {
  const parts = text.split("/");
  if (parts.length > 2 || text.length > 49) return null;
  const family: Family = parts[0].includes(":") ? 6 : 4;
  const bits = family === 4 ? parseV4(parts[0]) : parseV6(parts[0]);
  if (bits === null) return null;
  const size = width(family);
  let length = size;
  if (parts.length === 2) {
    if (!/^\d{1,3}$/.test(parts[1])) return null;
    length = Number(parts[1]);
    if (length > size) return null;
  }
  return truncate({ family, bits, length }, length);
}

export function truncate(prefix: Prefix, length: number): Prefix {
  const shift = BigInt(width(prefix.family) - length);
  return {
    family: prefix.family,
    bits: (prefix.bits >> shift) << shift,
    length,
  };
}

export function formatPrefix(prefix: Prefix): string {
  if (prefix.family === 4) {
    const octets = [24n, 16n, 8n, 0n].map((shift) =>
      String((prefix.bits >> shift) & 0xffn),
    );
    return `${octets.join(".")}/${prefix.length}`;
  }
  const groups = Array.from({ length: 8 }, (_, index) =>
    Number((prefix.bits >> BigInt(16 * (7 - index))) & 0xffffn),
  );
  let start = -1;
  let run = 0;
  for (let index = 0; index < 8;) {
    let end = index;
    while (end < 8 && groups[end] === 0) end++;
    if (end - index > run && end - index > 1) {
      start = index;
      run = end - index;
    }
    index = end === index ? index + 1 : end;
  }
  const hex = (values: number[]) =>
    values.map((group) => group.toString(16)).join(":");
  const address =
    start < 0
      ? hex(groups)
      : `${hex(groups.slice(0, start))}::${hex(groups.slice(start + run))}`;
  return `${address}/${prefix.length}`;
}

const key = (prefix: Prefix) =>
  `${prefix.family}/${prefix.length}/${prefix.bits}`;

export function contains(outer: Prefix, inner: Prefix): boolean {
  return (
    outer.family === inner.family &&
    outer.length <= inner.length &&
    truncate(inner, outer.length).bits === outer.bits
  );
}

/** The parts of `region` not covered by any hole, as whole prefixes. */
function subtract(region: Prefix, holes: Prefix[]): Prefix[] {
  const relevant = holes.filter(
    (hole) => contains(region, hole) || contains(hole, region),
  );
  if (relevant.length === 0) return [region];
  if (relevant.some((hole) => contains(hole, region))) return [];
  const length = region.length + 1;
  const bit = 1n << BigInt(width(region.family) - length);
  return [
    ...subtract({ ...region, length }, relevant),
    ...subtract({ ...region, bits: region.bits | bit, length }, relevant),
  ];
}

/** Drop covered prefixes and merge sibling halves, like the controller does. */
function aggregate(prefixes: Prefix[]): Prefix[] {
  const set = new Map<string, Prefix>();
  for (const prefix of prefixes) set.set(key(prefix), prefix);
  for (const prefix of [...set.values()])
    for (let length = 0; length < prefix.length; length++)
      if (set.has(key(truncate(prefix, length)))) {
        set.delete(key(prefix));
        break;
      }
  for (let length = 128; length > 0; length--)
    for (const prefix of [...set.values()]) {
      if (prefix.length !== length || !set.has(key(prefix))) continue;
      const bit = 1n << BigInt(width(prefix.family) - length);
      const sibling = { ...prefix, bits: prefix.bits ^ bit };
      if (!set.has(key(sibling))) continue;
      set.delete(key(prefix));
      set.delete(key(sibling));
      const parent = truncate(prefix, length - 1);
      set.set(key(parent), parent);
    }
  return [...set.values()].sort(byAddress);
}

function byAddress(a: Prefix, b: Prefix): number {
  return (
    a.family - b.family ||
    (a.bits < b.bits ? -1 : a.bits > b.bits ? 1 : a.length - b.length)
  );
}

/** `example.com` covers the name and its subdomains; `*.example.com` only subdomains. */
type Pattern = { name: string; subdomainsOnly: boolean };
type PatternError = "invalid" | "wildcard" | "bare";

const MAX_PATTERN_TEXT = 260;
/** Brand top-level domains a rule may name whole. Mirrors BRAND_TOP_LEVEL in crates/core/src/domain.rs. */
export const BRAND_TOP_LEVEL: readonly string[] = [
  "amazon",
  "android",
  "apple",
  "aws",
  "azure",
  "bbc",
  "bing",
  "chrome",
  "dclk",
  "gbiz",
  "gle",
  "gmail",
  "goog",
  "google",
  "guge",
  "hangout",
  "hbo",
  "hotmail",
  "imdb",
  "java",
  "kindle",
  "microsoft",
  "nexus",
  "office",
  "oracle",
  "playstation",
  "skype",
  "windows",
  "xbox",
  "xn--cckwcxetd",
  "xn--flw351e",
  "xn--jlq480n2rg",
  "xn--qcka1pmc",
  "yamaxun",
  "youtube",
  "zappos",
];
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const validName = (name: string) =>
  name.length <= 253 && name.split(".").every((label) => LABEL.test(label));

/** Lowercase ASCII (punycode), or null. Plain ASCII is only lowercased. */
function asciiName(text: string): string | null {
  if (/^[\x21-\x7e]*$/.test(text) && !/(^|\.)xn--/i.test(text))
    return text.toLowerCase();
  if (/[\s%/?#@:[\]\\^|<>]/.test(text)) return null;
  try {
    return new URL(`http://${text}`).hostname;
  } catch {
    return null;
  }
}

/** Mirrors DomainPattern::parse in crates/core/src/domain.rs. */
function parsePattern(input: string): Pattern | PatternError {
  const text = input.trim();
  if (!text || new TextEncoder().encode(text).length > MAX_PATTERN_TEXT)
    return "invalid";
  const subdomainsOnly = text.startsWith("*.");
  let rest = subdomainsOnly ? text.slice(2) : text;
  if (rest.includes("*")) return "wildcard";
  if (rest.endsWith(".")) rest = rest.slice(0, -1);
  if (parseV4(rest) !== null || parseV6(rest) !== null) return "invalid";
  const name = asciiName(rest);
  if (name === null || !validName(name)) return "invalid";
  if (!name.includes(".") && !BRAND_TOP_LEVEL.includes(name)) return "bare";
  return { name, subdomainsOnly };
}

const patternText = (pattern: Pattern) =>
  `${pattern.subdomainsOnly ? "*." : ""}${pattern.name}`;

/** Digits, dots and slashes, or hex with colons: meant as a network. */
const networkLike = (token: string) =>
  /^[\d./]+$/.test(token) ||
  (token.includes(":") && /^[0-9a-f:./]+$/i.test(token));
const URL_LIKE = /^[a-z][a-z0-9+.-]*:\/\/|[/?#@]|:\d*$/i;
const URL_HOST =
  /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/?#@]*@)?([^/?#:]*)(?::\d*)?(?:[/?#][^]*)?$/i;

export type DestinationEntry =
  | { kind: "network"; value: string }
  /** `from` is the URL the name was read from. */
  | { kind: "name"; value: string; from?: string }
  | { kind: "invalid"; value: string; error: PatternError | "network" };

/** The hostname of a URL or of a host with a port; other text as it is. */
export const typedHost = (text: string): string =>
  URL_LIKE.test(text) ? (URL_HOST.exec(text)?.[1] ?? "") : text;

/**
 * A hostname as an application asks for it, or null when no rule can match
 * it. Mirrors normalize_query_name in crates/core/src/domain.rs, after the
 * conversion to ASCII that the application does.
 */
export function queryName(text: string): string | null {
  const name = asciiName(text.replace(/\.$/, ""));
  return name !== null && validName(name) ? name : null;
}

/**
 * The longest pattern that covers `name` (from `queryName`). Mirrors
 * DomainRules::exit_for in crates/core/src/domain.rs: the name itself, then
 * each shorter suffix, which either kind of pattern covers. A single label
 * matches nothing.
 */
export function matchName<T>(
  patterns: ReadonlyMap<string, T>,
  name: string,
): { name: string; value: T } | null {
  const whole = name.includes(".") ? patterns.get(name) : undefined;
  if (whole !== undefined) return { name, value: whole };
  for (
    let dot = name.indexOf(".");
    dot >= 0;
    dot = name.indexOf(".", dot + 1)
  ) {
    const suffix = name.slice(dot + 1);
    const value = patterns.get(suffix) ?? patterns.get(`*.${suffix}`);
    if (value !== undefined) return { name: suffix, value };
  }
  return null;
}

/** One typed entry: a network, a hostname pattern (URLs reduce to their host), or neither. */
export function readEntry(token: string): DestinationEntry {
  const prefix = parsePrefix(token);
  if (prefix) return { kind: "network", value: formatPrefix(prefix) };
  if (networkLike(token))
    return { kind: "invalid", value: token, error: "network" };
  const url = URL_LIKE.test(token);
  const host = typedHost(token);
  const pattern = host ? parsePattern(host) : "invalid";
  if (typeof pattern === "string")
    return { kind: "invalid", value: token, error: pattern };
  return url
    ? { kind: "name", value: patternText(pattern), from: token }
    : { kind: "name", value: patternText(pattern) };
}

function entryProblem(token: string, error: PatternError | "network"): string {
  switch (error) {
    case "network":
      return `“${token}” is not a network. Use CIDR notation, such as 10.20.0.0/16 or fd00::/64.`;
    case "wildcard":
      return `“${token}” has a wildcard inside a name. A wildcard must be a whole first label, such as *.example.com.`;
    case "bare":
      return `“${token}” is a single label. Domain rules need a name under a top-level domain, such as example.com.`;
    case "invalid":
      return `“${token}” is not a network or a hostname. Use a CIDR such as 10.20.0.0/16, or a name such as example.com or *.example.com.`;
  }
}

export function networkList(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((part) => part.trim())
    .filter(Boolean);
}

/** Canonical CIDR text for one entry, or null when it is not a network. */
export function normalizeNetwork(text: string): string | null {
  const prefix = parsePrefix(text.trim());
  return prefix && formatPrefix(prefix);
}

/** A group's entries, read once: names as patterns, networks as prefixes. */
type ParsedGroup = {
  names: readonly string[];
  networks: Prefix[];
  /** The first unreadable entry's problem. */
  problem: string | null;
  empty: boolean;
};
type GroupIndex = (id: string) => ParsedGroup | null;

const builtins = new Map<string, BuiltinGroup>(
  catalog.groups.map((group) => [group.id, group]),
);
// Built-ins are generated and tested as valid names, so they are not read
// again at run time. Custom groups are cached by text: a group is read again
// only after an edit, and the cache is bounded because each keystroke makes
// a new text.
const parsedBuiltins = new Map<string, ParsedGroup>();
const parsedTexts = new Map<string, ParsedGroup>();
const MAX_PARSED_TEXTS = 64;

export function builtinGroups(): readonly BuiltinGroup[] {
  return catalog.groups;
}

function parseGroupText(text: string): ParsedGroup {
  const cached = parsedTexts.get(text);
  if (cached) return cached;
  const tokens = networkList(text);
  const parsed: ParsedGroup = {
    names: [],
    networks: [],
    problem: null,
    empty: tokens.length === 0,
  };
  const names: string[] = [];
  for (const token of tokens) {
    const read = readEntry(token);
    if (read.kind === "name") names.push(read.value);
    else if (read.kind === "network")
      parsed.networks.push(parsePrefix(read.value)!);
    else parsed.problem ??= entryProblem(token, read.error);
  }
  parsed.names = names;
  if (parsedTexts.size >= MAX_PARSED_TEXTS)
    parsedTexts.delete(parsedTexts.keys().next().value!);
  parsedTexts.set(text, parsed);
  return parsed;
}

function groupIndex(groups: MapGroup[] = []): GroupIndex {
  const custom = new Map(groups.map((group) => [group.id, group]));
  return (id) => {
    const group = custom.get(id);
    if (group) return parseGroupText(group.entries);
    let parsed = parsedBuiltins.get(id);
    const builtin = parsed ? undefined : builtins.get(id);
    if (builtin) {
      parsed = {
        names: builtin.entries,
        networks: [],
        problem: null,
        empty: false,
      };
      parsedBuiltins.set(id, parsed);
    }
    return parsed ?? null;
  };
}

/** A group's name, or null when the map has no group with this id. */
export function groupLabel(
  map: Pick<RoutingMap, "groups">,
  id: string,
): string | null {
  const group = map.groups?.find((item) => item.id === id);
  if (group) return group.name.trim() || "Unnamed group";
  return builtins.get(id)?.name ?? null;
}

/** How many readable entries a group holds, or null when it does not exist. */
export function groupSize(
  map: Pick<RoutingMap, "groups">,
  id: string,
): number | null {
  const parsed = groupIndex(map.groups)(id);
  return parsed && parsed.names.length + parsed.networks.length;
}

/** Whether a destination holds hostnames, and whether it holds networks. */
export function ruleHolds(
  map: Pick<RoutingMap, "groups">,
  rule: MapRule,
): { names: boolean; networks: boolean } {
  const groups = groupIndex(map.groups);
  const typed = networkList(rule.networks).map(
    (token) => readEntry(token).kind,
  );
  const attached = (rule.groups ?? []).flatMap((id) => groups(id) ?? []);
  return {
    names:
      typed.includes("name") || attached.some(({ names }) => names.length > 0),
    networks:
      typed.includes("network") ||
      attached.some(({ networks }) => networks.length > 0),
  };
}

export const groupTarget = (id: string) => `group:${id}`;
export const resolverTarget = (id: string) => `resolver:${id}`;

/** Problems in custom groups' text, reported once per group, attached or not. */
function groupIssues(
  groups: MapGroup[] | undefined,
  index: GroupIndex,
  issues: RoutingIssue[],
) {
  for (const group of groups ?? []) {
    const parsed = index(group.id)!;
    if (parsed.problem || parsed.empty)
      issues.push({
        target: groupTarget(group.id),
        message:
          parsed.problem ??
          "Add a network or a name, such as 10.20.0.0/16 or example.com.",
        blocking: parsed.problem !== null,
        field: "entries",
      });
  }
}

const familyName = (family: Family) => (family === 4 ? "IPv4" : "IPv6");
const exitPhrase = (exit: Exit) =>
  exit === "tunnel" ? "through the tunnel" : "direct";

/**
 * The pass over one destination that does not depend on its exit: empty text,
 * unreadable entries, URL paths, missing groups, and being unwired. `use`
 * takes each readable typed entry and may return a conflict to report; a
 * destination reports only its first conflict or unreadable entry.
 */
function readRule(
  rule: MapRule,
  issues: RoutingIssue[],
  groups: GroupIndex,
  use: (
    read: Exclude<DestinationEntry, { kind: "invalid" }>,
  ) => string | null = () => null,
) {
  const tokens = networkList(rule.networks);
  const attached = rule.groups ?? [];
  if (tokens.length === 0 && attached.length === 0)
    issues.push({
      target: rule.id,
      message: "Add a network, a name or a group.",
      blocking: false,
      field: "networks",
    });
  let reported = false;
  let noted = false;
  for (const token of tokens) {
    const read = readEntry(token);
    if (read.kind === "invalid") {
      if (!reported)
        issues.push({
          target: rule.id,
          message: entryProblem(token, read.error),
          blocking: true,
          field: "networks",
        });
      reported = true;
      continue;
    }
    if (read.kind === "name" && read.from && !noted) {
      issues.push({
        target: rule.id,
        message: `“${read.from}” is read as ${read.value}. Domain rules match hostnames, so the path is ignored.`,
        blocking: false,
        field: "networks",
      });
      noted = true;
    }
    const conflict = use(read);
    if (conflict === null) continue;
    if (!reported)
      issues.push({
        target: rule.id,
        message: conflict,
        blocking: true,
        field: "networks",
      });
    reported = true;
  }
  if (attached.some((id) => !groups(id)))
    issues.push({
      target: rule.id,
      message: "A group it uses no longer exists, so it is skipped.",
      blocking: false,
    });
  if (
    !rule.exit &&
    !rule.resolver &&
    (tokens.length > 0 || attached.length > 0) &&
    !reported
  )
    issues.push({
      target: rule.id,
      message: `${NO_EFFECT} ${DRAG_TO_WIRE}`,
      blocking: false,
      traffic: true,
    });
}

/** `group` is set when the entry came from a group rather than being typed. */
type Entry = { prefix: Prefix; exit: Exit; source: string; group?: string };
type NameEntry = { exit: Exit; source: string; text: string; group?: string };

const placed = (rule: string, exit: Exit, group?: string): Placed =>
  group === undefined ? { rule, exit } : { rule, group, exit };
type Piece = { prefix: Prefix; source: string; origin: Prefix };

export function compileRouting(
  plan: RoutingPlan,
  summary: ProfileSummary,
  /** DNS servers that replace the ones the VPN assigns. */
  replacements: string[] = [],
): CompiledRouting {
  const issues: RoutingIssue[] = [];
  const entries = new Map<string, Entry>();
  /** Keyed by normalized name: one name may not take both exits. */
  const named = new Map<string, NameEntry>();
  const patterns = new Map<string, Placed>();
  const addPattern = (text: string, place: Placed) => {
    if (!patterns.has(text)) patterns.set(text, place);
  };
  const names = new Map(plan.rules.map((rule) => [rule.id, rule.name]));
  const groups = groupIndex(plan.groups);
  const withNames = new Set<string>();
  const looked = new Map<string, Looked>();
  /** Keyed by normalized name: one name has one resolver. */
  const lookedNames = new Map<string, Looked>();
  /** Wires a name to its rule's resolver, or returns where it has another. */
  const lookUp = (
    { id: rule, resolver }: RoutingRule,
    text: string,
    group?: string,
  ): Looked | null => {
    if (!resolver) return null;
    const name = text.replace(/^\*\./, "");
    const existing = lookedNames.get(name);
    if (existing && existing.resolver !== resolver) return existing;
    const wire: Looked =
      group === undefined ? { rule, resolver } : { rule, group, resolver };
    if (!existing) lookedNames.set(name, wire);
    if (!looked.has(text)) looked.set(text, wire);
    return null;
  };

  // Typed entries first: the same entry typed on both exits is a problem.
  for (const rule of plan.rules) {
    const exit = rule.exit;
    readRule(rule, issues, groups, (read) => {
      if (read.kind === "name") {
        const other = lookUp(rule, read.value);
        if (other)
          return `${read.value} is looked up by another DNS server in “${names.get(other.rule)}”. Keep it in one destination.`;
      }
      if (!exit) return null;
      if (read.kind === "name") {
        withNames.add(rule.id);
        const name = read.value.replace(/^\*\./, "");
        const existing = named.get(name);
        if (existing && existing.exit !== exit)
          return `${read.value} is also sent ${exitPhrase(existing.exit)} by “${names.get(existing.source)}”${existing.text === read.value ? "" : ` as ${existing.text}`}. Keep it in one destination.`;
        if (!existing)
          named.set(name, { exit, source: rule.id, text: read.value });
        addPattern(read.value, placed(rule.id, exit));
        return null;
      }
      const prefix = parsePrefix(read.value)!;
      const existing = entries.get(key(prefix));
      if (existing && existing.exit !== exit)
        return `${formatPrefix(prefix)} is also sent ${exitPhrase(existing.exit)} by “${names.get(existing.source)}”. Keep it in one destination.`;
      if (!existing)
        entries.set(key(prefix), { prefix, exit, source: rule.id });
      return null;
    });
  }
  // Then group entries, in map and attach order. An entry already placed on
  // the other exit keeps that placement: typed beats a group, and among
  // groups the destination higher on the map wins.
  const overrides: Override[] = [];
  for (const rule of plan.rules) {
    const exit = rule.exit;
    for (const group of rule.groups ?? []) {
      const parsed = groups(group);
      if (!parsed) continue;
      if (!exit) {
        for (const value of parsed.names) lookUp(rule, value, group);
        continue;
      }
      for (const value of parsed.names) {
        const name = value.startsWith("*.") ? value.slice(2) : value;
        const existing = named.get(name);
        if (existing && existing.exit !== exit) {
          overrides.push({
            entry: value,
            applied: placed(existing.source, existing.exit, existing.group),
            ignored: placed(rule.id, exit, group),
          });
          continue;
        }
        lookUp(rule, value, group);
        if (!existing)
          named.set(name, { exit, source: rule.id, text: value, group });
        addPattern(value, placed(rule.id, exit, group));
        withNames.add(rule.id);
      }
      for (const prefix of parsed.networks) {
        const existing = entries.get(key(prefix));
        if (existing && existing.exit !== exit) {
          overrides.push({
            entry: formatPrefix(prefix),
            applied: placed(existing.source, existing.exit, existing.group),
            ignored: placed(rule.id, exit, group),
          });
          continue;
        }
        if (!existing)
          entries.set(key(prefix), { prefix, exit, source: rule.id, group });
      }
    }
  }
  issues.push(...overrideIssues(overrides, plan, names));
  groupIssues(plan.groups, groups, issues);
  const namedRules = plan.rules.filter((rule) => withNames.has(rule.id));
  const patternsOn = (exit: Exit) =>
    [...patterns.keys()]
      .filter((text) => patterns.get(text)!.exit === exit)
      .sort();
  const tunnelPatterns = patternsOn("tunnel");
  const listed = Math.max(patterns.size, looked.size);
  if (listed > MAX_PATTERNS)
    issues.push({
      target: "plan",
      message: `This map lists ${listed} domain patterns. Keep it to ${MAX_PATTERNS} or fewer.`,
      blocking: true,
    });
  if (entries.size > MAX_DESTINATIONS)
    issues.push({
      target: "plan",
      message: `This map lists ${entries.size} networks. Keep it to ${MAX_DESTINATIONS} or fewer.`,
      blocking: true,
    });

  // The most specific network wins; "everything else" sits below every rule.
  const pieces: Piece[] = [];
  const carved: Prefix[] = [];
  const defaults: CompiledRouting["defaults"] = {
    ipv4:
      entries.get(key({ family: 4, bits: 0n, length: 0 }))?.exit ??
      plan.fallback,
    ipv6:
      entries.get(key({ family: 6, bits: 0n, length: 0 }))?.exit ??
      plan.fallback,
  };
  // Domain rules only move addresses that "everything else" governs.
  for (const rule of namedRules)
    if (
      !rule.resolver &&
      defaults.ipv4 === rule.exit &&
      defaults.ipv6 === rule.exit
    )
      issues.push({
        target: rule.id,
        message: `Its names change nothing: everything else already goes ${exitPhrase(rule.exit)}.`,
        blocking: false,
        traffic: true,
      });
  const emit = (
    region: Prefix,
    exit: Exit,
    source: string,
    inside: Entry[],
  ) => {
    const children: Entry[] = [];
    for (const entry of [...inside].sort(
      (a, b) => a.prefix.length - b.prefix.length,
    ))
      if (!children.some((child) => contains(child.prefix, entry.prefix)))
        children.push(entry);
    if (exit === "tunnel")
      for (const prefix of subtract(
        region,
        children.map((child) => child.prefix),
      ))
        pieces.push({ prefix, source, origin: region });
    for (const child of children) {
      if (exit === "tunnel" && child.exit === "direct")
        carved.push(child.prefix);
      emit(
        child.prefix,
        child.exit,
        child.source,
        inside.filter(
          (entry) => entry !== child && contains(child.prefix, entry.prefix),
        ),
      );
    }
  };
  if (entries.size <= MAX_DESTINATIONS)
    for (const family of [4, 6] as const) {
      const root: Prefix = { family, bits: 0n, length: 0 };
      const override = entries.get(key(root));
      emit(
        root,
        override?.exit ?? plan.fallback,
        override?.source ?? FALLBACK,
        [...entries.values()].filter(
          (entry) => entry.prefix.family === family && entry.prefix.length > 0,
        ),
      );
    }

  const wireguard = summary.protocol === "WireGuard";
  const parsed = (values: string[]) =>
    values.flatMap((value) => parsePrefix(value) ?? []);
  const addressFamilies = new Set(
    parsed(summary.addresses).map((address) => address.family),
  );
  const authorized = aggregate(parsed(summary.routes));
  const flagged = new Set<string>();
  const usable: Prefix[] = [];
  for (const piece of pieces) {
    const { family } = piece.prefix;
    if (wireguard && addressFamilies.size > 0 && !addressFamilies.has(family)) {
      if (!flagged.has(`${piece.source}/family/${family}`))
        issues.push({
          target: piece.source,
          message: `This profile has no ${familyName(family)} tunnel address, so ${familyName(family)} destinations cannot use the tunnel.`,
          blocking: true,
          fit: true,
          traffic: true,
          fix:
            piece.source === FALLBACK
              ? {
                  kind: "directFamily",
                  family,
                  label: `Send all ${familyName(family)} direct`,
                }
              : undefined,
        });
      flagged.add(`${piece.source}/family/${family}`);
      continue;
    }
    if (
      wireguard &&
      !authorized.some((allowed) => contains(allowed, piece.prefix))
    ) {
      if (!flagged.has(`${piece.source}/allowed`))
        issues.push({
          target: piece.source,
          message:
            piece.source === FALLBACK
              ? `This profile's peers only allow ${authorized.map(formatPrefix).join(", ") || "no networks"}, so the tunnel cannot carry everything else. Wire it to Direct and add those networks as a tunnel destination.`
              : `${formatPrefix(piece.origin)} is outside the networks this profile's peers allow (AllowedIPs). Wire it to Direct, or widen AllowedIPs in the profile's settings.`,
          blocking: true,
          fit: true,
          traffic: true,
        });
      flagged.add(`${piece.source}/allowed`);
      continue;
    }
    usable.push(piece.prefix);
  }

  const destinations = aggregate(usable);
  // A tunnel that carries only names is valid: the controller routes the
  // tunnel's DNS servers through it by itself.
  if (
    destinations.length === 0 &&
    tunnelPatterns.length === 0 &&
    !issues.some((issue) => issue.blocking)
  )
    issues.push({
      target: "tunnel",
      message:
        "Nothing is wired to the tunnel. Connect at least one destination to it.",
      blocking: true,
      fit: true,
    });
  if (destinations.length > MAX_DESTINATIONS)
    issues.push({
      target: "plan",
      message: `This map needs ${destinations.length} tunnel routes; the limit is ${MAX_DESTINATIONS}. Use fewer or broader networks.`,
      blocking: true,
    });
  if (wireguard)
    issues.push(...resolverIssues(summary, addressFamilies, authorized));
  const looking = new Set([...looked.values()].map(({ rule }) => rule));
  const wires = [
    ...plan.rules
      .filter((rule) => rule.resolver && looking.has(rule.id))
      .map((rule) => [rule.id, rule.resolver!] as const),
    ...(plan.fallbackResolver
      ? [[FALLBACK, plan.fallbackResolver] as const]
      : []),
  ];
  const resolvers = (plan.resolvers ?? []).filter(({ id }) =>
    wires.some(([, resolver]) => resolver === id),
  );
  for (const [target, resolver] of wires)
    if (
      ![TUNNEL, NETWORK_DNS, BLOCKED].includes(resolver) &&
      !resolvers.some(({ id }) => id === resolver)
    )
      issues.push({
        target,
        message: "Its DNS server was removed. Wire it to another.",
        blocking: true,
        fix: { kind: "followTraffic", target, label: "Follow traffic" },
      });
  const fixed = [...entries.values()].map(({ prefix }) => prefix);
  issues.push(
    ...addedResolverIssues(
      resolvers,
      summary,
      wireguard ? summary.dnsServers : replacements,
      fixed,
      destinations,
    ),
  );
  const sorted = (prefixes: Prefix[]) => [...prefixes].sort(byAddress);
  return {
    destinations: destinations.map(formatPrefix),
    direct: sorted(carved.filter((prefix) => prefix.length > 0)).map(
      formatPrefix,
    ),
    domains:
      // Without names only added resolvers are checked against the networks.
      patterns.size === 0 && resolvers.length === 0
        ? null
        : {
            tunnel: tunnelPatterns,
            direct: patternsOn("direct"),
            // A /0 entry is "everything else", which names exist to override.
            fixed: sorted(fixed.filter((prefix) => prefix.length > 0)).map(
              formatPrefix,
            ),
          },
    defaults,
    wired: {
      networks: [...entries.values()].map(
        ({ prefix, exit, source, group }) => ({
          value: formatPrefix(prefix),
          ...placed(source, exit, group),
        }),
      ),
      names: [...named.values()].map(({ text, exit, source, group }) => ({
        value: text,
        ...placed(source, exit, group),
      })),
    },
    patterns,
    looked,
    fallbackResolver: plan.fallbackResolver,
    resolvers,
    overrides,
    full:
      destinations.length === 2 &&
      destinations.every((prefix) => prefix.length === 0),
    ipv6Blocked: ipv6Blocked(destinations),
    restTunneled:
      destinations.some((prefix) => prefix.length === 0) ||
      carriesIpv4Internet(destinations) ||
      carriesIpv6Internet(destinations),
    issues,
    valid: !issues.some((issue) => issue.blocking),
  };
}

/** One note on the ignored destination per destination that is applied instead. */
function overrideIssues(
  overrides: Override[],
  plan: RoutingPlan,
  names: Map<string, string>,
): RoutingIssue[] {
  const pairs = new Map<
    string,
    { ignored: string; applied: string; entries: Set<string>; groups: string[] }
  >();
  for (const { entry, applied, ignored } of overrides) {
    const id = `${ignored.rule}\n${applied.rule}`;
    let pair = pairs.get(id);
    if (!pair) {
      pair = {
        ignored: ignored.rule,
        applied: applied.rule,
        entries: new Set(),
        groups: [],
      };
      pairs.set(id, pair);
    }
    pair.entries.add(entry);
    if (ignored.group && !pair.groups.includes(ignored.group))
      pair.groups.push(ignored.group);
  }
  return [...pairs.values()].map((pair) => {
    const count = pair.entries.size;
    const groups = pair.groups
      .map((id) => `“${groupLabel(plan, id) ?? id}”`)
      .join(" and ");
    return {
      target: pair.ignored,
      message: `${count} ${count === 1 ? "entry" : "entries"} of ${groups} ${count === 1 ? "is" : "are"} also in “${names.get(pair.applied)}”, which is applied.`,
      blocking: false,
    };
  });
}

const EDIT_PROFILE: RoutingFix = { kind: "editProfile", label: "Edit profile" };

/**
 * Mirrors the controller: a WireGuard session routes the profile's DNS
 * servers through the tunnel itself, so each must be inside AllowedIPs and of
 * a family the profile has a tunnel address for, and there must be one.
 */
function resolverIssues(
  summary: ProfileSummary,
  addressFamilies: Set<Family>,
  authorized: Prefix[],
): RoutingIssue[] {
  const servers = summary.dnsServers.flatMap((server) => {
    const host = server.includes("/") ? null : parsePrefix(server.trim());
    return host ? [{ server, host }] : [];
  });
  const issue = (message: string): RoutingIssue => ({
    target: "tunnel",
    message,
    blocking: true,
    fit: true,
    fix: EDIT_PROFILE,
  });
  if (servers.length === 0) return [issue("This profile has no DNS server.")];
  const issues: RoutingIssue[] = [];
  const serverList = (list: typeof servers) =>
    `${list.length === 1 ? "server" : "servers"} ${list.map(({ server }) => server).join(", ")}`;
  for (const family of [4, 6] as const) {
    const unaddressed = servers.filter(
      ({ host }) =>
        host.family === family &&
        addressFamilies.size > 0 &&
        !addressFamilies.has(family),
    );
    if (unaddressed.length > 0)
      issues.push(
        issue(
          `The profile's DNS ${serverList(unaddressed)} ${unaddressed.length === 1 ? "is" : "are"} ${familyName(family)}, and the profile has no ${familyName(family)} tunnel address.`,
        ),
      );
  }
  const outside = servers.filter(
    ({ host }) =>
      (addressFamilies.size === 0 || addressFamilies.has(host.family)) &&
      !authorized.some((allowed) => contains(allowed, host)),
  );
  if (outside.length > 0)
    issues.push(
      issue(
        `The profile's DNS ${serverList(outside)} ${outside.length === 1 ? "is" : "are"} outside the networks its peers allow (AllowedIPs).`,
      ),
    );
  return issues;
}

/**
 * Mirrors LookupRoutes in crates/core/src/domain/lookup.rs: a resolver asked
 * through the tunnel must be an address the tunnel carries, one asked around
 * it neither the VPN's own server nor in a network wired to the tunnel.
 */
function addedResolverIssues(
  resolvers: MapResolver[],
  summary: ProfileSummary,
  /** The VPN's own DNS servers, as far as they are known. */
  dnsServers: string[],
  fixed: Prefix[],
  destinations: Prefix[],
): RoutingIssue[] {
  const issues: RoutingIssue[] = [];
  const parsed = (values: string[]) =>
    values.flatMap((value) => parsePrefix(value.trim()) ?? []);
  const own = parsed(dnsServers).map(key);
  const authorized = parsed(summary.routes);
  const families = new Set(
    parsed(summary.addresses).map((address) => address.family),
  );
  const carriesFamily = (family: Family) =>
    summary.protocol === "WireGuard"
      ? families.size === 0 || families.has(family)
      : family === 4 || carriesIpv6(summary.protocol);
  const within = (networks: Prefix[], host: Prefix) =>
    networks.some((network) => contains(network, host));
  const seen = new Map<string, MapResolver>();
  for (const resolver of resolvers) {
    const target = resolverTarget(resolver.id);
    const turn = (exit: Exit): RoutingFix => ({
      kind: "resolverExit",
      resolver: resolver.id,
      exit,
      label: exit === "tunnel" ? "Ask through the tunnel" : "Ask directly",
    });
    for (const server of resolver.servers) {
      const host = parsePrefix(server)!;
      const other = seen.get(key(host));
      if (other && other.exit !== resolver.exit) {
        issues.push({
          target,
          message: `${server} is also in “${other.name}”, which is asked ${exitPhrase(other.exit)}.`,
          blocking: true,
          fix: turn(other.exit),
        });
        break;
      }
      seen.set(key(host), resolver);
      const wired = within(
        fixed.filter((prefix) => prefix.length > 0),
        host,
      );
      const tunneled = within(destinations, host);
      const problem =
        resolver.exit === "direct"
          ? own.includes(key(host))
            ? `${server} is this profile's own DNS server.`
            : wired && tunneled
              ? `${server} is in a network wired to the tunnel.`
              : null
          : !carriesFamily(host.family)
            ? `${server} is ${familyName(host.family)}, which this VPN does not carry.`
            : summary.protocol === "WireGuard" && !within(authorized, host)
              ? `${server} is outside the networks this profile's peers allow (AllowedIPs).`
              : wired && !tunneled
                ? `${server} is in a network wired to Direct.`
                : null;
      if (!problem) continue;
      issues.push({
        target,
        message: problem,
        blocking: true,
        fit: true,
        fix: turn(resolver.exit === "direct" ? "tunnel" : "direct"),
      });
      break;
    }
  }
  return issues;
}

/**
 * What a session is sent for the map's resolver wires, or null when every
 * lookup follows its traffic. A map that sends every name to the VPN's DNS
 * needs no routes for it: that is a session without split DNS.
 */
export function sentLookups(
  { patterns, looked, fallbackResolver, resolvers }: CompiledRouting,
  splitDns: boolean,
): DnsLookups | null {
  const assigned = new Map<ResolverRef, string[]>();
  for (const [text, { resolver }] of looked) {
    // Names in the tunnel use the VPN's DNS anyway.
    if (resolver === TUNNEL && patterns.get(text)?.exit === "tunnel") continue;
    const list = assigned.get(resolver);
    if (list) list.push(text);
    else assigned.set(resolver, [text]);
  }
  if (assigned.size === 0 && !fallbackResolver) return null;
  if (
    fallbackResolver === TUNNEL &&
    [...assigned.keys()].every((resolver) => resolver === TUNNEL) &&
    [...patterns].every(
      ([text, { exit }]) => exit === "tunnel" || looked.has(text),
    )
  )
    return { split: false, ...NO_DNS_ROUTES };
  return {
    split: splitDns,
    resolvers: resolvers.map(({ id, servers, exit }) => ({
      id,
      addresses: [...servers],
      exit,
    })),
    assignments: [...assigned]
      .map(([resolver, names]) => ({ resolver, patterns: names.sort() }))
      .sort((a, b) => (a.resolver < b.resolver ? -1 : 1)),
    fallback: fallbackResolver ?? null,
  };
}

/**
 * Whether lookups that follow their traffic out of the tunnel ask this
 * network's DNS. On a phone only where the map wires something to it: its
 * sessions have a resolver of ours only when the user asks for what needs one.
 */
export const splitsDns = (
  features: readonly ControllerFeature[],
  phone: boolean,
  {
    looked,
    fallbackResolver,
  }: Pick<CompiledRouting, "looked" | "fallbackResolver">,
): boolean =>
  features.includes("splitDns") &&
  (!phone ||
    fallbackResolver === NETWORK_DNS ||
    [...looked.values()].some(({ resolver }) => resolver === NETWORK_DNS));

/** Whether the controller must build DNS routes for these lookups. */
export const needsDnsRoutes = (lookups: DnsLookups | null | undefined) =>
  Boolean(
    lookups &&
    (lookups.resolvers.length > 0 ||
      lookups.assignments.length > 0 ||
      lookups.fallback !== null),
  );

/** Addresses no DNS server outside this computer has, as in usable_unicast. */
const UNUSABLE = [
  "0.0.0.0/32",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "224.0.0.0/4",
  "255.255.255.255/32",
  "::/128",
  "::1/128",
  "::ffff:0:0/96",
  "fe80::/10",
  "ff00::/8",
].map((text) => parsePrefix(text)!);

/** One added resolver's server in canonical text, or null when unusable. */
export function resolverServer(text: string): string | null {
  const address = normalizeAddress(text);
  return address &&
    !UNUSABLE.some((prefix) => contains(prefix, parsePrefix(address)!))
    ? address
    : null;
}

/** Canonical text for one IP address (no prefix length), or null. */
export function normalizeAddress(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed.includes("/")) return null;
  const prefix = parsePrefix(trimmed);
  return prefix && formatPrefix(prefix).replace(/\/\d+$/, "");
}

const LOCAL_IPV4 = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map((text) => parsePrefix(text)!);
const GLOBAL_IPV6 = parsePrefix("2000::/3")!;

const size = (prefix: Prefix) =>
  1n << BigInt(width(prefix.family) - prefix.length);
const overlap = (a: Prefix, b: Prefix) =>
  contains(a, b) ? size(b) : contains(b, a) ? size(a) : 0n;
const sum = (values: bigint[]) =>
  values.reduce((total, value) => total + value, 0n);

/** At least half of public IPv4; `destinations` must be aggregated. */
function carriesIpv4Internet(destinations: Prefix[]): boolean {
  const all = (1n << 32n) - sum(LOCAL_IPV4.map(size));
  const covered = destinations
    .filter((prefix) => prefix.family === 4)
    .map(
      (prefix) =>
        size(prefix) - sum(LOCAL_IPV4.map((local) => overlap(prefix, local))),
    );
  return sum(covered) * 2n >= all;
}

/** At least half of global IPv6; `destinations` must be aggregated. */
function carriesIpv6Internet(destinations: Prefix[]): boolean {
  const covered = destinations
    .filter((prefix) => prefix.family === 6)
    .map((prefix) => overlap(prefix, GLOBAL_IPV6));
  return sum(covered) * 2n >= size(GLOBAL_IPV6);
}

/**
 * Mirrors the controller's RoutePlan::blocked (crates/core/src/policy.rs):
 * when the tunnel carries at least half of public IPv4 but less than half of
 * global IPv6, the controller blocks unselected IPv6 so it cannot bypass the
 * VPN.
 */
const ipv6Blocked = (destinations: Prefix[]): boolean =>
  carriesIpv4Internet(destinations) && !carriesIpv6Internet(destinations);

let nextRule = 0;
export function newRule(
  name: string,
  networks = "",
  exit: ExitId | null = null,
): MapRule {
  nextRule += 1;
  return {
    id: `rule-${Date.now().toString(36)}-${nextRule}`,
    name,
    networks,
    exit,
  };
}

/** The map that reproduces what the profile already routes. */
export function defaultPlan(summary: ProfileSummary): RoutingPlan {
  const routes =
    summary.protocol === "WireGuard"
      ? summary.routes.flatMap((route) => normalizeNetwork(route) ?? [])
      : [];
  if (
    routes.length === 0 ||
    (routes.includes("0.0.0.0/0") && routes.includes("::/0"))
  )
    return { fallback: "tunnel", rules: [] };
  return {
    fallback: "direct",
    rules: [
      {
        id: "profile-networks",
        name: "Profile networks",
        networks: routes.join("\n"),
        exit: "tunnel",
      },
    ],
  };
}

/** The map that reproduces every profile's own routing, shown while none is saved. */
export function defaultMap(profiles: ProfileRecord[]): RoutingMap {
  if (profiles.length === 1) return defaultPlan(profiles[0].summary);
  const plans = profiles.map((profile) => ({
    profile,
    plan: defaultPlan(profile.summary),
  }));
  return {
    fallback: plans.some(({ plan }) => plan.fallback === "tunnel")
      ? TUNNEL
      : DIRECT,
    rules: plans.flatMap(({ profile, plan }) =>
      plan.rules.map((rule) => ({
        ...rule,
        id: `${rule.id}-${profile.id}`,
        name: `${profile.name} networks`.slice(0, MAX_NAME),
        exit: profile.id,
      })),
    ),
  };
}

/**
 * What one profile gets from the map when it is the one connected, or null
 * when the map does not mention it. A profile with wires of its own uses only
 * those; otherwise it takes Tunnel's wires. Direct wires apply to both.
 */
export function projectMap(
  map: RoutingMap,
  profileId: string,
): { via: "profile" | "tunnel"; plan: RoutingPlan } | null {
  const wired = (exit: ExitId) =>
    map.fallback === exit || map.rules.some((rule) => rule.exit === exit);
  const own = wired(profileId);
  if (!own && !wired(TUNNEL)) return null;
  const tunnel = own ? profileId : TUNNEL;
  const exitFor = (exit: ExitId | null): Exit | null | undefined =>
    exit === null
      ? null
      : exit === tunnel
        ? "tunnel"
        : exit === DIRECT
          ? "direct"
          : undefined;
  const rules: RoutingRule[] = [];
  for (const rule of map.rules) {
    const exit = exitFor(rule.exit);
    if (exit !== undefined) rules.push({ ...rule, exit });
  }
  return {
    via: own ? "profile" : "tunnel",
    plan: {
      fallback: map.fallback === tunnel ? "tunnel" : "direct",
      rules,
      ...(map.groups ? { groups: map.groups } : {}),
      ...(map.resolvers ? { resolvers: map.resolvers } : {}),
      ...(map.fallbackResolver
        ? { fallbackResolver: map.fallbackResolver }
        : {}),
    },
  };
}

export type ProfileUse =
  /** Not on the map: the profile's own routing. */
  | { kind: "own" }
  | {
      kind: "map";
      via: "profile" | "tunnel";
      plan: RoutingPlan;
      compiled: CompiledRouting;
    };
/** `profile` is the profile id a fit problem concerns. */
export type MapIssue = RoutingIssue & { profile?: string };
export type MapCheck = {
  issues: MapIssue[];
  uses: Record<string, ProfileUse>;
  valid: boolean;
};

const fits = (compiled: CompiledRouting) =>
  !compiled.issues.some((issue) => issue.fit && issue.blocking);

/**
 * Checks the whole map against every profile. A profile wired on purpose must
 * fit; Tunnel must fit at least one of the profiles that take it, and the
 * others connect with their own routing.
 */
export function checkMap(
  map: RoutingMap,
  profiles: ProfileRecord[],
  /** Replacement DNS servers by profile id. */
  replacements: Record<string, string[]> = {},
  phone = false,
): MapCheck {
  const uses: Record<string, ProfileUse> = {};
  for (const profile of profiles) {
    const projected = projectMap(map, profile.id);
    uses[profile.id] = projected
      ? {
          kind: "map",
          ...projected,
          compiled: compileRouting(
            projected.plan,
            profile.summary,
            replacements[profile.id],
          ),
        }
      : { kind: "own" };
  }
  const followers = profiles.flatMap((profile) => {
    const use = uses[profile.id];
    return use.kind === "map" && use.via === "tunnel" ? [use] : [];
  });
  const tunnelFits = followers.some((use) => fits(use.compiled));

  const issues: MapIssue[] = [];
  const seen = new Set<string>();
  const add = (issue: MapIssue) => {
    const key = `${issue.target}\n${issue.message}`;
    if (issue.fit) issues.push(issue);
    else if (!seen.has(key)) {
      seen.add(key);
      issues.push(issue);
    }
  };
  for (const profile of profiles) {
    const use = uses[profile.id];
    if (use.kind !== "map") continue;
    for (const issue of use.compiled.issues)
      add(
        issue.fit
          ? {
              ...issue,
              target:
                use.via === "profile" && issue.target === "tunnel"
                  ? profile.id
                  : issue.target,
              blocking:
                issue.blocking && (use.via === "profile" || !tunnelFits),
              profile: profile.id,
            }
          : issue,
      );
  }
  const entries: RoutingIssue[] = [];
  const groups = groupIndex(map.groups);
  for (const rule of map.rules) readRule(rule, entries, groups);
  groupIssues(map.groups, groups, entries);
  entries.forEach(add);

  const known = new Set<ExitId>([
    TUNNEL,
    DIRECT,
    ...profiles.map((profile) => profile.id),
  ]);
  for (const [target, exit] of [
    ...map.rules.map((rule) => [rule.id, rule.exit] as const),
    [FALLBACK, map.fallback] as const,
  ])
    if (exit !== null && !known.has(exit))
      add({
        target,
        message: "Its VPN profile was removed. Wire it to another exit.",
        blocking: false,
      });
  const onMap = profiles.filter((profile) => uses[profile.id].kind === "map");
  if (
    profiles.length > 0 &&
    onMap.length === profiles.length &&
    followers.length === 0 &&
    (map.fallback === TUNNEL || map.rules.some((rule) => rule.exit === TUNNEL))
  )
    add({
      target: "tunnel",
      message: "No VPN uses this. Each one has its own wires.",
      blocking: false,
      traffic: true,
    });
  if (isAppsAlone(map, phone)) {
    for (const rule of tunnelRules(map))
      add({
        target: rule.id,
        message: "Only the apps use the VPN. Wire this to Direct.",
        blocking: true,
      });
    for (const { id, resolver } of [
      ...map.rules,
      { id: FALLBACK, resolver: map.fallbackResolver },
    ])
      if (resolver && resolver !== TUNNEL)
        add({
          target: id,
          message: "Only the apps use the VPN, and its DNS.",
          blocking: true,
          fix: {
            kind: "followTraffic",
            target: id,
            label: "Follow traffic",
          },
        });
  } else if (profiles.length > 0 && onMap.length === 0)
    // Such a map would only stand in for every profile's own routing.
    add({
      target: "tunnel",
      message:
        "Nothing is wired to the tunnel. Connect at least one destination to it.",
      blocking: true,
    });
  return { issues, uses, valid: !issues.some((issue) => issue.blocking) };
}

/** The map with a fix applied; a fix to the profile leaves it as it is. */
export function applyFix(map: RoutingMap, fix: RoutingFix): RoutingMap {
  if (fix.kind === "followTraffic") return withLookup(map, fix.target, null);
  if (fix.kind === "resolverExit") {
    const resolver = map.resolvers?.find(({ id }) => id === fix.resolver);
    return resolver ? withResolver(map, { ...resolver, exit: fix.exit }) : map;
  }
  if (fix.kind === "editProfile" || map.rules.length >= MAX_RULES) return map;
  const rule = newRule(
    `All ${familyName(fix.family)}`,
    fix.family === 4 ? "0.0.0.0/0" : "::/0",
    DIRECT,
  );
  return { ...map, rules: [...map.rules, rule] };
}

/** The map without a deleted profile's wires; the same object when it had none. */
export function withoutProfile(map: RoutingMap, id: string): RoutingMap {
  if (map.fallback !== id && !map.rules.some((rule) => rule.exit === id))
    return map;
  return {
    ...map,
    fallback: map.fallback === id ? DIRECT : map.fallback,
    rules: map.rules.map((rule) =>
      rule.exit === id ? { ...rule, exit: null } : rule,
    ),
  };
}

let nextGroup = 0;
export function newGroup(name: string): MapGroup {
  nextGroup += 1;
  return {
    id: `group-${Date.now().toString(36)}-${nextGroup}`,
    name,
    entries: "",
  };
}

/** The map with a custom group added, or replaced when its id is known. */
export function withGroup(map: RoutingMap, group: MapGroup): RoutingMap {
  const groups = map.groups ?? [];
  return {
    ...map,
    groups: groups.some((item) => item.id === group.id)
      ? groups.map((item) => (item.id === group.id ? group : item))
      : [...groups, group],
  };
}

/** One destination's groups; none leaves no `groups` key, so maps compare equal. */
export function withRuleGroups(
  map: RoutingMap,
  id: string,
  groups: string[],
): RoutingMap {
  return {
    ...map,
    rules: map.rules.map((rule) => {
      if (rule.id !== id) return rule;
      const next = { ...rule };
      delete next.groups;
      return groups.length > 0 ? { ...next, groups } : next;
    }),
  };
}

/** The map without a custom group, detached from every destination. */
export function withoutGroup(map: RoutingMap, id: string): RoutingMap {
  let next: RoutingMap = { ...map };
  const groups = (map.groups ?? []).filter((group) => group.id !== id);
  delete next.groups;
  if (groups.length > 0) next.groups = groups;
  for (const rule of map.rules)
    if (rule.groups?.includes(id))
      next = withRuleGroups(
        next,
        rule.id,
        rule.groups.filter((group) => group !== id),
      );
  return next;
}

let nextResolver = 0;
export function newResolver(name: string): MapResolver {
  nextResolver += 1;
  return {
    id: `resolver-${Date.now().toString(36)}-${nextResolver}`,
    name,
    servers: [],
    exit: "tunnel",
  };
}

/** The map with a resolver added, or replaced when its id is known. */
export function withResolver(
  map: RoutingMap,
  resolver: MapResolver,
): RoutingMap {
  const resolvers = map.resolvers ?? [];
  return {
    ...map,
    resolvers: resolvers.some(({ id }) => id === resolver.id)
      ? resolvers.map((item) => (item.id === resolver.id ? resolver : item))
      : [...resolvers, resolver],
  };
}

/**
 * Who answers the names of one destination, or of FALLBACK; null lets them
 * follow their traffic, which leaves no key, so maps compare equal.
 */
export function withLookup(
  map: RoutingMap,
  target: string,
  resolver: ResolverRef | null,
): RoutingMap {
  if (target === FALLBACK) {
    const next = { ...map };
    delete next.fallbackResolver;
    return resolver ? { ...next, fallbackResolver: resolver } : next;
  }
  return {
    ...map,
    rules: map.rules.map((rule) => {
      if (rule.id !== target) return rule;
      const next = { ...rule };
      delete next.resolver;
      return resolver ? { ...next, resolver } : next;
    }),
  };
}

/** The map without an added resolver; what it answered follows its traffic. */
export function withoutResolver(map: RoutingMap, id: string): RoutingMap {
  let next = { ...map };
  const resolvers = (map.resolvers ?? []).filter((item) => item.id !== id);
  delete next.resolvers;
  if (resolvers.length > 0) next.resolvers = resolvers;
  if (map.fallbackResolver === id) next = withLookup(next, FALLBACK, null);
  for (const rule of map.rules)
    if (rule.resolver === id) next = withLookup(next, rule.id, null);
  return next;
}

/**
 * The map that keeps every lookup in the tunnel, as "Names sent direct:
 * Through the tunnel" did: its wires, and the names now sent direct.
 */
export function lookedUpThroughTunnel(map: RoutingMap): RoutingMap {
  let next = withLookup(map, FALLBACK, TUNNEL);
  for (const rule of map.rules)
    if (rule.exit === DIRECT && ruleHolds(map, rule).names)
      next = withLookup(next, rule.id, TUNNEL);
  return next;
}

/**
 * Which way the map's apps go: around the tunnel when everything else uses
 * one, through it when everything else goes direct.
 */
export const appMode = (map: RoutingMap): AppMode =>
  map.fallback === DIRECT ? "tunnelOnly" : "direct";

/**
 * Whether only the map's apps use the VPN. A phone gives it either to them or
 * to everything else, so no destination can be wired to it as well.
 */
export const isAppsAlone = (map: RoutingMap, phone: boolean): boolean =>
  phone && map.apps !== undefined && appMode(map) === "tunnelOnly";

const tunnelRules = (map: RoutingMap): MapRule[] =>
  map.rules.filter(({ exit }) => exit !== null && exit !== DIRECT);

/** The map with these apps; none leaves no `apps` key, so maps compare equal. */
export function withApps(map: RoutingMap, apps: MapApp[]): RoutingMap {
  const { apps: _, ...rest } = map;
  return apps.length > 0 ? { ...rest, apps } : rest;
}

/** Moves a destination one place; higher destinations win between groups. */
export function moveRule(map: RoutingMap, id: string, by: -1 | 1): RoutingMap {
  const from = map.rules.findIndex((rule) => rule.id === id);
  const to = from + by;
  if (from < 0 || to < 0 || to >= map.rules.length) return map;
  const rules = [...map.rules];
  [rules[from], rules[to]] = [rules[to], rules[from]];
  return { ...map, rules };
}

export function sameMap(a: RoutingMap, b: RoutingMap): boolean {
  // Optional keys come and go while editing, so their order says nothing.
  const text = ({
    fallback,
    rules,
    groups,
    resolvers,
    fallbackResolver,
    apps,
  }: RoutingMap) =>
    JSON.stringify([
      fallback,
      rules.map(({ id, name, networks, exit, groups, resolver }) => [
        id,
        name,
        networks,
        exit,
        groups,
        resolver,
      ]),
      groups,
      resolvers?.map(({ id, name, servers, exit }) => [
        id,
        name,
        servers,
        exit,
      ]),
      fallbackResolver,
      apps?.map(({ id }) => id),
    ]);
  return text(a) === text(b);
}

const counted = (count: number, noun: string) =>
  `${count} ${noun}${count === 1 ? "" : "s"}`;
/** The connection review's line about domain rules, or null without any. */
export function domainSentence(
  domains: DomainRulesInput | null,
): string | null {
  if (!domains || !hasNames(domains)) return null;
  const parts = [
    domains.tunnel.length > 0 &&
      `${counted(domains.tunnel.length, "pattern")} through the tunnel`,
    domains.direct.length > 0 &&
      `${counted(domains.direct.length, "pattern")} direct`,
  ].filter(Boolean);
  return `Domain rules: ${parts.join(", ")}.`;
}

/** Whether compiled rules name any domain (fixed networks alone do not). */
export const hasNames = (domains: DomainRulesInput | null) =>
  Boolean(domains && (domains.tunnel.length > 0 || domains.direct.length > 0));

/** Whether the tunnel takes more than what is wired to it. */
const takesRest = ({ defaults, restTunneled }: CompiledRouting) =>
  restTunneled || defaults.ipv4 === "tunnel" || defaults.ipv6 === "tunnel";

/** What a map needs and the controller does not build, if anything. */
export function unsupportedFeature(
  map: RoutingMap,
  compiled: CompiledRouting,
  features: readonly ControllerFeature[],
  phone: boolean,
): keyof typeof UNSUPPORTED | null {
  if (map.apps && !features.includes("appRules")) return "appRules";
  if (!features.includes("nameRules") && hasNames(compiled.domains))
    return "nameRules";
  if (phone && compiled.domains?.direct.length && takesRest(compiled))
    return "directNames";
  return !features.includes("dnsRoutes") &&
    needsDnsRoutes(sentLookups(compiled, splitsDns(features, phone, compiled)))
    ? "dnsRoutes"
    : null;
}

/**
 * What the map sends for `profile`, or null when it is not on the map. A map
 * with names is not offered when the controller lacks name rules, nor one
 * with resolver wires when it lacks DNS routes, nor one with apps when it lacks
 * app rules: sending it without them would move traffic, or show names to a
 * resolver the map does not choose. On a phone no name leaves a full tunnel.
 */
export function connectRouting(
  map: RoutingMap | null,
  profile: ProfileRecord,
  features: readonly ControllerFeature[],
  phone = false,
): ConnectRouting | null {
  const packages = phone ? map?.apps?.map(({ id }) => id) : undefined;
  if (map && isAppsAlone(map, phone)) {
    const none = { destinations: null, domains: null };
    if (!features.includes("appRules"))
      return { ...none, unsupported: "appRules" };
    return tunnelRules(map).length > 0
      ? none
      : { ...none, appRules: "tunnelOnly", apps: packages };
  }
  const projected = map && projectMap(map, profile.id);
  if (!projected) return null;
  const compiled = compileRouting(projected.plan, profile.summary);
  if (!compiled.valid) return { destinations: null, domains: null };
  const unsupported = unsupportedFeature(map, compiled, features, phone);
  if (unsupported) return { destinations: null, domains: null, unsupported };
  const wired = sentLookups(compiled, splitsDns(features, phone, compiled));
  // Without routes, a phone's session has what it has without a map.
  const lookups = phone && !needsDnsRoutes(wired) ? null : wired;
  // The apps' row comes before every destination, so it also counts for a
  // profile that takes some networks and not everything else.
  return {
    destinations: compiled.destinations,
    domains: compiled.domains,
    ...(lookups ? { lookups } : {}),
    ...(map.apps ? { appRules: appMode(map) } : {}),
    ...(packages ? { apps: packages } : {}),
  };
}

/** Whether a connection can use the map. */
export const offersMap = (routing: ConnectRouting | null): boolean =>
  routing !== null &&
  (routing.destinations !== null || routing.appRules !== undefined);

const STORAGE_KEY = "pyxis-routing-map";
/** Before one map served every profile: a map per profile id. */
const PLANS_KEY = "pyxis-routing";
const isExit = (value: unknown): value is Exit =>
  value === "tunnel" || value === "direct";
const isExitId = (value: unknown): value is ExitId =>
  typeof value === "string" && value.length <= 64;

const unique = (values: string[]) => new Set(values).size === values.length;

function readGroups(value: unknown): MapGroup[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_GROUPS) return null;
  const read: MapGroup[] = [];
  for (const group of value as Array<Record<string, unknown> | null>) {
    if (
      typeof group?.id !== "string" ||
      typeof group.name !== "string" ||
      typeof group.entries !== "string" ||
      group.id.length > 64 ||
      group.id.startsWith(BUILTIN) ||
      group.name.length > MAX_NAME ||
      group.entries.length > MAX_GROUP_TEXT
    )
      return null;
    read.push({ id: group.id, name: group.name, entries: group.entries });
  }
  return unique(read.map((group) => group.id)) ? read : null;
}

function readResolvers(value: unknown): MapResolver[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_RESOLVERS) return null;
  const read: MapResolver[] = [];
  for (const resolver of value as Array<Record<string, unknown> | null>) {
    if (
      typeof resolver?.id !== "string" ||
      !/^[A-Za-z0-9-]{1,64}$/.test(resolver.id) ||
      [TUNNEL, NETWORK_DNS, BLOCKED].includes(resolver.id) ||
      typeof resolver.name !== "string" ||
      resolver.name.length > MAX_NAME ||
      !isExit(resolver.exit) ||
      !isList(resolver.servers) ||
      resolver.servers.length === 0 ||
      resolver.servers.length > MAX_RESOLVER_SERVERS ||
      !unique(resolver.servers) ||
      !resolver.servers.every((server) => resolverServer(server) === server)
    )
      return null;
    read.push({
      id: resolver.id,
      name: resolver.name,
      servers: [...resolver.servers],
      exit: resolver.exit,
    });
  }
  return unique(read.map(({ id }) => id)) ? read : null;
}

function readApps(value: unknown): MapApp[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_APPS) return null;
  const read: MapApp[] = [];
  for (const app of value as Array<Record<string, unknown> | null>) {
    if (
      typeof app?.id !== "string" ||
      typeof app.name !== "string" ||
      app.id.length === 0 ||
      app.id.length > 255 ||
      app.name.length > 255
    )
      return null;
    read.push({ id: app.id, name: app.name });
  }
  return unique(read.map(({ id }) => id)) ? read : null;
}

function readMap<T extends ExitId>(
  value: unknown,
  exitOk: (exit: unknown) => exit is T,
): {
  fallback: T;
  rules: Array<MapRule & { exit: T | null }>;
  groups?: MapGroup[];
  resolvers?: MapResolver[];
  fallbackResolver?: ResolverRef;
  apps?: MapApp[];
} | null {
  if (typeof value !== "object" || value === null) return null;
  const { fallback, rules, groups, resolvers, fallbackResolver, apps } =
    value as Record<string, unknown>;
  if (!exitOk(fallback) || !Array.isArray(rules) || rules.length > MAX_RULES)
    return null;
  const custom = readGroups(groups);
  const added = readResolvers(resolvers);
  const apart = readApps(apps);
  const wireOk = (resolver: unknown): resolver is ResolverRef | undefined =>
    resolver === undefined ||
    (typeof resolver === "string" &&
      resolver.length > 0 &&
      resolver.length <= 64);
  if (!custom || !added || !apart || !wireOk(fallbackResolver)) return null;
  const read: Array<MapRule & { exit: T | null }> = [];
  for (const rule of rules as Array<Record<string, unknown> | null>) {
    const attached = rule?.groups;
    if (
      typeof rule?.id !== "string" ||
      typeof rule.name !== "string" ||
      typeof rule.networks !== "string" ||
      rule.id.length > 64 ||
      rule.name.length > MAX_NAME ||
      rule.networks.length > MAX_NETWORKS_TEXT ||
      !(rule.exit === null || exitOk(rule.exit)) ||
      !wireOk(rule.resolver) ||
      !(
        attached === undefined ||
        (isList(attached) &&
          attached.length <= MAX_RULE_GROUPS &&
          attached.every((id) => id.length <= 64) &&
          unique(attached))
      )
    )
      return null;
    read.push({
      id: rule.id,
      name: rule.name,
      networks: rule.networks,
      exit: rule.exit,
      ...(attached?.length ? { groups: [...attached] } : {}),
      ...(rule.resolver ? { resolver: rule.resolver } : {}),
    });
  }
  if (!unique(read.map((rule) => rule.id))) return null;
  return {
    fallback,
    rules: read,
    ...(custom.length > 0 ? { groups: custom } : {}),
    ...(added.length > 0 ? { resolvers: added } : {}),
    ...(fallbackResolver ? { fallbackResolver } : {}),
    ...(apart.length > 0 ? { apps: apart } : {}),
  };
}

/**
 * One old map serves every profile it fits, as before for its own profile.
 * Several become one map whose rules keep their profiles; their Direct rules
 * now apply to every profile on the map.
 */
function migratePlans(): RoutingMap | null {
  const plans: Array<[string, RoutingPlan]> = [];
  const stored: unknown = JSON.parse(localStorage.getItem(PLANS_KEY) ?? "{}");
  if (typeof stored !== "object" || stored === null) return null;
  for (const [id, value] of Object.entries(stored)) {
    const plan = readMap(value, isExit);
    if (plan && id.length <= 64) plans.push([id, plan]);
  }
  if (plans.length === 0) return null;
  if (plans.length === 1) return plans[0][1];
  const rules: MapRule[] = [];
  const ids = new Set<string>();
  const direct = new Set<string>();
  const keep = (rule: MapRule) => {
    if (rule.exit === DIRECT) {
      if (direct.has(rule.networks)) return;
      direct.add(rule.networks);
    }
    const id = ids.has(rule.id) ? newRule("").id : rule.id;
    ids.add(id);
    rules.push({ ...rule, id });
  };
  for (const [profile, plan] of plans) {
    for (const rule of plan.rules)
      keep({ ...rule, exit: rule.exit === "tunnel" ? profile : rule.exit });
    if (plan.fallback === "tunnel")
      keep(newRule("All traffic", "0.0.0.0/0\n::/0", profile));
  }
  return rules.length > MAX_RULES ? null : { fallback: DIRECT, rules };
}

/** Saved maps hold no secrets; anything unreadable is ignored, never repaired. */
export function loadMap(): RoutingMap | null {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    return stored === null
      ? migratePlans()
      : readMap(JSON.parse(stored), isExitId);
  } catch {
    /* No saved map: connections use each profile's own routing. */
    return null;
  }
}

/** Null removes the map. The old per-profile maps go too, so they never return. */
export function storeMap(map: RoutingMap | null): boolean {
  try {
    saveSettings({
      [STORAGE_KEY]: map ? JSON.stringify(map) : null,
      [PLANS_KEY]: null,
    });
    return true;
  } catch {
    return false;
  }
}

/** The routing one session was started with. */
export type AppliedRouting = ConnectRouting & { session: string };

const APPLIED_KEY = "pyxis-routing-applied";
const isList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === "string");

const isLookups = (value: unknown): value is DnsLookups => {
  const { resolvers, assignments } = (value ?? {}) as Record<string, unknown>;
  return Array.isArray(resolvers) && Array.isArray(assignments);
};

/**
 * The lookups a connection was started with, when they differ from none: on a
 * phone, that is from all through the tunnel.
 */
export function appliedLookups(
  dns: DnsChoice | null,
  features: readonly ControllerFeature[],
  phone = false,
): Pick<ConnectRouting, "lookups"> {
  if (!dns) return {};
  const { split, resolvers, assignments, fallback } = dns;
  const lookups = { split, resolvers, assignments, fallback };
  return needsDnsRoutes(lookups) ||
    (!phone && !split && features.includes("splitDns"))
    ? { lookups }
    : {};
}

/** Whether two connections would be routed alike. */
export function sameRouting(
  left: ConnectRouting,
  right: ConnectRouting,
): boolean {
  const text = ({
    destinations,
    domains,
    lookups,
    appRules,
    apps,
  }: ConnectRouting) =>
    JSON.stringify([
      destinations,
      domains && [domains.tunnel, domains.direct, domains.fixed],
      lookups
        ? [
            lookups.split,
            lookups.resolvers.map(({ id, addresses, exit }) => [
              id,
              addresses,
              exit,
            ]),
            lookups.assignments.map(({ resolver, patterns }) => [
              resolver,
              patterns,
            ]),
            lookups.fallback,
          ]
        : null,
      appRules ?? null,
      apps ?? null,
    ]);
  return text(left) === text(right);
}

/**
 * Kept so the Routing page can tell a connection that is not using the saved
 * map; a session outlives the window, so it is stored beside the map.
 */
export function loadApplied(): AppliedRouting | null {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(APPLIED_KEY) ?? "");
    if (typeof value !== "object" || value === null) return null;
    const { session, destinations, domains, lookups, appRules, apps } =
      value as Record<string, unknown>;
    const rules = domains as Record<string, unknown> | null;
    if (
      typeof session !== "string" ||
      !(destinations === null || isList(destinations)) ||
      !(
        rules === null ||
        (typeof rules === "object" &&
          isList(rules.tunnel) &&
          isList(rules.direct) &&
          isList(rules.fixed))
      )
    )
      return null;
    return {
      session,
      destinations,
      domains: rules && {
        tunnel: rules.tunnel as string[],
        direct: rules.direct as string[],
        fixed: rules.fixed as string[],
      },
      // Only ever compared with what the map would send now.
      ...(isLookups(lookups) ? { lookups } : {}),
      ...(appRules === "direct" || appRules === "tunnelOnly"
        ? { appRules }
        : {}),
      ...(isList(apps) ? { apps } : {}),
    };
  } catch {
    return null;
  }
}

export function storeApplied(applied: AppliedRouting): void {
  try {
    saveSettings({ [APPLIED_KEY]: JSON.stringify(applied) });
  } catch {
    /* Without it the page reports the connection as not using the map. */
  }
}
