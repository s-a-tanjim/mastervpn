import type { ProfileRecord, ProfileSummary } from "./bindings/models";

/**
 * A routing map is a small longest-prefix routing table drawn as a graph:
 * destinations wired to the tunnel or to the ordinary connection. It compiles
 * to the tunnel destination list a connection request already carries. The
 * checks here mirror the controller's so problems show while editing; native
 * validation remains authoritative.
 */
export type Exit = "tunnel" | "direct";

export type RoutingRule = {
  id: string;
  name: string;
  /** Raw text as typed: CIDRs separated by commas or lines. */
  networks: string;
  /** Null while the destination is not wired to an exit. */
  exit: Exit | null;
};

export type RoutingPlan = { fallback: Exit; rules: RoutingRule[] };

export type RoutingFix =
  | { kind: "directFamily"; family: 4 | 6; label: string }
  | { kind: "tunnelDns"; label: string };

export type RoutingIssue = {
  /** A rule id, "fallback", "tunnel", or "plan". */
  target: string;
  message: string;
  /** Blocking issues keep the map from being saved or offered on connect. */
  blocking: boolean;
  fix?: RoutingFix;
};

export type CompiledRouting = {
  destinations: string[];
  full: boolean;
  /** IPv6 outside the tunnel is blocked while connected; see `ipv6Blocked`. */
  ipv6Blocked: boolean;
  issues: RoutingIssue[];
  valid: boolean;
};

/** What a connection review needs; null destinations mean the saved map no longer fits. */
export type ConnectRouting = { destinations: string[] | null };

export const FALLBACK = "fallback";
export const MAX_DESTINATIONS = 256;
export const MAX_RULES = 24;
export const MAX_NAME = 40;
export const MAX_NETWORKS_TEXT = 4096;

type Family = 4 | 6;
type Prefix = { family: Family; bits: bigint; length: number };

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
function parsePrefix(text: string): Prefix | null {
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

function truncate(prefix: Prefix, length: number): Prefix {
  const shift = BigInt(width(prefix.family) - length);
  return {
    family: prefix.family,
    bits: (prefix.bits >> shift) << shift,
    length,
  };
}

function formatPrefix(prefix: Prefix): string {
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

function contains(outer: Prefix, inner: Prefix): boolean {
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
  return [...set.values()].sort(
    (a, b) =>
      a.family - b.family ||
      (a.bits < b.bits ? -1 : a.bits > b.bits ? 1 : a.length - b.length),
  );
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

const familyName = (family: Family) => (family === 4 ? "IPv4" : "IPv6");
const exitPhrase = (exit: Exit) =>
  exit === "tunnel" ? "through the tunnel" : "direct";

type Entry = { prefix: Prefix; exit: Exit; source: string };
type Piece = { prefix: Prefix; source: string; origin: Prefix };

export function compileRouting(
  plan: RoutingPlan,
  summary: ProfileSummary,
): CompiledRouting {
  const issues: RoutingIssue[] = [];
  const entries = new Map<string, Entry>();
  const names = new Map(plan.rules.map((rule) => [rule.id, rule.name]));

  for (const rule of plan.rules) {
    const tokens = networkList(rule.networks);
    if (tokens.length === 0)
      issues.push({
        target: rule.id,
        message: "Add a network, such as 10.20.0.0/16.",
        blocking: false,
      });
    let reported = false;
    for (const token of tokens) {
      const prefix = parsePrefix(token);
      if (!prefix) {
        if (!reported)
          issues.push({
            target: rule.id,
            message:
              /[a-z]/i.test(token) && !token.includes(":")
                ? `“${token}” is a name, not a network. Destinations are IP networks such as 10.20.0.0/16; domain rules are not available yet.`
                : `“${token}” is not a network. Use CIDR notation, such as 10.20.0.0/16 or fd00::/64.`,
            blocking: true,
          });
        reported = true;
        continue;
      }
      if (!rule.exit) continue;
      const existing = entries.get(key(prefix));
      if (existing && existing.exit !== rule.exit) {
        if (!reported)
          issues.push({
            target: rule.id,
            message: `${formatPrefix(prefix)} is also sent ${exitPhrase(existing.exit)} by “${names.get(existing.source)}”. Keep it in one destination.`,
            blocking: true,
          });
        reported = true;
      } else if (!existing)
        entries.set(key(prefix), { prefix, exit: rule.exit, source: rule.id });
    }
    if (!rule.exit && tokens.length > 0 && !reported)
      issues.push({
        target: rule.id,
        message: "Not connected, so it has no effect. Drag its dot to an exit.",
        blocking: false,
      });
  }
  if (entries.size > MAX_DESTINATIONS)
    issues.push({
      target: "plan",
      message: `This map lists ${entries.size} networks. Keep it to ${MAX_DESTINATIONS} or fewer.`,
      blocking: true,
    });

  // The most specific network wins; "everything else" sits below every rule.
  const pieces: Piece[] = [];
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
    for (const child of children)
      emit(
        child.prefix,
        child.exit,
        child.source,
        inside.filter(
          (entry) => entry !== child && contains(child.prefix, entry.prefix),
        ),
      );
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
        });
      flagged.add(`${piece.source}/allowed`);
      continue;
    }
    usable.push(piece.prefix);
  }

  const destinations = aggregate(usable);
  if (destinations.length === 0 && !issues.some((issue) => issue.blocking))
    issues.push({
      target: "tunnel",
      message:
        "Nothing is wired to the tunnel. Connect at least one destination to it.",
      blocking: true,
    });
  if (destinations.length > MAX_DESTINATIONS)
    issues.push({
      target: "plan",
      message: `This map needs ${destinations.length} tunnel routes; the limit is ${MAX_DESTINATIONS}. Use fewer or broader networks.`,
      blocking: true,
    });
  if (wireguard && destinations.length > 0) {
    const missing = summary.dnsServers.filter((server) => {
      const host = parsePrefix(server);
      return host && !destinations.some((prefix) => contains(prefix, host));
    });
    if (missing.length > 0)
      issues.push({
        target: "tunnel",
        message: `The profile's DNS ${missing.length === 1 ? "server" : "servers"} ${missing.join(", ")} must be reached through the tunnel.`,
        blocking: true,
        fix: { kind: "tunnelDns", label: "Add DNS as a tunnel destination" },
      });
  }

  return {
    destinations: destinations.map(formatPrefix),
    full:
      destinations.length === 2 &&
      destinations.every((prefix) => prefix.length === 0),
    ipv6Blocked: ipv6Blocked(destinations),
    issues,
    valid: !issues.some((issue) => issue.blocking),
  };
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

/**
 * Mirrors the controller's RoutePlan::blocked (crates/core/src/policy.rs):
 * when the tunnel carries at least half of public IPv4 but less than half of
 * global IPv6, the controller blocks unselected IPv6 so it cannot bypass the
 * VPN. `destinations` must be aggregated.
 */
function ipv6Blocked(destinations: Prefix[]): boolean {
  const v4 = destinations.filter((prefix) => prefix.family === 4);
  const v6 = destinations.filter((prefix) => prefix.family === 6);
  const publicV4 = (1n << 32n) - sum(LOCAL_IPV4.map(size));
  const coveredV4 = sum(
    v4.map(
      (prefix) =>
        size(prefix) - sum(LOCAL_IPV4.map((local) => overlap(prefix, local))),
    ),
  );
  const coveredV6 = sum(v6.map((prefix) => overlap(prefix, GLOBAL_IPV6)));
  return coveredV4 * 2n >= publicV4 && coveredV6 * 2n < size(GLOBAL_IPV6);
}

let nextRule = 0;
export function newRule(
  name: string,
  networks = "",
  exit: Exit | null = null,
): RoutingRule {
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

export function applyFix(
  plan: RoutingPlan,
  fix: RoutingFix,
  summary: ProfileSummary,
): RoutingPlan {
  if (plan.rules.length >= MAX_RULES) return plan;
  const rule =
    fix.kind === "directFamily"
      ? newRule(
          `All ${familyName(fix.family)}`,
          fix.family === 4 ? "0.0.0.0/0" : "::/0",
          "direct",
        )
      : newRule(
          "Profile DNS",
          summary.dnsServers
            .flatMap((server) => normalizeNetwork(server) ?? [])
            .join("\n"),
          "tunnel",
        );
  return { ...plan, rules: [...plan.rules, rule] };
}

export function samePlan(a: RoutingPlan, b: RoutingPlan): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** One line for toolbars and reviews. */
export function routingSentence(compiled: CompiledRouting): string {
  if (compiled.destinations.length === 0) return "Nothing uses the tunnel";
  if (compiled.full) return "All traffic uses the tunnel";
  const count = compiled.destinations.length;
  const rest = compiled.ipv6Blocked
    ? "other IPv4 goes direct and other IPv6 is blocked"
    : "everything else goes direct";
  return `${count} ${count === 1 ? "network uses" : "networks use"} the tunnel; ${rest}`;
}

export function connectRouting(
  plans: Record<string, RoutingPlan>,
  profile: ProfileRecord,
): ConnectRouting | null {
  const plan = plans[profile.id];
  if (!plan) return null;
  const compiled = compileRouting(plan, profile.summary);
  return { destinations: compiled.valid ? compiled.destinations : null };
}

const STORAGE_KEY = "mastervpn-routing";
const isExit = (value: unknown): value is Exit =>
  value === "tunnel" || value === "direct";

function readPlan(value: unknown): RoutingPlan | null {
  if (typeof value !== "object" || value === null) return null;
  const { fallback, rules } = value as Record<string, unknown>;
  if (!isExit(fallback) || !Array.isArray(rules) || rules.length > MAX_RULES)
    return null;
  const read: RoutingRule[] = [];
  for (const rule of rules as Array<Record<string, unknown> | null>) {
    if (
      typeof rule?.id !== "string" ||
      typeof rule.name !== "string" ||
      typeof rule.networks !== "string" ||
      rule.id.length > 64 ||
      rule.name.length > MAX_NAME ||
      rule.networks.length > MAX_NETWORKS_TEXT ||
      !(rule.exit === null || isExit(rule.exit))
    )
      return null;
    read.push({
      id: rule.id,
      name: rule.name,
      networks: rule.networks,
      exit: rule.exit,
    });
  }
  return new Set(read.map((rule) => rule.id)).size === read.length
    ? { fallback, rules: read }
    : null;
}

/** Saved maps hold no secrets; anything unreadable is ignored, never repaired. */
export function loadPlans(): Record<string, RoutingPlan> {
  const plans: Record<string, RoutingPlan> = {};
  try {
    const stored: unknown = JSON.parse(
      localStorage.getItem(STORAGE_KEY) ?? "{}",
    );
    if (typeof stored !== "object" || stored === null) return plans;
    for (const [id, value] of Object.entries(stored)) {
      const plan = readPlan(value);
      if (plan && id.length <= 64) plans[id] = plan;
    }
  } catch {
    /* No saved maps: connections use each profile's own routing. */
  }
  return plans;
}

export function storePlans(plans: Record<string, RoutingPlan>): boolean {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(plans));
    return true;
  } catch {
    return false;
  }
}
