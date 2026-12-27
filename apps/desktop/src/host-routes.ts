import {
  SESSION_PRIORITY,
  type HostNetwork,
  type HostOwner,
  type HostRoute,
  type HostRule,
} from "./bindings/models";
import {
  FALLBACK,
  contains,
  formatPrefix,
  parsePrefix,
  truncate,
  type CompiledRouting,
  type Family,
  type Placed,
  type Prefix,
} from "./routing-plan";

/** Where this computer sends a destination by itself, without a session. */
export type HostAnswer =
  | { kind: "via"; route: HostRoute }
  /** An address of this computer. */
  | { kind: "local" }
  /** A blackhole, unreachable or prohibit route or rule. */
  | { kind: "blocked"; owner: HostOwner }
  | { kind: "none" };

const NONE: HostAnswer = { kind: "none" };
const FAMILIES: readonly Family[] = [4, 6];
const everything = (family: Family): Prefix => ({
  family,
  bits: 0n,
  length: 0,
});
const prefixes = (texts: string[]) => texts.map((text) => parsePrefix(text)!);

/** Never leaves the link or this computer, whatever the map says. */
const LINK_ONLY = prefixes([
  "127.0.0.0/8",
  "169.254.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "::1/128",
  "fe80::/10",
  "ff00::/8",
]);

/** Prefixes by length, for the longest one that holds another. */
class PrefixMap<T> {
  private lengths: number[] = [];
  private values = new Map<string, T>();
  private static key = ({ family, bits, length }: Prefix) =>
    `${family}/${length}/${bits}`;

  get(prefix: Prefix): T | undefined {
    return this.values.get(PrefixMap.key(prefix));
  }
  set(prefix: Prefix, value: T) {
    if (!this.lengths.includes(prefix.length))
      this.lengths = [...this.lengths, prefix.length].sort((a, b) => b - a);
    this.values.set(PrefixMap.key(prefix), value);
  }
  /** The longest entry that holds all of `prefix`. */
  longest(prefix: Prefix): { value: T; length: number } | null {
    for (const length of this.lengths) {
      if (length > prefix.length) continue;
      const value = this.get(truncate(prefix, length));
      if (value !== undefined) return { value, length };
    }
    return null;
  }
}

/** Whether a rule applies to ordinary traffic, see `HostRouting`. */
function matches(rule: HostRule, prefix: Prefix): boolean {
  const to = rule.destination === null ? null : parsePrefix(rule.destination);
  const met =
    !rule.limited &&
    (rule.destination === null || (to !== null && contains(to, prefix))) &&
    (rule.mark === null || (rule.mark.value & rule.mark.mask) === 0);
  return met !== rule.inverted;
}

/**
 * This computer's routing without MasterVPN's own entries: how it sends the
 * ordinary traffic of an application, which carries no mark and is bound to
 * no address or interface.
 */
export class HostRouting {
  /** The system has one table, so its longer routes beat a tunnel's. */
  readonly singleTable: boolean;
  private readonly rules: HostRule[];
  private readonly tables = new Map<number, PrefixMap<HostRoute>>();
  /** Networks that routes and rules name: IPv4 first, broadest first. */
  private readonly named: Prefix[] = [];

  constructor(readonly host: HostNetwork) {
    this.singleTable = host.rules.length === 0;
    this.rules = host.rules.filter((rule) => rule.owner !== "masterVpn");
    const named = new Map<string, Prefix>();
    const name = (prefix: Prefix) => named.set(formatPrefix(prefix), prefix);
    for (const route of host.routes) {
      const prefix = parsePrefix(route.destination);
      if (!prefix || route.owner === "masterVpn") continue;
      let table = this.tables.get(route.table);
      if (!table) this.tables.set(route.table, (table = new PrefixMap()));
      const current = table.get(prefix);
      if (!current || route.metric < current.metric) table.set(prefix, route);
      name(prefix);
    }
    for (const { destination } of this.rules) {
      const prefix = destination === null ? null : parsePrefix(destination);
      if (prefix) name(prefix);
    }
    this.named = [...named.values()].sort(
      (a, b) =>
        a.family - b.family ||
        a.length - b.length ||
        (a.bits < b.bits ? -1 : 1),
    );
  }

  /** What holds for all of `prefix`; longer routes inside it are apart. */
  lookup(prefix: Prefix): HostAnswer {
    if (this.singleTable) return this.inTable(0, prefix, null) ?? NONE;
    return this.follow(this.rules, prefix);
  }

  /** Whether this answer leaves through another program's VPN. */
  otherVpn(answer: HostAnswer | null): boolean {
    return (
      answer?.kind === "via" &&
      this.host.vpns.some((vpn) => vpn.interface === answer.route.interface)
    );
  }

  /** Whether a rule tried before a session's already decides. */
  decidedFirst(prefix: Prefix): boolean {
    const first = this.rules.filter((rule) => rule.priority < SESSION_PRIORITY);
    return this.follow(first, prefix).kind !== "none";
  }

  private follow(all: HostRule[], prefix: Prefix): HostAnswer {
    const rules = all.filter((rule) => rule.ipv6 === (prefix.family === 6));
    for (let index = 0; index < rules.length; index++) {
      const rule = rules[index];
      if (!matches(rule, prefix)) continue;
      if (rule.action === "goto") {
        const target = rules.findIndex(
          (other, at) => at > index && other.priority === rule.goto,
        );
        if (target > 0) index = target - 1;
      } else if (rule.action === "lookup") {
        const answer = this.inTable(
          rule.table ?? 0,
          prefix,
          rule.suppressPrefixLength,
        );
        if (answer) return answer;
      } else if (rule.action !== "nop")
        return { kind: "blocked", owner: rule.owner };
    }
    return NONE;
  }

  /** Null passes on to the next rule. */
  private inTable(
    table: number,
    prefix: Prefix,
    suppressed: number | null,
  ): HostAnswer | null {
    const found = this.tables.get(table)?.longest(prefix);
    if (!found) return null;
    const { kind } = found.value;
    if (kind === "throw") return null;
    if (kind !== "unicast" && kind !== "local")
      return { kind: "blocked", owner: found.value.owner };
    if (suppressed !== null && found.length <= suppressed) return null;
    return kind === "local"
      ? { kind: "local" }
      : { kind: "via", route: found.value };
  }

  /**
   * Networks inside `within` that leave differently from the nearest one
   * around them, in the order of `named`. `differs` says what counts.
   */
  exceptions(
    within: Prefix[],
    differs: (answer: HostAnswer, around: HostAnswer) => boolean,
  ): Array<{ prefix: Prefix; answer: HostAnswer }> {
    const known = new PrefixMap<HostAnswer>();
    for (const prefix of within) known.set(prefix, this.lookup(prefix));
    const found = [];
    for (const prefix of this.named) {
      if (LINK_ONLY.some((range) => contains(range, prefix))) continue;
      const around = known.longest(prefix)?.value;
      if (!around || known.get(prefix)) continue;
      const answer = this.lookup(prefix);
      if (answer.kind === "local" || !differs(answer, around)) continue;
      known.set(prefix, answer);
      found.push({ prefix, answer });
    }
    return found;
  }

  /** Routes in tables that only rules for marked traffic read. */
  marked(): HostRoute[] {
    const reads = (rule: HostRule) => rule.action === "lookup" && !rule.limited;
    const ordinary = new Set(
      this.rules
        .filter((rule) => reads(rule) && (!rule.mark || rule.inverted))
        .map((rule) => rule.table),
    );
    const tables = new Set(
      this.rules
        .filter((rule) => reads(rule) && rule.mark && !rule.inverted)
        .map((rule) => rule.table),
    );
    return this.host.routes.filter(
      (route) =>
        route.kind === "unicast" &&
        route.owner !== "masterVpn" &&
        tables.has(route.table) &&
        !ordinary.has(route.table),
    );
  }
}

const sameAnswer = (a: HostAnswer, b: HostAnswer) =>
  a.kind === "via" && b.kind === "via"
    ? a.route.interface === b.route.interface &&
      a.route.gateway === b.route.gateway
    : a.kind === b.kind;

export type HostEntry = {
  /** A CIDR; a default route is a /0. */
  destination: string;
  answer: HostAnswer;
  /** Only traffic that carries a firewall mark goes this way. */
  marked: boolean;
};

export type HostEntries = { defaults: HostEntry[]; others: HostEntry[] };

/**
 * The default routes, then every network that leaves another way. A network
 * the default route's own interface is attached to is not one.
 */
export function hostEntries(routing: HostRouting): HostEntries {
  const roots = FAMILIES.map(everything);
  const entry = (prefix: Prefix, answer: HostAnswer): HostEntry => ({
    destination: formatPrefix(prefix),
    answer,
    marked: false,
  });
  const others = routing
    .exceptions(roots, (answer, around) =>
      answer.kind === "via" &&
      around.kind === "via" &&
      answer.route.gateway === null
        ? answer.route.interface !== around.route.interface
        : !sameAnswer(answer, around),
    )
    .map(({ prefix, answer }) => entry(prefix, answer));
  return {
    defaults: roots
      .map((prefix) => entry(prefix, routing.lookup(prefix)))
      .filter(({ answer }) => answer.kind !== "none"),
    others: [
      ...others,
      ...routing.marked().map((route): HostEntry => ({
        destination: route.destination,
        answer: { kind: "via", route },
        marked: true,
      })),
    ],
  };
}

/** What a session makes of a destination. */
export type SessionAnswer =
  { kind: "tunnel" | "direct" | "blocked" } | HostAnswer;

export type RouteChange = {
  /**
   * The map's destination, `FALLBACK` for everything else, or null for a
   * network of this computer that the map does not name.
   */
  rule: string | null;
  /** Networks, or hostnames. */
  destinations: string[];
  /** Null for hostnames: nothing is looked up to find out. */
  now: HostAnswer | null;
  after: SessionAnswer;
  changed: boolean;
};

const ATTACHED = prefixes([
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "fc00::/7",
]);
/** As `local_networks` in crates/core/src/policy.rs. */
function isLocalNetwork(answer: HostAnswer): boolean {
  if (answer.kind !== "via" || answer.route.gateway !== null) return false;
  if (answer.route.origin !== "kernel") return false;
  const network = parsePrefix(answer.route.destination)!;
  const [shortest, longest] = network.family === 4 ? [16, 30] : [48, 127];
  return (
    network.length >= shortest &&
    network.length <= longest &&
    ATTACHED.some((range) => contains(range, network))
  );
}

type PlanEntry = Placed & { prefix: Prefix };

/** Where a session sends what a profile's plan lists, and everything else. */
export class SessionRouting {
  /** Each wired network, in map order. */
  readonly wired: PlanEntry[];
  /** Everything else, for each family no destination takes whole. */
  readonly rest: PlanEntry[];
  private readonly entries = new PrefixMap<PlanEntry>();
  private readonly tunnel = new PrefixMap<true>();

  constructor(
    /** Null while this computer's routing is unknown. */
    private readonly host: HostRouting | null,
    private readonly compiled: CompiledRouting,
    private readonly allowLan: boolean,
    /** The interfaces of other VPNs the session keeps reachable. */
    private readonly reachable: readonly string[],
  ) {
    this.wired = compiled.wired.networks.map(({ value, ...placed }) => ({
      ...placed,
      prefix: parsePrefix(value)!,
    }));
    this.rest = FAMILIES.filter(
      (family) =>
        !this.wired.some(
          ({ prefix }) => prefix.length === 0 && prefix.family === family,
        ),
    ).map((family) => ({
      prefix: everything(family),
      rule: FALLBACK,
      exit: family === 4 ? compiled.defaults.ipv4 : compiled.defaults.ipv6,
    }));
    for (const entry of [...this.wired, ...this.rest])
      this.entries.set(entry.prefix, entry);
    for (const text of compiled.destinations)
      this.tunnel.set(parsePrefix(text)!, true);
  }

  /** The narrowest entry that holds all of `prefix`. */
  entry(prefix: Prefix): PlanEntry {
    return this.entries.longest(prefix)!.value;
  }

  private ownExit(now: HostAnswer | null): boolean {
    return (
      now?.kind !== "via" ||
      !this.host?.otherVpn(now) ||
      this.reachable.includes(now.route.interface!)
    );
  }

  /** `now` is this computer's own answer for `prefix`, null when unknown. */
  answer(prefix: Prefix, now: HostAnswer | null): SessionAnswer {
    if (
      now &&
      (now.kind === "local" ||
        this.host?.decidedFirst(prefix) ||
        (this.allowLan && isLocalNetwork(now)))
    )
      return this.ownExit(now) ? now : { kind: "blocked" };
    const { exit } = this.entry(prefix);
    // The routes of another VPN come first while it is reachable; the guard
    // drops what would leave through it otherwise.
    if (this.host?.otherVpn(now)) {
      if (this.ownExit(now)) return now!;
      if (exit !== "tunnel") return { kind: "blocked" };
    }
    if (exit === "tunnel") {
      // With one table a longer route of this computer still wins, and the
      // guard drops what it would send around the tunnel.
      const longer =
        this.host?.singleTable &&
        now?.kind === "via" &&
        // Without one the tunnel's routes are parts of `prefix`, so longer.
        (this.tunnel.longest(prefix)?.length ?? Infinity) <
          parsePrefix(now.route.destination)!.length;
      return { kind: longer ? "blocked" : "tunnel" };
    }
    return prefix.family === 6 && this.compiled.ipv6Blocked
      ? { kind: "blocked" }
      : (now ?? { kind: "direct" });
  }
}

/**
 * Where each destination of a profile's plan goes now and once connected,
 * and each network of this computer that connecting moves or another VPN
 * takes. Rows that change
 * come first, each part in map order.
 */
export function compareRoutes(
  routing: HostRouting,
  compiled: CompiledRouting,
  allowLan: boolean,
  reachable: readonly string[],
): RouteChange[] {
  const session = new SessionRouting(routing, compiled, allowLan, reachable);
  const { wired, rest } = session;

  const rows = new Map<string, RouteChange>();
  const add = (row: Omit<RouteChange, "destinations">, destination: string) => {
    const now = row.now?.kind === "via" ? row.now.route : null;
    const key = JSON.stringify([
      row.rule,
      row.now?.kind,
      now?.interface,
      now?.gateway,
      row.after.kind,
    ]);
    const group = rows.get(key);
    if (group) group.destinations.push(destination);
    else rows.set(key, { ...row, destinations: [destination] });
  };
  const place = (rule: string | null, prefix: Prefix, now: HostAnswer) => {
    const then = session.answer(prefix, now);
    const unreachable = now.kind === "none" && then.kind !== "tunnel";
    const changed = then.kind !== now.kind && !unreachable;
    // Only the map's own destinations and other VPNs' are listed without a
    // change.
    if (
      rule === null
        ? changed || routing.otherVpn(now)
        : rule !== FALLBACK || !unreachable
    )
      add({ rule, now, after: then, changed }, formatPrefix(prefix));
  };

  for (const { rule, prefix } of wired)
    place(rule, prefix, routing.lookup(prefix));
  for (const { value, exit, rule } of compiled.wired.names)
    add(
      { rule, now: null, after: { kind: exit }, changed: exit === "tunnel" },
      value,
    );
  for (const { rule, prefix } of rest)
    place(rule, prefix, routing.lookup(prefix));
  for (const { prefix, answer } of routing.exceptions(
    [...wired, ...rest].map(({ prefix }) => prefix),
    (answer, around) => !sameAnswer(answer, around),
  ))
    place(null, prefix, answer);
  const all = [...rows.values()];
  return [
    ...all.filter((row) => row.changed),
    ...all.filter((row) => !row.changed),
  ];
}

/** What a session makes of the networks another VPN takes. */
export type OtherVpnOutcome = "own" | "tunnel" | "blocked";

/**
 * Where most of the networks behind `name` go, from the rows of
 * `compareRoutes`; between equals, the one that reaches less. Null when no
 * row leaves through that interface.
 */
export function otherVpnOutcome(
  rows: readonly RouteChange[],
  name: string,
): OtherVpnOutcome | null {
  const counts = { blocked: 0, tunnel: 0, own: 0 };
  for (const { rule, destinations, now, after } of rows) {
    if (rule === FALLBACK || now?.kind !== "via") continue;
    if (now.route.interface !== name) continue;
    const outcome =
      after.kind === "tunnel" || after.kind === "blocked" ? after.kind : "own";
    counts[outcome] += destinations.length;
  }
  const most = Math.max(...Object.values(counts));
  if (most === 0) return null;
  return (["blocked", "tunnel", "own"] as const).find(
    (outcome) => counts[outcome] === most,
  )!;
}
