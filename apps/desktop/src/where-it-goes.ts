import { APP_DNS_ROW, NETWORK_NAMES, VPN_NAMES } from "./dns-lens";
import { FIREFOX_CANARY, isAppDns } from "./dns-settings";
import {
  SessionRouting,
  type HostAnswer,
  type HostRouting,
} from "./host-routes";
import type { OtherVpn } from "./other-vpns";
import {
  BLOCKED,
  FALLBACK,
  contains,
  matchName,
  normalizeAddress,
  parsePrefix,
  queryName,
  typedHost,
  type CompiledRouting,
  type Exit,
  type Prefix,
  type ResolverRef,
} from "./routing-plan";

export type Question =
  | { kind: "address"; address: Prefix }
  /** `name` is null for a DNS name that no rule can match. */
  | {
      kind: "name";
      name: string | null;
      /** The name as it is asked for, which only chooses who answers. */
      asked: string;
    }
  | { kind: "unreadable" };

/** Reads a hostname, an address, or a URL holding either; null when empty. */
export function readQuestion(text: string): Question | null {
  const trimmed = text.trim();
  if (!trimmed) return null;
  const bracketed = /^(?:[a-z][a-z0-9+.-]*:\/\/)?\[([^\]]*)\]/i.exec(trimmed);
  const network = trimmed.includes("/") && parsePrefix(trimmed);
  const host = bracketed
    ? bracketed[1]
    : normalizeAddress(trimmed)
      ? trimmed
      : typedHost(trimmed);
  const address = normalizeAddress(host);
  if (network) return { kind: "unreadable" };
  if (address) return { kind: "address", address: parsePrefix(address)! };
  // Digits and dots alone are an address still being typed.
  if (bracketed || /^[\d.]*$/.test(host)) return { kind: "unreadable" };
  const name = queryName(host);
  return name !== null || /^[\w-]+(\.[\w-]+)*\.?$/.test(host)
    ? {
        kind: "name",
        name,
        asked: name ?? host.replace(/\.$/, "").toLowerCase(),
      }
    : { kind: "unreadable" };
}

export type Leaves = {
  /** "other": another program's VPN, see `WhereItGoes.other`. */
  to: "tunnel" | "direct" | "blocked" | "local" | "none" | "other";
  /** What part of the traffic; absent for all of it. */
  scope?: "IPv4" | "IPv6" | "local addresses" | "other addresses";
};

export type WhereItGoes = {
  /** The row that decides: a destination's id, or one of the fixed rows. */
  row: string;
  /** The group that holds the entry, when it was not typed. */
  group?: string;
  /** Who answers, or "other" for `other`'s DNS; null for an address, which is not looked up. */
  resolver: ResolverRef | "other" | null;
  /** The other VPN that takes the address or the name. */
  other?: OtherVpn;
  /** Empty when nothing leaves. */
  leaves: Leaves[];
  /** For an address: what this computer does with it without a session. */
  now: HostAnswer | null;
};

export type WhereFacts = {
  compiled: CompiledRouting;
  /** Who answers names whose traffic goes direct. */
  directDns: "tunnel" | "network";
  /** Who answers `networkNames`. */
  networkDns: "tunnel" | "network";
  blockAppDns: boolean;
  /** The connected session's own names. */
  vpnNames: string[];
  networkNames: string[];
  /** The server assigned `vpnNames`: they place local addresses only. */
  vpnNamesPushed: boolean;
  /** The user lets attached networks stay off the tunnel. */
  allowLan: boolean;
  /** Null while it is unknown. */
  host: HostRouting | null;
  others: Array<{ vpn: OtherVpn; names: string[] }>;
};

/** The network a reverse lookup asks about; mirrors `reverse_network`. */
function reverseNetwork(name: string): Prefix | null {
  const v4 = /^((?:\d+\.){1,4})in-addr\.arpa$/.exec(name);
  if (v4) {
    const octets = v4[1].split(".").slice(0, -1).reverse();
    const padded = [...octets, "0", "0", "0"].slice(0, 4).join(".");
    return parsePrefix(`${padded}/${8 * octets.length}`);
  }
  const v6 = /^((?:[0-9a-f]\.){1,32})ip6\.arpa$/.exec(name);
  if (!v6) return null;
  const nibbles = v6[1].split(".").slice(0, -1).reverse();
  const groups = nibbles.join("").padEnd(32, "0").match(/.{4}/g)!;
  return parsePrefix(`${groups.join(":")}/${4 * nibbles.length}`);
}

/** Traffic for both families at these exits, as one part where it can be. */
function families(
  ipv4: Exit,
  ipv6: Exit,
  { ipv6Blocked }: CompiledRouting,
): Leaves[] {
  const six = ipv6 === "direct" && ipv6Blocked ? "blocked" : ipv6;
  return ipv4 === six
    ? [{ to: ipv4 }]
    : [
        { to: ipv4, scope: "IPv4" },
        { to: six, scope: "IPv6" },
      ];
}

/**
 * Where a name or an address goes in a session with this plan. Names follow
 * the controller's order (docs/ARCHITECTURE.md, section 7): refused app DNS,
 * the longest name on the map, names our own VPN assigned, other VPNs' names,
 * this network's, reverse lookups by their address, then everything else. CNAME ties exist only in a session,
 * so they are not known here.
 */
export function whereItGoes(
  question: Exclude<Question, { kind: "unreadable" }>,
  facts: WhereFacts,
): WhereItGoes {
  const { compiled, directDns, host } = facts;
  const session = new SessionRouting(
    host,
    compiled,
    facts.allowLan,
    facts.others
      .filter(({ vpn }) => vpn.reachable)
      .map(({ vpn }) => vpn.interface),
  );
  if (question.kind === "address") {
    const now = host && host.lookup(question.address);
    const { rule, group } = session.entry(question.address);
    const after = session.answer(question.address, now).kind;
    const other = facts.others.find(
      ({ vpn }) => now?.kind === "via" && now.route.interface === vpn.interface,
    )?.vpn;
    // A blocked one's networks may still be the map's.
    if (other && after !== "tunnel")
      return {
        row: other.id,
        other,
        resolver: null,
        leaves: [{ to: after === "via" ? "other" : after }],
        now,
      };
    return {
      row: rule,
      group,
      resolver: null,
      leaves: [{ to: after === "via" ? "direct" : after }],
      now,
    };
  }

  const rest = families(
    compiled.defaults.ipv4,
    compiled.defaults.ipv6,
    compiled,
  );
  /** Local addresses one way, the others with everything else. */
  const localTo = (to: "tunnel" | "direct"): Leaves[] =>
    rest.length === 1 && rest[0].to === to
      ? rest
      : [
          { to, scope: "local addresses" },
          ...(rest.length === 1
            ? [{ ...rest[0], scope: "other addresses" as const }]
            : rest),
        ];
  const answer = (
    row: string,
    resolver: WhereItGoes["resolver"],
    leaves: Leaves[],
    group?: string,
  ): WhereItGoes => ({ row, group, resolver, leaves, now: null });

  // Only a hostname's answers are placed; any other name chooses a resolver.
  const { name, asked } = question;
  if (
    name !== null &&
    facts.blockAppDns &&
    (name === FIREFOX_CANARY || isAppDns(name))
  )
    return answer(APP_DNS_ROW, BLOCKED, []);
  // As LookupRoutes::wired in crates/core/src/domain/lookup.rs: a longer name
  // that follows its traffic comes before a shorter wired one.
  const ruled = matchName(compiled.patterns, asked);
  const wire = matchName(compiled.looked, asked);
  const looked =
    wire && wire.name.length >= (ruled?.name.length ?? 0) ? wire.value : null;
  if (looked?.resolver === BLOCKED)
    return answer(looked.rule, BLOCKED, [], looked.group);
  if (ruled) {
    const { rule, group, exit } = ruled.value;
    return answer(
      rule,
      looked?.resolver ?? (exit === "tunnel" ? "tunnel" : directDns),
      name === null ? rest : families(exit, exit, compiled),
      group,
    );
  }
  if (looked) return answer(looked.rule, looked.resolver, rest, looked.group);
  const longest = (names: string[]) =>
    matchName(new Map(names.map((text) => [text, true])), asked)?.name.length ??
    0;
  const { vpn: other } =
    facts.others
      .map(({ vpn, names }) => ({ vpn, length: longest(names) }))
      .filter(({ length }) => length > 0)
      .sort((a, b) => b.length - a.length)[0] ?? {};
  const vpn = longest(facts.vpnNames);
  if (other && vpn === 0)
    return {
      ...answer(other.id, other.reachable ? "other" : "blocked", []),
      other,
    };
  const network = longest(facts.networkNames);
  if (network > vpn)
    return answer(
      NETWORK_NAMES,
      facts.networkDns,
      facts.allowLan ? localTo("direct") : rest,
    );
  if (vpn > 0)
    return answer(
      VPN_NAMES,
      "tunnel",
      facts.vpnNamesPushed ? localTo("tunnel") : [{ to: "tunnel" }],
    );
  // Everything else's own wire.
  const fallback = compiled.fallbackResolver;
  const reverse = reverseNetwork(asked);
  if (reverse) {
    const tunneled = compiled.destinations.some((text) => {
      const route = parsePrefix(text)!;
      return contains(route, reverse) || contains(reverse, route);
    });
    const { rule, group } = session.entry(reverse);
    if (tunneled || !fallback)
      return answer(rule, tunneled ? "tunnel" : directDns, [], group);
  }
  return answer(
    FALLBACK,
    fallback ?? (compiled.restTunneled ? "tunnel" : directDns),
    fallback === BLOCKED ? [] : rest,
  );
}
