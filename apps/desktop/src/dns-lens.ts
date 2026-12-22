import type {
  ControllerFeature,
  HostNetwork,
  HostResolver,
  SessionDns,
} from "./bindings/models";
import type { DnsSettings } from "./dns-settings";
import {
  DIRECT,
  FALLBACK,
  MAX_NETWORKS_TEXT,
  ruleHolds,
  type CompiledRouting,
  type ExitId,
  type RoutingMap,
} from "./routing-plan";

/**
 * The routing map seen by who answers each destination's names. The rules
 * are the controller's (docs/ARCHITECTURE.md, section 7): a lookup follows
 * its name's traffic exit, and that exit decides the resolver.
 */

/** This computer's own DNS servers. */
export const NETWORK_DNS = "network";
export const BLOCKED = "blocked";
/** A VPN's exit id (its own DNS), NETWORK_DNS or BLOCKED. */
export type ResolverId = string;

/** The row for the names Block app DNS refuses. */
export const APP_DNS_ROW = "app-dns";
export const VPN_NAMES = "automatic-vpn";
export const NETWORK_NAMES = "automatic-network";

/** What the routing page reads from the active session about its DNS. */
export type SessionLookups = {
  dns?: SessionDns;
  /** Attached networks were left off the tunnel. */
  localNetworksExcluded?: boolean;
};

/** A read-only row the connected session adds to the map. */
export type Automatic = {
  id: string;
  name: string;
  names: string[];
  exit: ExitId;
  /** Where a copy goes to override the row, and the action's label. */
  other: ExitId;
  action: string;
};

/**
 * The session's own names, shown while connected and never saved. `vpn` is
 * the connected VPN's exit; `compiled` is null when the map is not in use.
 */
export function automaticRows(
  session: SessionLookups | undefined,
  vpn: ExitId,
  compiled: CompiledRouting | null,
): Automatic[] {
  const rows: Automatic[] = [];
  if (session?.dns?.vpnNames.length)
    rows.push({
      id: VPN_NAMES,
      name: "From the VPN",
      names: session.dns.vpnNames,
      exit: vpn,
      other: DIRECT,
      action: "Send direct",
    });
  if (session?.dns?.networkNames.length)
    rows.push({
      id: NETWORK_NAMES,
      name: "From this network",
      names: session.dns.networkNames,
      // These names choose a DNS server only: their traffic goes where the
      // address does, so into the tunnel unless local networks are left off.
      exit:
        compiled?.restTunneled && !session.localNetworksExcluded ? vpn : DIRECT,
      other: vpn,
      action: "Send through the tunnel",
    });
  return rows;
}

/** Names as one destination's text, within its length limit. */
export function namesText(names: string[]): string {
  let text = "";
  for (const name of names) {
    const next = text ? `${text}\n${name}` : name;
    if (next.length > MAX_NETWORKS_TEXT) break;
    text = next;
  }
  return text;
}

export type LensRow = {
  /** Who answers the row's names; null when it has none or is not wired. */
  resolver: ResolverId | null;
  /** The resolver is outside the row's traffic exit. */
  crosses: "network" | "tunnel" | null;
  /** Networks only: who answers the reverse lookups of their addresses. */
  reverse: ResolverId | null;
  /** No name of this row is looked up. */
  dimmed: boolean;
  /** Its names need name rules, which the controller does not build. */
  unsupported: boolean;
};

export type DnsLens = {
  rows: Record<string, LensRow>;
  /** Who answers names whose traffic goes direct. */
  direct: ResolverId;
};

const NO_LOOKUP: LensRow = {
  resolver: null,
  crosses: null,
  reverse: null,
  dimmed: false,
  unsupported: false,
};

export function dnsLens({
  map,
  compiled,
  vpn,
  live,
  automatic,
  dns,
  features,
  session,
}: {
  map: RoutingMap;
  /** The plan of the VPN that `vpn` names; null when it takes none. */
  compiled: CompiledRouting | null;
  /** The exit of the VPN that is connected, or would be. */
  vpn: ExitId;
  /** An exit, or null when it is gone. */
  live: (exit: ExitId | null) => ExitId | null;
  automatic: Automatic[];
  dns: DnsSettings;
  features: readonly ControllerFeature[];
  session?: SessionDns;
}): DnsLens {
  const split = features.includes("splitDns") && dns.direct === "network";
  // The controller asks the tunnel when this computer has no DNS server.
  const serverless = session?.split === true && session.direct.length === 0;
  const direct = split && !serverless ? NETWORK_DNS : vpn;
  const follow = (exit: ExitId) => (exit === DIRECT ? direct : exit);
  const wired = (traffic: "direct" | "tunnel", resolver: ResolverId) => ({
    ...NO_LOOKUP,
    resolver,
    crosses:
      traffic === "tunnel" && resolver === NETWORK_DNS
        ? ("network" as const)
        : traffic === "direct" && resolver !== NETWORK_DNS
          ? ("tunnel" as const)
          : null,
  });
  const side = (exit: ExitId) => (exit === DIRECT ? "direct" : "tunnel");

  const rows: Record<string, LensRow> = {};
  for (const rule of map.rules) {
    const exit = live(rule.exit);
    const holds = ruleHolds(map, rule);
    if (!holds.names)
      rows[rule.id] = {
        ...NO_LOOKUP,
        dimmed: true,
        reverse: holds.networks && exit !== null ? follow(exit) : null,
      };
    else if (!features.includes("nameRules"))
      rows[rule.id] = { ...NO_LOOKUP, dimmed: true, unsupported: true };
    else rows[rule.id] = exit ? wired(side(exit), follow(exit)) : NO_LOOKUP;
  }
  for (const row of automatic)
    rows[row.id] =
      row.id === VPN_NAMES
        ? wired("tunnel", row.exit)
        : wired(
            compiled?.restTunneled ? "tunnel" : "direct",
            serverless ? vpn : NETWORK_DNS,
          );
  if (features.includes("blockAppDns"))
    rows[APP_DNS_ROW] = {
      ...NO_LOOKUP,
      resolver: dns.blockAppDns ? BLOCKED : null,
    };
  const rest = live(map.fallback);
  if (rest === null) rows[FALLBACK] = NO_LOOKUP;
  // A destination may take a whole family from everything else, so the plan
  // decides where it has one.
  else if (compiled && (rest === vpn || rest === DIRECT))
    rows[FALLBACK] = wired(side(rest), compiled.restTunneled ? vpn : direct);
  else rows[FALLBACK] = wired(side(rest), follow(rest));
  return { rows, direct };
}

/** An address with the interface it is reached through. */
export type NetworkServer = { address: string; interface: string | null };
/** Another program's DNS servers and the names it takes. */
export type OtherResolver = Pick<
  HostResolver,
  "owner" | "interface" | "servers"
> & { names: string[] };

const isLoopback = (address: string) =>
  address.startsWith("127.") || address === "::1";

/**
 * This computer's resolvers apart from a session's own. One belongs to other
 * software when its interface says so, or when it takes chosen names and is
 * not where ordinary traffic leaves.
 */
export function hostResolvers(host: HostNetwork | null): {
  network: NetworkServer[];
  others: OtherResolver[];
} {
  const ordinary = new Set(
    host?.routes
      .filter((route) => /^(0\.0\.0\.0|::)\/0$/.test(route.destination))
      .map((route) => route.interface),
  );
  const network: NetworkServer[] = [];
  const others: OtherResolver[] = [];
  for (const resolver of host?.resolvers ?? []) {
    const { owner, servers, domains } = resolver;
    if (owner === "masterVpn") continue;
    const chosen = domains.some(
      ({ name, routeOnly }) =>
        routeOnly && (name !== "." || resolver.interface !== null),
    );
    if (
      owner === "tailscale" ||
      owner === "twingate" ||
      (owner === "unknown" && chosen && !ordinary.has(resolver.interface))
    ) {
      if (domains.length > 0)
        others.push({
          owner,
          interface: resolver.interface,
          servers,
          names: domains.map(({ name }) => name),
        });
      continue;
    }
    for (const address of servers)
      if (!isLoopback(address))
        network.push({ address, interface: resolver.interface });
  }
  return { network, others };
}

/** The exit whose DNS a resolver is, for wires drawn like the exit's. */
export const resolverPath = (resolver: ResolverId | null) =>
  resolver === null
    ? "none"
    : resolver === NETWORK_DNS
      ? "direct"
      : resolver === BLOCKED
        ? "blocked"
        : "vpn";
