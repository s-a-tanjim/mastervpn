import type {
  ControllerFeature,
  DnsChoice,
  ProfileRecord,
} from "./bindings/models";
import {
  NO_DNS_ROUTES,
  loadMap,
  lookedUpThroughTunnel,
  matchName,
  normalizeAddress,
  resolverServer,
  storeMap,
  type RoutingMap,
} from "./routing-plan";
import { serverAssignsDns } from "./profile";
import { saveSettings } from "./saved-settings";

/**
 * DNS choices sent with every connection. They belong to the routing map but
 * apply at once, without saving the map, so they also hold for profiles that
 * are not on it.
 */
export type DnsSettings = {
  blockAppDns: boolean;
  /** OpenVPN only: servers that replace the assigned ones, per profile id. */
  servers: Record<string, string[]>;
};

export const DEFAULT_DNS: DnsSettings = {
  blockAppDns: true,
  servers: {},
};
/** The controller's limit on replacement servers. */
export const MAX_DNS_SERVERS = 16;

/**
 * What Block app DNS refuses: well-known DNS-over-HTTPS hosts and their
 * subdomains. Mirrors APP_DNS_HOSTS in crates/core/src/domain.rs.
 */
export const APP_DNS_HOSTS: readonly string[] = [
  "dns.google",
  "dns.google.com",
  "cloudflare-dns.com",
  "one.one.one.one",
  "dns.quad9.net",
  "dns9.quad9.net",
  "dns.nextdns.io",
  "doh.opendns.com",
  "doh.familyshield.opendns.com",
  "dns.adguard.com",
  "dns.adguard-dns.com",
  "doh.cleanbrowsing.org",
  "doh.mullvad.net",
  "dns.mullvad.net",
  "chrome.cloudflare-dns.com",
  "doh.dns.sb",
];
/** The name Firefox asks for before it turns on DNS-over-HTTPS by default. */
export const FIREFOX_CANARY = "use-application-dns.net";
const APP_DNS = new Map(APP_DNS_HOSTS.map((host) => [host, true]));

/** `name` comes from `queryName`. */
export const isAppDns = (name: string): boolean =>
  matchName(APP_DNS, name) !== null;

/** Stored beside the routing map (`mastervpn-routing-map`). */
const KEY = "mastervpn-routing-dns";

/** On a phone nothing is on that the user did not turn on. */
export function loadDns(phone = false): DnsSettings {
  const unset = phone ? { ...DEFAULT_DNS, blockAppDns: false } : DEFAULT_DNS;
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "null");
    if (typeof value !== "object" || value === null) return unset;
    const { blockAppDns, servers } = value as Record<string, unknown>;
    const read: Record<string, string[]> = {};
    if (typeof servers === "object" && servers !== null)
      for (const [id, list] of Object.entries(servers)) {
        if (id.length > 64 || !Array.isArray(list)) continue;
        const addresses = list.flatMap((item) =>
          typeof item === "string" ? (normalizeAddress(item) ?? []) : [],
        );
        if (addresses.length > 0 && addresses.length <= MAX_DNS_SERVERS)
          read[id] = addresses;
      }
    return {
      blockAppDns:
        typeof blockAppDns === "boolean" ? blockAppDns : unset.blockAppDns,
      servers: read,
    };
  } catch {
    return unset;
  }
}

export function storeDns(settings: DnsSettings): boolean {
  try {
    // An unmoved choice stays until a map holds it.
    const kept = tunnelStored() ? { direct: "tunnel" } : {};
    saveSettings({ [KEY]: JSON.stringify({ ...kept, ...settings }) });
    return true;
  } catch {
    return false;
  }
}

/** The old "Names sent direct: Through the tunnel", now a wire on the map. */
function tunnelStored(): boolean {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "null");
    return (value as { direct?: unknown } | null)?.direct === "tunnel";
  } catch {
    return false;
  }
}

/** Once a map holds the old choice, or replaces it. */
export function forgetTunnelStored(): void {
  try {
    if (tunnelStored()) saveSettings({ [KEY]: JSON.stringify(loadDns()) });
  } catch {
    /* It is moved again next time. */
  }
}

/**
 * The saved map, with the old choice moved into it. Without a saved map
 * `tunnelDns` says that the map shown instead starts with that wire.
 */
export function loadRouting(): { map: RoutingMap | null; tunnelDns: boolean } {
  const map = loadMap();
  if (!tunnelStored()) return { map, tunnelDns: false };
  if (!map) return { map, tunnelDns: true };
  const moved = lookedUpThroughTunnel(map);
  if (storeMap(moved)) forgetTunnelStored();
  return { map: moved, tunnelDns: false };
}

/**
 * What a connection to `profile` sends when it does not use the routing map,
 * whose `ConnectRouting.lookups` replace the rest: only what the controller
 * builds (`features`), and never servers for WireGuard. The stored settings
 * stay as they are, for a controller that builds the rest. `tunnelDns` is
 * whether everything else is wired to the VPN's DNS; on a phone it always is,
 * except by a map (`splitsDns`).
 */
export function dnsChoice(
  settings: DnsSettings,
  profile: ProfileRecord,
  features: readonly ControllerFeature[],
  tunnelDns: boolean,
): DnsChoice {
  return {
    split: features.includes("splitDns") && !tunnelDns,
    blockAppDns: features.includes("blockAppDns") && settings.blockAppDns,
    servers:
      serverAssignsDns(profile.summary.protocol) &&
      features.includes("dnsServers")
        ? [...(settings.servers[profile.id] ?? [])]
        : [],
    ...NO_DNS_ROUTES,
  };
}

/** The settings with one profile's servers replaced; an empty list removes them. */
export function withServers(
  settings: DnsSettings,
  id: string,
  servers: string[],
): DnsSettings {
  const next = { ...settings.servers };
  if (servers.length > 0) next[id] = servers;
  else delete next[id];
  return { ...settings, servers: next };
}

type ReadServers =
  { servers: string[]; error: null } | { servers: null; error: string };

/** The same for an added resolver, which needs one that can be asked. */
export function readResolverServers(text: string): ReadServers {
  const read = readServers(text);
  const bad = read.servers?.find((server) => !resolverServer(server));
  if (bad) return { servers: null, error: `${bad} cannot be used here.` };
  return read.servers?.length === 0
    ? { servers: null, error: "Add an IP address." }
    : read;
}

/** Reads typed servers: IP addresses separated by commas, spaces or lines. */
export function readServers(text: string): ReadServers {
  const servers: string[] = [];
  for (const token of text.split(/[\s,]+/).filter(Boolean)) {
    const address = normalizeAddress(token);
    if (!address)
      return { servers: null, error: `“${token}” is not an IP address.` };
    if (!servers.includes(address)) servers.push(address);
  }
  if (servers.length > MAX_DNS_SERVERS)
    return {
      servers: null,
      error: `Use at most ${MAX_DNS_SERVERS} servers.`,
    };
  return { servers, error: null };
}
