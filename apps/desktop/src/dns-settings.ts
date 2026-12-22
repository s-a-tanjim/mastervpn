import type {
  ControllerFeature,
  DnsChoice,
  ProfileRecord,
} from "./bindings/models";
import { matchName, normalizeAddress } from "./routing-plan";
import { serverAssignsDns } from "./profile";

/** Where names whose traffic goes direct are looked up. */
export type DirectDns = "network" | "tunnel";

/**
 * DNS choices sent with every connection. They belong to the routing map but
 * apply at once, without saving the map, so they also hold for profiles that
 * are not on it.
 */
export type DnsSettings = {
  direct: DirectDns;
  blockAppDns: boolean;
  /** OpenVPN only: servers that replace the assigned ones, per profile id. */
  servers: Record<string, string[]>;
};

export const DEFAULT_DNS: DnsSettings = {
  direct: "network",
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

export function loadDns(): DnsSettings {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "null");
    if (typeof value !== "object" || value === null) return DEFAULT_DNS;
    const { direct, blockAppDns, servers } = value as Record<string, unknown>;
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
      direct: direct === "tunnel" ? "tunnel" : "network",
      blockAppDns: blockAppDns !== false,
      servers: read,
    };
  } catch {
    return DEFAULT_DNS;
  }
}

export function storeDns(settings: DnsSettings): boolean {
  try {
    localStorage.setItem(KEY, JSON.stringify(settings));
    return true;
  } catch {
    return false;
  }
}

/**
 * What a connection to `profile` sends: only what the controller builds
 * (`features`), and never servers for WireGuard. The stored settings stay as
 * they are, for a controller that builds the rest.
 */
export function dnsChoice(
  settings: DnsSettings,
  profile: ProfileRecord,
  features: readonly ControllerFeature[],
): DnsChoice {
  return {
    split: features.includes("splitDns") && settings.direct === "network",
    blockAppDns: features.includes("blockAppDns") && settings.blockAppDns,
    servers:
      serverAssignsDns(profile.summary.protocol) &&
      features.includes("dnsServers")
        ? [...(settings.servers[profile.id] ?? [])]
        : [],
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

/** Reads typed servers: IP addresses separated by commas, spaces or lines. */
export function readServers(
  text: string,
): { servers: string[]; error: null } | { servers: null; error: string } {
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
