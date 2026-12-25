import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DIRECT, NO_DNS_ROUTES, TUNNEL, type RoutingMap } from "./routing-plan";
import { renderToStaticMarkup } from "react-dom/server";
import type { ProfileRecord } from "./bindings/models";
import {
  DEFAULT_DNS,
  dnsChoice,
  forgetTunnelStored,
  loadDns,
  loadRouting,
  readResolverServers,
  readServers,
  storeDns,
  withServers,
} from "./dns-settings";
import { ALL_FEATURES, failureLabel } from "./connection";
import { roleTags } from "./test-markup";
import { Settings } from "./views/Settings";

const profile = (
  id: string,
  protocol: "WireGuard" | "OpenVPN",
): ProfileRecord => ({
  id,
  name: id,
  revision: 1,
  storage: "session",
  summary: {
    protocol,
    addresses: [],
    endpoints: [],
    dnsServers: [],
    routes: [],
    peerCount: 0,
    routing: "full",
    legacyCrypto: false,
    warnings: [],
  },
});

describe("DNS settings", () => {
  const items = new Map<string, string>();
  beforeEach(() => {
    items.clear();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => items.set(key, value),
      removeItem: (key: string) => items.delete(key),
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("looks direct names up on this network and blocks app DNS by default", () => {
    expect(loadDns()).toEqual(DEFAULT_DNS);
    expect(
      dnsChoice(DEFAULT_DNS, profile("w", "WireGuard"), ALL_FEATURES, false),
    ).toEqual({
      split: true,
      blockAppDns: true,
      servers: [],
      ...NO_DNS_ROUTES,
    });
  });

  it("leaves both to the user on a phone", () => {
    const settings = loadDns(true);
    expect(settings).toEqual({ ...DEFAULT_DNS, blockAppDns: false });
    // Any stored value was the user's own choice.
    expect(storeDns({ ...settings, blockAppDns: true })).toBe(true);
    expect(loadDns(true).blockAppDns).toBe(true);
    items.set("mastervpn-routing-dns", "not json");
    expect(loadDns(true).blockAppDns).toBe(false);
  });

  it("stores beside the routing map and ignores what it cannot read", () => {
    const settings = withServers({ ...DEFAULT_DNS, blockAppDns: false }, "o", [
      "10.8.0.1",
      "2001:db8::53",
    ]);
    expect(storeDns(settings)).toBe(true);
    expect(JSON.parse(items.get("mastervpn-routing-dns")!)).toEqual(settings);
    expect(loadDns()).toEqual(settings);
    items.set(
      "mastervpn-routing-dns",
      JSON.stringify({
        blockAppDns: "no",
        servers: { o: ["10.8.0.1", "nonsense"], bad: "10.8.0.1", empty: [] },
      }),
    );
    expect(loadDns()).toEqual({
      blockAppDns: true,
      servers: { o: ["10.8.0.1"] },
    });
    items.set("mastervpn-routing-dns", "not json");
    expect(loadDns()).toEqual(DEFAULT_DNS);
  });

  describe("the old choice for names sent direct", () => {
    const KEY = "mastervpn-routing-dns";
    const MAP = "mastervpn-routing-map";
    const old = (direct: string) =>
      items.set(
        KEY,
        JSON.stringify({ direct, blockAppDns: true, servers: {} }),
      );
    const saved: RoutingMap = {
      fallback: DIRECT,
      rules: [
        { id: "a", name: "Work", networks: "example.com", exit: TUNNEL },
        { id: "b", name: "Media", networks: "video.test", exit: DIRECT },
        { id: "c", name: "Lab", networks: "192.0.2.0/24", exit: DIRECT },
      ],
    };

    it("becomes wires on the saved map, once", () => {
      old("tunnel");
      items.set(MAP, JSON.stringify(saved));
      const { map, tunnelDns } = loadRouting();
      expect(tunnelDns).toBe(false);
      expect(map?.fallbackResolver).toBe(TUNNEL);
      // Names now sent direct keep their resolver; networks have none.
      expect(map?.rules.map(({ resolver }) => resolver)).toEqual([
        undefined,
        TUNNEL,
        undefined,
      ]);
      expect(JSON.parse(items.get(KEY)!)).not.toHaveProperty("direct");
      // Reset by the user afterwards, it stays reset.
      items.set(MAP, JSON.stringify(saved));
      expect(loadRouting()).toEqual({ map: saved, tunnelDns: false });
    });

    it("waits for a map when none is saved", () => {
      old("tunnel");
      expect(loadRouting()).toEqual({ map: null, tunnelDns: true });
      // Another DNS option saved meanwhile does not lose it.
      storeDns({ ...loadDns(), blockAppDns: false });
      expect(loadRouting().tunnelDns).toBe(true);
      forgetTunnelStored();
      expect(loadRouting().tunnelDns).toBe(false);
      expect(loadDns().blockAppDns).toBe(false);
    });

    it("needs nothing when it was this network", () => {
      old("network");
      items.set(MAP, JSON.stringify(saved));
      expect(loadRouting()).toEqual({ map: saved, tunnelDns: false });
    });
  });

  it("reads an added resolver's servers, which must be reachable", () => {
    expect(readResolverServers("192.0.2.53").servers).toEqual(["192.0.2.53"]);
    expect(readResolverServers(" ").error).toBe("Add an IP address.");
    expect(readResolverServers("dns.example").error).toBe(
      "“dns.example” is not an IP address.",
    );
    for (const bad of [
      "127.0.0.53",
      "fe80::1",
      "224.0.0.251",
      "0.0.0.0",
      "::1",
    ])
      expect(readResolverServers(bad).error).toBe(
        `${bad} cannot be used here.`,
      );
  });

  it("sends replacement servers for OpenVPN only", () => {
    const settings = withServers(
      withServers(DEFAULT_DNS, "o", ["10.8.0.1"]),
      "w",
      ["10.9.0.1"],
    );
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ALL_FEATURES, true),
    ).toEqual({
      split: false,
      blockAppDns: true,
      servers: ["10.8.0.1"],
      ...NO_DNS_ROUTES,
    });
    // WireGuard always sends none: the controller refuses them.
    expect(
      dnsChoice(settings, profile("w", "WireGuard"), ALL_FEATURES, false)
        .servers,
    ).toEqual([]);
    expect(
      dnsChoice(settings, profile("x", "OpenVPN"), ALL_FEATURES, false).servers,
    ).toEqual([]);
    expect(withServers(settings, "o", []).servers).toEqual({
      w: ["10.9.0.1"],
    });
  });

  it("reads typed servers as IP addresses, at most 16", () => {
    expect(readServers(" 10.8.0.1,2001:DB8::53\n10.8.0.1 ")).toEqual({
      servers: ["10.8.0.1", "2001:db8::53"],
      error: null,
    });
    expect(readServers("")).toEqual({ servers: [], error: null });
    expect(readServers("10.8.0.0/24").error).toBe(
      "“10.8.0.0/24” is not an IP address.",
    );
    expect(readServers("dns.example").error).toBe(
      "“dns.example” is not an IP address.",
    );
    const many = Array.from({ length: 17 }, (_, i) => `10.0.0.${i + 1}`);
    expect(readServers(many.join(",")).error).toBe("Use at most 16 servers.");
    expect(readServers(many.slice(0, 16).join(",")).servers).toHaveLength(16);
  });

  it("sends only what the controller builds and keeps the stored settings", () => {
    const settings = withServers(DEFAULT_DNS, "o", ["10.8.0.1"]);
    expect(dnsChoice(settings, profile("o", "OpenVPN"), [], false)).toEqual({
      split: false,
      blockAppDns: false,
      servers: [],
      ...NO_DNS_ROUTES,
    });
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ["splitDns"], false),
    ).toEqual({
      split: true,
      blockAppDns: false,
      servers: [],
      ...NO_DNS_ROUTES,
    });
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ["blockAppDns"], false),
    ).toEqual({
      split: false,
      blockAppDns: true,
      servers: [],
      ...NO_DNS_ROUTES,
    });
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ["dnsServers"], false),
    ).toEqual({
      split: false,
      blockAppDns: false,
      servers: ["10.8.0.1"],
      ...NO_DNS_ROUTES,
    });
    expect(settings.blockAppDns).toBe(true);
  });

  it("leaves Block app DNS to the DNS lens", () => {
    const html = renderToStaticMarkup(
      <Settings theme="system" setTheme={() => {}} />,
    );
    expect(html).not.toContain("Block app DNS");
    expect(roleTags(html, "switch")).toHaveLength(0);
  });

  it("says how to fix a server that assigns no DNS", () => {
    expect(failureLabel("dnsMissing")).toBe(
      "The server assigned no DNS server. Add DNS servers for this profile.",
    );
  });
});
