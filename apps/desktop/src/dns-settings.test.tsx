import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ProfileRecord } from "./bindings/models";
import {
  DEFAULT_DNS,
  dnsChoice,
  loadDns,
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
      dnsChoice(DEFAULT_DNS, profile("w", "WireGuard"), ALL_FEATURES),
    ).toEqual({
      split: true,
      blockAppDns: true,
      servers: [],
    });
  });

  it("stores beside the routing map and ignores what it cannot read", () => {
    const settings = withServers(
      { ...DEFAULT_DNS, direct: "tunnel", blockAppDns: false },
      "o",
      ["10.8.0.1", "2001:db8::53"],
    );
    expect(storeDns(settings)).toBe(true);
    expect(JSON.parse(items.get("mastervpn-routing-dns")!)).toEqual(settings);
    expect(loadDns()).toEqual(settings);
    items.set(
      "mastervpn-routing-dns",
      JSON.stringify({
        direct: "elsewhere",
        blockAppDns: "no",
        servers: { o: ["10.8.0.1", "nonsense"], bad: "10.8.0.1", empty: [] },
      }),
    );
    expect(loadDns()).toEqual({
      direct: "network",
      blockAppDns: true,
      servers: { o: ["10.8.0.1"] },
    });
    items.set("mastervpn-routing-dns", "not json");
    expect(loadDns()).toEqual(DEFAULT_DNS);
  });

  it("sends replacement servers for OpenVPN only", () => {
    const settings = withServers(
      withServers({ ...DEFAULT_DNS, direct: "tunnel" }, "o", ["10.8.0.1"]),
      "w",
      ["10.9.0.1"],
    );
    expect(dnsChoice(settings, profile("o", "OpenVPN"), ALL_FEATURES)).toEqual({
      split: false,
      blockAppDns: true,
      servers: ["10.8.0.1"],
    });
    // WireGuard always sends none: the controller refuses them.
    expect(
      dnsChoice(settings, profile("w", "WireGuard"), ALL_FEATURES).servers,
    ).toEqual([]);
    expect(
      dnsChoice(settings, profile("x", "OpenVPN"), ALL_FEATURES).servers,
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
    expect(dnsChoice(settings, profile("o", "OpenVPN"), [])).toEqual({
      split: false,
      blockAppDns: false,
      servers: [],
    });
    expect(dnsChoice(settings, profile("o", "OpenVPN"), ["splitDns"])).toEqual({
      split: true,
      blockAppDns: false,
      servers: [],
    });
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ["blockAppDns"]),
    ).toEqual({ split: false, blockAppDns: true, servers: [] });
    expect(
      dnsChoice(settings, profile("o", "OpenVPN"), ["dnsServers"]),
    ).toEqual({ split: false, blockAppDns: false, servers: ["10.8.0.1"] });
    expect(settings.blockAppDns).toBe(true);
    expect(settings.direct).toBe("network");
  });

  it("hides Block app DNS when the controller does not build it", () => {
    const html = renderToStaticMarkup(
      <Settings theme="system" setTheme={() => {}} onBlockAppDns={() => {}} />,
    );
    expect(html).not.toContain("Block app DNS");
    expect(roleTags(html, "switch")).toHaveLength(0);
  });

  it("offers Block app DNS in Settings", () => {
    for (const on of [true, false]) {
      const html = renderToStaticMarkup(
        <Settings
          theme="system"
          setTheme={() => {}}
          blockAppDns={on}
          onBlockAppDns={() => {}}
        />,
      );
      expect(html).toContain("Block app DNS");
      const [toggle] = roleTags(html, "switch");
      expect(toggle).toContain(`aria-checked="${on}"`);
      expect(toggle).not.toContain('disabled=""');
    }
  });

  it("says how to fix a server that assigns no DNS", () => {
    expect(failureLabel("dnsMissing")).toBe(
      "The server assigned no DNS server. Add DNS servers for this profile.",
    );
  });
});
