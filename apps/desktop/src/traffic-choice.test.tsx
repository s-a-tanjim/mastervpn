import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NO_DNS_ROUTES } from "./routing-plan";
import { renderToStaticMarkup } from "react-dom/server";
import { WireGuardConnect } from "./WireGuardConnect";
import type { WireGuardConnectionOptions } from "./bindings/models";
import { loadTrafficChoice, storeTrafficChoice } from "./traffic-choice";

const KEY = "mastervpn.trafficChoice";

describe("remembered traffic choice", () => {
  beforeEach(() => {
    const store = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => void store.set(key, value),
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("is kept per profile and returned only as a mode the dialog offers", () => {
    const offered = ["full", "ipv4", "split"] as const;
    expect(loadTrafficChoice("a", offered)).toBeNull();
    storeTrafficChoice("a", "ipv4");
    storeTrafficChoice("b", "split", "192.0.2.0/24");
    expect(loadTrafficChoice("a", offered)).toEqual({
      mode: "ipv4",
      destinations: "",
    });
    expect(loadTrafficChoice("b", offered)).toEqual({
      mode: "split",
      destinations: "192.0.2.0/24",
    });
    // L2TP and PPTP have no "full": a choice from elsewhere is not theirs.
    storeTrafficChoice("a", "full");
    expect(loadTrafficChoice("a", ["ipv4", "split"] as const)).toBeNull();
    expect(loadTrafficChoice("c", offered)).toBeNull();
  });

  it("survives bad, oversized or missing storage", () => {
    const offered = ["profile", "selected"] as const;
    for (const stored of [
      "not json",
      "[]",
      '{"a":"selected"}',
      '{"a":{"mode":"map"}}',
      '{"a":{"mode":7}}',
    ]) {
      localStorage.setItem(KEY, stored);
      expect(loadTrafficChoice("a", offered)).toBeNull();
    }
    localStorage.setItem(KEY, '{"a":{"mode":"selected","destinations":7}}');
    expect(loadTrafficChoice("a", offered)).toEqual({
      mode: "selected",
      destinations: "",
    });
    storeTrafficChoice("a", "selected", "x".repeat(20_000));
    expect(loadTrafficChoice("a", offered)?.destinations).toBe("");
    vi.stubGlobal("localStorage", undefined);
    expect(loadTrafficChoice("a", offered)).toBeNull();
    expect(() => storeTrafficChoice("a", "profile")).not.toThrow();
  });

  it("opens the dialog on the last choice, unless a routing map is applied", () => {
    const options: WireGuardConnectionOptions = {
      requiresBootstrapDns: false,
      profile: {
        id: "profile",
        name: "Office",
        revision: 3,
        storage: "session",
        summary: {
          protocol: "WireGuard",
          routing: "full",
          peerCount: 1,
          endpoints: ["192.0.2.1:51820"],
          addresses: [],
          routes: [],
          dnsServers: [],
          legacyCrypto: false,
          warnings: [],
        },
      },
    };
    const dns = {
      split: true,
      blockAppDns: true,
      servers: [],
      ...NO_DNS_ROUTES,
    };
    const render = (mapped: boolean) =>
      renderToStaticMarkup(
        <WireGuardConnect
          options={options}
          routing={
            mapped ? { destinations: ["198.51.100.0/24"], domains: null } : null
          }
          dns={dns}
          otherVpns={[]}
          features={[]}
          unavailable=""
          onClose={() => {}}
          onConnect={async () => null}
        />,
      );
    expect(render(false)).toContain('value="profile" selected=""');
    storeTrafficChoice("profile", "selected", "203.0.113.0/24");
    const html = render(false);
    expect(html).toContain('value="selected" selected=""');
    expect(html).toContain("203.0.113.0/24");
    expect(render(true)).toContain('value="map" selected=""');
  });
});
