import { describe, expect, it } from "vitest";
import type { ProfileSummary } from "./bindings/models";
import {
  FALLBACK,
  applyFix,
  compileRouting,
  connectRouting,
  defaultPlan,
  normalizeNetwork,
  type RoutingPlan,
} from "./routing-plan";

const summary: ProfileSummary = {
  protocol: "WireGuard",
  addresses: ["10.8.0.2/32", "fd00::2/128"],
  endpoints: ["192.0.2.2:51820"],
  dnsServers: ["10.8.0.1"],
  routes: ["0.0.0.0/0", "::/0"],
  peerCount: 1,
  routing: "full",
  legacyCrypto: false,
  warnings: [],
};
const rule = (
  id: string,
  networks: string,
  exit: "tunnel" | "direct" | null,
) => ({ id, name: id, networks, exit });
const blocking = (plan: RoutingPlan, profile = summary) =>
  compileRouting(plan, profile)
    .issues.filter((issue) => issue.blocking)
    .map((issue) => issue.target);

describe("routing map networks", () => {
  it("normalizes addresses the way the controller does", () => {
    expect(normalizeNetwork("10.2.3.4/8")).toBe("10.0.0.0/8");
    expect(normalizeNetwork(" 10.0.0.5 ")).toBe("10.0.0.5/32");
    expect(normalizeNetwork("2001:DB8::1234/32")).toBe("2001:db8::/32");
    expect(normalizeNetwork("fd00:0:0:1:0:0:0:1")).toBe("fd00:0:0:1::1/128");
    expect(normalizeNetwork("::ffff:10.0.0.1/128")).toBe("::ffff:a00:1/128");
    expect(normalizeNetwork("::/0")).toBe("::/0");
    for (const value of [
      "private.invalid",
      "10.0.0.0/33",
      "::/129",
      "010.0.0.0/8",
      "10.0.0/8",
      "1::2::3/64",
      "10.0.0.0/8/8",
      "x".repeat(50),
    ])
      expect(normalizeNetwork(value)).toBeNull();
  });
});

describe("routing map compilation", () => {
  it("reproduces the profile's own routing by default", () => {
    const full = compileRouting(defaultPlan(summary), summary);
    expect(full).toMatchObject({
      destinations: ["0.0.0.0/0", "::/0"],
      full: true,
      valid: true,
    });
    const split = { ...summary, routes: ["10.8.0.99/24", "fd00::/64"] };
    const plan = defaultPlan(split);
    expect(plan.fallback).toBe("direct");
    expect(compileRouting(plan, split)).toMatchObject({
      destinations: ["10.8.0.0/24", "fd00::/64"],
      full: false,
      valid: true,
    });
    expect(
      defaultPlan({ ...summary, protocol: "OpenVPN", routes: [] }),
    ).toEqual({ fallback: "tunnel", rules: [] });
  });

  it("flags IPv6 blocking exactly where the controller blocks it", () => {
    const open = (networks: string) =>
      compileRouting(
        { fallback: "direct", rules: [rule("vpn", networks, "tunnel")] },
        { ...summary, dnsServers: [] },
      );
    // Same vectors as RoutePlan's all_ipv4_without_an_ipv6_default test in core.
    for (const networks of [
      "0.0.0.0/0",
      "0.0.0.0/1, 128.0.0.0/1",
      "0.0.0.0/0, fd00::/8",
      "0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/1",
      "0.0.0.0/1, 128.0.0.0/2, 193.0.0.0/8",
      "0.0.0.0/1",
    ])
      expect(open(networks).ipv6Blocked, networks).toBe(true);
    for (const networks of [
      "0.0.0.0/0, ::/0",
      "0.0.0.0/0, 2000::/3",
      "128.0.0.0/2",
      "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10",
      "203.0.113.0/24, 10.0.0.0/8",
      "::/0",
      "2001:db8::/32",
    ])
      expect(open(networks).ipv6Blocked, networks).toBe(false);
  });

  it("carves direct destinations out of the tunnel", () => {
    const compiled = compileRouting(
      {
        fallback: "tunnel",
        rules: [rule("home", "192.168.0.0/16, fc00::/7", "direct")],
      },
      { ...summary, dnsServers: ["10.8.0.1"] },
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.full).toBe(false);
    expect(compiled.destinations).toContain("192.0.0.0/9");
    expect(compiled.destinations).toContain("192.169.0.0/16");
    expect(compiled.destinations).not.toContain("192.168.0.0/16");
    expect(compiled.destinations).toContain("fe00::/7");
    expect(compiled.destinations).toContain("::/1");
    // 16 IPv4 pieces around the /16 hole and 7 IPv6 pieces around the /7 hole.
    expect(compiled.destinations).toHaveLength(23);
    // IPv6 is tunneled apart from the hole, which stays direct, not blocked.
    expect(compiled.ipv6Blocked).toBe(false);
  });

  it("lets the most specific network win in both directions", () => {
    const compiled = compileRouting(
      {
        fallback: "direct",
        rules: [
          rule("office", "10.0.0.0/8, fd00::/64", "tunnel"),
          rule("guest", "10.9.0.0/16", "direct"),
          rule("printer", "10.9.1.0/24", "tunnel"),
        ],
      },
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.destinations).toContain("10.9.1.0/24");
    expect(compiled.destinations).toContain("10.8.0.0/16");
    expect(compiled.destinations).not.toContain("10.9.0.0/16");
    expect(compiled.destinations).toContain("fd00::/64");
    expect(compiled.destinations).toHaveLength(8 + 1 + 1);
  });

  it("merges adjacent tunnel networks and lets a default-route rule override everything else", () => {
    expect(
      compileRouting(
        {
          fallback: "direct",
          rules: [
            rule("a", "10.20.0.0/24\n10.20.1.2/24", "tunnel"),
            rule("b", "10.20.0.0/25, 10.8.0.0/24", "tunnel"),
          ],
        },
        summary,
      ).destinations,
    ).toEqual(["10.8.0.0/24", "10.20.0.0/23"]);
    expect(
      compileRouting(
        { fallback: "tunnel", rules: [rule("v6", "::/0", "direct")] },
        summary,
      ),
    ).toMatchObject({ destinations: ["0.0.0.0/0"], valid: true });
  });

  it("ignores unwired destinations and reports unusable text", () => {
    const plan: RoutingPlan = {
      fallback: "tunnel",
      rules: [
        rule("idle", "10.9.0.0/16", null),
        rule("empty", "", "direct"),
        rule("named", "intranet.example", "direct"),
        rule("bad", "10.0.0.0/33", "direct"),
      ],
    };
    const compiled = compileRouting(plan, summary);
    expect(compiled.destinations).toEqual(["0.0.0.0/0", "::/0"]);
    expect(blocking(plan)).toEqual(["named", "bad"]);
    expect(compiled.issues.map((issue) => issue.message).join(" ")).toContain(
      "domain rules are not available yet",
    );
    expect(
      compiled.issues.filter((issue) => !issue.blocking).map((i) => i.target),
    ).toEqual(["idle", "empty"]);
  });

  it("rejects one network wired to both exits", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        rule("first", "10.8.0.0/16", "tunnel"),
        rule("second", "10.8.4.4/16", "direct"),
      ],
    };
    expect(blocking(plan)).toEqual(["second"]);
    expect(compileRouting(plan, summary).issues[0].message).toContain(
      "also sent through the tunnel by “first”",
    );
  });

  it("keeps tunnel destinations inside peer authorization", () => {
    const limited = { ...summary, routes: ["10.8.0.0/24", "fd00::/64"] };
    expect(blocking({ fallback: "tunnel", rules: [] }, limited)).toEqual([
      FALLBACK,
    ]);
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        rule("inside", "10.8.0.0/25", "tunnel"),
        rule("outside", "10.9.0.0/16", "tunnel"),
      ],
    };
    expect(blocking(plan, limited)).toEqual(["outside"]);
    const openvpn = { ...limited, protocol: "OpenVPN" as const, routes: [] };
    expect(compileRouting(plan, openvpn).valid).toBe(true);
  });

  it("requires a tunnel address for each routed family and offers the fix", () => {
    const v4 = { ...summary, addresses: ["10.8.0.2/32"] };
    const plan = defaultPlan(v4);
    const compiled = compileRouting(plan, v4);
    expect(compiled.valid).toBe(false);
    const [issue] = compiled.issues;
    expect(issue).toMatchObject({ target: FALLBACK, blocking: true });
    expect(issue.fix?.label).toBe("Send all IPv6 direct");
    const fixed = applyFix(plan, issue.fix!, v4);
    expect(compileRouting(fixed, v4)).toMatchObject({
      destinations: ["0.0.0.0/0"],
      valid: true,
    });
  });

  it("keeps profile DNS inside the tunnel and can add it", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [rule("office", "10.20.0.0/16", "tunnel")],
    };
    const compiled = compileRouting(plan, summary);
    expect(blocking(plan)).toEqual(["tunnel"]);
    const fixed = applyFix(plan, compiled.issues[0].fix!, summary);
    expect(compileRouting(fixed, summary)).toMatchObject({
      destinations: ["10.8.0.1/32", "10.20.0.0/16"],
      valid: true,
    });
  });

  it("needs at least one tunnel destination and at most 256 routes", () => {
    expect(blocking({ fallback: "direct", rules: [] })).toEqual(["tunnel"]);
    const holes = Array.from(
      { length: 20 },
      (_, index) => `10.${index * 8}.77.1/32`,
    ).join(",");
    const plan: RoutingPlan = {
      fallback: "tunnel",
      rules: [rule("holes", holes, "direct")],
    };
    expect(blocking(plan)).toEqual(["plan"]);
  });
});

describe("saved routing maps on connect", () => {
  const profile = { id: "p", name: "Office", storage: "session", revision: 1 };
  it("offers a valid map and withholds one that no longer fits the profile", () => {
    const plans = {
      p: {
        fallback: "direct" as const,
        rules: [rule("office", "10.8.0.0/24", "tunnel")],
      },
    };
    expect(
      connectRouting(plans, { ...profile, storage: "session", summary }),
    ).toEqual({ destinations: ["10.8.0.0/24"] });
    expect(
      connectRouting(plans, {
        ...profile,
        storage: "session",
        summary: { ...summary, routes: ["192.168.0.0/16"] },
      }),
    ).toEqual({ destinations: null });
    expect(
      connectRouting({}, { ...profile, storage: "session", summary }),
    ).toBeNull();
  });
});
