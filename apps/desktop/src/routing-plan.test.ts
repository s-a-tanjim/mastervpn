import { describe, expect, it } from "vitest";
import type { ProfileSummary } from "./bindings/models";
import {
  FALLBACK,
  applyFix,
  compileRouting,
  connectRouting,
  defaultPlan,
  domainSentence,
  normalizeNetwork,
  readEntry,
  routingSentence,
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
        rule("named", "intra_net.example", "direct"),
        rule("bad", "10.0.0.0/33", "direct"),
      ],
    };
    const compiled = compileRouting(plan, summary);
    expect(compiled.destinations).toEqual(["0.0.0.0/0", "::/0"]);
    expect(blocking(plan)).toEqual(["named", "bad"]);
    const messages = compiled.issues.map((issue) => issue.message);
    expect(messages[2]).toContain("is not a network or a hostname");
    expect(messages[3]).toContain("is not a network. Use CIDR notation");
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
    ).toEqual({ destinations: ["10.8.0.0/24"], domains: null });
    expect(
      connectRouting(plans, {
        ...profile,
        storage: "session",
        summary: { ...summary, routes: ["192.168.0.0/16"] },
      }),
    ).toEqual({ destinations: null, domains: null });
    expect(
      connectRouting({}, { ...profile, storage: "session", summary }),
    ).toBeNull();
    const named = {
      p: {
        fallback: "direct" as const,
        rules: [
          rule("office", "10.8.0.0/24", "tunnel"),
          rule("sites", "https://Example.com/a, *.stream.test", "tunnel"),
        ],
      },
    };
    expect(
      connectRouting(named, { ...profile, storage: "session", summary }),
    ).toEqual({
      destinations: ["10.8.0.0/24"],
      domains: {
        tunnel: ["*.stream.test", "example.com"],
        direct: [],
        fixed: ["10.8.0.0/24"],
      },
    });
  });
});

describe("domain rules", () => {
  it("reads hostnames, wildcards and URLs the way the controller does", () => {
    expect(readEntry("10.2.3.4/8")).toEqual({
      kind: "network",
      value: "10.0.0.0/8",
    });
    for (const [text, value] of [
      ["Example.COM.", "example.com"],
      ["*.Example.com", "*.example.com"],
      ["bücher.example", "xn--bcher-kva.example"],
      ["*.BÜCHER.example", "*.xn--bcher-kva.example"],
      ["a-b.c1.test", "a-b.c1.test"],
      [`${"a".repeat(63)}.test`, `${"a".repeat(63)}.test`],
    ])
      expect(readEntry(text), text).toEqual({ kind: "name", value });
    for (const [text, value] of [
      ["https://Example.com/videos?x=1", "example.com"],
      ["http://user@example.com:8443/", "example.com"],
      ["example.com/path", "example.com"],
      ["example.com:443", "example.com"],
      ["https://*.example.com/", "*.example.com"],
    ])
      expect(readEntry(text), text).toEqual({
        kind: "name",
        value,
        from: text,
      });
    for (const [text, error] of [
      ["com", "bare"],
      ["*.com", "bare"],
      ["intranet.", "bare"],
      ["a*.example.com", "wildcard"],
      ["www.*.example.com", "wildcard"],
      ["**.example.com", "wildcard"],
      ["*", "wildcard"],
      ["10.0.0.0/33", "network"],
      ["fd00::/129", "network"],
      ["10.0.0", "network"],
      ["*.10.0.0.1", "invalid"],
      ["https://10.0.0.1/", "invalid"],
      ["https:///path", "invalid"],
      ["exa mple.com", "invalid"],
      ["-bad.example.com", "invalid"],
      ["bad-.example.com", "invalid"],
      ["under_score.example.com", "invalid"],
      ["a..example.com", "invalid"],
      [`${"a".repeat(64)}.test`, "invalid"],
      [`${"abcdefghi.".repeat(26)}com`, "invalid"],
    ])
      expect(readEntry(text), text).toMatchObject({ kind: "invalid", error });
  });

  it("compiles names per exit beside every network wired by hand", () => {
    const compiled = compileRouting(
      {
        fallback: "direct",
        rules: [
          rule("office", "10.8.0.9/24, fd00::/64", "tunnel"),
          rule("stream", "*.Stream.test\nvideo.test, video.test.", "tunnel"),
          rule("bank", "bank.test, 192.0.2.0/24", "direct"),
          rule("idle", "idle.test, 198.51.100.0/24", null),
        ],
      },
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.destinations).toEqual(["10.8.0.0/24", "fd00::/64"]);
    expect(compiled.domains).toEqual({
      tunnel: ["*.stream.test", "video.test"],
      direct: ["bank.test"],
      fixed: ["10.8.0.0/24", "192.0.2.0/24", "fd00::/64"],
    });
    // Names sent direct change nothing when everything else goes direct.
    expect(compiled.issues).toEqual([
      expect.objectContaining({ target: "idle", blocking: false }),
      {
        target: "bank",
        message:
          "Its names change nothing: everything else already goes direct.",
        blocking: false,
      },
    ]);
    // With IPv6 sent direct by hand, tunnel names still move IPv6.
    const sites = rule("sites", "video.test", "tunnel");
    expect(
      compileRouting({ fallback: "tunnel", rules: [sites] }, summary).issues,
    ).toEqual([expect.objectContaining({ target: "sites", blocking: false })]);
    expect(
      compileRouting(
        { fallback: "tunnel", rules: [sites, rule("v6", "::/0", "direct")] },
        summary,
      ).issues,
    ).toEqual([]);
    expect(routingSentence(compiled)).toBe(
      "2 networks and 2 domains use the tunnel; everything else goes direct",
    );
    expect(domainSentence(compiled.domains)).toBe(
      "Domain rules: 2 patterns through the tunnel, 1 pattern direct.",
    );
    expect(
      compileRouting(
        {
          fallback: "direct",
          rules: [rule("office", "10.8.0.0/24", "tunnel")],
        },
        summary,
      ).domains,
    ).toBeNull();
  });

  it("notes that a URL's path is ignored without blocking", () => {
    const compiled = compileRouting(
      {
        fallback: "tunnel",
        rules: [rule("video", "https://video.test/watch?v=1", "direct")],
      },
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.issues).toEqual([
      {
        target: "video",
        message:
          "“https://video.test/watch?v=1” is read as video.test. Domain rules match hostnames, so the path is ignored.",
        blocking: false,
        field: "networks",
      },
    ]);
    expect(compiled.domains).toEqual({
      tunnel: [],
      direct: ["video.test"],
      fixed: [],
    });
  });

  it("never sends an everything-else entry as a fixed network", () => {
    const compiled = compileRouting(
      {
        fallback: "direct",
        rules: [
          rule("all", "0.0.0.0/0, ::/0, 10.9.0.0/16", "tunnel"),
          rule("video", "video.test", "direct"),
        ],
      },
      summary,
    );
    expect(compiled.domains?.fixed).toEqual(["10.9.0.0/16"]);
  });

  it("refuses one name on both exits in any wildcard combination", () => {
    for (const [first, second] of [
      ["example.com", "Example.com."],
      ["*.example.com", "example.com"],
      ["example.com", "*.example.com"],
    ]) {
      const plan: RoutingPlan = {
        fallback: "direct",
        rules: [
          rule("first", `10.8.0.0/24, ${first}`, "tunnel"),
          rule("second", second, "direct"),
        ],
      };
      expect(blocking(plan), first).toEqual(["second"]);
    }
    const compiled = compileRouting(
      {
        fallback: "direct",
        rules: [
          rule("first", "10.8.0.0/24, *.example.com", "tunnel"),
          rule("second", "example.com", "direct"),
        ],
      },
      summary,
    );
    expect(compiled.issues[0].message).toBe(
      "example.com is also sent through the tunnel by “first” as *.example.com. Keep it in one destination.",
    );
    // Duplicates on one exit collapse; a longer name may take the other exit.
    expect(
      compileRouting(
        {
          fallback: "direct",
          rules: [
            rule("a", "10.8.0.0/24, a.test, A.test", "tunnel"),
            rule("b", "a.test, *.a.test", "tunnel"),
            rule("c", "cdn.a.test", "direct"),
          ],
        },
        summary,
      ).domains,
    ).toEqual({
      tunnel: ["*.a.test", "a.test"],
      direct: ["cdn.a.test"],
      fixed: ["10.8.0.0/24"],
    });
  });

  it("allows at most 256 patterns across both exits", () => {
    const names = (count: number, offset = 0) =>
      Array.from({ length: count }, (_, i) => `h${i + offset}.test`).join(",");
    const plan = (count: number): RoutingPlan => ({
      fallback: "direct",
      rules: [
        rule("office", `10.8.0.0/24, ${names(count - 6)}`, "tunnel"),
        rule("direct", names(6, 1000), "direct"),
      ],
    });
    expect(compileRouting(plan(256), summary).valid).toBe(true);
    expect(blocking(plan(257))).toEqual(["plan"]);
    expect(
      compileRouting(plan(257), summary).issues.find(
        (issue) => issue.target === "plan",
      )?.message,
    ).toBe("This map lists 257 domain patterns. Keep it to 256 or fewer.");
  });

  it("needs a tunnel network for lookups when only names use the tunnel", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [rule("sites", "example.com", "tunnel")],
    };
    const compiled = compileRouting(plan, summary);
    expect(blocking(plan)).toEqual(["tunnel"]);
    expect(compiled.issues[0].message).toContain(
      "Names are looked up through the tunnel",
    );
    const fixed = applyFix(plan, compiled.issues[0].fix!, summary);
    expect(compileRouting(fixed, summary)).toMatchObject({
      destinations: ["10.8.0.1/32"],
      domains: { tunnel: ["example.com"], fixed: ["10.8.0.1/32"] },
      valid: true,
    });
  });

  it("presents exclude mode as the tunnel minus its exceptions", () => {
    const sentence = (rules: RoutingPlan["rules"], profile = summary) =>
      routingSentence(compileRouting({ fallback: "tunnel", rules }, profile));
    const home = rule("home", "192.168.0.0/16, fc00::/7", "direct");
    const compiled = compileRouting(
      { fallback: "tunnel", rules: [home] },
      summary,
    );
    expect(compiled.direct).toEqual(["192.168.0.0/16", "fc00::/7"]);
    expect(compiled.defaults).toEqual({ ipv4: "tunnel", ipv6: "tunnel" });
    expect(sentence([home])).toBe(
      "All traffic uses the tunnel except 2 networks",
    );
    expect(
      sentence([home, rule("sites", "video.test, *.bank.test", "direct")]),
    ).toBe("All traffic uses the tunnel except 2 networks and 2 domains");
    expect(sentence([rule("sites", "video.test", "direct")])).toBe(
      "All traffic uses the tunnel except 1 domain",
    );
    expect(sentence([])).toBe("All traffic uses the tunnel");
    expect(
      sentence([
        rule("home", "192.168.0.0/16", "direct"),
        rule("v6", "::/0", "direct"),
      ]),
    ).toBe("All IPv4 uses the tunnel except 1 network; other IPv6 is blocked");
    expect(
      sentence([rule("v4", "0.0.0.0/0", "direct")], {
        ...summary,
        dnsServers: [],
      }),
    ).toBe("All IPv6 uses the tunnel; IPv4 goes direct");
    // Nested inside a tunnel network, a direct network is still an exception.
    expect(
      compileRouting(
        {
          fallback: "direct",
          rules: [
            rule("office", "10.0.0.0/8", "tunnel"),
            rule("guest", "10.9.0.0/16", "direct"),
          ],
        },
        { ...summary, dnsServers: [] },
      ).direct,
    ).toEqual(["10.9.0.0/16"]);
  });
});
