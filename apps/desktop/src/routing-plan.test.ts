import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ALL_FEATURES } from "./connection";
import type { ProfileRecord, ProfileSummary } from "./bindings/models";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  NETWORK_DNS,
  NO_DNS_ROUTES,
  MAX_APPS,
  MAX_GROUP_TEXT,
  MAX_GROUPS,
  MAX_NAME,
  MAX_RULE_GROUPS,
  MAX_RULES,
  TUNNEL,
  appMode,
  appliedLookups,
  applyFix,
  builtinGroups,
  checkMap,
  compileRouting,
  connectRouting,
  defaultMap,
  defaultPlan,
  domainSentence,
  groupLabel,
  groupSize,
  loadApplied,
  offersMap,
  loadMap,
  lookedUpThroughTunnel,
  moveRule,
  newGroup,
  normalizeNetwork,
  projectMap,
  readEntry,
  sameMap,
  sameRouting,
  storeApplied,
  storeMap,
  withApps,
  withGroup,
  withLookup,
  withRuleGroups,
  withoutGroup,
  withoutProfile,
  withoutResolver,
  type MapGroup,
  type MapResolver,
  type MapRule,
  type RoutingMap,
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
const record = (
  id: string,
  name: string,
  changes: Partial<ProfileSummary> = {},
): ProfileRecord => ({
  id,
  name,
  storage: "session",
  revision: 1,
  summary: { ...summary, ...changes },
});
/** What a map fixed for one profile gives that profile. */
const planFor = (map: RoutingMap, id = "p") => projectMap(map, id)!.plan;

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
    expect(issue).toMatchObject({
      target: FALLBACK,
      blocking: true,
      fit: true,
    });
    expect(issue.fix?.label).toBe("Send all IPv6 direct");
    const fixed = applyFix(plan, issue.fix!);
    expect(compileRouting(planFor(fixed), v4)).toMatchObject({
      destinations: ["0.0.0.0/0"],
      valid: true,
    });
  });

  it("leaves routing the profile's DNS to the controller", () => {
    // The DNS server is outside the selection; the controller adds its route.
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [rule("office", "10.20.0.0/16", "tunnel")],
    };
    expect(compileRouting(plan, summary)).toMatchObject({
      destinations: ["10.20.0.0/16"],
      issues: [],
      valid: true,
    });
  });

  it("checks a WireGuard profile's DNS servers the way the controller does", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [rule("office", "10.20.0.0/16", "tunnel")],
    };
    const tunnelIssues = (changes: Partial<ProfileSummary>) =>
      compileRouting(plan, { ...summary, ...changes }).issues.filter(
        (issue) => issue.target === "tunnel",
      );
    expect(tunnelIssues({ dnsServers: [] })).toEqual([
      {
        target: "tunnel",
        message: "This profile has no DNS server.",
        blocking: true,
        fit: true,
        fix: { kind: "editProfile", label: "Edit profile" },
      },
    ]);
    expect(
      tunnelIssues({
        routes: ["10.20.0.0/16", "::/0"],
        dnsServers: ["10.8.0.1", "10.20.0.53"],
      }).map((issue) => [issue.message, issue.blocking, issue.fit]),
    ).toEqual([
      [
        "The profile's DNS server 10.8.0.1 is outside the networks its peers allow (AllowedIPs).",
        true,
        true,
      ],
    ]);
    expect(
      tunnelIssues({
        addresses: ["10.8.0.2/32"],
        dnsServers: ["fd00::1", "fd00::2", "10.8.0.1"],
      }).map((issue) => issue.message),
    ).toEqual([
      "The profile's DNS servers fd00::1, fd00::2 are IPv6, and the profile has no IPv6 tunnel address.",
    ]);
    // Fixing the profile changes nothing on the map.
    const map: RoutingMap = { fallback: DIRECT, rules: [] };
    expect(applyFix(map, { kind: "editProfile", label: "Edit profile" })).toBe(
      map,
    );
    // OpenVPN servers are assigned at connect time and checked by the controller.
    expect(
      compileRouting(plan, {
        ...summary,
        protocol: "OpenVPN",
        routes: [],
        dnsServers: [],
      }).valid,
    ).toBe(true);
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
    const map = {
      fallback: DIRECT,
      rules: [rule("office", "10.8.0.0/24", "tunnel")],
    };
    expect(
      connectRouting(
        map,
        { ...profile, storage: "session", summary },
        ALL_FEATURES,
      ),
    ).toEqual({ destinations: ["10.8.0.0/24"], domains: null });
    expect(
      connectRouting(
        map,
        {
          ...profile,
          storage: "session",
          summary: { ...summary, routes: ["192.168.0.0/16"] },
        },
        ALL_FEATURES,
      ),
    ).toEqual({ destinations: null, domains: null });
    expect(
      connectRouting(
        null,
        { ...profile, storage: "session", summary },
        ALL_FEATURES,
      ),
    ).toBeNull();
    const named = {
      fallback: DIRECT,
      rules: [
        rule("office", "10.8.0.0/24", "tunnel"),
        rule("sites", "https://Example.com/a, *.stream.test", "tunnel"),
      ],
    };
    expect(
      connectRouting(
        named,
        { ...profile, storage: "session", summary },
        ALL_FEATURES,
      ),
    ).toEqual({
      destinations: ["10.8.0.0/24"],
      domains: {
        tunnel: ["*.stream.test", "example.com"],
        direct: [],
        fixed: ["10.8.0.0/24"],
      },
    });
    // Without name rules a map with names is not offered: sending it without
    // them would move traffic. A map of networks only still is.
    expect(
      connectRouting(named, { ...profile, storage: "session", summary }, [
        "splitDns",
      ]),
    ).toEqual({ destinations: null, domains: null, unsupported: "nameRules" });
    const networks = { fallback: DIRECT, rules: [named.rules[0]] };
    expect(
      connectRouting(networks, { ...profile, storage: "session", summary }, [
        "splitDns",
      ]),
    ).toEqual(
      connectRouting(
        networks,
        { ...profile, storage: "session", summary },
        ALL_FEATURES,
      ),
    );
  });

  it("offers each profile its own wires, else Tunnel's, else nothing", () => {
    const map: RoutingMap = {
      fallback: TUNNEL,
      rules: [
        { ...rule("work", "10.20.0.0/16, 10.8.0.1", null), exit: "work" },
        rule("home", "192.168.0.0/16", "direct"),
      ],
    };
    expect(connectRouting(map, record("work", "Work"), ALL_FEATURES)).toEqual({
      destinations: ["10.8.0.1/32", "10.20.0.0/16"],
      domains: null,
    });
    expect(
      connectRouting(map, record("japan", "Japan"), ALL_FEATURES)?.destinations,
    ).toHaveLength(17);
    const own = { ...map, fallback: DIRECT };
    expect(
      connectRouting(own, record("japan", "Japan"), ALL_FEATURES),
    ).toBeNull();
  });
});

describe("one map for every profile", () => {
  const work = record("work", "Work", { routes: ["10.0.0.0/8"] });
  const japan = record("japan", "Japan");
  const us = record("us", "US");
  const wiredTo = (id: string, networks: string, exit: string | null) => ({
    id,
    name: id,
    networks,
    exit,
  });

  it("projects a profile's own wires, else Tunnel's, else nothing", () => {
    const map: RoutingMap = {
      fallback: TUNNEL,
      rules: [
        wiredTo("office", "10.20.0.0/16", "work"),
        wiredTo("stream", "video.test", "japan"),
        wiredTo("shared", "10.30.0.0/16", TUNNEL),
        wiredTo("home", "192.168.0.0/16", DIRECT),
        wiredTo("idle", "10.40.0.0/16", null),
        wiredTo("gone", "10.50.0.0/16", "removed"),
      ],
    };
    expect(projectMap(map, "work")).toEqual({
      via: "profile",
      plan: {
        fallback: "direct",
        rules: [
          wiredTo("office", "10.20.0.0/16", "tunnel"),
          wiredTo("home", "192.168.0.0/16", "direct"),
          wiredTo("idle", "10.40.0.0/16", null),
        ],
      },
    });
    expect(projectMap(map, "us")).toEqual({
      via: "tunnel",
      plan: {
        fallback: "tunnel",
        rules: [
          wiredTo("shared", "10.30.0.0/16", "tunnel"),
          wiredTo("home", "192.168.0.0/16", "direct"),
          wiredTo("idle", "10.40.0.0/16", null),
        ],
      },
    });
    // A fallback wired to a profile is everything else for that profile only.
    const japanAll = { ...map, fallback: "japan" };
    expect(projectMap(japanAll, "japan")?.plan.fallback).toBe("tunnel");
    expect(projectMap(japanAll, "us")?.plan.fallback).toBe("direct");
    expect(
      projectMap(
        { fallback: DIRECT, rules: [wiredTo("office", "10.0.0.0/8", "work")] },
        "us",
      ),
    ).toBeNull();
  });

  it("requires every profile wired on purpose to fit", () => {
    const map: RoutingMap = {
      fallback: TUNNEL,
      rules: [
        wiredTo("office", "10.20.0.0/16", "work"),
        wiredTo("far", "172.16.0.0/12", "work"),
      ],
    };
    const check = checkMap(map, [work, japan]);
    expect(check.valid).toBe(false);
    expect(check.uses.work).toMatchObject({ kind: "map", via: "profile" });
    expect(check.uses.japan).toMatchObject({ kind: "map", via: "tunnel" });
    expect(
      check.issues.filter((issue) => issue.blocking).map((issue) => issue),
    ).toEqual([
      expect.objectContaining({
        target: "far",
        profile: "work",
        fit: true,
        message: expect.stringContaining("outside the networks"),
      }),
    ]);
    // A problem with Tunnel is retargeted to Work's own exit.
    const bare = checkMap(map, [
      record("work", "Work", { routes: ["10.0.0.0/8"], dnsServers: [] }),
      japan,
    ]);
    expect(bare.issues).toContainEqual(
      expect.objectContaining({
        target: "work",
        profile: "work",
        message: "This profile has no DNS server.",
      }),
    );
  });

  it("lets Tunnel misfit some profiles as long as one fits", () => {
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [wiredTo("lab", "10.20.0.0/16, 10.8.0.1", TUNNEL)],
    };
    const far = record("far", "Far", {
      routes: ["192.168.0.0/16"],
      dnsServers: ["192.168.0.1"],
    });
    const fine = checkMap(map, [japan, far]);
    expect(fine.valid).toBe(true);
    expect(fine.issues).toEqual([
      expect.objectContaining({
        target: "lab",
        profile: "far",
        fit: true,
        blocking: false,
      }),
    ]);
    const lost = checkMap(map, [far, record("far2", "Far 2", far.summary)]);
    expect(lost.valid).toBe(false);
    // The same problem for two profiles stays two issues, one per profile.
    expect(lost.issues.map((issue) => [issue.profile, issue.blocking])).toEqual(
      [
        ["far", true],
        ["far2", true],
      ],
    );
  });

  it("reports text problems once, removed profiles, and an unused Tunnel", () => {
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [
        wiredTo("bad", "10.0.0.0/33", "work"),
        wiredTo("unused", "10.30.0.0/16", TUNNEL),
        wiredTo("gone", "10.50.0.0/16", "removed"),
        wiredTo("own", "10.8.0.1, 10.9.0.0/16", "japan"),
        wiredTo("us", "10.8.0.1", "us"),
      ],
    };
    const check = checkMap(map, [work, japan, us]);
    const about = (target: string) =>
      check.issues
        .filter((issue) => issue.target === target)
        .map((issue) => issue.message);
    expect(about("bad")).toEqual([
      expect.stringContaining("is not a network."),
    ]);
    expect(about("gone")).toEqual([
      "Its VPN profile was removed. Wire it to another exit.",
    ]);
    expect(about("tunnel")).toEqual([
      "No VPN uses this. Each one has its own wires.",
    ]);
    expect(check.valid).toBe(false);
  });

  it("refuses a map no profile takes", () => {
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [wiredTo("home", "192.168.0.0/16", DIRECT)],
    };
    const check = checkMap(map, [japan]);
    expect(check.uses.japan).toEqual({ kind: "own" });
    expect(check.valid).toBe(false);
    expect(check.issues).toEqual([
      expect.objectContaining({
        target: "tunnel",
        message: expect.stringContaining("Nothing is wired to the tunnel"),
        blocking: true,
      }),
    ]);
  });

  it("starts from every profile's own routing", () => {
    expect(defaultMap([japan])).toEqual(defaultPlan(japan.summary));
    const long = record("long", "L".repeat(40), { routes: ["10.1.0.0/16"] });
    const map = defaultMap([work, japan, long]);
    expect(map).toEqual({
      fallback: TUNNEL,
      rules: [
        {
          id: "profile-networks-work",
          name: "Work networks",
          networks: "10.0.0.0/8",
          exit: "work",
        },
        {
          id: "profile-networks-long",
          name: "L".repeat(40),
          networks: "10.1.0.0/16",
          exit: "long",
        },
      ],
    });
    expect(defaultMap([work]).rules[0].exit).toBe("tunnel");
    expect(defaultMap([work, long]).fallback).toBe(DIRECT);
    const check = checkMap(map, [work, japan, long]);
    expect(check.uses.japan).toMatchObject({ via: "tunnel" });
    expect(
      connectRouting(map, work, ALL_FEATURES)?.destinations?.includes(
        "10.0.0.0/8",
      ),
    ).toBe(true);
  });

  it("fixes a family by sending it direct", () => {
    const map: RoutingMap = { fallback: DIRECT, rules: [] };
    expect(
      applyFix(map, { kind: "directFamily", family: 6, label: "" }).rules[0],
    ).toMatchObject({ networks: "::/0", exit: DIRECT });
  });

  it("unwires a deleted profile", () => {
    const map: RoutingMap = {
      fallback: "work",
      rules: [
        wiredTo("office", "10.0.0.0/8", "work"),
        wiredTo("home", "192.168.0.0/16", DIRECT),
      ],
    };
    expect(withoutProfile(map, "work")).toEqual({
      fallback: DIRECT,
      rules: [
        wiredTo("office", "10.0.0.0/8", null),
        wiredTo("home", "192.168.0.0/16", DIRECT),
      ],
    });
    expect(withoutProfile(map, "japan")).toBe(map);
  });
});

describe("stored routing map", () => {
  const items = new Map<string, string>();
  const storage = {
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => void items.set(key, value),
    removeItem: (key: string) => void items.delete(key),
  };
  beforeEach(() => {
    items.clear();
    vi.stubGlobal("localStorage", storage);
  });
  afterEach(() => vi.unstubAllGlobals());
  const plans = (value: unknown) =>
    items.set("pyxis-routing", JSON.stringify(value));

  it("remembers what a session was started with", () => {
    expect(loadApplied()).toBeNull();
    const applied = {
      session: "s1",
      destinations: ["0.0.0.0/0", "::/0"],
      domains: { tunnel: [], direct: ["fast.com"], fixed: [] },
    };
    storeApplied(applied);
    expect(loadApplied()).toEqual(applied);
    expect(sameRouting(loadApplied()!, applied)).toBe(true);
    expect(sameRouting(applied, { ...applied, domains: null })).toBe(false);
    expect(
      sameRouting(applied, { ...applied, destinations: ["0.0.0.0/0"] }),
    ).toBe(false);
    for (const value of [
      "not json",
      "null",
      JSON.stringify({ session: 1, destinations: [], domains: null }),
      JSON.stringify({ session: "s", destinations: [1], domains: null }),
      JSON.stringify({ session: "s", destinations: [], domains: {} }),
    ]) {
      items.set("pyxis-routing-applied", value);
      expect(loadApplied(), value).toBeNull();
    }
  });

  it("stores one map and removes the old per-profile maps", () => {
    expect(loadMap()).toBeNull();
    plans({ a: { fallback: "tunnel", rules: [] } });
    const map: RoutingMap = {
      fallback: "a",
      rules: [{ id: "r", name: "R", networks: "10.0.0.0/8", exit: TUNNEL }],
    };
    expect(storeMap(map)).toBe(true);
    expect(items.has("pyxis-routing")).toBe(false);
    expect(loadMap()).toEqual(map);
    plans({ a: { fallback: "tunnel", rules: [] } });
    expect(storeMap(null)).toBe(true);
    expect(items.size).toBe(0);
    expect(loadMap()).toBeNull();
  });

  it("ignores unreadable maps", () => {
    for (const value of [
      "{",
      "null",
      JSON.stringify({ fallback: "x".repeat(65), rules: [] }),
      JSON.stringify({
        fallback: TUNNEL,
        rules: [rule("a", "", null), rule("a", "", null)],
      }),
      JSON.stringify({
        fallback: TUNNEL,
        rules: [{ ...rule("a", "", null), exit: 3 }],
      }),
    ]) {
      items.set("pyxis-routing-map", value);
      plans({ a: { fallback: "tunnel", rules: [] } });
      expect(loadMap(), value).toBeNull();
    }
  });

  it("migrates the old per-profile maps", () => {
    plans({});
    expect(loadMap()).toBeNull();
    const one = {
      fallback: "direct",
      rules: [rule("office", "10.0.0.0/8", "tunnel")],
    };
    plans({ work: one, bad: { fallback: "nowhere", rules: [] } });
    expect(loadMap()).toEqual(one);

    plans({
      work: {
        fallback: "direct",
        rules: [
          rule("office", "10.0.0.0/8", "tunnel"),
          rule("home", "192.168.0.0/16", "direct"),
          rule("idle", "10.1.0.0/16", null),
        ],
      },
      japan: {
        fallback: "tunnel",
        rules: [
          rule("office", "10.2.0.0/16", "direct"),
          rule("home", "192.168.0.0/16", "direct"),
        ],
      },
    });
    const map = loadMap()!;
    expect(map.fallback).toBe(DIRECT);
    expect(
      map.rules.map(({ name, networks, exit }) => [name, networks, exit]),
    ).toEqual([
      ["office", "10.0.0.0/8", "work"],
      ["home", "192.168.0.0/16", DIRECT],
      ["idle", "10.1.0.0/16", null],
      ["office", "10.2.0.0/16", DIRECT],
      ["All traffic", "0.0.0.0/0\n::/0", "japan"],
    ]);
    expect(new Set(map.rules.map((rule) => rule.id)).size).toBe(5);
    // Japan keeps all traffic; its Direct rule now applies to Work too.
    const japan = projectMap(map, "japan")!;
    expect(japan.via).toBe("profile");
    expect(compileRouting(japan.plan, summary).defaults).toEqual({
      ipv4: "tunnel",
      ipv6: "tunnel",
    });

    const many = (prefix: number) =>
      Array.from({ length: MAX_RULES / 2 + 1 }, (_, index) =>
        rule(`r${index}`, `10.${prefix}.${index}.0/24`, "tunnel"),
      );
    plans({
      work: { fallback: "direct", rules: many(1) },
      japan: { fallback: "direct", rules: many(2) },
    });
    expect(loadMap()).toBeNull();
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
      ["Microsoft.", "microsoft"],
      ["*.google", "*.google"],
      ["グーグル", "xn--qcka1pmc"],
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
      ["microsofts", "bare"],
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
        traffic: true,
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

  it("allows at most 8192 patterns across both exits", () => {
    const names = (count: number, offset = 0) =>
      Array.from({ length: count }, (_, i) => `h${i + offset}.test`).join(",");
    const plan = (count: number): RoutingPlan => ({
      fallback: "direct",
      rules: [
        rule("office", `10.8.0.0/24, ${names(count - 6)}`, "tunnel"),
        rule("direct", names(6, 100000), "direct"),
      ],
    });
    expect(compileRouting(plan(8192), summary).valid).toBe(true);
    expect(blocking(plan(8193))).toEqual(["plan"]);
    expect(
      compileRouting(plan(8193), summary).issues.find(
        (issue) => issue.target === "plan",
      )?.message,
    ).toBe("This map lists 8193 domain patterns. Keep it to 8192 or fewer.");
  });

  it("lets only names use the tunnel, for both protocols", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [rule("sites", "example.com", "tunnel")],
    };
    const openvpn = {
      ...summary,
      protocol: "OpenVPN" as const,
      routes: [],
      dnsServers: [],
    };
    for (const profile of [summary, openvpn]) {
      const compiled = compileRouting(plan, profile);
      expect(compiled, profile.protocol).toMatchObject({
        destinations: [],
        domains: { tunnel: ["example.com"], direct: [], fixed: [] },
        full: false,
        ipv6Blocked: false,
        issues: [],
        valid: true,
      });
    }
    expect(
      connectRouting(
        { fallback: DIRECT, rules: [rule("sites", "example.com", "tunnel")] },
        record("p", "P"),
        ALL_FEATURES,
      ),
    ).toEqual({
      destinations: [],
      domains: { tunnel: ["example.com"], direct: [], fixed: [] },
    });
    // Names sent direct alone still leave the tunnel with nothing.
    const direct = compileRouting(
      { fallback: "direct", rules: [rule("sites", "example.com", "direct")] },
      summary,
    );
    expect(direct.issues.map((issue) => issue.message)).toContain(
      "Nothing is wired to the tunnel. Connect at least one destination to it.",
    );
    expect(direct).toMatchObject({ destinations: [], valid: false });
    expect(direct.domains?.tunnel).toEqual([]);
  });

  it("presents exclude mode as the tunnel minus its exceptions", () => {
    const shape = (rules: RoutingPlan["rules"], profile = summary) => {
      const compiled = compileRouting({ fallback: "tunnel", rules }, profile);
      return {
        defaults: compiled.defaults,
        direct: compiled.direct,
        names: compiled.domains?.direct ?? [],
        ipv6Blocked: compiled.ipv6Blocked,
      };
    };
    const all = { ipv4: "tunnel", ipv6: "tunnel" };
    const home = rule("home", "192.168.0.0/16, fc00::/7", "direct");
    expect(shape([home])).toEqual({
      defaults: all,
      direct: ["192.168.0.0/16", "fc00::/7"],
      names: [],
      ipv6Blocked: false,
    });
    expect(
      shape([home, rule("sites", "video.test, *.bank.test", "direct")]),
    ).toMatchObject({
      defaults: all,
      direct: ["192.168.0.0/16", "fc00::/7"],
      names: ["*.bank.test", "video.test"],
    });
    expect(shape([rule("sites", "video.test", "direct")])).toMatchObject({
      defaults: all,
      direct: [],
      names: ["video.test"],
    });
    expect(shape([])).toMatchObject({ defaults: all, direct: [], names: [] });
    expect(
      shape([
        rule("home", "192.168.0.0/16", "direct"),
        rule("v6", "::/0", "direct"),
      ]),
    ).toMatchObject({
      defaults: { ipv4: "tunnel", ipv6: "direct" },
      direct: ["192.168.0.0/16"],
      ipv6Blocked: true,
    });
    expect(
      shape([rule("v4", "0.0.0.0/0", "direct")], {
        ...summary,
        dnsServers: [],
      }),
    ).toMatchObject({
      defaults: { ipv4: "direct", ipv6: "tunnel" },
      direct: [],
    });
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

describe("routing groups", () => {
  const sites: MapGroup = {
    id: "sites",
    name: "Sites",
    entries: "example.com, *.cdn.test\n198.51.100.0/24",
  };
  const media: MapGroup = {
    id: "media",
    name: "Media",
    entries: "example.com, video.test",
  };
  const grouped = (
    id: string,
    networks: string,
    exit: "tunnel" | "direct" | null,
    groups: string[],
  ) => ({ ...rule(id, networks, exit), groups });
  const planOf = (
    rules: RoutingPlan["rules"],
    groups: MapGroup[] = [sites, media],
  ): RoutingPlan => ({ fallback: "direct", rules, groups });

  it("sends every entry of an attached group through its destination's exit", () => {
    const compiled = compileRouting(
      planOf([grouped("work", "10.8.0.0/24", "tunnel", ["sites"])]),
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.destinations).toEqual(["10.8.0.0/24", "198.51.100.0/24"]);
    expect(compiled.domains).toEqual({
      tunnel: ["*.cdn.test", "example.com"],
      direct: [],
      fixed: ["10.8.0.0/24", "198.51.100.0/24"],
    });
    expect(compiled.overrides).toEqual([]);

    const netflix = builtinGroups().find(
      (group) => group.id === "builtin:netflix",
    )!;
    const direct = compileRouting(
      {
        fallback: "tunnel",
        rules: [grouped("tv", "", "direct", ["builtin:netflix"])],
      },
      summary,
    );
    expect(direct.valid).toBe(true);
    expect(direct.domains?.direct).toEqual(netflix.entries);
    // Only groups and nothing typed: not empty.
    expect(direct.issues.map((issue) => issue.message)).toEqual([]);
  });

  it("applies a typed entry over the same entry from a group", () => {
    const plan = planOf([
      grouped("work", "", "tunnel", ["media"]),
      rule("home", "example.com", "direct"),
    ]);
    const compiled = compileRouting(plan, summary);
    expect(compiled.valid).toBe(true);
    expect(compiled.domains).toMatchObject({
      tunnel: ["video.test"],
      direct: ["example.com"],
    });
    expect(compiled.overrides).toEqual([
      {
        entry: "example.com",
        applied: { rule: "home", exit: "direct" },
        ignored: { rule: "work", group: "media", exit: "tunnel" },
      },
    ]);
    expect(compiled.issues.filter((issue) => issue.target === "work")).toEqual([
      {
        target: "work",
        message: "1 entry of “Media” is also in “home”, which is applied.",
        blocking: false,
      },
    ]);
  });

  it("applies the destination higher on the map between two groups", () => {
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [
        grouped("work", "", TUNNEL, ["sites"]),
        grouped("home", "", DIRECT, ["media"]),
      ],
      groups: [sites, media],
    };
    const first = compileRouting(planFor(map), summary);
    expect(first.valid).toBe(true);
    expect(first.domains).toMatchObject({
      tunnel: ["*.cdn.test", "example.com"],
      direct: ["video.test"],
    });
    expect(first.overrides).toEqual([
      {
        entry: "example.com",
        applied: { rule: "work", group: "sites", exit: "tunnel" },
        ignored: { rule: "home", group: "media", exit: "direct" },
      },
    ]);

    const moved = moveRule(map, "home", -1);
    expect(moved.rules.map((item) => item.id)).toEqual(["home", "work"]);
    expect(moveRule(moved, "home", -1)).toBe(moved);
    expect(moveRule(moved, "work", 1)).toBe(moved);
    const second = compileRouting(planFor(moved), summary);
    expect(second.domains).toMatchObject({
      tunnel: ["*.cdn.test"],
      direct: ["example.com", "video.test"],
    });
    expect(second.overrides[0]).toMatchObject({
      applied: { rule: "home" },
      ignored: { rule: "work" },
    });
    expect(
      second.issues.find((issue) => issue.target === "work")?.message,
    ).toBe("1 entry of “Sites” is also in “home”, which is applied.");
  });

  it("settles networks from groups the same way", () => {
    const compiled = compileRouting(
      planOf(
        [
          grouped("work", "", "tunnel", ["nets"]),
          rule("home", "192.0.2.0/24", "direct"),
        ],
        [{ id: "nets", name: "Nets", entries: "192.0.2.0/24, 203.0.113.0/24" }],
      ),
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.destinations).toEqual(["203.0.113.0/24"]);
    expect(compiled.overrides).toEqual([
      {
        entry: "192.0.2.0/24",
        applied: { rule: "home", exit: "direct" },
        ignored: { rule: "work", group: "nets", exit: "tunnel" },
      },
    ]);
  });

  it("still refuses one entry typed on both exits", () => {
    expect(
      blocking(
        planOf([
          grouped("work", "example.com", "tunnel", ["media"]),
          rule("home", "example.com", "direct"),
        ]),
      ),
    ).toEqual(["home"]);
  });

  it("does not count a longer name on the other exit as an overlap", () => {
    const compiled = compileRouting(
      planOf([
        grouped("work", "", "tunnel", ["media"]),
        rule("home", "www.example.com", "direct"),
      ]),
      summary,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.overrides).toEqual([]);
    expect(compiled.domains).toMatchObject({
      tunnel: ["example.com", "video.test"],
      direct: ["www.example.com"],
    });
  });

  it("skips a missing group with a note and blocks on an unreadable one", () => {
    const broken: MapGroup = {
      id: "broken",
      name: "Broken",
      entries: "a.*.test",
    };
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [grouped("work", "10.8.0.0/24", TUNNEL, ["gone"])],
      groups: [broken, { id: "blank", name: "", entries: "" }],
    };
    const check = checkMap(map, [record("p", "P"), record("q", "Q")]);
    expect(check.valid).toBe(false);
    const about = (target: string) =>
      check.issues.filter((issue) => issue.target === target);
    expect(about("work")).toEqual([
      {
        target: "work",
        message: "A group it uses no longer exists, so it is skipped.",
        blocking: false,
      },
    ]);
    // Once, though two profiles take the map and nothing uses the group.
    expect(about("group:broken")).toEqual([
      {
        target: "group:broken",
        message:
          "“a.*.test” has a wildcard inside a name. A wildcard must be a whole first label, such as *.example.com.",
        blocking: true,
        field: "entries",
      },
    ]);
    expect(about("group:blank")).toMatchObject([
      { blocking: false, field: "entries" },
    ]);
    expect(
      checkMap(withoutGroup(map, "broken"), [record("p", "P")]).valid,
    ).toBe(true);
    expect(groupLabel(map, "blank")).toBe("Unnamed group");
    expect(groupLabel(map, "gone")).toBeNull();
    expect(groupLabel(map, "builtin:netflix")).toBe("Netflix");
    expect(groupSize({ groups: [sites] }, "sites")).toBe(3);
    expect(groupSize(map, "gone")).toBeNull();
  });

  it("edits groups without leaving empty keys behind", () => {
    const base: RoutingMap = {
      fallback: DIRECT,
      rules: [rule("work", "10.8.0.0/24", TUNNEL)],
    };
    const group = { ...newGroup("Lab"), entries: "lab.test" };
    expect(group.id.startsWith("group-")).toBe(true);
    const added = withRuleGroups(withGroup(base, group), "work", [
      group.id,
      "builtin:netflix",
    ]);
    expect(added.groups).toEqual([group]);
    expect(added.rules[0].groups).toEqual([group.id, "builtin:netflix"]);
    expect(withGroup(added, { ...group, name: "Lab 2" }).groups?.[0].name).toBe(
      "Lab 2",
    );

    const removed = withoutGroup(added, group.id);
    expect(removed.groups).toBeUndefined();
    expect(removed.rules[0].groups).toEqual(["builtin:netflix"]);
    expect(sameMap(withRuleGroups(removed, "work", []), base)).toBe(true);
  });

  it("carries groups into each profile's plan, and maps without them stay as they were", () => {
    const map: RoutingMap = {
      fallback: DIRECT,
      rules: [grouped("work", "", TUNNEL, ["sites"])],
      groups: [sites],
    };
    expect(planFor(map).groups).toEqual([sites]);
    expect(planFor(map).rules[0].groups).toEqual(["sites"]);
    const plain: RoutingMap = {
      fallback: DIRECT,
      rules: [rule("work", "10.8.0.0/24", TUNNEL)],
    };
    expect(planFor(plain)).toEqual({ fallback: "direct", rules: plain.rules });
    expect(withoutProfile(map, "p")).toBe(map);
    expect(
      withoutProfile({ ...map, rules: [{ ...map.rules[0], exit: "p" }] }, "p")
        .groups,
    ).toEqual([sites]);
  });

  it("fits the whole catalog in one OpenVPN map", () => {
    const ids = builtinGroups().map((group) => group.id);
    const openvpn = {
      ...summary,
      protocol: "OpenVPN" as const,
      routes: [],
      dnsServers: [],
    };
    const compiled = compileRouting(
      {
        fallback: "direct",
        rules: Array.from(
          { length: Math.ceil(ids.length / MAX_RULE_GROUPS) },
          (_, index) =>
            grouped(
              `d${index}`,
              "",
              "tunnel",
              ids.slice(index * MAX_RULE_GROUPS, (index + 1) * MAX_RULE_GROUPS),
            ),
        ),
      },
      openvpn,
    );
    expect(compiled.valid).toBe(true);
    expect(compiled.domains?.tunnel.length).toBe(
      new Set(builtinGroups().flatMap((group) => group.entries)).size,
    );
  });

  describe("storage", () => {
    const items = new Map<string, string>();
    beforeEach(() => {
      items.clear();
      vi.stubGlobal("localStorage", {
        getItem: (key: string) => items.get(key) ?? null,
        setItem: (key: string, value: string) => void items.set(key, value),
        removeItem: (key: string) => void items.delete(key),
      });
    });
    afterEach(() => vi.unstubAllGlobals());

    it("round-trips groups and refuses each limit", () => {
      const map: RoutingMap = {
        fallback: DIRECT,
        rules: [grouped("work", "", TUNNEL, ["sites", "builtin:netflix"])],
        groups: [sites],
      };
      storeMap(map);
      expect(loadMap()).toEqual(map);
      const plain = { fallback: DIRECT, rules: [rule("a", "", null)] };
      storeMap(plain);
      expect(items.get("pyxis-routing-map")).toBe(JSON.stringify(plain));
      items.set(
        "pyxis-routing-map",
        JSON.stringify({
          ...plain,
          groups: [],
          rules: [{ ...plain.rules[0], groups: [] }],
        }),
      );
      expect(loadMap()).toEqual(plain);

      const many = (count: number) =>
        Array.from({ length: count }, (_, index) => `g${index}`);
      const group = (id: string, changes: Partial<MapGroup> = {}) => ({
        id,
        name: id,
        entries: "",
        ...changes,
      });
      const fits: RoutingMap = {
        fallback: DIRECT,
        rules: [grouped("work", "", TUNNEL, many(MAX_RULE_GROUPS))],
        groups: [
          ...many(MAX_GROUPS - 1).map((id) => group(id)),
          group("long", {
            name: "n".repeat(MAX_NAME),
            entries: "e".repeat(MAX_GROUP_TEXT),
          }),
        ],
      };
      storeMap(fits);
      expect(loadMap()).toEqual(fits);
      for (const value of [
        { ...fits, groups: many(MAX_GROUPS + 1).map((id) => group(id)) },
        {
          ...fits,
          groups: [group("x", { entries: "e".repeat(MAX_GROUP_TEXT + 1) })],
        },
        { ...fits, groups: [group("x", { name: "n".repeat(MAX_NAME + 1) })] },
        { ...fits, groups: [group("builtin:netflix")] },
        { ...fits, groups: [group("x"), group("x")] },
        { ...fits, groups: [{ id: "x", name: "x" }] },
        { ...fits, groups: {} },
        {
          ...fits,
          rules: [grouped("w", "", TUNNEL, many(MAX_RULE_GROUPS + 1))],
        },
        { ...fits, rules: [grouped("w", "", TUNNEL, ["a", "a"])] },
        { ...fits, rules: [{ ...rule("w", "", TUNNEL), groups: [1] }] },
      ]) {
        items.set("pyxis-routing-map", JSON.stringify(value));
        expect(loadMap()).toBeNull();
      }
    });
  });
});

describe("resolver wires", () => {
  const home: MapResolver = {
    id: "home",
    name: "Home",
    servers: ["192.0.2.53"],
    exit: "direct",
  };
  const office: MapResolver = {
    id: "office",
    name: "Office",
    servers: ["10.8.0.53"],
    exit: "tunnel",
  };
  const wire = (
    id: string,
    networks: string,
    exit: string | null,
    resolver?: string,
  ): MapRule => ({
    id,
    name: id,
    networks,
    exit,
    ...(resolver ? { resolver } : {}),
  });
  const record = (changes: Partial<ProfileSummary> = {}): ProfileRecord => ({
    id: "p",
    name: "P",
    revision: 1,
    storage: "session",
    summary: { ...summary, ...changes },
  });
  const map: RoutingMap = {
    fallback: DIRECT,
    rules: [
      wire("Work", "example.com, *.corp.test, 10.0.0.0/8", TUNNEL, "home"),
      wire("Ads", "ads.test", null, BLOCKED),
      wire("Media", "video.test", DIRECT),
    ],
    resolvers: [home, office],
    fallbackResolver: "office",
  };
  const problems = (value: RoutingMap, profile = record()) =>
    checkMap(value, [profile]).issues.filter((issue) => issue.blocking);

  it("sends names per resolver, and only resolvers in use", () => {
    expect(connectRouting(map, record(), ALL_FEATURES)?.lookups).toEqual({
      split: true,
      resolvers: [
        { id: "home", addresses: ["192.0.2.53"], exit: "direct" },
        { id: "office", addresses: ["10.8.0.53"], exit: "tunnel" },
      ],
      assignments: [
        { resolver: BLOCKED, patterns: ["ads.test"] },
        { resolver: "home", patterns: ["*.corp.test", "example.com"] },
      ],
      fallback: "office",
    });
    const less = withLookup(map, FALLBACK, null);
    expect(connectRouting(less, record(), ALL_FEATURES)?.lookups).toMatchObject(
      { resolvers: [{ id: "home" }], fallback: null },
    );
    // The networks go along so that the controller can check the resolvers.
    const named = { ...map, rules: [wire("Lab", "10.0.0.0/8", TUNNEL)] };
    expect(connectRouting(named, record(), ALL_FEATURES)?.domains).toEqual({
      tunnel: [],
      direct: [],
      fixed: ["10.0.0.0/8"],
    });
  });

  it("is not offered without DNS routes, unless it wires nothing", () => {
    const features = ALL_FEATURES.filter((name) => name !== "dnsRoutes");
    expect(connectRouting(map, record(), features)).toEqual({
      destinations: null,
      domains: null,
      unsupported: "dnsRoutes",
    });
    const plain = {
      ...map,
      fallbackResolver: undefined,
      rules: [wire("Work", "example.com", TUNNEL)],
    };
    const offered = connectRouting(plain, record(), features);
    expect(offered?.unsupported).toBeUndefined();
    expect(offered).not.toHaveProperty("lookups");
    // Every lookup through the tunnel is a session without split DNS.
    expect(
      connectRouting(lookedUpThroughTunnel(plain), record(), features)?.lookups,
    ).toEqual({ split: false, ...NO_DNS_ROUTES });
    // One name on this network's DNS makes it a choice per name.
    const mixed = {
      ...lookedUpThroughTunnel(plain),
      rules: [...plain.rules, wire("Media", "video.test", DIRECT)],
    };
    expect(connectRouting(mixed, record(), ALL_FEATURES)?.lookups).toEqual({
      split: true,
      resolvers: [],
      assignments: [],
      fallback: TUNNEL,
    });
  });

  it("refuses resolvers the controller would refuse", () => {
    expect(problems(map)).toEqual([]);
    const using = (resolver: Partial<MapResolver>, networks = "") => ({
      fallback: DIRECT,
      rules: [
        wire("Work", "example.com", TUNNEL),
        ...(networks ? [wire("Net", networks, TUNNEL)] : []),
      ],
      resolvers: [{ ...home, ...resolver }],
      fallbackResolver: "home",
    });
    const refused = (value: RoutingMap, profile?: ProfileRecord) => {
      const [issue, ...more] = problems(value, profile);
      expect(more).toEqual([]);
      expect(issue.target).toBe("resolver:home");
      return issue;
    };
    const narrow = record({ routes: ["10.8.0.0/24"] });
    expect(refused(using({ exit: "tunnel" }), narrow).message).toBe(
      "192.0.2.53 is outside the networks this profile's peers allow (AllowedIPs).",
    );
    expect(
      refused(
        using({ exit: "tunnel", servers: ["2001:db8::53"] }),
        record({ addresses: ["10.8.0.2/32"] }),
      ).message,
    ).toBe("2001:db8::53 is IPv6, which this VPN does not carry.");
    expect(
      refused(
        using({ exit: "tunnel", servers: ["2001:db8::53"] }),
        record({ protocol: "L2TP" }),
      ).message,
    ).toContain("does not carry");
    expect(refused(using({ servers: ["10.8.0.1"] })).message).toBe(
      "10.8.0.1 is this profile's own DNS server.",
    );
    const inside = using({}, "192.0.2.0/24");
    const issue = refused(inside);
    expect(issue.message).toBe(
      "192.0.2.53 is in a network wired to the tunnel.",
    );
    expect(problems(applyFix(inside, issue.fix!))).toEqual([]);
    // Everything else in the tunnel is no contradiction.
    expect(problems({ ...using({}), fallback: TUNNEL })).toEqual([]);
    // Unused, it blocks nothing.
    expect(problems(withLookup(inside, FALLBACK, null))).toEqual([]);
  });

  it("refuses a direct resolver that replaces the VPN's own DNS", () => {
    const openvpn = record({
      protocol: "OpenVPN",
      addresses: [],
      routes: [],
      dnsServers: [],
    });
    const replaced = (servers: string[]) =>
      checkMap(map, [openvpn], { p: servers }).issues.filter(
        (issue) => issue.blocking,
      );
    expect(replaced(["192.0.2.54"])).toEqual([]);
    const [issue] = replaced(["192.0.2.54", "192.0.2.53"]);
    expect(issue).toMatchObject({
      target: "resolver:home",
      message: "192.0.2.53 is this profile's own DNS server.",
    });
  });

  it("refuses one server asked both ways", () => {
    const [issue] = problems({
      ...map,
      resolvers: [home, { ...office, servers: ["192.0.2.53"] }],
    });
    expect(issue).toMatchObject({
      target: "resolver:office",
      message: "192.0.2.53 is also in “Home”, which is asked direct.",
    });
  });

  it("refuses a name wired to two resolvers, and a removed resolver", () => {
    const twice = {
      ...map,
      rules: [...map.rules, wire("Again", "*.example.com", TUNNEL, BLOCKED)],
    };
    expect(problems(twice)).toMatchObject([
      {
        target: "Again",
        message:
          "*.example.com is looked up by another DNS server in “Work”. Keep it in one destination.",
      },
    ]);
    const gone = { ...map, resolvers: [office] };
    const [issue] = problems(gone);
    expect(issue).toMatchObject({
      target: "Work",
      message: "Its DNS server was removed. Wire it to another.",
    });
    expect(problems(applyFix(gone, issue.fix!))).toEqual([]);
    // Removing it on the page lets its names follow their traffic.
    const removed = withoutResolver(map, "home");
    expect(removed.rules[0]).not.toHaveProperty("resolver");
    expect(problems(removed)).toEqual([]);
  });

  it("does not call a destination without an exit idle when it has a resolver", () => {
    expect(
      checkMap(map, [record()]).issues.filter(({ target }) => target === "Ads"),
    ).toEqual([]);
  });

  it("saves with the map, and compares whatever the order of its keys", () => {
    const items = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => items.set(key, value),
      removeItem: (key: string) => items.delete(key),
    });
    storeMap(map);
    expect(loadMap()).toEqual(map);
    const there = withLookup(withRuleGroups(map, "Work", ["g"]), "Work", null);
    const back = withLookup(withRuleGroups(there, "Work", []), "Work", "home");
    expect(sameMap(back, map)).toBe(true);
    expect(sameMap(withLookup(map, "Media", TUNNEL), map)).toBe(false);
    for (const bad of [
      { ...home, servers: [] },
      { ...home, servers: ["127.0.0.1"] },
      { ...home, servers: ["dns.example"] },
      { ...home, id: TUNNEL },
      { ...home, exit: "elsewhere" },
      { ...home, name: "x".repeat(41) },
    ]) {
      items.set(
        "pyxis-routing-map",
        JSON.stringify({ ...map, resolvers: [bad] }),
      );
      expect(loadMap(), JSON.stringify(bad)).toBeNull();
    }
    items.set(
      "pyxis-routing-map",
      JSON.stringify({
        ...map,
        resolvers: Array.from({ length: 9 }, (_, n) => ({
          ...home,
          id: `r${n}`,
        })),
      }),
    );
    expect(loadMap()).toBeNull();
    vi.unstubAllGlobals();
  });

  it("tells a session with other lookups from the saved map's", () => {
    const offered = connectRouting(map, record(), ALL_FEATURES)!;
    const dns = { ...offered.lookups!, blockAppDns: true, servers: [] };
    const live = { ...offered, ...appliedLookups(dns, ALL_FEATURES) };
    expect(sameRouting(live, offered)).toBe(true);
    const other = connectRouting(
      withLookup(map, FALLBACK, BLOCKED),
      record(),
      ALL_FEATURES,
    )!;
    expect(sameRouting(live, other)).toBe(false);
    const plain = { split: true, blockAppDns: true, servers: [] };
    expect(
      appliedLookups({ ...plain, ...NO_DNS_ROUTES }, ALL_FEATURES),
    ).toEqual({});
  });
});

describe("names on a phone", () => {
  const work = record("work", "Work");
  const site = rule("site", "wiki.example.com", TUNNEL);
  const media = rule("media", "video.test", DIRECT);
  const net = rule("net", "10.8.0.0/16", TUNNEL);
  const onPhone = (map: RoutingMap, features = ALL_FEATURES) =>
    connectRouting(map, work, features, true);

  it("go into the tunnel, looked up by the VPN unless wired otherwise", () => {
    const map: RoutingMap = { fallback: DIRECT, rules: [site, net, media] };
    expect(onPhone(map)?.domains).toMatchObject({
      tunnel: ["wiki.example.com"],
      direct: ["video.test"],
    });
    // The VPN's DNS is what a phone uses without a wire, too.
    const inside: RoutingMap = { fallback: DIRECT, rules: [site, net] };
    const vpnDns = withLookup(inside, FALLBACK, TUNNEL);
    for (const own of [map, vpnDns])
      expect(onPhone(own)).not.toHaveProperty("lookups");
    const plain = { split: false, blockAppDns: false, servers: [] };
    const dns = { ...plain, ...NO_DNS_ROUTES };
    expect(appliedLookups(dns, ALL_FEATURES, true)).toEqual({});
    expect(appliedLookups(dns, ALL_FEATURES).lookups?.split).toBe(false);
    // Blocking a name turns nothing else on.
    const blocked = withLookup(map, "media", BLOCKED);
    expect(onPhone(blocked)?.lookups).toMatchObject({
      split: false,
      fallback: null,
    });
    expect(connectRouting(blocked, work, ALL_FEATURES)?.lookups?.split).toBe(
      true,
    );
    for (const target of [FALLBACK, "media"])
      expect(
        onPhone(withLookup(map, target, NETWORK_DNS))?.lookups?.split,
        target,
      ).toBe(true);
  });

  it("do not leave a tunnel that takes the rest", () => {
    const refused = {
      destinations: null,
      domains: null,
      unsupported: "directNames",
    };
    const full: RoutingMap = { fallback: TUNNEL, rules: [media] };
    const halves = rule("all", "0.0.0.0/1, 128.0.0.0/1", TUNNEL);
    const family = rule("six", "::/0", TUNNEL);
    for (const map of [
      full,
      { fallback: DIRECT, rules: [media, halves] },
      { fallback: DIRECT, rules: [media, family] },
    ]) {
      expect(onPhone(map)).toEqual(refused);
      expect(offersMap(onPhone(map))).toBe(false);
      // A desktop changes its routes as it learns addresses.
      expect(connectRouting(map, work, ALL_FEATURES)?.domains).not.toBeNull();
    }
    expect(onPhone({ ...full, rules: [site] })?.domains?.tunnel).toEqual([
      "wiki.example.com",
    ]);
    // Without name rules, as on iOS, that comes first.
    expect(onPhone(full, ["appRules"])?.unsupported).toBe("nameRules");
  });
});

describe("apps set apart", () => {
  beforeEach(() => {
    const items = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => items.set(key, value),
      removeItem: (key: string) => items.delete(key),
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  const browser = { id: "org.example.Browser", name: "Browser" };
  const lab = rule("lab", "10.8.0.0/16", "tunnel");
  const full = withApps({ fallback: TUNNEL, rules: [] }, [browser]);
  const split = withApps({ fallback: DIRECT, rules: [lab] }, [browser]);
  const sent = (map: RoutingMap, id = "work", features = ALL_FEATURES) =>
    connectRouting(map, record(id, "Work"), features);

  it("leave the other way than everything else", () => {
    expect(appMode(full)).toBe("direct");
    expect(appMode(split)).toBe("tunnelOnly");
    expect(sent(full)?.appRules).toBe("direct");
    expect(sent(split)?.appRules).toBe("tunnelOnly");
    expect(sent(withApps(full, []))).not.toHaveProperty("appRules");
  });

  it("leave a profile's own networks where another takes everything else", () => {
    const map: RoutingMap = {
      ...full,
      fallback: "home",
      rules: [{ ...lab, exit: "work" }],
    };
    expect(sent(map, "home")?.appRules).toBe("direct");
    expect(sent(map, "work")?.destinations).toEqual(["10.8.0.0/16"]);
    expect(sent(map, "work")?.appRules).toBe("direct");
  });

  it("need a controller that can tell them apart", () => {
    const features = ALL_FEATURES.filter((name) => name !== "appRules");
    expect(sent(split, "work", features)).toEqual({
      destinations: null,
      domains: null,
      unsupported: "appRules",
    });
  });

  describe("on a phone", () => {
    const onPhone = (map: RoutingMap, features = ALL_FEATURES) =>
      connectRouting(map, record("work", "Work"), features, true);
    const alone = withApps({ fallback: DIRECT, rules: [] }, [browser]);
    const own = { destinations: null, domains: null };

    it("are named, as its system goes by them", () => {
      expect(onPhone(full)).toEqual({ ...sent(full), apps: [browser.id] });
      expect(sent(full)).not.toHaveProperty("apps");
      const applied = { session: "session", ...onPhone(full)! };
      storeApplied(applied);
      expect(loadApplied()).toEqual(applied);
      const other = withApps(full, [{ ...browser, id: "org.example.other" }]);
      expect(sameRouting(applied, onPhone(other)!)).toBe(false);
    });

    it("go direct on the first map of several profiles, whose networks have wires", () => {
      const home = record("home", "Home", { routes: ["0.0.0.0/0"] });
      const other = record("work", "Work", { routes: [] });
      const map = withApps(defaultMap([home, other]), [browser]);
      expect(map.rules).toMatchObject([{ exit: "home" }]);
      expect(connectRouting(map, home, ALL_FEATURES, true)).toMatchObject({
        destinations: ["0.0.0.0/0"],
        appRules: "direct",
        apps: [browser.id],
      });
    });

    it("alone take the whole VPN, without a destination", () => {
      const routing = onPhone(alone);
      expect(routing).toEqual({
        ...own,
        appRules: "tunnelOnly",
        apps: [browser.id],
      });
      expect(offersMap(routing)).toBe(true);
      expect(checkMap(alone, [record("work", "Work")], {}, true)).toMatchObject(
        { valid: true, issues: [] },
      );
      // Elsewhere nothing would be wired to the tunnel.
      expect(sent(alone)).toBeNull();
      expect(checkMap(alone, [record("work", "Work")]).valid).toBe(false);
    });

    it("leave no destination for everything else", () => {
      expect(onPhone(split)).toEqual(own);
      expect(offersMap(onPhone(split))).toBe(false);
      const { issues, valid } = checkMap(
        split,
        [record("work", "Work")],
        {},
        true,
      );
      expect(valid).toBe(false);
      expect(issues).toContainEqual({
        target: "lab",
        message: "Only the apps use the VPN. Wire this to Direct.",
        blocking: true,
      });
    });

    it("keep the VPN's DNS", () => {
      const wired = (resolver: string) =>
        checkMap(
          withLookup(alone, FALLBACK, resolver),
          [record("work", "Work")],
          {},
          true,
        );
      expect(wired(TUNNEL).valid).toBe(true);
      const { issues, valid } = wired(NETWORK_DNS);
      expect(valid).toBe(false);
      expect(issues).toMatchObject([
        {
          target: FALLBACK,
          message: "Only the apps use the VPN, and its DNS.",
          fix: { kind: "followTraffic" },
        },
      ]);
    });

    it("need a system that can tell them apart", () => {
      expect(onPhone(alone, [])).toEqual({ ...own, unsupported: "appRules" });
    });
  });

  it("are part of the map and of what a session was started with", () => {
    expect(sameMap(full, withApps(full, []))).toBe(false);
    expect(withApps(full, [])).not.toHaveProperty("apps");
    expect(storeMap(split)).toBe(true);
    expect(loadMap()).toEqual(split);
    const applied = { session: "session", ...sent(split)! };
    storeApplied(applied);
    expect(loadApplied()).toEqual(applied);
    expect(sameRouting(applied, sent(split)!)).toBe(true);
    expect(sameRouting(applied, sent(withApps(split, []))!)).toBe(false);
  });

  it("are read back only when they are well formed", () => {
    for (const apps of [
      {},
      [null],
      [{ id: "", name: "" }],
      [{ id: "app" }],
      [browser, browser],
      Array.from({ length: MAX_APPS + 1 }, (_, index) => ({
        id: `app-${index}`,
        name: "",
      })),
    ]) {
      localStorage.setItem(
        "pyxis-routing-map",
        JSON.stringify({ ...full, apps }),
      );
      expect(loadMap(), JSON.stringify(apps).slice(0, 60)).toBeNull();
    }
  });
});
