import { describe, expect, it } from "vitest";
import type {
  HostNetwork,
  HostRoute,
  HostRule,
  HostVpn,
  ProfileSummary,
} from "./bindings/models";
import {
  HostRouting,
  compareRoutes,
  otherVpnOutcome,
  hostEntries,
  type HostAnswer,
  type RouteChange,
} from "./host-routes";
import { compileRouting, parsePrefix, type RoutingPlan } from "./routing-plan";

const MAIN = 254;

/** `route("10.0.0.0/8", "eth0", { gateway: "192.0.2.1" })` */
const route = (
  destination: string,
  iface: string | null,
  rest: Partial<HostRoute> = {},
): HostRoute => ({
  destination,
  kind: "unicast",
  gateway: null,
  interface: iface,
  table: MAIN,
  metric: 0,
  origin: rest.gateway ? "dhcp" : "kernel",
  owner: rest.gateway ? "dhcp" : "kernel",
  ...rest,
});
const rule = (priority: number, rest: Partial<HostRule> = {}): HostRule => ({
  priority,
  ipv6: false,
  action: "lookup",
  table: MAIN,
  goto: null,
  inverted: false,
  mark: null,
  destination: null,
  limited: false,
  suppressPrefixLength: null,
  owner: "kernel",
  ...rest,
});
const both = (rules: HostRule[]) => [
  ...rules,
  ...rules.map((item) => ({ ...item, ipv6: true })),
];
const STANDARD = both([
  rule(0, { table: 255 }),
  rule(32766),
  rule(32767, { table: 253 }),
]);
const host = (
  routes: HostRoute[],
  rules: HostRule[] = STANDARD,
  vpns: HostVpn[] = [],
): HostNetwork => ({ routes, rules, resolvers: [], vpns, incomplete: false });

const DEFAULT = route("0.0.0.0/0", "eth0", { gateway: "192.0.2.1" });
const LAN = route("192.168.1.0/24", "eth0");

const text = (answer: HostAnswer | RouteChange["after"] | null) =>
  answer === null
    ? "?"
    : answer.kind === "via"
      ? [answer.route.interface, answer.route.gateway].filter(Boolean).join(" ")
      : answer.kind;
const asks = (network: HostNetwork) => {
  const routing = new HostRouting(network);
  return (destination: string) =>
    text(routing.lookup(parsePrefix(destination)!));
};

describe("host lookup", () => {
  it("takes the longest prefix, then the lowest metric, then the first", () => {
    const ask = asks(
      host([
        { ...DEFAULT, metric: 600, interface: "wlan0" },
        { ...DEFAULT, metric: 100 },
        route("198.51.100.0/24", "eth1", { metric: 50 }),
        route("198.51.100.0/24", "eth2", { metric: 50 }),
        route("198.51.100.128/25", "eth3", { metric: 900 }),
      ]),
    );
    expect(ask("203.0.113.9")).toBe("eth0 192.0.2.1");
    expect(ask("198.51.100.9")).toBe("eth1");
    expect(ask("198.51.100.200")).toBe("eth3");
    // The half with another route does not speak for the whole network.
    expect(ask("198.51.100.0/24")).toBe("eth1");
  });

  it("answers per family", () => {
    const ask = asks(
      host([
        DEFAULT,
        route("2001:db8::/32", "eth1"),
        route("2001:db8:1::/48", "eth2", { gateway: "fe80::1" }),
      ]),
    );
    expect(ask("2001:db8:1::5")).toBe("eth2 fe80::1");
    expect(ask("2001:db8:2::5")).toBe("eth1");
    expect(ask("::/0")).toBe("none");
  });

  it("follows wg-quick's rules: main without its default, then the tunnel", () => {
    const ask = asks(
      host(
        [DEFAULT, LAN, route("0.0.0.0/0", "wg0", { table: 51820 })],
        [
          rule(0, { table: 255 }),
          rule(32764, { suppressPrefixLength: 0 }),
          rule(32765, {
            table: 51820,
            inverted: true,
            mark: { value: 51820, mask: 0xffffffff },
          }),
          rule(32766),
        ],
      ),
    );
    expect(ask("203.0.113.9")).toBe("wg0");
    expect(ask("192.168.1.7")).toBe("eth0");
  });

  it("follows Tailscale's rules past the marked ones into table 52", () => {
    const mark = { value: 0x80000, mask: 0xff0000 };
    const network = host(
      [
        DEFAULT,
        LAN,
        route("100.100.100.100/32", "tailscale0", {
          table: 52,
          owner: "tailscale",
        }),
        route("100.64.0.7/32", "tailscale0", { table: 52, owner: "tailscale" }),
        route("192.168.1.0/24", null, { table: 52, kind: "throw" }),
      ],
      both([
        rule(0, { table: 255 }),
        rule(5210, { mark, owner: "tailscale" }),
        rule(5230, { mark, table: 253, owner: "tailscale" }),
        rule(5250, {
          mark,
          action: "unreachable",
          table: null,
          owner: "tailscale",
        }),
        rule(5270, { table: 52, owner: "tailscale" }),
        rule(32766),
        rule(32767, { table: 253 }),
      ]),
    );
    const ask = asks(network);
    expect(ask("100.64.0.7")).toBe("tailscale0");
    expect(ask("100.64.0.8")).toBe("eth0 192.0.2.1");
    // A throw route leaves the table for the next rule.
    expect(ask("192.168.1.7")).toBe("eth0");
    const { others } = hostEntries(new HostRouting(network));
    expect(others.map((entry) => entry.destination)).toEqual([
      "100.64.0.7/32",
      "100.100.100.100/32",
    ]);
    expect(others.some((entry) => entry.marked)).toBe(false);
  });

  it("ends at a blackhole route or a refusing rule", () => {
    const ask = asks(
      host(
        [DEFAULT, route("198.51.100.0/24", null, { kind: "blackhole" })],
        [
          rule(100, {
            action: "prohibit",
            table: null,
            destination: "203.0.113.0/24",
          }),
          rule(32766),
        ],
      ),
    );
    expect(ask("198.51.100.1")).toBe("blocked");
    expect(ask("203.0.113.1")).toBe("blocked");
    expect(ask("0.0.0.0/0")).toBe("eth0 192.0.2.1");
  });

  it("jumps ahead, passes over conditions unmet, and honours rule order", () => {
    const other = route("0.0.0.0/0", "eth1", { table: 100 });
    const ask = (rules: HostRule[]) =>
      asks(host([DEFAULT, other], [...rules, rule(32766)]))("203.0.113.1");
    expect(ask([rule(10, { table: 100 })])).toBe("eth1");
    expect(ask([rule(10, { table: 100, limited: true })])).toBe(
      "eth0 192.0.2.1",
    );
    expect(ask([rule(10, { table: 100, limited: true, inverted: true })])).toBe(
      "eth1",
    );
    expect(
      ask([
        rule(10, { action: "goto", table: null, goto: 32766 }),
        rule(20, { table: 100 }),
      ]),
    ).toBe("eth0 192.0.2.1");
    // A jump to a rule that is not there is no answer.
    expect(
      ask([
        rule(10, { action: "goto", table: null, goto: 15 }),
        rule(20, { table: 100 }),
      ]),
    ).toBe("eth1");
  });

  it("leaves a session's own entries out", () => {
    const table = 0x6d000001;
    const network = host(
      [DEFAULT, route("0.0.0.0/0", "mvpn0", { table, owner: "masterVpn" })],
      [rule(10000, { table, owner: "masterVpn" }), ...STANDARD],
    );
    expect(asks(network)("203.0.113.1")).toBe("eth0 192.0.2.1");
  });

  it("reads one table where there are no rules", () => {
    const table = { table: 0 };
    const ask = asks(
      host([{ ...DEFAULT, ...table }, route("10.0.0.0/8", "en1", table)], []),
    );
    expect(ask("10.1.2.3")).toBe("en1");
    expect(ask("203.0.113.1")).toBe("eth0 192.0.2.1");
  });
});

describe("this computer's entries", () => {
  const shown = (network: HostNetwork) => {
    const { defaults, others } = hostEntries(new HostRouting(network));
    return [...defaults, ...others].map(
      ({ destination, answer, marked }) =>
        `${destination} ${text(answer)}${marked ? " marked" : ""}`,
    );
  };

  it("has the default route alone when nothing else leaves another way", () => {
    expect(
      shown(
        host([
          DEFAULT,
          LAN,
          route("192.168.1.20/32", "eth0", { table: 255, kind: "local" }),
          route("127.0.0.0/8", "lo", { table: 255, kind: "local" }),
          route("169.254.0.0/16", "eth1"),
          route("fe80::/64", "eth1"),
        ]),
      ),
    ).toEqual(["0.0.0.0/0 eth0 192.0.2.1"]);
  });

  it("adds other interfaces, other gateways and blocked networks once", () => {
    expect(
      shown(
        host([
          DEFAULT,
          LAN,
          route("172.17.0.0/16", "docker0"),
          // Inside a network that already leaves this way.
          route("172.17.4.0/24", "docker0"),
          route("10.0.0.0/8", "eth0", { gateway: "192.0.2.254" }),
          route("203.0.113.0/24", null, { kind: "blackhole" }),
          route("2001:db8::/32", "eth1"),
        ]),
      ),
    ).toEqual([
      "0.0.0.0/0 eth0 192.0.2.1",
      "10.0.0.0/8 eth0 192.0.2.254",
      "172.17.0.0/16 docker0",
      "203.0.113.0/24 blocked",
      "2001:db8::/32 eth1",
    ]);
  });

  it("marks tables that only a firewall mark selects", () => {
    expect(
      shown(
        host(
          [
            DEFAULT,
            route("0.0.0.0/0", "eth1", { table: 100 }),
            route("10.9.0.0/16", "eth2", { table: 200 }),
          ],
          [
            rule(100, { table: 100, mark: { value: 1, mask: 0xffffffff } }),
            ...STANDARD,
          ],
        ),
      ),
    ).toEqual(["0.0.0.0/0 eth0 192.0.2.1", "0.0.0.0/0 eth1 marked"]);
  });
});

const summary: ProfileSummary = {
  protocol: "WireGuard",
  routing: "full",
  peerCount: 1,
  endpoints: ["192.0.2.2:51820"],
  addresses: ["10.8.0.2/32", "fd00::2/128"],
  routes: ["0.0.0.0/0", "::/0"],
  dnsServers: [],
  legacyCrypto: false,
  warnings: [],
};
const rows = (
  network: HostNetwork,
  plan: RoutingPlan,
  { allowLan = false, profile = summary, reachable = [] as string[] } = {},
) =>
  compareRoutes(
    new HostRouting(network),
    compileRouting(plan, profile),
    allowLan,
    reachable,
  ).map(
    (row) =>
      `${row.changed ? "*" : " "}${row.rule ?? "-"} ${row.destinations.join(",")}: ${text(row.now)} > ${text(row.after)}`,
  );

describe("what becomes of another VPN's networks", () => {
  const via = (name: string): HostAnswer => ({
    kind: "via",
    route: route("198.51.100.0/24", name),
  });
  const row = (
    now: HostAnswer,
    after: RouteChange["after"],
    count: number,
    rule: string | null = null,
  ): RouteChange => ({
    rule,
    destinations: Array.from({ length: count }, (_, n) => `192.0.2.${n}/32`),
    now,
    after,
    changed: true,
  });

  it("is where most of them go, or the one that reaches less", () => {
    const wg = via("wg0");
    const outcome = (...rows: RouteChange[]) => otherVpnOutcome(rows, "wg0");
    expect(outcome(row(wg, wg, 1))).toBe("own");
    const tunnel = row(wg, { kind: "tunnel" }, 2);
    expect(outcome(tunnel, row(wg, { kind: "blocked" }, 1))).toBe("tunnel");
    expect(outcome(tunnel, row(wg, { kind: "blocked" }, 2))).toBe("blocked");
    expect(outcome(row(via("eth0"), via("eth0"), 1))).toBeNull();
    // An exit node's hold on everything else says nothing about them.
    expect(outcome(row(wg, wg, 1, "fallback"))).toBeNull();
  });
});

describe("now and after", () => {
  const full: RoutingPlan = { fallback: "tunnel", rules: [] };
  const docker = route("172.17.0.0/16", "docker0", { owner: "docker" });

  it("moves everything and names this computer's networks that move along", () => {
    expect(rows(host([DEFAULT, LAN, docker]), full)).toEqual([
      "*fallback 0.0.0.0/0: eth0 192.0.2.1 > tunnel",
      "*fallback ::/0: none > tunnel",
      "*- 172.17.0.0/16: docker0 > tunnel",
      "*- 192.168.1.0/24: eth0 > tunnel",
    ]);
  });

  it("keeps attached private networks when local access is allowed", () => {
    const network = host([
      DEFAULT,
      LAN,
      // Public, routed through a gateway, and set by hand.
      route("198.51.100.0/24", "eth1"),
      route("10.0.0.0/16", "eth1", { gateway: "192.168.1.9" }),
      route("10.1.0.0/16", "eth2", { origin: "static", owner: "static" }),
    ]);
    expect(rows(network, full, { allowLan: true }).slice(2)).toEqual([
      "*- 10.0.0.0/16: eth1 192.168.1.9 > tunnel",
      "*- 10.1.0.0/16: eth2 > tunnel",
      "*- 198.51.100.0/24: eth1 > tunnel",
    ]);
  });

  it("puts changed rows first and groups a destination's networks", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        {
          id: "home",
          name: "Home",
          networks: "192.168.1.0/24",
          exit: "direct",
        },
        {
          id: "office",
          name: "Office",
          networks:
            "10.8.0.0/24, 10.9.0.0/24, 172.17.0.0/16, office.example.com",
          exit: "tunnel",
        },
        { id: "names", name: "Names", networks: "example.org", exit: "direct" },
        { id: "idle", name: "Idle", networks: "10.7.0.0/24", exit: null },
      ],
    };
    expect(rows(host([DEFAULT, LAN, docker]), plan)).toEqual([
      "*office 10.8.0.0/24,10.9.0.0/24: eth0 192.0.2.1 > tunnel",
      "*office 172.17.0.0/16: docker0 > tunnel",
      "*office office.example.com: ? > tunnel",
      " home 192.168.1.0/24: eth0 > eth0",
      " names example.org: ? > direct",
      " fallback 0.0.0.0/0: eth0 192.0.2.1 > eth0 192.0.2.1",
    ]);
  });

  it("takes a map's own exception out of a network of this computer", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        { id: "ten", name: "Ten", networks: "10.0.0.0/8", exit: "tunnel" },
        { id: "lab", name: "Lab", networks: "10.5.0.0/16", exit: "direct" },
      ],
    };
    const network = host([
      DEFAULT,
      route("10.5.0.0/16", "eth1"),
      route("10.6.0.0/16", "eth2"),
    ]);
    expect(rows(network, plan)).toEqual([
      "*ten 10.0.0.0/8: eth0 192.0.2.1 > tunnel",
      "*- 10.6.0.0/16: eth2 > tunnel",
      " lab 10.5.0.0/16: eth1 > eth1",
      " fallback 0.0.0.0/0: eth0 192.0.2.1 > eth0 192.0.2.1",
    ]);
  });

  it("blocks IPv6 beside a tunnel that carries the IPv4 Internet only", () => {
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        { id: "all", name: "All", networks: "0.0.0.0/0", exit: "tunnel" },
      ],
    };
    const v6 = route("::/0", "eth0", { gateway: "fe80::1" });
    expect(rows(host([DEFAULT, v6]), plan)).toEqual([
      "*all 0.0.0.0/0: eth0 192.0.2.1 > tunnel",
      "*fallback ::/0: eth0 fe80::1 > blocked",
    ]);
    // Without IPv6 there is nothing to lose.
    expect(rows(host([DEFAULT]), plan)).toHaveLength(1);
  });

  it("knows that one table keeps longer routes, which the guard blocks", () => {
    const one = (item: HostRoute) => ({ ...item, table: 0 });
    const network = host([DEFAULT, LAN].map(one), []);
    expect(rows(network, full)).toEqual([
      "*fallback 0.0.0.0/0: eth0 192.0.2.1 > tunnel",
      "*fallback ::/0: none > tunnel",
      "*- 192.168.1.0/24: eth0 > blocked",
    ]);
    expect(rows(network, full, { allowLan: true })).toHaveLength(2);
    // Carved up by an exception, the tunnel's parts are longer still.
    const carved: RoutingPlan = {
      fallback: "direct",
      rules: [
        { id: "lan", name: "LAN", networks: "192.168.1.0/24", exit: "tunnel" },
        { id: "nas", name: "NAS", networks: "192.168.1.9", exit: "direct" },
      ],
    };
    expect(rows(network, carved)[0]).toBe("*lan 192.168.1.0/24: eth0 > tunnel");
  });

  it("leaves alone what a rule before the session's decides", () => {
    const network = host(
      [
        DEFAULT,
        route("100.64.0.7/32", "tailscale0", { table: 52 }),
        route("10.0.0.0/8", "wg0", { table: 100 }),
      ],
      [rule(5270, { table: 52 }), rule(20000, { table: 100 }), rule(32766)],
    );
    expect(rows(network, full)).toEqual([
      "*fallback 0.0.0.0/0: eth0 192.0.2.1 > tunnel",
      "*fallback ::/0: none > tunnel",
      "*- 10.0.0.0/8: wg0 > tunnel",
    ]);
    const plan: RoutingPlan = {
      fallback: "direct",
      rules: [
        { id: "peer", name: "Peer", networks: "100.64.0.7", exit: "tunnel" },
      ],
    };
    expect(rows(network, plan)[0]).toBe(
      " peer 100.64.0.7/32: tailscale0 > tailscale0",
    );
  });

  it("answers for a large table at once", () => {
    const many = Array.from({ length: 2046 }, (_, index) =>
      route(`10.${index >> 8}.${index & 255}.0/24`, `eth${index % 7}`),
    );
    const started = performance.now();
    expect(rows(host([DEFAULT, ...many]), full)).toHaveLength(9);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("gives another VPN's networks their own exit, or blocks them", () => {
    const vpn = (iface: string, program: HostVpn["program"]): HostVpn => ({
      interface: iface,
      program,
      destinations: [],
      everything: false,
      tooWide: false,
    });
    const network = host(
      [
        DEFAULT,
        route("100.64.0.0/10", "tailscale0", { table: 52 }),
        route("198.51.100.0/24", "wg0"),
      ],
      both([
        rule(0, { table: 255 }),
        rule(5270, { table: 52, owner: "tailscale" }),
        rule(32766),
      ]),
      [vpn("tailscale0", "tailscale"), vpn("wg0", "unknown")],
    );
    const full: RoutingPlan = { fallback: "tunnel", rules: [] };
    expect(
      rows(network, full, { reachable: ["tailscale0", "wg0"] }).filter((row) =>
        row.slice(1).startsWith("- "),
      ),
    ).toEqual([
      " - 100.64.0.0/10: tailscale0 > tailscale0",
      " - 198.51.100.0/24: wg0 > wg0",
    ]);
    // Tailscale's rule comes before the session's, so the guard decides. An
    // unknown tunnel's routes come after it: the map takes them.
    const closed = rows(network, full);
    expect(closed).toContain("*- 100.64.0.0/10: tailscale0 > blocked");
    expect(closed).toContain("*- 198.51.100.0/24: wg0 > tunnel");
    expect(rows(network, { fallback: "direct", rules: [] })).toContain(
      "*- 198.51.100.0/24: wg0 > blocked",
    );
  });
});
