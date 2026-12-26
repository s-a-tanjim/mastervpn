import { describe, expect, it } from "vitest";
import fixture from "../../../tests/fixtures/domain-routing.json";
import type { HostNetwork, HostRoute, ProfileSummary } from "./bindings/models";
import { APP_DNS_ROW, NETWORK_NAMES, VPN_NAMES } from "./dns-lens";
import { APP_DNS_HOSTS, FIREFOX_CANARY, isAppDns } from "./dns-settings";
import { HostRouting } from "./host-routes";
import { otherVpns } from "./other-vpns";
import {
  FALLBACK,
  compileRouting,
  type Exit,
  type RoutingPlan,
} from "./routing-plan";
import {
  readQuestion,
  whereItGoes,
  type WhereFacts,
  type WhereItGoes,
} from "./where-it-goes";

const summary: ProfileSummary = {
  protocol: "WireGuard",
  routing: "full",
  peerCount: 1,
  endpoints: ["192.0.2.2:51820"],
  addresses: ["10.8.0.2/32", "fd00::2/128"],
  routes: ["0.0.0.0/0", "::/0"],
  dnsServers: ["10.8.0.1"],
  legacyCrypto: false,
  warnings: [],
};
const plan = (
  rules: Array<[name: string, exit: Exit, entries: string]>,
  fallback: Exit = "tunnel",
): RoutingPlan => ({
  fallback,
  rules: rules.map(([name, exit, networks]) => ({
    id: name,
    name,
    networks,
    exit,
  })),
});
const compile = (value: RoutingPlan) => compileRouting(value, summary);
const facts = (
  value: RoutingPlan,
  rest: Partial<WhereFacts> = {},
): WhereFacts => ({
  compiled: compile(value),
  directDns: "network",
  networkDns: "network",
  blockAppDns: true,
  vpnNames: [],
  networkNames: [],
  vpnNamesPushed: false,
  allowLan: false,
  host: null,
  others: [],
  ...rest,
});
const ask = (text: string, given: WhereFacts): WhereItGoes => {
  const question = readQuestion(text);
  if (!question || question.kind === "unreadable")
    throw new Error(`${text} is not a question`);
  return whereItGoes(question, given);
};

describe("the controller's order, from the shared fixture", () => {
  it("matches every name like crates/core/src/domain.rs", () => {
    for (const map of fixture.maps) {
      const given = facts(
        {
          fallback: "tunnel",
          rules: map.rules.map((rule) => ({
            id: rule.name,
            name: rule.name,
            networks: rule.entries.join("\n"),
            exit: rule.exit as Exit | null,
            ...("resolver" in rule ? { resolver: rule.resolver } : {}),
          })),
          resolvers: (map.resolvers ?? []).map((id) => ({
            id,
            name: id,
            servers: ["192.0.2.53"],
            exit: "direct",
          })),
          fallbackResolver: map.fallback,
        },
        { vpnNames: map.vpnNames, networkNames: map.networkNames },
      );
      expect(given.compiled.valid).toBe(true);
      for (const { name, row, exit, ...rest } of map.cases) {
        const found = ask(name, given);
        expect(found.row, name).toBe(
          { vpn: VPN_NAMES, network: NETWORK_NAMES }[row ?? ""] ??
            row ??
            FALLBACK,
        );
        // Everything else goes through this map's tunnel.
        expect(found.resolver, name).toBe(
          "resolver" in rest
            ? rest.resolver
            : exit === "direct"
              ? "network"
              : "tunnel",
        );
      }
    }
  });

  it("refuses the names the controller refuses", () => {
    for (const { tunnel, direct } of fixture.refused)
      expect(
        compile(
          plan([
            ["A", "tunnel", tunnel],
            ["B", "direct", direct],
          ]),
        ).valid,
      ).toBe(false);
  });

  it("agrees on where everything else is looked up", () => {
    for (const { destinations, tunnel } of fixture.everythingElse)
      expect(
        compile(plan([["A", "tunnel", destinations.join("\n")]], "direct"))
          .restTunneled,
        destinations.join(),
      ).toBe(tunnel);
  });

  it("follows the address of a reverse lookup", () => {
    for (const { name, network } of fixture.reverse) {
      const given = facts(
        plan([["A", "tunnel", network ?? "198.51.100.0/24"]], "direct"),
      );
      expect(ask(name, given), name).toMatchObject(
        network
          ? { row: "A", resolver: "tunnel", leaves: [] }
          : { row: FALLBACK, resolver: "network" },
      );
    }
  });

  it("holds the same app DNS names", () => {
    expect(APP_DNS_HOSTS).toEqual(fixture.appDns.hosts);
    expect(FIREFOX_CANARY).toBe(fixture.appDns.canary);
    for (const { name, blocked } of fixture.appDns.cases)
      expect(isAppDns(name), name).toBe(blocked);
  });
});

describe("where a name goes", () => {
  const work = plan([["Work", "tunnel", "example.com"]], "direct");

  it("refuses app DNS before any rule, unless that is off", () => {
    const rules = plan([["Mine", "direct", "dns.google"]]);
    for (const name of ["dns.google", FIREFOX_CANARY])
      expect(ask(name, facts(rules))).toMatchObject({
        row: APP_DNS_ROW,
        resolver: "blocked",
        leaves: [],
      });
    expect(
      ask("dns.google", facts(rules, { blockAppDns: false })),
    ).toMatchObject({ row: "Mine", resolver: "network" });
  });

  it("looks direct names up through the tunnel when set so", () => {
    expect(ask("other.test", facts(work))).toMatchObject({
      row: FALLBACK,
      resolver: "network",
      leaves: [{ to: "direct" }],
    });
    expect(
      ask("other.test", facts(work, { directDns: "tunnel" })),
    ).toMatchObject({ resolver: "tunnel", leaves: [{ to: "direct" }] });
  });

  it("says who answers a wired name, and still where its traffic goes", () => {
    const wired: RoutingPlan = {
      ...work,
      rules: [
        { ...work.rules[0], resolver: "home" },
        {
          id: "Ads",
          name: "Ads",
          networks: "ads.test",
          exit: null,
          resolver: "blocked",
        },
      ],
      resolvers: [
        {
          id: "home",
          name: "Home",
          servers: ["198.51.100.53"],
          exit: "direct",
        },
      ],
      fallbackResolver: "home",
    };
    const given = facts(wired);
    expect(ask("example.com", given)).toMatchObject({
      row: "Work",
      resolver: "home",
      leaves: [{ to: "tunnel" }],
    });
    expect(ask("x.ads.test", given)).toMatchObject({
      row: "Ads",
      resolver: "blocked",
      leaves: [],
    });
    expect(ask("other.test", given)).toMatchObject({
      row: FALLBACK,
      resolver: "home",
      leaves: [{ to: "direct" }],
    });
    // The controller asks everything else's resolver for reverse names too,
    // except those of the tunnel's addresses.
    expect(ask("7.2.0.192.in-addr.arpa", given).resolver).toBe("home");
    const all = facts({ ...wired, fallbackResolver: "blocked" });
    expect(ask("other.test", all)).toMatchObject({
      resolver: "blocked",
      leaves: [],
    });
  });

  it("names the group that holds the entry, and a typed one first", () => {
    const grouped: RoutingPlan = {
      ...work,
      rules: [
        { ...work.rules[0], groups: ["lab"] },
        { ...work.rules[0], id: "Lab", networks: "", groups: ["lab"] },
      ],
      groups: [
        {
          id: "lab",
          name: "Lab",
          entries: "lab.test, example.com, 192.0.2.0/24",
        },
      ],
    };
    const given = facts(grouped);
    expect(ask("www.lab.test", given)).toMatchObject({
      row: "Work",
      group: "lab",
    });
    expect(ask("example.com", given).group).toBeUndefined();
    expect(ask("192.0.2.9", given)).toMatchObject({
      row: "Work",
      group: "lab",
    });
  });

  it("splits by family where they leave differently", () => {
    const given = facts(plan([["Six", "direct", "::/0"]]));
    // The controller blocks IPv6 beside a tunnel for IPv4 only.
    expect(ask("other.test", given).leaves).toEqual([
      { to: "tunnel", scope: "IPv4" },
      { to: "blocked", scope: "IPv6" },
    ]);
  });

  it("sends the session's own names where their addresses go", () => {
    const names = { vpnNames: ["corp.example"], networkNames: ["home.arpa"] };
    const all = facts(plan([]), names);
    expect(ask("nas.home.arpa", all)).toMatchObject({
      row: NETWORK_NAMES,
      resolver: "network",
      leaves: [{ to: "tunnel" }],
    });
    expect(ask("nas.home.arpa", { ...all, allowLan: true }).leaves).toEqual([
      { to: "direct", scope: "local addresses" },
      { to: "tunnel", scope: "other addresses" },
    ]);
    const split = facts(work, names);
    expect(ask("wiki.corp.example", split).leaves).toEqual([{ to: "tunnel" }]);
    expect(
      ask("wiki.corp.example", { ...split, vpnNamesPushed: true }).leaves,
    ).toEqual([
      { to: "tunnel", scope: "local addresses" },
      { to: "direct", scope: "other addresses" },
    ]);
  });
});

describe("where an address goes", () => {
  const route = (
    destination: string,
    rest: Partial<HostRoute> = {},
  ): HostRoute => ({
    destination,
    kind: "unicast",
    gateway: null,
    interface: "eth0",
    table: 0,
    metric: 0,
    origin: "kernel",
    owner: "kernel",
    ...rest,
  });
  const network: HostNetwork = {
    routes: [
      route("0.0.0.0/0", { gateway: "192.0.2.1" }),
      route("192.168.7.0/24"),
      route("192.168.7.20/32", { kind: "local" }),
    ],
    rules: [],
    resolvers: [],
    vpns: [],
    incomplete: false,
  };
  const host = new HostRouting(network);
  const map = plan([
    ["Office", "direct", "198.51.100.0/24"],
    ["Server", "tunnel", "198.51.100.7"],
  ]);

  it("takes the narrowest network and says what happens now", () => {
    const given = facts(map, { host });
    expect(ask("198.51.100.7", given)).toMatchObject({
      row: "Server",
      resolver: null,
      leaves: [{ to: "tunnel" }],
      now: { kind: "via", route: { gateway: "192.0.2.1" } },
    });
    expect(ask("198.51.100.8", given)).toMatchObject({
      row: "Office",
      leaves: [{ to: "direct" }],
    });
    expect(ask("203.0.113.5", given)).toMatchObject({
      row: FALLBACK,
      leaves: [{ to: "tunnel" }],
    });
    expect(ask("192.168.7.20", given).leaves).toEqual([{ to: "local" }]);
  });

  it("agrees with the table on attached networks", () => {
    // One routing table: the attached network's route is longer, so the
    // guard blocks it unless local networks are allowed.
    expect(ask("192.168.7.9", facts(map, { host })).leaves).toEqual([
      { to: "blocked" },
    ]);
    expect(
      ask("192.168.7.9", facts(map, { host, allowLan: true })).leaves,
    ).toEqual([{ to: "direct" }]);
  });

  it("lets another VPN take its networks and names first", () => {
    const vpn = {
      interface: "wg0",
      program: "unknown" as const,
      destinations: ["198.51.100.0/24"],
      everything: false,
      tooWide: false,
    };
    const routing = new HostRouting({
      ...network,
      routes: [
        ...network.routes,
        route("198.51.100.0/24", { interface: "wg0" }),
      ],
      vpns: [vpn],
    });
    const given = (blocked: string[]) =>
      facts(plan([["Office", "tunnel", "corp.example.com"]], "direct"), {
        host: routing,
        others: otherVpns(routing.host, blocked, true).map((other) => ({
          vpn: other,
          names: ["example.com"],
        })),
      });
    expect(ask("198.51.100.8", given([]))).toMatchObject({
      row: "other:wg0",
      leaves: [{ to: "other" }],
    });
    expect(ask("nas.example.com", given([]))).toMatchObject({
      row: "other:wg0",
      resolver: "other",
      leaves: [],
    });
    // A name on the map is the user's, whoever else claims it.
    expect(ask("corp.example.com", given([])).row).toBe("Office");
    // So is one the connected VPN assigned, which the claim cannot take.
    const assigned = { ...given([]), vpnNames: ["nas.example.com"] };
    expect(ask("nas.example.com", assigned).resolver).toBe("tunnel");
    const off = given(["interface:wg0"]);
    expect(ask("198.51.100.8", off).leaves).toEqual([{ to: "blocked" }]);
    expect(ask("nas.example.com", off).resolver).toBe("blocked");
  });

  it("answers from the map while this computer's routing is unknown", () => {
    expect(ask("198.51.100.8", facts(map))).toMatchObject({
      leaves: [{ to: "direct" }],
      now: null,
    });
    expect(ask("2001:db8::1", facts(map)).leaves).toEqual([{ to: "tunnel" }]);
  });
});

describe("reading a question", () => {
  it("reads names, addresses and URLs", () => {
    for (const [text, name] of [
      ["Teams.Example.com.", "teams.example.com"],
      ["https://user@www.example.com:8443/path?q=1", "www.example.com"],
      ["www.example.com:443", "www.example.com"],
      ["bücher.example", "xn--bcher-kva.example"],
      ["_dmarc.example.com", null],
    ])
      expect(readQuestion(text!), text!).toMatchObject({
        kind: "name",
        name,
      });
    for (const text of [
      "192.0.2.7",
      "https://192.0.2.7/x",
      "2001:db8::1",
      "[2001:db8::1]:443",
      "https://[2001:db8::1]/",
    ])
      expect(readQuestion(text)?.kind, text).toBe("address");
  });

  it("does not guess at anything else", () => {
    expect(readQuestion("  ")).toBeNull();
    for (const text of [
      "192.0.2",
      "192.0.2.0/24",
      "*.example.com",
      "exa mple.com",
      "a..b",
    ])
      expect(readQuestion(text), text).toEqual({ kind: "unreadable" });
  });
});
