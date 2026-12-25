import { describe, expect, it } from "vitest";
import type { HostResolver, SessionDns } from "./bindings/models";
import { ALL_FEATURES } from "./connection";
import {
  APP_DNS_ROW,
  NETWORK_NAMES,
  VPN_NAMES,
  automaticRows,
  dnsLens,
  hostResolvers,
} from "./dns-lens";
import { DEFAULT_DNS } from "./dns-settings";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  NETWORK_DNS,
  TUNNEL,
  compileRouting,
  projectMap,
  type RoutingMap,
} from "./routing-plan";

const summary = {
  protocol: "WireGuard" as const,
  routing: "full" as const,
  peerCount: 1,
  endpoints: [],
  addresses: ["10.8.0.2/32", "fd00::2/128"],
  routes: ["0.0.0.0/0", "::/0"],
  dnsServers: ["10.8.0.1"],
  legacyCrypto: false,
  warnings: [],
};
const rule = (id: string, networks: string, exit: string | null) => ({
  id,
  name: id,
  networks,
  exit,
});
const map: RoutingMap = {
  fallback: DIRECT,
  rules: [
    rule("work", "example.com, 10.20.0.0/16", TUNNEL),
    rule("media", "video.test", DIRECT),
    rule("office", "10.30.0.0/16", TUNNEL),
    rule("home", "192.0.2.0/24", DIRECT),
    rule("idle", "idle.test", null),
    rule("empty", "", TUNNEL),
  ],
};
const compiledFor = (value: RoutingMap, profile = "profile") =>
  compileRouting(projectMap(value, profile)!.plan, summary);
const session = (changes: Partial<SessionDns> = {}): SessionDns => ({
  tunnel: [{ address: "10.8.0.1", answered: 1, failed: 0 }],
  direct: [
    { address: "192.0.2.53", interface: "eth0", answered: 0, failed: 0 },
  ],
  split: true,
  vpnNames: ["corp.example"],
  networkNames: ["home.arpa"],
  blocked: 0,
  ...changes,
});
const project = (
  value = map,
  rest: Partial<Parameters<typeof dnsLens>[0]> = {},
) => {
  const compiled = compiledFor(value, rest.vpn);
  return dnsLens({
    map: value,
    compiled,
    vpn: TUNNEL,
    live: (exit) => exit,
    automatic: automaticRows(
      rest.session && { dns: rest.session },
      TUNNEL,
      compiled,
    ),
    dns: DEFAULT_DNS,
    features: ALL_FEATURES,
    phone: false,
    ...rest,
  }).rows;
};

describe("the lens of a phone", () => {
  const phone = (value: RoutingMap) => project(value, { phone: true });

  it("shows the VPN's DNS until something is wired to the network's", () => {
    expect(phone(map)[FALLBACK].resolver).toBe(TUNNEL);
    expect(phone(map).media.resolver).toBe(TUNNEL);
    expect(project()[FALLBACK].resolver).toBe(NETWORK_DNS);
    const wired = phone({ ...map, fallbackResolver: NETWORK_DNS });
    expect(wired[FALLBACK].resolver).toBe(NETWORK_DNS);
    expect(wired.media.resolver).toBe(NETWORK_DNS);
    expect(wired.work.resolver).toBe(TUNNEL);
  });
});

describe("who answers each destination's names", () => {
  it("follows the traffic exit, without a tag", () => {
    const rows = project();
    expect(rows.work).toMatchObject({ resolver: TUNNEL, crosses: null });
    expect(rows.media).toMatchObject({ resolver: NETWORK_DNS, crosses: null });
    expect(rows[FALLBACK]).toMatchObject({
      resolver: NETWORK_DNS,
      crosses: null,
    });
    expect(rows.idle).toMatchObject({ resolver: null, dimmed: false });
  });

  it("sets networks back and notes their reverse lookups", () => {
    const rows = project();
    expect(rows.office).toMatchObject({
      dimmed: true,
      resolver: null,
      reverse: TUNNEL,
    });
    expect(rows.home).toMatchObject({ dimmed: true, reverse: NETWORK_DNS });
    expect(rows.empty).toMatchObject({ dimmed: true, reverse: null });
  });

  it("tags direct traffic whose names the tunnel answers", () => {
    const through = { resolver: TUNNEL, crosses: "tunnel" };
    for (const rows of [
      project(map, { features: ["nameRules"] }),
      // Connected, and this computer has no DNS server of its own.
      project(map, { session: session({ direct: [] }) }),
    ]) {
      expect(rows.media).toMatchObject(through);
      expect(rows[FALLBACK]).toMatchObject(through);
      expect(rows.work.crosses).toBeNull();
      expect(rows.home.reverse).toBe(TUNNEL);
    }
  });

  it("follows the plan where a destination takes a whole family", () => {
    const rows = project({
      fallback: DIRECT,
      rules: [rule("four", "0.0.0.0/0", TUNNEL)],
    });
    expect(rows[FALLBACK]).toMatchObject({
      resolver: TUNNEL,
      crosses: "tunnel",
    });
  });

  it("tags this network's names when their traffic uses the tunnel", () => {
    const full: RoutingMap = { fallback: TUNNEL, rules: [] };
    const rows = project(full, { session: session() });
    expect(rows[VPN_NAMES]).toMatchObject({ resolver: TUNNEL, crosses: null });
    expect(rows[NETWORK_NAMES]).toMatchObject({
      resolver: NETWORK_DNS,
      crosses: "network",
    });
    expect(
      project(map, { session: session() })[NETWORK_NAMES].crosses,
    ).toBeNull();
    // Their traffic wire: direct only while local networks stay off the tunnel.
    const exit = (localNetworksExcluded: boolean) =>
      automaticRows(
        { dns: session(), localNetworksExcluded },
        TUNNEL,
        compiledFor(full),
      )[1].exit;
    expect([exit(false), exit(true)]).toEqual([TUNNEL, DIRECT]);
  });

  it("keeps each VPN's names with that VPN", () => {
    const rows = project(
      {
        fallback: "japan",
        rules: [
          rule("work", "example.com", "office"),
          rule("gone", "a.test", "x"),
        ],
      },
      {
        vpn: "office",
        live: (exit) => (exit === "x" ? null : exit),
      },
    );
    expect(rows.work.resolver).toBe("office");
    expect(rows[FALLBACK].resolver).toBe("japan");
    expect(rows.gone.resolver).toBeNull();
  });

  it("wires app DNS to Blocked only while it is on and built", () => {
    expect(project()[APP_DNS_ROW]).toMatchObject({ resolver: BLOCKED });
    expect(
      project(map, { dns: { ...DEFAULT_DNS, blockAppDns: false } })[
        APP_DNS_ROW
      ],
    ).toMatchObject({ resolver: null, dimmed: false });
    expect(project(map, { features: [] })[APP_DNS_ROW]).toBeUndefined();
  });

  it("sets back names the controller cannot rule", () => {
    const rows = project(map, { features: ["splitDns"] });
    expect(rows.work).toMatchObject({ dimmed: true, resolver: null });
  });

  const wired: RoutingMap = {
    ...map,
    rules: map.rules.map((item) => ({
      ...item,
      ...{
        work: { resolver: "home" },
        media: { resolver: TUNNEL },
        idle: { resolver: BLOCKED },
        office: { resolver: "home" },
      }[item.id],
    })),
    resolvers: [
      { id: "home", name: "Home", servers: ["192.0.2.53"], exit: "direct" },
      { id: "corp", name: "Corp", servers: ["10.8.0.53"], exit: "tunnel" },
    ],
    fallbackResolver: "corp",
  };

  it("shows the map's own wires, and tags the ones that cross", () => {
    const rows = project(wired);
    expect(rows.work).toMatchObject({
      resolver: "home",
      set: true,
      crosses: "network",
    });
    expect(rows.media).toMatchObject({
      resolver: TUNNEL,
      set: true,
      crosses: "tunnel",
    });
    expect(rows.idle).toMatchObject({
      resolver: BLOCKED,
      set: true,
      crosses: null,
    });
    // Only networks: there is no name to wire.
    expect(rows.office).toMatchObject({ dimmed: true, set: false });
    expect(rows[FALLBACK]).toMatchObject({
      resolver: "corp",
      set: true,
      crosses: "tunnel",
    });
    expect(project().work.set).toBe(false);
    // The session's own names keep their resolvers.
    const live = project(wired, { session: session() });
    expect(live[VPN_NAMES].resolver).toBe(TUNNEL);
    expect(live[NETWORK_NAMES].resolver).toBe(NETWORK_DNS);
  });

  it("follows the traffic where the controller cannot use a resolver wire", () => {
    const rows = project(wired, { features: ["nameRules", "splitDns"] });
    const plain = project(map, { features: ["nameRules", "splitDns"] });
    expect(rows.work).toEqual(plain.work);
    expect(rows.media).toEqual(plain.media);
    expect(rows[FALLBACK]).toEqual(plain[FALLBACK]);
  });

  it("wires a row whose resolver is gone to nobody", () => {
    const gone = { ...wired };
    delete gone.resolvers;
    expect(project(gone).work).toMatchObject({ resolver: null, set: true });
  });
});

describe("this computer's resolvers", () => {
  const resolver = (
    iface: string | null,
    servers: string[],
    domains: Array<[string, boolean]> = [],
    owner: HostResolver["owner"] = "unknown",
  ): HostResolver => ({
    interface: iface,
    servers,
    domains: domains.map(([name, routeOnly]) => ({ name, routeOnly })),
    owner,
  });
  const read = (resolvers: HostResolver[]) =>
    hostResolvers({
      routes: [
        {
          destination: "0.0.0.0/0",
          kind: "unicast",
          gateway: "192.0.2.1",
          interface: "eth0",
          table: 254,
          metric: 0,
          origin: "dhcp",
          owner: "dhcp",
        },
      ],
      rules: [],
      resolvers,
      vpns: [],
      incomplete: false,
    });

  it("tells the network's servers from other software's", () => {
    const { network, others } = read([
      resolver(null, ["127.0.0.1"]),
      resolver(
        "eth0",
        ["192.0.2.53"],
        [
          ["home.arpa", false],
          [".", true],
        ],
      ),
      resolver("mvpn0", ["127.77.0.1"], [[".", true]], "masterVpn"),
      resolver(
        "tailscale0",
        ["198.51.100.100"],
        [["tail.example", false]],
        "tailscale",
      ),
      resolver("tun0", ["10.9.0.1"], [["corp.example", true]]),
      resolver(null, ["10.9.0.2"], [["policy.example", true]]),
      resolver("wlan0", ["192.0.2.54"], [["guest.example", false]]),
    ]);
    expect(network).toEqual([
      { address: "192.0.2.53", interface: "eth0" },
      { address: "192.0.2.54", interface: "wlan0" },
    ]);
    expect(others.map(({ owner, names }) => [owner, names])).toEqual([
      ["tailscale", ["tail.example"]],
      ["unknown", ["corp.example"]],
      ["unknown", ["policy.example"]],
    ]);
  });

  it("has none while they cannot be read", () => {
    expect(hostResolvers(null)).toEqual({ network: [], others: [] });
  });
});
