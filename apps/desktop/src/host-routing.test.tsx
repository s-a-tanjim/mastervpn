import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  HostNetwork,
  HostRoute,
  HostRule,
  ProfileSummary,
} from "./bindings/models";
import { HostRouting, hostEntries } from "./host-routes";
import { compileRouting, type RoutingPlan } from "./routing-plan";
import { HostRoutes, NowAndAfter, routesToShow } from "./views/HostRouting";

const route = (
  destination: string,
  iface: string,
  rest: Partial<HostRoute> = {},
): HostRoute => ({
  destination,
  kind: "unicast",
  gateway: null,
  interface: iface,
  table: 0,
  metric: 0,
  origin: "kernel",
  owner: "kernel",
  ...rest,
});
const gateway = route("0.0.0.0/0", "eth0", {
  gateway: "192.0.2.1",
  origin: "dhcp",
  owner: "dhcp",
});
const routing = (routes: HostRoute[], rest: Partial<HostNetwork> = {}) =>
  new HostRouting({
    routes,
    rules: [],
    resolvers: [],
    vpns: [],
    incomplete: false,
    ...rest,
  });
const cells = (html: string) =>
  [...html.matchAll(/<tr[^>]*>(.*?)<\/tr>/g)].map(([, row]) =>
    row
      .replace(/<[^>]+>/g, "|")
      .split("|")
      .filter(Boolean),
  );

describe("this computer", () => {
  const render = (host: HostRouting) =>
    renderToStaticMarkup(
      <HostRoutes
        id="panel"
        entries={hostEntries(host)}
        incomplete={host.host.incomplete}
      />,
    );

  it("shows one line per route with its owner as a tag", () => {
    const html = render(
      routing([
        gateway,
        route("172.17.0.0/16", "docker0", { owner: "docker" }),
        route("10.0.0.0/8", "<b>eth1</b>", { owner: "networkManager" }),
      ]),
    );
    expect(cells(html)).toEqual([
      ["Default", "eth0 · 192.0.2.1", "DHCP"],
      ["10.0.0.0/8", "&lt;b&gt;eth1&lt;/b&gt;", "NetworkManager"],
      ["172.17.0.0/16", "docker0", "Docker"],
    ]);
    expect(html).not.toContain("Incomplete");
  });

  it("has nothing to open when the card already says it all", () => {
    const rules: HostRule[] = [
      {
        priority: 32766,
        ipv6: false,
        action: "lookup",
        table: 0,
        goto: null,
        inverted: false,
        mark: null,
        destination: null,
        limited: false,
        suppressPrefixLength: null,
        owner: "kernel",
      },
    ];
    const other = route("172.17.0.0/16", "docker0");
    expect(routesToShow(routing([gateway], { rules }))).toBeNull();
    expect(routesToShow(routing([gateway, other], { rules }))).not.toBeNull();
    // Without policy rules the card has no gateway of its own.
    expect(routesToShow(routing([gateway]))).not.toBeNull();
    expect(routesToShow(routing([]))).toBeNull();
  });

  it("folds a long list and says when something is missing", () => {
    const many = Array.from({ length: 12 }, (_, index) =>
      route(`10.${index}.0.0/16`, `eth${index + 1}`),
    );
    const html = render(routing([gateway, ...many], { incomplete: true }));
    expect(cells(html)).toHaveLength(7);
    expect(html).toContain('aria-label="Show all 12"');
    expect(html).toContain("Incomplete");
  });
});

describe("now and after Connect", () => {
  const summary: ProfileSummary = {
    protocol: "WireGuard",
    routing: "full",
    peerCount: 1,
    endpoints: [],
    addresses: ["10.8.0.2/32", "fd00::2/128"],
    routes: ["0.0.0.0/0", "::/0"],
    dnsServers: [],
    legacyCrypto: false,
    warnings: [],
  };
  const render = (plan: RoutingPlan, connected = false) =>
    renderToStaticMarkup(
      <NowAndAfter
        routing={routing([gateway])}
        map={plan}
        compiled={compileRouting(plan, summary)}
        allowLan={false}
        others={[]}
        connected={connected}
      />,
    );
  const plan: RoutingPlan = {
    fallback: "direct",
    rules: [
      { id: "home", name: "Home", networks: "192.168.1.0/24", exit: "direct" },
      {
        id: "office",
        name: "<i>Office</i>",
        networks: "10.1.0.0/16, 10.3.0.0/16, 10.5.0.0/16, example.com",
        exit: "tunnel",
      },
    ],
  };

  it("lists changed destinations first, and names without a lookup", () => {
    const html = render(plan);
    expect(cells(html)).toEqual([
      ["Destination", "Now", "After Connect"],
      [
        "&lt;i&gt;Office&lt;/i&gt;",
        "10.1.0.0/16, 10.3.0.0/16 +1",
        "eth0 · 192.0.2.1",
        "Tunnel",
      ],
      [
        "&lt;i&gt;Office&lt;/i&gt;",
        "example.com",
        "–",
        "Not looked up",
        "Tunnel",
      ],
      ["Home", "192.168.1.0/24", "eth0 · 192.0.2.1", "Direct"],
      ["Everything else", "IPv4", "eth0 · 192.0.2.1", "Direct"],
    ]);
    expect(html.match(/data-changed/g)).toHaveLength(2);
  });

  it("folds unchanged rows once there are many", () => {
    const direct = Array.from({ length: 8 }, (_, index) => ({
      id: `d${index}`,
      name: `Direct ${index}`,
      networks: `198.51.100.${index}`,
      exit: "direct" as const,
    }));
    const html = render({ ...plan, rules: [...plan.rules, ...direct] });
    expect(cells(html)).toHaveLength(3);
    expect(html).toContain("+10");
    expect(html).toContain('aria-label="Show all 12"');
  });

  it("does not call the way without a session the present one", () => {
    expect(cells(render(plan, true))[0]).toEqual([
      "Destination",
      "Without VPN",
      "After Connect",
    ]);
  });
});
