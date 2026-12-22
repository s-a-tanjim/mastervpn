import { describe, expect, it } from "vitest";
import type { HostConnection, HostIpEdit } from "./bindings/models";
import {
  changeOf,
  clock,
  draftOf,
  placeProblems,
  withoutEdited,
} from "./host-edit";
import type { HostEntry } from "./host-routes";

const values = (rest: Partial<HostIpEdit> = {}): HostIpEdit => ({
  routes: [],
  neverDefault: false,
  metric: null,
  dnsServers: [],
  ignoreAutoDns: false,
  searchDomains: [],
  ...rest,
});
const settings = (rest: Partial<HostIpEdit> = {}) => ({
  values: values(rest),
  fixedRoutes: [],
  fixedGateway: false,
});
const route = (destination: string, gateway: string | null = null) => ({
  destination,
  gateway,
  metric: null,
});
const office: HostConnection = {
  id: "office",
  name: "Office",
  interface: "eth0",
  ipv4: settings({
    routes: [route("10.1.0.0/16", "192.0.2.1")],
    dnsServers: ["203.0.113.53"],
    searchDomains: ["example.com"],
  }),
  ipv6: settings({
    routes: [route("2001:db8:7::/48")],
    metric: 600,
    dnsServers: ["2001:db8::53"],
    searchDomains: ["example.com", "example.test"],
  }),
};

describe("a connection's draft", () => {
  it("shows both IP versions as one and sends nothing until it differs", () => {
    const draft = draftOf(office);
    expect(draft).toMatchObject({
      metric: null,
      neverDefault: false,
      onlyTheseDns: false,
      dnsServers: "203.0.113.53, 2001:db8::53",
      searchDomains: "example.com, example.test",
    });
    expect(draft.routes.map(({ destination }) => destination)).toEqual([
      "10.1.0.0/16",
      "2001:db8:7::/48",
    ]);
    expect(changeOf(office, draft).change).toBeNull();
  });

  it("splits back by address and leaves an untouched IP version out", () => {
    const draft = draftOf(office);
    const { change, routes } = changeOf(office, {
      ...draft,
      routes: [
        ...draft.routes,
        { key: "new", destination: " 10.9.0.0/16 ", gateway: "", metric: "50" },
      ],
      dnsServers: "198.51.100.53 2001:db8::53",
    });
    expect(change).toEqual({
      id: "office",
      ipv4: values({
        routes: [
          route("10.1.0.0/16", "192.0.2.1"),
          { ...route("10.9.0.0/16"), metric: 50 },
        ],
        dnsServers: ["198.51.100.53"],
        searchDomains: ["example.com"],
      }),
      ipv6: null,
    });
    expect(routes).toEqual({ ipv4: ["ipv4:0", "new"], ipv6: ["ipv6:0"] });
  });

  it("sets a shared field in both and keeps each one's own domains", () => {
    const { change } = changeOf(office, {
      ...draftOf(office),
      metric: "50",
      neverDefault: true,
      searchDomains: "example.com, example.test, lan",
    });
    expect(change?.ipv4).toMatchObject({ metric: 50, neverDefault: true });
    expect(change?.ipv6).toMatchObject({ metric: 50, neverDefault: true });
    expect(change?.ipv4?.searchDomains).toEqual(["example.com", "lan"]);
    expect(change?.ipv6?.searchDomains).toEqual([
      "example.com",
      "example.test",
    ]);
  });

  it("hands an address of a missing IP version to the controller to refuse", () => {
    const only4 = { ...office, ipv6: null };
    const draft = draftOf(only4);
    const { change } = changeOf(only4, {
      ...draft,
      routes: [
        { key: "new", destination: "2001:db8::/32", gateway: "", metric: "" },
      ],
    });
    expect(change?.ipv4?.routes).toEqual([route("2001:db8::/32")]);
  });

  it("refuses a metric that is not one before anything is sent", () => {
    for (const metric of ["-1", "1.5", "65536", "1e3", "x"]) {
      const { problems } = changeOf(office, { ...draftOf(office), metric });
      expect(problems).toEqual([
        {
          connection: "office",
          field: "metric",
          route: null,
          reason: "invalid",
        },
      ]);
    }
  });
});

it("puts a refusal at the route it is about", () => {
  const draft = draftOf(office);
  const change = changeOf(office, {
    ...draft,
    routes: [
      draft.routes[1],
      { key: "new", destination: "0.0.0.0/0", gateway: "", metric: "" },
    ],
  });
  expect(
    placeProblems(
      [
        {
          connection: "office",
          ipv6: false,
          field: "route",
          index: 0,
          reason: "defaultRoute",
        },
      ],
      new Map([["office", change]]),
    ),
  ).toEqual([
    {
      connection: "office",
      field: "route",
      route: "new",
      reason: "defaultRoute",
    },
  ]);
});

it("lists a connection's own static routes once, and others' as they were", () => {
  const entry = (
    destination: string,
    iface: string,
    owner: "static" | "docker" | "dhcp",
  ): HostEntry => ({
    destination,
    marked: false,
    answer: {
      kind: "via",
      route: {
        destination,
        kind: "unicast",
        gateway: null,
        interface: iface,
        table: 254,
        metric: 0,
        origin: "static",
        owner,
      },
    },
  });
  const others = [
    entry("10.1.0.0/16", "eth0", "static"),
    entry("10.1.0.0/16", "eth1", "static"),
    entry("10.1.0.0/16", "eth0", "dhcp"),
    entry("172.17.0.0/16", "docker0", "docker"),
  ];
  expect(withoutEdited({ defaults: [], others }, [office]).others).toEqual(
    others.slice(1),
  );
  expect(withoutEdited({ defaults: [], others }, []).others).toEqual(others);
});

it("counts down in minutes", () => {
  expect([300, 61, 9, 0].map(clock)).toEqual(["5:00", "1:01", "0:09", "0:00"]);
});
