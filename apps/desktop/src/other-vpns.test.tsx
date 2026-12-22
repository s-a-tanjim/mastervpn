import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  HostNetwork,
  HostResolver,
  HostVpn,
  KnownVpn,
} from "./bindings/models";
import {
  claimedNames,
  loadBlockedVpns,
  otherVpns,
  storeReachable,
  vpnConflict,
  wantedUnattended,
  wantedVpns,
  type BlockedVpns,
} from "./other-vpns";
import { failureLabel } from "./connection";
import { OtherVpnExit, OtherVpnRow } from "./views/OtherVpns";

const vpn = (
  name: string,
  program: HostVpn["program"] = "unknown",
  everything = false,
): HostVpn => ({
  interface: name,
  program,
  destinations: ["198.51.100.0/24"],
  everything,
  tooWide: false,
});
const host = (
  vpns: HostVpn[],
  resolvers: HostResolver[] = [],
): HostNetwork => ({
  routes: [],
  rules: [
    {
      priority: 0,
      ipv6: false,
      action: "lookup",
      table: 255,
      goto: null,
      inverted: false,
      mark: null,
      destination: null,
      limited: false,
      suppressPrefixLength: null,
      owner: "kernel",
    },
  ],
  resolvers,
  vpns,
  incomplete: false,
});

beforeEach(() => {
  const stored = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => stored.set(key, value),
  });
});

describe("other VPNs", () => {
  it("are named after their program and reachable unless switched off", () => {
    const network = host([vpn("tailscale0", "tailscale"), vpn("wg0")]);
    const [tailscale, unknown] = otherVpns(network, [], true);
    expect(tailscale).toMatchObject({
      name: "Tailscale",
      managedBy: "Managed by Tailscale",
      reachable: true,
    });
    expect(unknown).toMatchObject({
      name: "Other VPN (wg0)",
      managedBy: "Managed by another program",
    });
    storeReachable(tailscale, false, network.vpns);
    expect(loadBlockedVpns()).toEqual(["tailscale"]);
    // By program, whatever its interface is called next time.
    const renamed = host([vpn("tailscale1", "tailscale"), vpn("wg0")]);
    expect(wantedVpns(otherVpns(renamed, loadBlockedVpns(), true))).toEqual([
      "wg0",
    ]);
    expect(storeReachable(tailscale, true, network.vpns)).toEqual([]);
  });

  it("are all blocked by a damaged list, until each is allowed again", () => {
    const network = host([vpn("tailscale0", "tailscale"), vpn("wg0")]);
    for (const damaged of ["{", '"wg0"', "null", "[1]", '["wg0", null]']) {
      localStorage.setItem("mastervpn.blockedVpns", damaged);
      expect(loadBlockedVpns()).toBeNull();
      expect(wantedVpns(otherVpns(network, null, true))).toEqual([]);
    }
    expect(storeReachable(network.vpns[1], true, network.vpns)).toEqual([
      "tailscale",
    ]);
    expect(loadBlockedVpns()).toEqual(["tailscale"]);
  });

  it("stay blocked for an automatic connection until seen and left reachable", () => {
    const network = host([
      vpn("tailscale0", "tailscale"),
      vpn("wg0"),
      vpn("wg1"),
      vpn("new0"),
    ]);
    const known: KnownVpn[] = [
      { program: "tailscale", interface: "tailscale0", reachable: true },
      { program: "unknown", interface: "wg0", reachable: false },
      { program: "unknown", interface: "wg1", reachable: true },
      // Seen as another program's.
      { program: "twingate", interface: "new0", reachable: true },
    ];
    const wanted = (blocked: BlockedVpns, seen = known, supported = true) =>
      wantedUnattended(network, blocked, seen, supported);
    expect(wanted([])).toEqual(["tailscale0", "wg1"]);
    expect(wanted(["tailscale"])).toEqual(["wg1"]);
    expect(wanted(null)).toEqual([]);
    expect(wanted([], [])).toEqual([]);
    expect(wanted([], known, false)).toEqual([]);
    expect(wantedUnattended(null, [], known, true)).toEqual([]);
    // Left reachable before its networks grew.
    const [tailscale, ...others] = network.vpns;
    const grown = host([{ ...tailscale, tooWide: true }, ...others]);
    expect(wantedUnattended(grown, [], known, true)).toEqual(["wg1"]);
  });

  it("under a number macOS gives out again stay blocked automatically", () => {
    const known: KnownVpn[] = [
      { program: "unknown", interface: "utun4", reachable: true },
    ];
    expect(wantedUnattended(host([vpn("utun4")]), [], known, true)).toEqual([]);
  });

  it("are asked for only as far as the controller takes them", () => {
    const many = host(["a", "b", "c", "d", "e"].map((name) => vpn(name)));
    expect(wantedVpns(otherVpns(many, ["interface:a"], true))).toEqual([
      "b",
      "c",
      "d",
      "e",
    ]);
    expect(otherVpns(many, [], true)[4].reachable).toBe(false);
    expect(wantedVpns(otherVpns(many, [], false))).toEqual([]);
  });

  it("are never asked for when too wide, nor take another's place", () => {
    const [wide, ...rest] = ["a", "b", "c", "d", "e"].map((name) => vpn(name));
    const all = otherVpns(
      host([{ ...wide, tooWide: true }, ...rest]),
      [],
      true,
    );
    expect(all[0]).toMatchObject({ wanted: false, reachable: false });
    expect(wantedVpns(all)).toEqual(["b", "c", "d", "e"]);
    expect(loadBlockedVpns()).toEqual([]);
  });

  it("show what the session holds, not the choice made since", () => {
    const [shown, late] = otherVpns(
      host([vpn("wg0"), vpn("wg1")]),
      ["interface:wg0"],
      true,
      [
        {
          interface: "wg0",
          program: "unknown",
          reachable: true,
          changed: true,
          nameCount: 1,
          names: ["corp.example.com"],
        },
      ],
    );
    expect(shown).toMatchObject({
      wanted: false,
      reachable: true,
      changed: true,
      claimed: { names: ["corp.example.com"], count: 1 },
    });
    expect(late).toMatchObject({ wanted: true, reachable: false });
    expect(late.claimed).toBeUndefined();
  });
});

describe("conflicts", () => {
  const resolver = (
    name: string | null,
    owner: HostResolver["owner"],
    domain: string,
  ): HostResolver => ({
    interface: name,
    servers: [],
    domains: [{ name: domain, routeOnly: true }],
    owner,
  });

  it("are what the controller refuses, in the same words", () => {
    expect(vpnConflict(null, true)).toBeNull();
    expect(
      vpnConflict(host([vpn("tailscale0", "tailscale")]), true),
    ).toBeNull();
    const exitNode = vpnConflict(
      host([vpn("tailscale0", "tailscale", true)]),
      true,
    );
    expect(failureLabel(exitNode!)).toBe(
      "Tailscale exit node is on. Turn it off to connect.",
    );
    const dns = (...of: Parameters<typeof resolver>) =>
      vpnConflict(host([], [resolver(...of)]), true);
    expect(dns("tailscale0", "tailscale", ".")).toBe("tailscaleDns");
    expect(dns("wg0", "unknown", ".")).toBe("otherDns");
    expect(dns("tailscale0", "tailscale", "ts.net")).toBeNull();
    expect(dns("mvpn0123456789a", "masterVpn", ".")).toBeNull();
  });

  it("come from the reader on systems without policy rules", () => {
    const mac: HostNetwork = {
      ...host([], [resolver("utun4", "unknown", ".")]),
      rules: [],
    };
    expect(vpnConflict(mac, true)).toBeNull();
    const refused: HostNetwork = { ...mac, conflict: "otherDns" };
    expect(vpnConflict(refused, true)).toBe("otherDns");
    expect(
      failureLabel(
        vpnConflict({ ...mac, conflict: "otherVpnInternet" }, true)!,
      ),
    ).toBe(
      "Another VPN carries your Internet traffic. Turn it off to connect.",
    );
    // A controller without the feature connects beside it.
    expect(vpnConflict(refused, false)).toBeNull();
  });
});

describe("the exit", () => {
  it("says once that a session needs a new connection, beside its state", () => {
    const html = renderToStaticMarkup(
      <OtherVpnExit
        vpn={{
          ...otherVpns(host([vpn("wg0")]), [], true, [])[0],
          changed: true,
        }}
        claimed={claimedNames([])}
        lit={false}
        connected
        onReachable={() => {}}
      />,
    );
    expect(html).toContain(
      '<span class="routing-tag">Blocked while connected</span>' +
        '<span class="routing-tag">Routes changed</span><small>Reconnect to apply</small></p>',
    );
  });

  const render = (blocked: string[], supported = true) =>
    renderToStaticMarkup(
      <OtherVpnExit
        vpn={otherVpns(host([vpn("wg0")]), blocked, supported)[0]}
        claimed={claimedNames(["corp.example.com", "100.51.198.in-addr.arpa"])}
        lit={false}
        connected={false}
        onReachable={supported ? () => {} : undefined}
      />,
    );

  it("is read-only but for the switch", () => {
    const html = render([]);
    expect(html).toContain("Other VPN (wg0)</strong>");
    expect(html).toContain("<small>Managed by another program</small>");
    expect(html).toContain('aria-checked="true"');
    expect(html).toContain("corp.example.com");
    expect(html).not.toContain("Blocked while connected");
    expect(render(["interface:wg0"])).toContain("Blocked while connected");
  });

  it("cannot be switched on when too wide, and says so in one tag", () => {
    const [wide] = otherVpns(
      host([{ ...vpn("wg0"), tooWide: true }]),
      [],
      true,
    );
    const exit = (onReachable?: () => void) =>
      renderToStaticMarkup(
        <OtherVpnExit
          vpn={wide}
          claimed={claimedNames([])}
          lit={false}
          connected={false}
          onReachable={onReachable}
        />,
      );
    const html = exit(() => {});
    expect(html).toMatch(/<button[^>]*aria-checked="false"[^>]*disabled=""/);
    expect(html).toContain('data-path="blocked"');
    expect(html.match(/routing-tag"/g)).toHaveLength(1);
    expect(html).toContain('<span class="routing-tag">Too wide</span>');
    // Without the switch the tag would explain nothing.
    expect(exit()).toContain("Blocked while connected");
  });

  it("counts the names a session could not list", () => {
    const names = ["a.example.com", "b.example.com", "c.example.com"];
    const [wg0] = otherVpns(host([vpn("wg0")]), [], true);
    const claimed = { names, count: 128 };
    const html = renderToStaticMarkup(
      <>
        <OtherVpnExit vpn={wg0} claimed={claimed} lit={false} connected />
        <OtherVpnRow
          vpn={wg0}
          claimed={claimed}
          path="other"
          via="Own exit"
          lit={false}
          open
          onToggle={() => {}}
        />
      </>,
    );
    expect(html).toContain("a.example.com, b.example.com +126");
    expect(html).toMatch(/data-kind="name"[^>]*>c\.example\.com</);
    expect(html).toContain(">+125</li>");
  });

  it("has no switch where the controller cannot keep it reachable", () => {
    const html = render([], false);
    expect(html).not.toContain('role="switch"');
    expect(html).toContain("Blocked while connected");
  });
});
