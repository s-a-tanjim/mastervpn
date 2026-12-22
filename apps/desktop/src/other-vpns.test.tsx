import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { HostNetwork, HostResolver, HostVpn } from "./bindings/models";
import {
  loadBlockedVpns,
  otherVpns,
  storeReachable,
  vpnConflict,
  wantedVpns,
} from "./other-vpns";
import { failureLabel } from "./connection";
import { OtherVpnExit } from "./views/OtherVpns";

const vpn = (
  name: string,
  program: HostVpn["program"] = "unknown",
  everything = false,
): HostVpn => ({
  interface: name,
  program,
  destinations: ["198.51.100.0/24"],
  everything,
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
    storeReachable(tailscale, false);
    expect(loadBlockedVpns()).toEqual(["tailscale"]);
    // By program, whatever its interface is called next time.
    const renamed = host([vpn("tailscale1", "tailscale"), vpn("wg0")]);
    expect(wantedVpns(otherVpns(renamed, loadBlockedVpns(), true))).toEqual([
      "wg0",
    ]);
    expect(storeReachable(tailscale, true)).toEqual([]);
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
        },
      ],
    );
    expect(shown).toMatchObject({
      wanted: false,
      reachable: true,
      changed: true,
    });
    expect(late).toMatchObject({ wanted: true, reachable: false });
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
    expect(vpnConflict(null)).toBeNull();
    expect(vpnConflict(host([vpn("tailscale0", "tailscale")]))).toBeNull();
    const exitNode = vpnConflict(host([vpn("tailscale0", "tailscale", true)]));
    expect(failureLabel(exitNode!)).toBe(
      "Tailscale exit node is on. Turn it off to connect.",
    );
    const dns = (...of: Parameters<typeof resolver>) =>
      vpnConflict(host([], [resolver(...of)]));
    expect(dns("tailscale0", "tailscale", ".")).toBe("tailscaleDns");
    expect(dns("wg0", "unknown", ".")).toBe("otherDns");
    expect(dns("tailscale0", "tailscale", "ts.net")).toBeNull();
    expect(dns("mvpn0123456789a", "masterVpn", ".")).toBeNull();
  });

  it("are not guessed on systems without policy rules", () => {
    const mac = { ...host([], [resolver("utun4", "unknown", ".")]), rules: [] };
    expect(vpnConflict(mac)).toBeNull();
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
        names={[]}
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
        names={["corp.example.com"]}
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

  it("has no switch where the controller cannot keep it reachable", () => {
    const html = render([], false);
    expect(html).not.toContain('role="switch"');
    expect(html).toContain("Blocked while connected");
  });
});
