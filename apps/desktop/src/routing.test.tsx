import { describe, expect, it } from "vitest";
import { buttonTag } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { Routing } from "./views/Routing";
import { WireGuardConnect } from "./WireGuardConnect";
import { OpenVpnConnect } from "./OpenVpnConnect";
import type { ProfileRecord } from "./bindings/models";
import {
  DIRECT,
  TUNNEL,
  connectRouting,
  type RoutingPlan,
} from "./routing-plan";

const profile: ProfileRecord = {
  id: "profile",
  name: "Office",
  revision: 3,
  storage: "session",
  summary: {
    protocol: "WireGuard",
    routing: "full",
    peerCount: 1,
    endpoints: ["192.0.2.2:51820"],
    addresses: ["10.8.0.2/32", "fd00::2/128"],
    routes: ["0.0.0.0/0", "::/0"],
    dnsServers: ["10.8.0.1"],
    legacyCrypto: false,
    warnings: [],
  },
};
const split: RoutingPlan = {
  fallback: "direct",
  rules: [
    {
      id: "office",
      name: "<b>Office LAN</b>",
      networks: "10.8.0.9/24",
      exit: "tunnel",
    },
    { id: "idle", name: "Lab", networks: "10.99.0.0/16", exit: null },
  ],
};
const render = (props: Partial<Parameters<typeof Routing>[0]> = {}) =>
  renderToStaticMarkup(
    <Routing
      profiles={[profile]}
      selected={profile}
      onSelect={() => {}}
      onImport={() => {}}
      onDraft={() => {}}
      onSave={() => {}}
      {...props}
    />,
  );

describe("routing map", () => {
  it("invites an import when there is no profile", () => {
    const html = render({ profiles: [], selected: undefined });
    expect(html).toContain("No profile to route yet");
    expect(html).toContain("Import a profile");
  });

  it("shows the profile's own routing before anything is saved", () => {
    const html = render();
    expect(html).toContain("Routing map");
    expect(html).toContain(
      "No saved map. Each VPN uses its profile&#x27;s own routing.",
    );
    // One profile without wires of its own: Tunnel is that profile.
    expect(html).toMatch(/<strong>Tunnel<\/strong><small>Office<\/small>/);
    expect(html).toContain("Peers allow");
    expect(html).not.toContain("Whichever VPN is connected");
    expect(html).not.toContain('aria-label="Profile"');
    expect(html).toContain("Everything else");
    expect(html).toContain("All traffic uses the tunnel.");
    expect(buttonTag(html, "Save routing")).toContain('disabled=""');
    expect(html).not.toContain("Remove saved map");
    expect(html).toContain("Add destination");
  });

  it("describes a draft split map and escapes destination names", () => {
    const html = render({ draft: split });
    expect(html).toContain("Unsaved changes");
    expect(html).toContain("&lt;b&gt;Office LAN&lt;/b&gt;");
    expect(html).not.toContain("<b>Office LAN</b>");
    expect(html).toContain("10.8.0.0/24");
    expect(html).toContain("Not connected, so it has no effect");
    expect(html).toContain(
      "1 network uses the tunnel; everything else goes direct.",
    );
    const save = buttonTag(html, "Save routing");
    expect(save).toContain('data-variant="default"');
    expect(save).not.toContain('disabled=""');
  });

  it("says IPv6 is blocked when the map tunnels the IPv4 Internet only", () => {
    const html = render({
      draft: {
        fallback: "tunnel",
        rules: [
          {
            id: "home",
            name: "Home",
            networks: "192.168.0.0/16",
            exit: "direct",
          },
          { id: "v6", name: "IPv6", networks: "::/0", exit: "direct" },
        ],
      },
    });
    expect(html).toContain(
      "All IPv4 uses the tunnel except 1 network; other IPv6 is blocked.",
    );
    expect(html).toContain("Other IPv6 is blocked while connected");
    expect(html).not.toContain("Every other destination");
  });

  it("lists names apart from networks and states the limits of domain rules", () => {
    const html = render({
      draft: {
        fallback: "tunnel",
        rules: [
          {
            id: "home",
            name: "Home",
            networks: "192.168.0.0/16",
            exit: "direct",
          },
          {
            id: "sites",
            name: "Sites",
            networks: "https://Video.test/watch, *.bank.test",
            exit: "direct",
          },
        ],
      },
    });
    expect(html).toContain(
      "All traffic uses the tunnel except 1 network and 2 domains.",
    );
    expect(html).toContain(
      "All IPv4 and IPv6 traffic, except what goes direct.",
    );
    expect(html).toContain(
      "Only these destinations use your ordinary connection.",
    );
    expect(html).toMatch(/data-kind="network"[^>]*>192\.168\.0\.0\/16</);
    expect(html).toMatch(/data-kind="name"[^>]*>\*\.bank\.test</);
    expect(html).toMatch(/data-kind="name"[^>]*>video\.test</);
    expect(html).toContain("video.test, *.bank.test");
    expect(html).toContain("the path is ignored");
    expect(buttonTag(html, "Save routing")).not.toContain('disabled=""');
    for (const limit of [
      "Limits of domain rules",
      "Only hostnames are matched. URL paths are ignored.",
      "DNS-over-HTTPS, bypass the rules",
      "Firefox&#x27;s canary domain",
      "share a CDN address",
      "flushes the system DNS cache and looks up exact",
      "still resolved through the tunnel&#x27;s DNS",
      "outside the peers&#x27; AllowedIPs is blocked, never sent direct",
    ])
      expect(html).toContain(limit);
    // The limits stay visible without any name in the map.
    expect(render()).toContain("Limits of domain rules");
  });

  it("refuses a name wired to both exits", () => {
    const html = render({
      draft: {
        fallback: "tunnel",
        rules: [
          { id: "a", name: "A", networks: "*.example.com", exit: "direct" },
          { id: "b", name: "B", networks: "example.com", exit: "tunnel" },
        ],
      },
    });
    expect(html).toContain(
      "example.com is also sent direct by “A” as *.example.com.",
    );
    expect(buttonTag(html, "Save routing")).toContain('disabled=""');
  });

  it("blocks saving a map the profile cannot carry", () => {
    const html = render({
      draft: {
        fallback: "direct",
        rules: [
          { id: "far", name: "Far", networks: "10.50.0.0/16", exit: "tunnel" },
        ],
      },
    });
    expect(html).toContain("1 problem to fix before saving");
    expect(html).toContain("must be reached through the tunnel");
    expect(html).toContain("Add DNS as a tunnel destination");
    expect(buttonTag(html, "Save routing")).toContain('disabled=""');
  });

  it("marks a saved map", () => {
    const html = render({
      saved: { fallback: "direct", rules: [split.rules[0]] },
    });
    expect(html).toContain("Saved. Offered each time you connect.");
    expect(html).toContain("Remove saved map");
    expect(html).not.toContain("connected without this map");
  });

  it("says when the connection is not using the saved map", () => {
    const saved = { fallback: "direct" as const, rules: [split.rules[0]] };
    const offered = connectRouting(saved, profile)!;
    expect(offered.destinations).not.toBeNull();
    // Connected before the map was saved, or started outside this window.
    const before = render({ saved, connectedId: "profile", live: null });
    expect(before).toContain("Saved. Not in use yet.");
    expect(before).toContain(
      "Office is connected without this map. Disconnect and connect again to use it.",
    );
    // Connected with other routing chosen in the dialog.
    const other = render({
      saved,
      connectedId: "profile",
      live: { destinations: ["0.0.0.0/0", "::/0"], domains: null },
    });
    expect(other).toContain("connected without this map");

    const used = render({ saved, connectedId: "profile", live: offered });
    expect(used).toContain("Saved. In use now.");
    expect(used).not.toContain("connected without this map");
  });
});

describe("one routing map for several profiles", () => {
  const work: ProfileRecord = {
    ...profile,
    id: "work",
    name: "Work",
    summary: { ...profile.summary, routes: ["10.0.0.0/8"] },
  };
  const japan: ProfileRecord = { ...profile, id: "japan", name: "Japan" };
  const far: ProfileRecord = {
    ...profile,
    id: "far",
    name: "Far",
    summary: { ...profile.summary, routes: ["192.168.0.0/16"] },
  };
  const several = (props: Partial<Parameters<typeof Routing>[0]> = {}) =>
    render({ profiles: [work, japan, far], selected: work, ...props });
  const card = (html: string, exit: string) =>
    html.match(
      new RegExp(
        `class="routing-node routing-exit" data-exit="${exit}"[^]*?class="routing-exit-line">([^<]*)`,
      ),
    )?.[1];

  it("gives every profile an exit and says what each takes", () => {
    const html = several({
      draft: {
        fallback: TUNNEL,
        rules: [
          {
            id: "office",
            name: "Office",
            networks: "10.20.0.0/16, 10.8.0.1",
            exit: "work",
          },
          {
            id: "home",
            name: "Home",
            networks: "192.168.0.0/16",
            exit: DIRECT,
          },
        ],
      },
    });
    expect(html).toContain("<small>Whichever VPN is connected</small>");
    expect(card(html, TUNNEL)).toBe("Used by Japan");
    expect(card(html, "work")).toBe("Only what is wired here");
    expect(card(html, "japan")).toBe("Follows Tunnel");
    expect(card(html, "far")).toBe(
      "The map does not fit. Uses its own routing.",
    );
    // Facts only for a profile with wires of its own.
    expect(html.match(/<dt>Peers allow<\/dt>/g)).toHaveLength(1);
    // Far's misfit is named and does not block: Japan takes Tunnel.
    expect(html).toContain(
      "Far: This profile&#x27;s peers only allow 192.168.0.0/16",
    );
    expect(html).toContain("Unsaved changes");
    expect(buttonTag(html, "Save routing")).not.toContain('disabled=""');
    expect(html).toMatch(/<span class="routing-via">Work<\/span>/);
    expect(html).toContain('aria-label="Profile"');
    expect(html).toContain(
      "2 networks use the tunnel; everything else goes direct.",
    );
  });

  it("shows only the wired and selected exits when there are many profiles", () => {
    const many = Array.from({ length: 8 }, (_, index) => ({
      ...profile,
      id: `server-${index}`,
      name: `Server ${index}`,
    }));
    const html = render({
      profiles: many,
      selected: many[0],
      draft: {
        fallback: TUNNEL,
        rules: [
          {
            id: "lab",
            name: "Lab",
            networks: "10.20.0.0/16",
            exit: "server-5",
          },
        ],
      },
    });
    expect(html).toContain("Show all VPNs");
    for (const [exit, shown] of [
      ["server-0", true],
      ["server-5", true],
      ["server-3", false],
    ] as const)
      expect(
        html.includes(`class="routing-node routing-exit" data-exit="${exit}"`),
      ).toBe(shown);
  });

  it("names the profiles a shared problem concerns", () => {
    const html = several({
      profiles: [far, { ...far, id: "far2", name: "Far 2" }],
      selected: far,
      draft: { fallback: TUNNEL, rules: [] },
    });
    expect(html).toContain(
      "Far, Far 2: This profile&#x27;s peers only allow 192.168.0.0/16",
    );
    expect(html).toContain("1 problem to fix before saving");
    expect(buttonTag(html, "Save routing")).toContain('disabled=""');
  });

  it("shows a profile that is not on the map and one the map does not fit", () => {
    const map = {
      fallback: DIRECT,
      rules: [
        {
          id: "office",
          name: "Office",
          networks: "10.20.0.0/16, 10.8.0.1",
          exit: "work",
        },
        { id: "lab", name: "Lab", networks: "10.8.0.0/24", exit: TUNNEL },
      ],
    };
    const own = several({
      saved: { ...map, rules: [map.rules[0]] },
      selected: japan,
    });
    expect(card(own, "japan")).toBe("Not on the map. Uses its own routing.");
    expect(own).toContain(
      "Japan is not on the map. It connects with the profile&#x27;s own routing.",
    );
    expect(own).toContain("Saved. Offered each time you connect.");

    const misfit = several({ saved: map, selected: far });
    expect(misfit).toContain(
      "The map does not fit Far, so it connects with the profile&#x27;s own routing.",
    );
    expect(misfit).toMatch(
      /routing-misfit[^]*10\.8\.0\.0\/24 is outside the networks/,
    );
    expect(misfit).not.toContain("Through the tunnel");
  });
});

describe("saved routing map in the connection review", () => {
  it("preselects a valid WireGuard map and lists its destinations", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{ destinations: ["10.8.0.0/24"], domains: null }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="map" selected=""');
    expect(html).toContain("10.8.0.0/24");
    expect(html).toContain("From your routing map");
    expect(html).not.toContain("Domain rules:");
  });

  it("says how many domain patterns go to each exit", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{
          destinations: ["10.8.0.0/24"],
          domains: {
            tunnel: ["*.stream.test", "video.test"],
            direct: ["bank.test"],
            fixed: ["10.8.0.0/24"],
          },
        }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain(
      "Domain rules: 2 patterns through the tunnel, 1 pattern direct.",
    );
  });

  it("withholds a map that does not fit and keeps profile routing selected", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{ destinations: null, domains: null }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).not.toContain('value="map"');
    expect(html).toContain('value="profile" selected=""');
    expect(html).toContain("Your routing map does not fit this profile");
  });

  it("preselects a valid OpenVPN map instead of the manual destination field", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={{
          profile,
          remotes: [
            {
              endpoint: "192.0.2.2:1194",
              transport: "UDP",
              requiresBootstrapDns: false,
            },
          ],
          requiresPassword: false,
          staticChallenge: null,
        }}
        routing={{
          destinations: ["10.20.0.0/16"],
          domains: { tunnel: [], direct: ["video.test"], fixed: [] },
        }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="map" selected=""');
    expect(html).toContain("10.20.0.0/16");
    expect(html).not.toContain("<textarea");
    expect(html).not.toContain("Full tunnel requires server support");
    expect(html).toContain("Domain rules: 1 pattern direct.");
  });
});
