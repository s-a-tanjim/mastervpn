import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buttonTag, roleTags } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { ALL_FEATURES } from "./connection";
import { RoutingMapReview } from "./RoutingMapReview";
import { LensBar } from "./views/LensBar";
import { Routing } from "./views/Routing";
import { RuleEntries } from "./views/RoutingEntries";
import { GroupsPanel, Overlaps } from "./views/RoutingGroups";
import { WireGuardConnect } from "./WireGuardConnect";
import { OpenVpnConnect } from "./OpenVpnConnect";
import type { ProfileRecord, SessionDns } from "./bindings/models";
import { DEFAULT_DNS } from "./dns-settings";
import {
  NO_DNS_ROUTES,
  DIRECT,
  MAX_RULE_GROUPS,
  TUNNEL,
  builtinGroups,
  checkMap,
  connectRouting,
  projectMap,
  compileRouting,
  type RoutingMap,
  type RoutingPlan,
  BLOCKED,
  lookedUpThroughTunnel,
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
      features={ALL_FEATURES}
      onSelect={() => {}}
      onImport={() => {}}
      onDraft={() => {}}
      onSave={() => {}}
      onDns={() => {}}
      host={null}
      others={[]}
      onReachable={() => {}}
      {...props}
      dns={props.dns ?? DEFAULT_DNS}
    />,
  );

/** A marked-up fragment as its text, one space between its parts. */
const text = (markup: string) =>
  markup
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
/** The "When you connect" card. */
const outcome = (html: string) => html.slice(html.indexOf("When you connect"));
/** What each exit takes without listing it, as the breakdown's tags say. */
const scopes = (html: string) =>
  [...html.matchAll(/data-scope="(tunnel|direct)"[^>]*>([^<]+)</g)].map(
    ([, exit, tag]) => `${exit}: ${tag}`,
  );
/** The header's tags: whether the map is saved, changed or in use. */
const state = (html: string) =>
  text(html.match(/class="routing-state[^"]*"[^>]*>([^]*?)<\/p>/)?.[1] ?? "");

describe("routing map", () => {
  it("invites an import when there is no profile", () => {
    const html = render({ profiles: [], selected: undefined });
    expect(html).toContain("No profile to route yet");
    expect(html).toContain("Import a profile");
  });

  it("shows the profile's own routing before anything is saved", () => {
    const html = render();
    expect(html).toContain("Routing map");
    expect(state(html)).toBe("No saved map");
    // One profile without wires of its own: Tunnel is that profile.
    expect(html).toMatch(/<strong>Tunnel<\/strong><small>Office<\/small>/);
    expect(html).toContain("Peers allow");
    expect(html).not.toContain("Whichever VPN is connected");
    expect(html).not.toContain('aria-label="Profile"');
    expect(html).toContain("Everything else");
    // Nothing goes direct, so only the tunnel has a column.
    expect(scopes(html)).toEqual(["tunnel: All traffic"]);
    expect(outcome(html)).not.toContain(">Direct<");
    expect(buttonTag(html, "Save")).toContain('disabled=""');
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
    expect(outcome(html)).toMatch(/data-kind="network"[^>]*>10\.8\.0\.0\/24</);
    expect(scopes(html)).toEqual(["direct: Everything else"]);
    const save = buttonTag(html, "Save");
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
    // One tag stands for the IPv4 networks around the one sent direct.
    expect(scopes(html)).toEqual(["tunnel: All IPv4"]);
    const shown = outcome(html);
    expect(shown.match(/data-kind="network"/g)).toHaveLength(1);
    expect(shown).toMatch(/data-kind="network"[^>]*>192\.168\.0\.0\/16</);
    expect(shown).toContain("Other IPv6 blocked");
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
    expect(scopes(html)).toEqual(["tunnel: All traffic"]);
    const shown = outcome(html);
    expect(shown.match(/data-kind="network"/g)).toHaveLength(1);
    expect(shown.match(/data-kind="name"/g)).toHaveLength(2);
    expect(shown).toMatch(/data-kind="network"[^>]*>192\.168\.0\.0\/16</);
    expect(shown).toMatch(/data-kind="name"[^>]*>\*\.bank\.test</);
    expect(shown).toMatch(/data-kind="name"[^>]*>video\.test</);
    expect(html).toContain("video.test, *.bank.test");
    expect(html).toContain("the path is ignored");
    expect(buttonTag(html, "Save")).not.toContain('disabled=""');
    for (const limit of [
      "Limits of domain rules",
      "Only hostnames are matched. URL paths are ignored.",
      "Block app DNS stops well-known DNS-over-HTTPS services",
      "share a CDN address",
      "flushes the system DNS cache and looks up exact",
      "outside the peers&#x27; AllowedIPs is blocked, never sent direct",
    ])
      expect(html).toContain(limit);
    expect(html).not.toContain("resolved through the tunnel&#x27;s DNS");
    const unblocked = render({ dns: { ...DEFAULT_DNS, blockAppDns: false } });
    expect(unblocked).toContain("DNS-over-HTTPS, bypass the rules");
    expect(unblocked).toContain("Firefox&#x27;s canary domain");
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
    expect(buttonTag(html, "Save")).toContain('disabled=""');
  });

  it("blocks saving a map the profile cannot carry", () => {
    const bare = {
      ...profile,
      summary: { ...profile.summary, dnsServers: [] },
    };
    const draft = {
      fallback: "direct" as const,
      rules: [
        { id: "far", name: "Far", networks: "10.50.0.0/16", exit: "tunnel" },
      ],
    };
    const html = render({ profiles: [bare], selected: bare, draft });
    expect(state(html)).toBe("1 problem");
    expect(html).toContain("This profile has no DNS server.");
    expect(buttonTag(html, "Save")).toContain('disabled=""');
    // The fix opens the profile, when the page can.
    expect(html).not.toContain(">Edit profile</button>");
    expect(
      render({
        profiles: [bare],
        selected: bare,
        draft,
        onEditProfile: () => {},
      }),
    ).toContain(">Edit profile</button>");
    // The profile's DNS server no longer needs a destination of its own.
    expect(render({ draft })).not.toContain("problem to fix");
  });

  it("lets only names use the tunnel", () => {
    const html = render({
      draft: {
        fallback: "direct",
        rules: [
          {
            id: "sites",
            name: "Sites",
            networks: "example.com",
            exit: "tunnel",
          },
        ],
      },
    });
    expect(html).toContain("Unsaved changes");
    const shown = outcome(html);
    expect(shown.match(/data-kind="[a-z]+"/g)).toHaveLength(1);
    expect(shown).toMatch(/data-kind="name"[^>]*>example\.com</);
    expect(scopes(html)).toEqual(["direct: Everything else"]);
    expect(buttonTag(html, "Save")).not.toContain('disabled=""');
  });

  it("marks a saved map", () => {
    const html = render({
      saved: { fallback: "direct", rules: [split.rules[0]] },
    });
    expect(state(html)).toBe("Saved");
    expect(html).toContain("Remove saved map");
    expect(html).not.toContain("connected without this map");
  });

  it("says when the connection is not using the saved map", () => {
    const saved = { fallback: "direct" as const, rules: [split.rules[0]] };
    const offered = connectRouting(saved, profile, ALL_FEATURES)!;
    expect(offered.destinations).not.toBeNull();
    // Connected before the map was saved, or started outside this window.
    const before = render({ saved, connectedId: "profile", live: null });
    expect(state(before)).toBe("Saved Not in use yet");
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
    expect(state(used)).toBe("Saved In use");
    expect(used).not.toContain("connected without this map");
  });
});

describe("the question on the routing map", () => {
  const lensBar = (question: string) =>
    renderToStaticMarkup(
      <LensBar
        lens="traffic"
        onLens={() => {}}
        question={question}
        onQuestion={() => {}}
        line={null}
      />,
    );

  it("is an icon until it is opened", () => {
    const html = render();
    expect(html).toMatch(
      /<button[^>]*aria-label="Where does this go\?"[^>]*aria-expanded="false"/,
    );
    expect(html).not.toContain('type="search"');
  });

  it("is open while something is asked", () => {
    const html = lensBar("example.com");
    expect(html).toContain('aria-expanded="true"');
    expect(html).toMatch(/<input[^>]*type="search"[^>]*value="example\.com"/);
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
    summary: {
      ...profile.summary,
      routes: ["192.168.0.0/16"],
      dnsServers: ["192.168.0.1"],
    },
  };
  const several = (props: Partial<Parameters<typeof Routing>[0]> = {}) =>
    render({ profiles: [work, japan, far], selected: work, ...props });
  const card = (html: string, exit: string) =>
    text(
      html.match(
        new RegExp(
          `class="routing-node routing-exit" data-exit="${exit}"[^]*?class="routing-exit-line">([^]*?)</p>`,
        ),
      )?.[1] ?? "",
    );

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
    expect(card(html, "far")).toBe("Does not fit Own routing");
    // Facts only for a profile with wires of its own.
    expect(html.match(/<dt>Peers allow<\/dt>/g)).toHaveLength(1);
    // Far's misfit is named and does not block: Japan takes Tunnel.
    expect(html).toContain(
      "Far: This profile&#x27;s peers only allow 192.168.0.0/16",
    );
    expect(html).toContain("Unsaved changes");
    expect(buttonTag(html, "Save")).not.toContain('disabled=""');
    expect(html).toMatch(/<span class="routing-via"[^>]*>Work<\/span>/);
    expect(html).toContain('aria-label="Profile"');
    expect(
      [...outcome(html).matchAll(/data-kind="network"[^>]*>([^<]+)</g)].map(
        ([, network]) => network,
      ),
    ).toEqual(["10.8.0.1/32", "10.20.0.0/16"]);
    expect(scopes(html)).toEqual(["direct: Everything else"]);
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
    expect(state(html)).toBe("1 problem");
    expect(buttonTag(html, "Save")).toContain('disabled=""');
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
    expect(card(own, "japan")).toBe("Own routing");
    expect(own).toContain(
      "Japan is not on the map. It connects with the profile&#x27;s own routing.",
    );
    expect(state(own)).toBe("Saved");

    const misfit = several({ saved: map, selected: far });
    expect(misfit).toContain(
      "The map does not fit Far, so it connects with the profile&#x27;s own routing.",
    );
    expect(misfit).toMatch(
      /routing-misfit[^]*10\.8\.0\.0\/24 is outside the networks/,
    );
    expect(misfit).not.toMatch(/Through the tunnel<\/h3>/);
  });
});

describe("saved routing map in the connection review", () => {
  it("preselects a valid WireGuard map and lists its destinations", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{ destinations: ["10.8.0.0/24"], domains: null }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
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
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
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
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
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
          proxy: null,
          requiresPassword: false,
          staticChallenge: null,
          savedUsername: null,
        }}
        routing={{
          destinations: ["10.20.0.0/16"],
          domains: { tunnel: [], direct: ["video.test"], fixed: [] },
        }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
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

describe("DNS on the routing map", () => {
  const openvpn: ProfileRecord = {
    ...profile,
    id: "ovpn",
    name: "Provider",
    summary: {
      ...profile.summary,
      protocol: "OpenVPN",
      addresses: [],
      routes: [],
      dnsServers: [],
      routing: "serverAssigned",
    },
  };
  const sessionDns = (changes: Partial<SessionDns> = {}): SessionDns => ({
    tunnel: [{ address: "10.8.0.1", answered: 12, failed: 1 }],
    direct: [
      { address: "192.168.1.1", interface: "wlan0", answered: 3, failed: 0 },
    ],
    split: true,
    vpnNames: [],
    networkNames: [],
    blocked: 0,
    ...changes,
  });
  const exitCard = (html: string, exit: string) =>
    html.match(
      new RegExp(
        `class="routing-node routing-exit" data-exit="${exit}"[^]*?(?=class="routing-node routing-exit"|$)`,
      ),
    )?.[0] ?? "";

  const resolverCard = (html: string, id: string) =>
    html.match(
      new RegExp(
        `class="routing-node routing-exit" data-resolver="${id}"[^]*?(?=class="routing-node routing-exit"|class="routing-legend"|$)`,
      ),
    )?.[0] ?? "";
  /** Each destination: its name, where its wire goes, then its tags. */
  const destinations = (html: string) =>
    [
      ...html.matchAll(
        /<li class="routing-node routing-rule[^]*?<strong>(.*?)<\/strong>([^]*?)<\/li>/g,
      ),
    ].map(([, name, rest]) => [
      text(name),
      ...[...rest.matchAll(/class="routing-(?:via"[^>]*|tag")>([^<]+)</g)].map(
        ([, tag]) => tag,
      ),
    ]);

  describe("in the DNS lens", () => {
    beforeEach(() => {
      vi.stubGlobal("localStorage", {
        getItem: (key: string) =>
          key === "mastervpn.routingLens" ? "dns" : null,
      });
    });
    afterEach(() => vi.unstubAllGlobals());

    it("shows each resolver once", () => {
      const html = render();
      expect(buttonTag(html, "DNS")).toContain('aria-pressed="true"');
      expect(buttonTag(html, "Traffic")).toContain('aria-pressed="false"');
      expect(html).toContain(">Looked up by</p>");
      expect(html).not.toContain('data-exit="direct"');
      expect(html).toContain("Drag a dot to a resolver to wire it.");
      expect(resolverCard(html, TUNNEL)).toMatch(
        /<strong[^>]*>Tunnel DNS<\/strong><small[^>]*>Office<\/small>[^]*network-value"[^>]*>10\.8\.0\.1<\/p>/,
      );
      const network = resolverCard(html, "network");
      // Not read yet, so no servers are claimed.
      expect(network).not.toContain("network-value");
      expect(resolverCard(html, "blocked")).toContain("Blocked");
    });

    it("says who answers each destination, and tags what crosses", () => {
      const draft: RoutingMap = {
        fallback: DIRECT,
        rules: [
          { id: "a", name: "Work", networks: "example.com", exit: TUNNEL },
          { id: "b", name: "Media", networks: "video.test", exit: DIRECT },
          { id: "c", name: "Lab", networks: "10.20.0.0/16", exit: TUNNEL },
        ],
      };
      expect(destinations(render({ draft }))).toEqual([
        ["Work", "Tunnel DNS"],
        ["Media", "Network DNS"],
        ["Lab", "Reverse lookups: Tunnel DNS"],
        ["Block app DNS"],
        ["Everything else", "Network DNS"],
      ]);
      expect(
        destinations(render({ draft: lookedUpThroughTunnel(draft) })),
      ).toEqual([
        ["Work", "Tunnel DNS"],
        ["Media", "Tunnel DNS", "Lookup through the tunnel"],
        ["Lab", "Reverse lookups: Tunnel DNS"],
        ["Block app DNS"],
        ["Everything else", "Tunnel DNS", "Lookup through the tunnel"],
      ]);
    });

    it("tags this network's names when their traffic uses the tunnel", () => {
      const html = render({
        connectedId: "profile",
        session: {
          dns: sessionDns({ networkNames: ["home.arpa"] }),
          reconnecting: false,
        },
      });
      expect(destinations(html)[0]).toEqual([
        "From this network",
        "Network DNS",
        "Lookup outside tunnel",
      ]);
    });

    it("shows the Block app DNS choice, only when the controller builds it", () => {
      for (const on of [true, false]) {
        const html = render({ dns: { ...DEFAULT_DNS, blockAppDns: on } });
        const [toggle] = roleTags(html, "switch");
        expect(toggle).toContain(`aria-checked="${on}"`);
        const other = render({
          dns: { ...DEFAULT_DNS, blockAppDns: on },
          features: ["blockAppDns"],
        });
        expect(resolverCard(other, "blocked") !== "").toBe(on);
      }
      const without = render({ features: ["nameRules", "splitDns"] });
      expect(roleTags(without, "switch")).toHaveLength(0);
      expect(resolverCard(without, "blocked")).toBe("");
    });

    it("leaves traffic notes to the other lens and keeps problems", () => {
      const rule = (id: string, networks: string, exit: string | null) => ({
        id,
        name: id,
        networks,
        exit,
      });
      const both = (draft: RoutingMap, profiles = [profile]) => {
        const dns = render({ draft, profiles });
        vi.stubGlobal("localStorage", { getItem: () => null });
        const traffic = render({ draft, profiles });
        vi.stubGlobal("localStorage", {
          getItem: (key: string) =>
            key === "mastervpn.routingLens" ? "dns" : null,
        });
        return { dns, traffic };
      };
      const notes = both({
        fallback: TUNNEL,
        rules: [
          rule("Work", "example.com", TUNNEL),
          rule("Idle", "idle.test", null),
          rule("Bad", "not/valid", DIRECT),
        ],
      });
      for (const note of ["Its names change nothing", "Drag its dot"]) {
        expect(notes.traffic).toContain(note);
        expect(notes.dns).not.toContain(note);
      }
      const marked = /data-issue=""/g;
      expect(notes.dns.match(marked)).toEqual(notes.traffic.match(marked));

      // A profile's DNS problem shows on its resolver.
      const bare = {
        ...profile,
        summary: { ...profile.summary, dnsServers: [] },
      };
      const problem = both({ fallback: TUNNEL, rules: [] }, [bare]);
      expect(exitCard(problem.traffic, TUNNEL)).toContain("has no DNS server");
      expect(resolverCard(problem.dns, TUNNEL)).toMatch(
        /data-issue=""[^]*has no DNS server/,
      );
    });

    it("gives each VPN with wires of its own a resolver", () => {
      const japan = { ...profile, id: "japan", name: "Japan" };
      const html = render({
        profiles: [profile, japan],
        draft: {
          fallback: TUNNEL,
          rules: [
            { id: "a", name: "Work", networks: "example.com", exit: "japan" },
          ],
        },
      });
      expect(resolverCard(html, "japan")).toContain("Japan DNS");
      expect(resolverCard(html, "profile")).toBe("");
      expect(resolverCard(html, TUNNEL)).toContain(">Office</small>");
      expect(destinations(html)[0]).toEqual(["Work", "Japan DNS"]);
    });

    it("hides DNS and name-rule controls the controller does not build", () => {
      const html = render({
        features: [],
        profiles: [openvpn],
        selected: openvpn,
        dns: { ...DEFAULT_DNS, servers: { ovpn: ["192.0.2.53"] } },
        draft: {
          fallback: "tunnel",
          rules: [
            {
              id: "sites",
              name: "Sites",
              networks: "video.test",
              exit: "direct",
            },
          ],
        },
      });
      expect(html).not.toContain("Add resolver");
      expect(resolverCard(html, "network")).toBe("");
      const tunnel = resolverCard(html, TUNNEL);
      expect(tunnel).not.toContain("Use other servers");
      expect(tunnel).not.toContain("Change servers");
      expect(tunnel).toContain(">Assigned by the server</p>");
      expect(html).not.toContain("Limits of domain rules");
      expect(destinations(html)).toEqual([
        ["Sites"],
        ["Everything else", "Tunnel DNS"],
      ]);
    });

    const wired: RoutingMap = {
      fallback: DIRECT,
      rules: [
        {
          id: "a",
          name: "Work",
          networks: "example.com",
          exit: TUNNEL,
          resolver: "home",
        },
        {
          id: "b",
          name: "Ads",
          networks: "ads.test",
          exit: null,
          resolver: BLOCKED,
        },
        { id: "c", name: "Lab", networks: "10.20.0.0/16", exit: TUNNEL },
      ],
      resolvers: [
        { id: "home", name: "Home", servers: ["192.0.2.53"], exit: "direct" },
        {
          id: "office",
          name: "Office",
          servers: ["10.8.0.53"],
          exit: "tunnel",
        },
      ],
      fallbackResolver: "office",
    };

    it("shows added resolvers, their lookups and who sees them", () => {
      const html = render({
        draft: wired,
        connectedId: "profile",
        session: {
          dns: sessionDns({
            added: [{ id: "home", answered: 7, failed: 1 }],
            blocked: 4,
          }),
          reconnecting: false,
        },
      });
      expect(destinations(html)).toEqual([
        ["Work", "Home", "Lookup outside tunnel"],
        ["Ads", "Blocked"],
        ["Lab", "Reverse lookups: Tunnel DNS"],
        ["Block app DNS"],
        ["Everything else", "Office", "Lookup through the tunnel"],
      ]);
      const home = resolverCard(html, "home");
      expect(home).toContain('data-path="direct"');
      expect(text(home)).toContain(
        "Home Direct 192.0.2.53 7 answered, 1 failed",
      );
      expect(home).toContain('data-wired=""');
      // Lab holds networks only, so nothing is wired to the VPN's own DNS.
      expect(resolverCard(html, TUNNEL)).not.toContain('data-wired=""');
      const office = resolverCard(html, "office");
      expect(office).toContain('data-path="vpn"');
      expect(text(resolverCard(html, "blocked"))).toContain("4 refused");
      expect(buttonTag(html, "Add resolver")).toBeTruthy();
    });

    it("stays view-only where the controller builds no DNS routes", () => {
      const features = ALL_FEATURES.filter((name) => name !== "dnsRoutes");
      const html = render({ draft: wired, features });
      // Drawn as the names would be looked up there.
      expect(destinations(html)).toEqual([
        ["Work", "Tunnel DNS"],
        ["Ads", "Not connected"],
        ["Lab", "Reverse lookups: Tunnel DNS"],
        ["Block app DNS"],
        ["Everything else", "Network DNS"],
      ]);
      expect(html.match(/DNS routes unsupported/g)).toHaveLength(1);
      expect(state(html)).toContain("DNS routes unsupported");
      for (const control of ["Add resolver", "Drag a dot", "Edit Home"])
        expect(html).not.toContain(control);
      // A map that wires nothing needs none.
      expect(render({ features })).not.toContain("DNS routes unsupported");
    });

    it("starts from the old choice until a map is saved", () => {
      const html = render({ tunnelDns: true, saved: undefined });
      expect(state(html)).toBe("No saved map");
      expect(destinations(html).at(-1)).toEqual([
        "Everything else",
        "Tunnel DNS",
      ]);
    });

    it("tags a map with resolver wires on Connect when they are unsupported", () => {
      const html = renderToStaticMarkup(
        <RoutingMapReview
          routing={{
            destinations: null,
            domains: null,
            unsupported: "dnsRoutes",
          }}
          active
        />,
      );
      expect(html).toContain("DNS routes unsupported");
    });

    it("tags a map with names on Connect when name rules are unsupported", () => {
      const html = renderToStaticMarkup(
        <RoutingMapReview
          routing={{
            destinations: null,
            domains: null,
            unsupported: "nameRules",
          }}
          active
        />,
      );
      expect(html).toContain("Name rules unsupported");
      expect(html).not.toContain("does not fit");
    });

    it("shows OpenVPN's assigned DNS and lets it be replaced", () => {
      const html = render({ profiles: [openvpn], selected: openvpn });
      const tunnel = resolverCard(html, TUNNEL);
      expect(tunnel).toContain(">Assigned by the server</p>");
      expect(tunnel).toContain('aria-label="Use other servers"');
      const replaced = render({
        profiles: [openvpn],
        selected: openvpn,
        dns: {
          ...DEFAULT_DNS,
          servers: { ovpn: ["9.9.9.9", "149.112.112.112"] },
        },
      });
      expect(resolverCard(replaced, TUNNEL)).toContain(
        ">9.9.9.9, 149.112.112.112</p>",
      );
      expect(replaced).toContain('aria-label="Change servers"');
      // While connected, the servers the session uses.
      const live = render({
        profiles: [openvpn],
        selected: openvpn,
        connectedId: "ovpn",
        session: { dns: sessionDns(), reconnecting: true },
      });
      expect(text(resolverCard(live, TUNNEL))).toContain(
        "10.8.0.1 12 answered, 1 failed",
      );
      expect(resolverCard(live, TUNNEL)).toContain(
        "Tunnel lookups fail until it reconnects.",
      );
    });

    it("counts lookups on this network's servers, or says none were found", () => {
      const connected = (dns: SessionDns, id = "profile") =>
        resolverCard(
          render({ connectedId: id, session: { dns, reconnecting: false } }),
          "network",
        );
      expect(text(connected(sessionDns()))).toContain(
        "192.168.1.1 (wlan0) 3 answered",
      );
      expect(connected(sessionDns({ direct: [] }))).toContain("None found");
      expect(connected(sessionDns({ split: false, direct: [] }))).not.toContain(
        "None found",
      );
      expect(render()).not.toContain("answered");
    });
  });

  it("shows the session's own names as read-only rows, only when there are some", () => {
    const html = render({
      connectedId: "profile",
      session: {
        dns: sessionDns({
          vpnNames: ["corp.example", "lab.example", "intra.example"],
          networkNames: ["home.arpa"],
        }),
        reconnecting: false,
        localNetworksExcluded: true,
      },
    });
    const rows = [
      ...html.matchAll(
        /<li class="routing-node routing-rule routing-automatic" data-exit="([a-z]+)"[^]*?<strong>([^<]+)<\/strong><small>([^<]*)<\/small><\/span><span class="routing-via"[^>]*>([^<]+)</g,
      ),
    ].map((match) => match.slice(1));
    expect(rows).toEqual([
      ["tunnel", "From the VPN", "corp.example, lab.example +1", "Tunnel"],
      ["direct", "From this network", "home.arpa", "Direct"],
    ]);
    // Not part of the map: nothing to save.
    expect(html).not.toContain("Unsaved changes");
    expect(html).not.toMatch(/routing-automatic[^>]*data-issue/);
    const none = render({
      connectedId: "profile",
      session: { dns: sessionDns(), reconnecting: false },
    });
    expect(none).not.toContain("routing-automatic");
    expect(render()).not.toContain("routing-automatic");
  });

  it("keeps DNS out of the traffic lens", () => {
    const html = render();
    expect(html).toContain('data-lens="traffic"');
    expect(exitCard(html, TUNNEL)).not.toContain("10.8.0.1<");
    expect(html).not.toContain("Block app DNS</label>");
    expect(html).not.toContain("Names sent direct");
  });
});

describe("routing groups on the map", () => {
  const lab = {
    id: "lab",
    name: "Lab sites",
    entries: "lab.test, 192.0.2.0/24",
  };
  const grouped: RoutingMap = {
    fallback: TUNNEL,
    rules: [
      {
        id: "tv",
        name: "TV",
        networks: "tv.test",
        exit: DIRECT,
        groups: ["builtin:netflix", "builtin:youtube", "lab"],
      },
      {
        id: "work",
        name: "Work",
        networks: "example.com",
        exit: TUNNEL,
        groups: ["lab"],
      },
    ],
    groups: [lab],
  };
  const size = (id: string) =>
    builtinGroups().find((group) => group.id === id)!.entries.length;
  const noop = () => {};

  it("leads a destination's summary with its group names", () => {
    const html = render({ draft: grouped });
    expect(html).toMatch(
      /<strong>TV<\/strong><small class="network-value">Netflix, YouTube(<!-- -->)? \+2<\/small>/,
    );
    expect(buttonTag(html, "Groups")).not.toContain("data-issue");
  });

  it("holds a destination's groups and entries as chips in one field", () => {
    const field = (rule: (typeof grouped.rules)[number]) =>
      renderToStaticMarkup(
        <RuleEntries id="entries" map={grouped} rule={rule} onChange={noop} />,
      );
    const html = field({
      ...grouped.rules[1],
      networks: "192.168.7.9/16, example.com\nwww.*.example.com",
    });
    // Groups lead, then each typed entry as it is read.
    expect(html).toMatch(/<span>Lab sites<\/span><small>2<\/small>/);
    expect(html).toContain('aria-label="Remove Lab sites"');
    expect(html).toMatch(
      /data-kind="network"><button class="network-value" aria-label="Edit 192\.168\.0\.0\/16"/,
    );
    expect(html).toMatch(
      /data-kind="name"><button aria-label="Edit example\.com"/,
    );
    expect(html).toContain('data-kind="invalid"');
    expect(html).toContain('aria-label="Remove www.*.example.com"');
    // One input takes all three; its suggestions stay closed until typing.
    expect(html.match(/<input/g)).toHaveLength(1);
    expect(html).toMatch(
      /<input[^>]*id="entries"[^>]*role="combobox"[^>]*aria-expanded="false"/,
    );
    expect(html).not.toContain("placeholder=");
    expect(html).not.toContain("<select");
    expect(html).not.toContain('role="listbox"');

    const tv = field(grouped.rules[0]);
    expect(tv).toContain(`<small>${size("builtin:netflix")}</small>`);

    const empty = field({ ...grouped.rules[1], networks: "", groups: [] });
    expect(empty).toContain('placeholder="10.20.0.0/16, example.com, Netflix"');
    expect(empty).not.toContain("routing-entry-chip");

    const gone = field({
      ...grouped.rules[1],
      groups: Array.from({ length: MAX_RULE_GROUPS }, (_, i) =>
        i === 0 ? "removed" : `builtin:${i}`,
      ),
    });
    expect(gone).toContain('aria-label="Remove missing group"');
    expect(gone).toContain("data-missing");
    expect(gone).toMatch(
      /<button(?=[^>]*aria-label="Show groups")[^>]*disabled=""/,
    );
    expect(gone).toContain(
      `A destination takes up to ${MAX_RULE_GROUPS} groups.`,
    );
  });

  it("lists custom groups with their users and problems, then the built-ins", () => {
    const broken = { id: "broken", name: "", entries: "a.*.test" };
    const map = { ...grouped, groups: [lab, broken] };
    const html = renderToStaticMarkup(
      <GroupsPanel
        map={map}
        issues={checkMap(map, [profile]).issues}
        onChange={noop}
      />,
    );
    expect(html).toContain("Your groups");
    expect(html).toContain('aria-label="Search groups"');
    // Groups are rows; the one that blocks saving is the one open.
    expect(html).toContain(
      "<strong>Lab sites</strong><small>Used by TV, Work</small></span>" +
        '<small class="routing-group-count">2 entries</small>',
    );
    expect(html.match(/aria-expanded="true"/g)).toHaveLength(1);
    expect(html).toContain('aria-label="Has a problem"');
    expect(html).not.toContain('aria-label="Delete Lab sites"');
    expect(html).toContain('aria-label="Delete Unnamed group"');
    // The problem sits under the field and describes it.
    const field = html.match(/<textarea[^>]*>a\.\*\.test<\/textarea>/)?.[0];
    expect(field).toContain('aria-invalid="true"');
    const described = field?.match(/aria-describedby="([^"]+)"/)?.[1];
    expect(html).toContain(`id="${described}"`);
    expect(html).toContain("A wildcard must be a whole first label");
    expect(buttonTag(html, "New group")).not.toContain('disabled=""');
    for (const category of [
      "Office",
      "Developer",
      "Cloud",
      "CDN",
      "Streaming",
      "Gaming",
      "Social",
      "Shopping",
      "AI",
      "Web",
    ])
      expect(html).toContain(`>${category}</h4>`);
    expect(html).toContain(
      `<strong>Netflix</strong><small>Used by TV</small></span><small class="routing-group-count">${size("builtin:netflix")} entries</small>`,
    );
    expect(html).not.toContain("Copy to your groups");

    // Nothing to fix: every group starts closed, and an empty one says so
    // in its row instead of warning.
    const empty = { id: "empty", name: "Microsoft", entries: "" };
    const calm = { ...grouped, groups: [lab, empty] };
    const closed = renderToStaticMarkup(
      <GroupsPanel
        map={calm}
        issues={checkMap(calm, [profile]).issues}
        onChange={noop}
      />,
    );
    expect(closed).not.toContain('aria-expanded="true"');
    expect(closed).toContain(
      '<small class="routing-group-count">Empty</small>',
    );
    expect(closed).not.toContain("Add a network or a name");

    const page = render({ draft: map });
    expect(state(page)).toBe("1 problem");
    expect(buttonTag(page, "Groups, has a problem")).toContain("data-issue");
  });

  it("folds a long list in the breakdown behind a tag with its count", () => {
    const tv = (networks: string, groups?: string[]): RoutingMap => ({
      fallback: TUNNEL,
      rules: [{ id: "tv", name: "TV", networks, exit: DIRECT, groups }],
    });
    const names = (html: string) =>
      outcome(html).match(/data-kind="name"/g) ?? [];
    const long = render({ draft: tv("", ["builtin:netflix"]) });
    expect(names(long)).toHaveLength(6);
    expect(outcome(long)).toMatch(
      new RegExp(
        `aria-expanded="false" aria-label="Show all ${size("builtin:netflix")} domains">\\+${size("builtin:netflix") - 6}<`,
      ),
    );
    // Folding one name away would save nothing.
    const seven = render({
      draft: tv("a.test, b.test, c.test, d.test, e.test, f.test, g.test"),
    });
    expect(names(seven)).toHaveLength(7);
    expect(outcome(seven)).not.toContain("Show all");
  });

  it("says which entry applies where destinations overlap, only when some do", () => {
    const html = render({ draft: grouped });
    const shown = outcome(html);
    expect(shown).toContain("Applied where destinations overlap");
    // Lab is in TV (direct) and Work (tunnel); TV is higher on the map.
    expect(shown).toContain(
      '<td class="px-3 py-1.5 break-all">lab.test</td><td class="px-3 py-1.5">TV, Direct</td><td class="px-3 py-1.5">Work</td><td class="px-3 py-1.5 text-muted-foreground">Higher on the map</td>',
    );
    expect(html).toContain(
      "2 entries of “Lab sites” are also in “TV”, which is applied.",
    );
    expect(outcome(render({ draft: split }))).not.toContain(
      "Applied where destinations overlap",
    );

    // Typed entries win, and a long list is cut short.
    const typed: RoutingMap = {
      fallback: TUNNEL,
      rules: [
        {
          id: "tv",
          name: "TV",
          networks: "",
          exit: TUNNEL,
          groups: ["builtin:netflix"],
        },
        {
          id: "home",
          name: "Home",
          networks: builtinGroups()
            .find((group) => group.id === "builtin:netflix")!
            .entries.join("\n"),
          exit: DIRECT,
        },
      ],
    };
    const compiled = compileRouting(
      projectMap(typed, profile.id)!.plan,
      profile.summary,
    );
    const list = renderToStaticMarkup(
      <Overlaps map={typed} compiled={compiled} />,
    );
    expect(list.match(/<tr class="border-t">/g)).toHaveLength(14);
    expect(list).toContain(">Typed</td>");
    expect(list).toContain(`and ${size("builtin:netflix") - 14} more`);
  });
});
