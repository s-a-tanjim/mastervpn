import { describe, expect, it } from "vitest";
import { buttonTag } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { Routing } from "./views/Routing";
import { WireGuardConnect } from "./WireGuardConnect";
import { OpenVpnConnect } from "./OpenVpnConnect";
import type { ProfileRecord } from "./bindings/models";
import type { RoutingPlan } from "./routing-plan";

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
    expect(html).toContain("This is the profile&#x27;s own routing.");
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
    expect(html).toContain("other IPv4 goes direct and other IPv6 is blocked");
    expect(html).toContain("Other IPv6 is blocked while connected");
    expect(html).not.toContain("Every other destination");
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

  it("marks a saved map and notes when the profile is connected", () => {
    const html = render({
      saved: { fallback: "direct", rules: [split.rules[0]] },
      connected: true,
    });
    expect(html).toContain("Saved. Offered each time you connect.");
    expect(html).toContain("Remove saved map");
    expect(html).toContain("Office is connected now");
  });
});

describe("saved routing map in the connection review", () => {
  it("preselects a valid WireGuard map and lists its destinations", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{ destinations: ["10.8.0.0/24"] }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="map" selected=""');
    expect(html).toContain("10.8.0.0/24");
    expect(html).toContain("saved routing map");
  });

  it("withholds a map that no longer fits and keeps profile routing selected", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ profile, requiresBootstrapDns: false }}
        routing={{ destinations: null }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).not.toContain('value="map"');
    expect(html).toContain('value="profile" selected=""');
    expect(html).toContain("no longer fits this profile");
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
        routing={{ destinations: ["10.20.0.0/16"] }}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="map" selected=""');
    expect(html).toContain("10.20.0.0/16");
    expect(html).not.toContain("<textarea");
    expect(html).not.toContain("Full tunnel requires server support");
  });
});
