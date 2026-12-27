import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { trustBlockTag } from "./auto-connect";
import type {
  AutoConnectSettings,
  LockdownStatus,
  NetworkState,
  TrustBlock,
} from "./bindings/models";
import type { AutoConnectView } from "./views/AutoConnect";
import { Settings } from "./views/Settings";

const marked: AutoConnectSettings = {
  profileId: "office",
  traffic: "full",
  destinations: [],
  allowLan: false,
  serverNames: ["vpn.example.com"],
  lookupApproved: true,
  stayOffTrusted: false,
  knownVpns: [],
  block: null,
};
const noop = () => {};
const cafe: NetworkState = {
  generation: 1,
  name: "Cafe",
  trustBlock: null,
  trusted: false,
  trustedNetworks: [{ id: 4, name: "Home" }],
};
const trusted = (
  patch: Partial<NonNullable<AutoConnectView["trusted"]>> = {},
) => ({
  network: cafe,
  lockdown: false,
  onStayOff: noop,
  onTrust: noop,
  onForget: noop,
  ...patch,
});
const view = (patch: Partial<AutoConnectView> = {}): AutoConnectView => ({
  settings: marked,
  candidates: [
    { id: "office", name: "Office", tag: null },
    { id: "lab", name: "Lab", tag: "Password not saved" },
  ],
  traffic: [{ value: "full", label: "All IPv4 and IPv6 traffic" }],
  problem: null,
  trusted: trusted(),
  pending: false,
  onProfile: noop,
  onTraffic: noop,
  onAllowLan: noop,
  onApproveLookup: noop,
  ...patch,
});
const render = (
  autoConnect?: AutoConnectView,
  lockdown?: LockdownStatus,
  openAtLogin?: boolean,
) =>
  renderToStaticMarkup(
    <Settings
      theme="system"
      setTheme={noop}
      lockdown={lockdown}
      onLockdown={noop}
      onLockdownLan={noop}
      openAtLogin={openAtLogin}
      onOpenAtLogin={noop}
      autoConnect={autoConnect}
    />,
  );
const on = {
  enabled: true,
  allowLan: true,
  pausedSeconds: null,
  enforced: true,
  settingLost: false,
};

describe("auto-connect settings", () => {
  it("shows Open at login and the picker only in the desktop app", () => {
    expect(render()).not.toMatch(/Open at login|Connect automatically/);
    const html = render(view({ settings: null }), undefined, true);
    expect(html).toMatch(/Open at login/);
    expect(html).toMatch(/Connect automatically/);
    expect(html).not.toMatch(/Local network access|Stay off/);
  });

  it("puts the settings in the order they act after a restart", () => {
    // Without the login setting, as on a phone, there is no order to show.
    expect(render(view(), on)).not.toContain("After a restart");
    const html = render(view(), on, true);
    const order = [
      "From boot",
      "Block traffic without VPN",
      "At sign-in",
      "Open at login",
      "Then",
      "Connect automatically",
    ].map((text) => html.indexOf(`>${text}<`));
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    // Unknown while the controller cannot be reached: left out, not guessed.
    const unknown = render(view(), undefined, true);
    expect(unknown).not.toContain("From boot");
    expect(unknown).toContain("Connects");
  });

  it("says at the end of the order when nothing connects", () => {
    expect(render(view({ settings: null }), on, true)).toContain(
      "Stays blocked",
    );
    const html = render(view({ problem: "Lookup not allowed" }), on, true);
    expect(html).toContain("Cannot connect");
    expect(html).not.toContain(">Connects<");
  });

  it("disables a profile that needs the user and says why", () => {
    const html = render(view());
    expect(html).toMatch(
      /<option[^>]*disabled=""[^>]*>Lab · Password not saved/,
    );
    expect(html).not.toMatch(/<option[^>]*disabled=""[^>]*>Office/);
  });

  it("shows the standing approval as a fact, and asks when it is missing", () => {
    const approved = render(view());
    expect(approved).toContain("vpn.example.com");
    expect(approved).toContain("Lookup approved");
    expect(approved).not.toContain("Allow lookup");
    const dropped = render(
      view({
        settings: { ...marked, lookupApproved: false },
        problem: "Lookup not allowed",
      }),
    );
    expect(dropped).toContain("Allow lookup");
    expect(dropped).not.toMatch(/Lookup approved|Lookup not allowed/);
    const numeric = render(
      view({ settings: { ...marked, serverNames: [], lookupApproved: false } }),
    );
    expect(numeric).not.toMatch(/lookup/i);
  });

  it("has the system's name for it on a phone, and no trusted networks", () => {
    const phone = { label: "Always-on profile", trusted: undefined };
    const html = render(view(phone));
    expect(html).toContain("Always-on profile");
    expect(html).not.toMatch(/Connect automatically|trusted networks|Paused/);
    expect(render(view({ ...phone, paused: true }))).toContain("Paused");
    // One tag: the problem outlasts the pause.
    const problem = "Sign-in rejected";
    const both = render(view({ ...phone, paused: true, problem }));
    expect(both).toContain(problem);
    expect(both).not.toContain("Paused");
  });

  it("names a problem of the marked profile once", () => {
    const html = render(view({ problem: "Not on the routing map" }));
    expect(html.split("Not on the routing map")).toHaveLength(2);
  });

  it("lists trusted networks and offers the current one while the rule is on", () => {
    expect(render(view())).not.toMatch(/Trusted networks|Trust this network/);
    const settings = { ...marked, stayOffTrusted: true };
    const html = render(view({ settings }));
    expect(html).toContain('aria-label="Remove Home"');
    expect(html).toContain("Trust this network");
    expect(html.split("hardware address")).toHaveLength(2);
    expect(
      render(
        view({
          settings,
          trusted: trusted({ network: { ...cafe, trusted: true } }),
        }),
      ),
    ).not.toContain("Trust this network");
    for (const [trustBlock, tag] of Object.entries(trustBlockTag)) {
      const blocked = { ...cafe, trustBlock: trustBlock as TrustBlock };
      const html = render(
        view({ settings, trusted: trusted({ network: blocked }) }),
      );
      expect(html).toContain(tag);
      expect(html).toMatch(/disabled=""[^>]*>Trust this network/);
    }
  });

  it("does not offer trusted networks while lockdown is on", () => {
    const settings = { ...marked, stayOffTrusted: true };
    const html = render(
      view({ settings, trusted: trusted({ lockdown: true }) }),
      on,
    );
    expect(html).toContain("Stay off on trusted networks");
    expect(html).not.toMatch(/Trust this network|Remove Home/);
    expect(html.split("Off while blocking")).toHaveLength(2);
  });
});
