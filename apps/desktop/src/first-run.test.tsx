import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { RuntimeStatus } from "./bindings/models";
import { FirstRun, type ProfileLoadState } from "./views/FirstRun";
import { Overview } from "./views/Overview";

const native = vi.hoisted(() => ({ isTauri: vi.fn(() => true) }));
vi.mock("@tauri-apps/api/core", () => ({
  isTauri: native.isTauri,
  invoke: vi.fn(),
}));
const noop = () => {};
function status(): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerAvailable: false,
    controllerReachable: true,
    supportedProtocols: [],
    unavailableProtocols: [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    appRules: null,
    checks: [],
    lockdown: null,
    message: "Test",
    connection: {
      session: null,
      phase: "disconnected",
      protection: "off",
      sequence: "1",
      cleanupRequired: false,
      retryCount: 0,
      failure: null,
      statistics: null,
      routing: null,
      history: { events: [], truncated: false },
    },
  };
}
function guide(value: RuntimeStatus | null, pending = false) {
  return renderToStaticMarkup(
    <FirstRun
      status={value}
      pending={pending}
      onImport={noop}
      onDiagnostics={noop}
    />,
  );
}
function overview(
  value: RuntimeStatus | null,
  state: ProfileLoadState = "ready",
) {
  return renderToStaticMarkup(
    <Overview
      status={value}
      pending={false}
      profileLoadState={state}
      onRetryProfiles={noop}
      onDiagnostics={noop}
      onImport={noop}
      onConnect={noop}
      onDisconnect={noop}
    />,
  );
}
beforeEach(() => native.isTauri.mockReturnValue(true));

describe("first-run guidance", () => {
  it("asks for a configuration file and nothing else when setup is healthy", () => {
    const value = status();
    value.controllerAvailable = true;
    value.checks = [
      {
        id: "controller",
        label: "VPN controller",
        state: "detected",
        detail: "Running.",
      },
      {
        id: "tool",
        label: "Required tool",
        state: "missing",
        detail: "Listed on Diagnostics only.",
      },
    ];
    const html = guide(value);
    expect(html).toContain("WireGuard .conf or OpenVPN .ovpn");
    expect(html).not.toContain("VPN controller");
    expect(html).not.toContain("View setup checks");
    expect(html).not.toContain("Listed on Diagnostics only");
    // An idle controller needs no status readout beside the import prompt.
    expect(html).not.toContain("Disconnected");
    expect(html).not.toContain('disabled=""');
    expect(guide(value, true)).toMatch(
      /<button[^>]*disabled=""[^>]*>.*?Add a connection<\/button>/s,
    );
  });

  it("keeps browser import disabled without listing native checks", () => {
    native.isTauri.mockReturnValue(false);
    const html = guide(null);
    expect(html).toContain("browser preview");
    expect(html).toMatch(
      /<button[^>]*disabled=""[^>]*>.*?Add a connection<\/button>/s,
    );
    expect(html).not.toContain("VPN controller");
    expect(html).not.toContain("View setup checks");
  });

  it("shows a controller problem as text, escapes its detail, and links to the checks", () => {
    const value = status();
    value.controllerReachable = false;
    value.connection = null;
    value.checks = [
      {
        id: "controller",
        label: "VPN controller",
        state: "denied",
        detail: "Ask an administrator <script>alert(1)</script>",
      },
      {
        id: "desktop-tray",
        label: "Tray",
        state: "detected",
        detail: "Not a networking check.",
      },
    ];
    const html = guide(value);
    expect(html).toContain("Access denied");
    expect(html).toContain("Ask an administrator");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("Not a networking check");
    expect(html).toContain("View setup checks");
    value.checks[0].state = "missing";
    expect(guide(value)).toContain("Missing");
    // No controller report at all is unverified, never assumed healthy.
    expect(guide(null)).toContain("Unverified");
    expect(guide(null)).toContain("Controller access has not been verified");
  });

  it("keeps blocked maintenance visible without claiming a disconnected session", () => {
    const value = status();
    value.controllerReachable = false;
    value.connection = null;
    value.checks = [
      {
        id: "controller",
        label: "VPN controller",
        state: "detected",
        detail: "Running.",
      },
      {
        id: "controller-startup",
        label: "Controller startup",
        state: "blocked",
        detail:
          "Wait for the package manager to finish; ask an administrator to repair an interrupted installation.",
      },
    ];
    const html = guide(value);
    expect(html).toContain(">Blocked</span>");
    expect(html).toContain("ask an administrator to repair");
    expect(html.split("Controller startup")).toHaveLength(2);
    expect(html).toContain("View setup checks");
    expect(html).not.toContain(">Disconnected<");
    expect(html).not.toContain("Protection off");
    value.checks[1].state = "detected";
    const cleared = guide(value);
    expect(cleared).not.toContain("Controller startup");
    expect(cleared).not.toContain(">Blocked</span>");
  });

  it("does not mistake delayed or failed profile loading for an empty store", () => {
    const loading = overview(null, "loading");
    expect(loading).toContain("Loading saved profiles");
    expect(loading).not.toContain("Getting started");
    const failed = overview(null, "failed");
    expect(failed).toContain("Retry profile loading");
    expect(failed).not.toContain("Getting started");
    expect(overview(null)).toContain("Getting started");
  });

  it("preserves session cleanup and unexplained protection ahead of the guide", () => {
    const value = status();
    value.controllerAvailable = true;
    value.connection!.session = {
      id: "owned",
      profileId: "deleted-profile",
      profileRevision: 1,
    };
    value.connection!.phase = "failed";
    value.connection!.protection = "blocking";
    value.connection!.cleanupRequired = true;
    for (const state of ["ready", "loading", "failed"] as const) {
      const html = overview(value, state);
      expect(html).not.toContain("Getting started");
      expect(html).toContain("Restore networking");
      expect(html).toContain("Blocking traffic");
    }
    value.connection!.session = null;
    const html = overview(value, "failed");
    expect(html).not.toContain("Getting started");
    expect(html).toContain("Review connection status");
    expect(html).toContain("Blocking traffic");
    expect(html).not.toContain("Add a connection");
  });
});
