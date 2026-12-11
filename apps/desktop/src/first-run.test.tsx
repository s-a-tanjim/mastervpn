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
    checks: [],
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
      onManage={noop}
    />,
  );
}
beforeEach(() => native.isTauri.mockReturnValue(true));

describe("first-run guidance", () => {
  it("explains the import sequence and storage choices without claiming connectivity", () => {
    const html = guide(status());
    expect(html).toContain("WireGuard .conf or OpenVPN .ovpn");
    expect(html).toContain("no MasterVPN account is required");
    expect(html).toContain("system keychain");
    expect(html).toContain("session-only storage");
    expect(html).toContain("Importing does not connect or change your network");
    expect(html).toContain("connection controls are unavailable");
    expect(html).toContain("Traffic protection is off");
    expect(html).toContain("Installation and permission checks");
    expect(html).toContain("System access has not been verified");
    expect(html).not.toContain('disabled=""');
    expect(guide(status(), true)).toMatch(
      /<button[^>]*disabled=""[^>]*>.*?Add a connection<\/button>/s,
    );
  });

  it("keeps browser import disabled and labels native checks unavailable", () => {
    native.isTauri.mockReturnValue(false);
    const html = guide(null);
    expect(html).toContain("browser preview");
    expect(html).toContain("Installation and permissions cannot be checked");
    expect(html).toContain("Traffic protection is unverified");
    expect(html).toContain("Status unavailable");
    expect(html).toMatch(
      /<button[^>]*disabled=""[^>]*>.*?Add a connection<\/button>/s,
    );
    expect(html).not.toContain("<summary>");
  });

  it("shows denied, missing and unverified checks as text and escapes their detail", () => {
    const value = status();
    value.controllerReachable = false;
    value.connection = null;
    value.checks = [
      {
        id: "controller",
        label: "VPN controller",
        state: "denied",
        detail: "Ask an administrator to authorize this user.",
      },
      {
        id: "tool",
        label: "Required tool",
        state: "missing",
        detail: "Missing <script>alert(1)</script>",
      },
      {
        id: "permissions",
        label: "Networking permissions",
        state: "unverified",
        detail: "Not exercised.",
      },
      {
        id: "desktop-tray",
        label: "Tray",
        state: "detected",
        detail: "Not a networking check.",
      },
    ];
    const html = guide(value);
    expect(html).toContain("An earlier session may still be active");
    expect(html).toContain("Access denied");
    expect(html).toContain("Missing");
    expect(html).toContain("Unverified");
    expect(html).toContain("Ask an administrator");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("Not a networking check");
    value.controllerReachable = true;
    value.controllerAvailable = true;
    expect(guide(value)).toContain("Connection controls are available");
    expect(guide(value)).not.toContain("Experimental");
    expect(guide(value)).toContain("do not confirm networking permissions");
  });

  it("keeps blocked maintenance visible without claiming a disconnected session", () => {
    const value = status();
    value.controllerReachable = false;
    value.connection = null;
    value.checks = [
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
    expect(html.indexOf("Controller startup")).toBeLessThan(
      html.indexOf("<details"),
    );
    expect(html.split("Controller startup")).toHaveLength(2);
    expect(html).toContain("An earlier session may still be active");
    expect(html).not.toContain(">Disconnected<");
    expect(html).not.toContain("Traffic protection is off");
    value.checks[0].state = "detected";
    const cleared = guide(value);
    expect(cleared.indexOf("Controller startup")).toBeGreaterThan(
      cleared.indexOf("<details"),
    );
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
      expect(html).toContain("Traffic protection is blocking");
    }
    value.connection!.session = null;
    const html = overview(value, "failed");
    expect(html).not.toContain("Getting started");
    expect(html).toContain("Review connection status");
    expect(html).toContain("Traffic protection is blocking");
    expect(html).not.toContain("Add a connection");
  });
});
