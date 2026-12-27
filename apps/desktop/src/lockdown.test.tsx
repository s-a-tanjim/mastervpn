import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  ConnectionSnapshot,
  LockdownStatus,
  ProfileRecord,
  RuntimeStatus,
} from "./bindings/models";
import { pauseLeft, standingGuard } from "./connection";
import { buttonTag } from "./test-markup";
import { validateTrayAction } from "./tray";
import { Overview } from "./views/Overview";
import { Settings } from "./views/Settings";

const idle: ConnectionSnapshot = {
  session: null,
  phase: "disconnected",
  protection: "off",
  sequence: "0",
  cleanupRequired: false,
  routing: null,
  history: { events: [], truncated: false },
  retryCount: 0,
  failure: null,
  statistics: null,
};

const on: LockdownStatus = {
  enabled: true,
  allowLan: true,
  pausedSeconds: null,
  enforced: true,
  settingLost: false,
};

function status(
  lockdown: LockdownStatus | null,
  connection: ConnectionSnapshot = idle,
): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    connection,
    controllerAvailable: true,
    supportedProtocols: ["WireGuard"],
    unavailableProtocols: [],
    supportedFeatures: ["lockdown"],
    appRules: null,
    controllerReachable: true,
    checks: [],
    lockdown,
    message: "Test",
  };
}

const profile: ProfileRecord = {
  id: "profile",
  name: "Office",
  revision: 1,
  storage: "session",
  summary: {
    protocol: "WireGuard",
    routing: "full",
    addresses: [],
    endpoints: [],
    dnsServers: [],
    routes: [],
    peerCount: 1,
    warnings: [],
    legacyCrypto: false,
  },
};

function overview(current: RuntimeStatus) {
  return renderToStaticMarkup(
    <Overview
      profileLoadState="ready"
      onRetryProfiles={() => {}}
      onDiagnostics={() => {}}
      status={current}
      selected={profile}
      pending={false}
      onConnect={() => {}}
      onDisconnect={() => {}}
      onPauseLockdown={() => {}}
      onImport={() => {}}
    />,
  );
}

const session = {
  ...idle,
  session: { id: "s", profileId: "profile", profileRevision: 1 },
  phase: "connected" as const,
  protection: "enforcing" as const,
};

describe("lockdown", () => {
  it("names the standing guard only while no session holds networking", () => {
    expect(standingGuard(status(on))).toEqual({
      state: "blocking",
      pausedSeconds: 0,
    });
    expect(standingGuard(status({ ...on, pausedSeconds: 61 }))?.state).toBe(
      "paused",
    );
    expect(standingGuard(status({ ...on, enforced: false }))?.state).toBe(
      "attention",
    );
    expect(standingGuard(status({ ...on, enabled: false }))).toBeNull();
    expect(standingGuard(status(null))).toBeNull();
    expect(standingGuard(status(on, session))).toBeNull();
    expect(pauseLeft(300)).toBe("5 min");
    expect(pauseLeft(61)).toBe("2 min");
    expect(pauseLeft(45)).toBe("45 s");
  });

  it("shows Blocking as a tag and keeps Connect the main action", () => {
    const html = overview(status(on));
    expect(html).toContain('data-lockdown="blocking"');
    expect(html).toContain(">Blocking<");
    expect(buttonTag(html, "Allow 5 min")).not.toContain('disabled=""');
    expect(buttonTag(html, "Connect")).toContain('data-variant="default"');

    const paused = overview(status({ ...on, pausedSeconds: 240 }));
    expect(paused).toContain("Blocking paused · 4 min");
    buttonTag(paused, "Block now");

    // A session's own protection is what the tag shows then.
    const connected = overview(status(on, session));
    expect(connected).not.toContain("data-lockdown");
    expect(connected).not.toContain("Allow 5 min");
  });

  it("is one switch, with local networks under it only while on", () => {
    const render = (lockdown?: LockdownStatus | null) =>
      renderToStaticMarkup(
        <Settings
          theme="system"
          setTheme={() => {}}
          lockdown={lockdown}
          onLockdown={() => {}}
          onLockdownLan={() => {}}
        />,
      );
    const off = render({ ...on, enabled: false });
    expect(off).toContain("Block traffic without VPN");
    expect(off).not.toContain("Allow local network");
    expect(render(on)).toContain("Allow local network");
    expect(render({ ...on, enforced: false })).toContain("Not in place");
    expect(render(on)).not.toContain("Turn this off to clear it");
    expect(render({ ...on, settingLost: true }).replace(/\s+/g, " ")).toContain(
      "Turn this off to clear it",
    );
    // Not built by this controller: named as coming; unknown: not shown.
    expect(render(null)).toContain("Soon");
    expect(render(undefined)).not.toContain("Block traffic without VPN");
  });

  it("accepts a tray pause only while traffic is blocked without a session", () => {
    const pause = { type: "pauseLockdown" as const, seconds: 300 };
    validateTrayAction(pause, status(on), []);
    expect(() =>
      validateTrayAction(pause, status({ ...on, enabled: false }), []),
    ).toThrow();
    expect(() => validateTrayAction(pause, status(on, session), [])).toThrow();
  });
});
