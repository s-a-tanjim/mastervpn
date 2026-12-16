import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  ConnectionSnapshot,
  ProfileRecord,
  RuntimeStatus,
} from "./bindings/models";
import {
  ALL_FEATURES,
  connectionControl,
  supportedFeatures,
} from "./connection";
import { Overview } from "./views/Overview";

const snapshot: ConnectionSnapshot = {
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

function runtime(
  connection: ConnectionSnapshot | null,
  available = false,
): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    connection,
    controllerAvailable: available,
    supportedProtocols: available ? ["WireGuard"] : [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    controllerReachable: Boolean(connection),
    checks: [],
    message: "Test",
  };
}

function render(
  connection: ConnectionSnapshot | null,
  available = false,
  selected?: ProfileRecord,
) {
  return renderToStaticMarkup(
    <Overview
      profileLoadState="ready"
      onRetryProfiles={() => {}}
      onDiagnostics={() => {}}
      status={runtime(connection, available)}
      selected={selected}
      activeProfile={
        selected?.id === connection?.session?.profileId ? selected : undefined
      }
      pending={false}
      onConnect={() => {}}
      onDisconnect={() => {}}
      onImport={() => {}}
    />,
  );
}

const profile: ProfileRecord = {
  id: "profile",
  name: "Office",
  revision: 1,
  storage: "session",
  summary: {
    protocol: "WireGuard",
    routing: "full",
    peerCount: 1,
    routes: ["0.0.0.0/0", "::/0"],
    addresses: [],
    endpoints: [],
    dnsServers: [],
    legacyCrypto: false,
    warnings: [],
  },
};

/** The connection card's text, one space between its parts and tags. */
const panel = (html: string) =>
  html
    .slice(0, html.indexOf("</section>"))
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

describe("controller features", () => {
  it("uses the reported list, and everything while the controller is unknown", () => {
    expect(supportedFeatures(null)).toEqual(ALL_FEATURES);
    const unreachable = { ...runtime(null), supportedFeatures: [] };
    expect(supportedFeatures(unreachable)).toEqual(ALL_FEATURES);
    const reachable = { ...runtime(snapshot, true), supportedFeatures: [] };
    expect(supportedFeatures(reachable)).toEqual([]);
  });
});

describe("controller snapshot presentation", () => {
  it("uses the controller's session routing instead of the saved profile's full-tunnel label", () => {
    const session: ConnectionSnapshot = {
      ...snapshot,
      session: { id: "session", profileId: profile.id, profileRevision: 1 },
      phase: "connected",
      protection: "enforcing",
      routing: {
        mode: "split",
        destinationCount: 2,
        localNetworksExcluded: false,
      },
    };
    const html = render(session, true, profile);
    const connectionPanel = panel(html);
    expect(connectionPanel).toContain("Selected destinations 2 routes");
    expect(connectionPanel).not.toContain("Full tunnel");
    // The saved profile's settings live on Connections only.
    expect(html).not.toContain("Full tunnel");
    // Local network access keeps the chosen mode and says what was left out.
    const lan = render(
      {
        ...session,
        routing: {
          mode: "full",
          destinationCount: 46,
          localNetworksExcluded: true,
        },
      },
      true,
      profile,
    );
    expect(panel(lan)).toContain("Full tunnel except local networks 46 routes");
    // Exclude mode with domain rules shows the forwarder's live counts.
    const except = render(
      {
        ...session,
        routing: {
          mode: "exceptSelected",
          destinationCount: 17,
          localNetworksExcluded: false,
          domains: {
            patterns: 4,
            tunnelAddresses: 12,
            directAddresses: 3,
            withheld: 1,
          },
        },
      },
      true,
      profile,
    );
    const exceptPanel = panel(except);
    expect(exceptPanel).toContain("All except selected destinations 17 routes");
    expect(exceptPanel).toContain(
      "Domain rules 12 via tunnel 3 direct 1 withheld",
    );
    expect(
      panel(
        render(
          {
            ...session,
            routing: {
              mode: "exceptSelected",
              destinationCount: 20,
              localNetworksExcluded: true,
              domains: {
                patterns: 1,
                tunnelAddresses: 1,
                directAddresses: 0,
                withheld: 0,
              },
            },
          },
          true,
          profile,
        ),
      ),
    ).toMatch(
      /All except selected destinations and local networks 20 routes Domain rules 1 via tunnel 0 direct (?!\d+ withheld)/,
    );
    expect(connectionPanel).not.toContain("Domain rules");
    const unknown = render({ ...session, routing: null }, true, profile);
    expect(panel(unknown)).toContain("Routing unverified");
    // Idle and unreachable states leave routing to the saved settings below.
    const unreachable = render(null, true, profile);
    expect(panel(unreachable)).not.toContain("outing unverified");
  });
  it("keeps cancellation available while waiting and explains prompt expiry without claiming server rejection", () => {
    const waiting: ConnectionSnapshot = {
      ...snapshot,
      session: { id: "session", profileId: "profile", profileRevision: 1 },
      phase: "awaitingAuthentication",
      protection: "blocking",
    };
    const html = render(waiting, true);
    expect(html).toContain("Authentication required");
    expect(html).toContain("Cancel connection");
    expect(html).toContain("Blocking traffic");
    const expired = render(
      { ...waiting, phase: "failed", failure: "authenticationExpired" },
      true,
    );
    expect(expired).toContain("authentication prompt expired");
    expect(expired).toContain("Restore networking");
    expect(expired).not.toContain("server rejected authentication");
  });
  it("shows an engine failure while retaining explicit protection recovery", () => {
    const failed: ConnectionSnapshot = {
      ...snapshot,
      session: { id: "session", profileId: "profile", profileRevision: 1 },
      phase: "failed",
      protection: "blocking",
      failure: "engineFailed",
    };
    const html = render(failed, true);
    expect(html).toContain("The VPN engine failed.");
    expect(html).toContain("Restore networking");
    expect(html).not.toContain("Certificate verification failed.");
    // Cleanup finished and only the guard is kept: the tag and button say so.
    expect(html).toContain("Blocking traffic");
    expect(html).not.toContain("finish cleanup");
    expect(render({ ...failed, cleanupRequired: true }, true)).toContain(
      "finish cleanup",
    );
    expect(connectionControl(runtime(failed, true), false, false).action).toBe(
      "disconnect",
    );
  });
  it("clears a failed preflight without claiming that protection needs recovery", () => {
    const failed: ConnectionSnapshot = {
      ...snapshot,
      session: { id: "session", profileId: "profile", profileRevision: 1 },
      phase: "failed",
      failure: "unsupportedConfiguration",
    };
    const html = render(failed, true);
    expect(html).toContain("Clear failed attempt");
    expect(html).toContain("no tunnel or traffic guard remains");
    expect(html).toContain("Check Diagnostics.");
    expect(html).not.toContain("Restore networking");
    expect(connectionControl(runtime(failed, true), false, false).action).toBe(
      "disconnect",
    );
    for (const uncertain of [
      { ...failed, cleanupRequired: true },
      { ...failed, protection: "degraded" as const },
      { ...failed, protection: "blocking" as const },
    ]) {
      expect(
        connectionControl(runtime(uncertain, true), false, false).label,
      ).toBe("Restore networking");
      expect(render(uncertain, true)).not.toContain(
        "no tunnel or traffic guard remains",
      );
    }
    const recordedFailure = render(
      { ...failed, failure: "cleanupIncomplete" },
      true,
    );
    expect(recordedFailure).toContain("Connection setup could not finish.");
    expect(recordedFailure).not.toContain("Networking cleanup is incomplete.");
  });
  it("controls the controller session even when its local profile is missing", () => {
    const session = { id: "session", profileId: "missing", profileRevision: 1 };
    const failed = {
      ...snapshot,
      session,
      phase: "failed" as const,
      cleanupRequired: true,
      routing: null,
      history: { events: [], truncated: false },
      protection: "degraded" as const,
    };
    const html = render(failed, true);
    expect(html).toContain("Restore networking");
    expect(html).toContain("The active profile is not stored in this app.");
    expect(html).not.toContain('disabled=""');
    const unrelated: ProfileRecord = {
      id: "other",
      name: "Different selected profile",
      storage: "session",
      revision: 1,
      summary: {
        protocol: "WireGuard",
        addresses: [],
        endpoints: [],
        dnsServers: [],
        routes: [],
        peerCount: 1,
        routing: "full",
        legacyCrypto: false,
        warnings: [],
      },
    };
    expect(render(failed, true, unrelated)).not.toContain(unrelated.name);
    expect(connectionControl(runtime(failed, true), false, false).action).toBe(
      "disconnect",
    );
    for (const phase of [
      "preparing",
      "authenticating",
      "awaitingAuthentication",
      "reconnecting",
    ] as const) {
      expect(
        connectionControl(
          runtime({ ...snapshot, session, phase }, true),
          true,
          false,
        ).label,
      ).toBe("Cancel connection");
    }
    expect(
      connectionControl(
        runtime({ ...snapshot, session, phase: "connected" }, true),
        true,
        false,
      ).label,
    ).toBe("Disconnect");
    expect(
      connectionControl(
        runtime({ ...snapshot, session, phase: "disconnecting" }, true),
        true,
        false,
      ).disabled,
    ).toBe(true);
    expect(
      connectionControl(runtime(snapshot, true), true, false).disabled,
    ).toBe(false);
    expect(connectionControl(runtime(snapshot), true, false).disabled).toBe(
      true,
    );
    expect(
      connectionControl(runtime(snapshot, true), true, true).disabled,
    ).toBe(true);
    expect(connectionControl(null, true, false).disabled).toBe(true);
  });
  it("does not infer disconnected or protection-off when the controller is unreachable", () => {
    const unknown = render(null, false, profile);
    // One line says it: the status is the reason the button is disabled.
    expect(unknown).toContain("Controller unavailable");
    expect(unknown).toContain('aria-describedby="connection-status"');
    expect(unknown).not.toContain("Controller status is unavailable.");
    expect(unknown).not.toContain("Disconnected");
    expect(unknown).not.toContain("Protection");
    const idle = render(snapshot, false, profile);
    expect(idle).toContain("Disconnected");
    expect(idle).toContain("Protection off");
  });

  it("keeps protection independent of connection state and surfaces incomplete cleanup", () => {
    const active = {
      ...snapshot,
      session: {
        id: "11111111-1111-4111-8111-111111111111",
        profileId: "22222222-2222-4222-8222-222222222222",
        profileRevision: 1,
      },
      cleanupRequired: true,
      routing: null,
      history: { events: [], truncated: false },
      sequence: "23",
    };
    const blocked = render({
      ...active,
      phase: "failed",
      protection: "blocking",
      cleanupRequired: true,
      routing: null,
      history: { events: [], truncated: false },
      failure: "cleanupIncomplete",
    });
    expect(blocked).toContain("Connection failed");
    expect(blocked).toContain("Blocking traffic");
    expect(blocked).toContain('role="alert"');
    expect(blocked).toContain("Networking cleanup is incomplete.");
    const unprotected = render({ ...active, phase: "connected" });
    expect(unprotected).toContain("Connected");
    expect(unprotected).toContain("Protection off");
    expect(unprotected).not.toContain("Protection on");
    expect(unprotected).not.toContain("not connected");
  });
});
