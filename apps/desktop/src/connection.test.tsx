import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  ConnectionSnapshot,
  ProfileRecord,
  RuntimeStatus,
} from "./bindings/models";
import { connectionControl } from "./connection";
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
      onManage={() => {}}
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
    const connectionPanel = html.slice(0, html.indexOf("</section>"));
    expect(connectionPanel).toContain(
      "Selected destinations, 2 protected routes",
    );
    expect(connectionPanel).not.toContain("Full tunnel");
    expect(html).toContain("Saved profile settings");
    expect(html).toContain("Full tunnel");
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
    expect(lan.slice(0, lan.indexOf("</section>"))).toContain(
      "Full tunnel except local networks, 46 protected routes",
    );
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
    const exceptPanel = except.slice(0, except.indexOf("</section>"));
    expect(exceptPanel).toContain(
      "All except selected destinations, 17 protected routes",
    );
    expect(exceptPanel).toContain(
      "Domain rules: 12 addresses via tunnel, 3 direct, 1 withheld",
    );
    expect(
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
    ).toContain(
      "All except selected destinations and local networks, 20 protected routes</span><span>Domain rules: 1 address via tunnel, 0 direct</span>",
    );
    expect(connectionPanel).not.toContain("Domain rules");
    const unknown = render({ ...session, routing: null }, true, profile);
    expect(unknown.slice(0, unknown.indexOf("</section>"))).toContain(
      "Session routing is unverified",
    );
    // Idle and unreachable states leave routing to the saved settings below.
    const unreachable = render(null, true, profile);
    expect(
      unreachable.slice(0, unreachable.indexOf("</section>")),
    ).not.toContain("outing is unverified");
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
    expect(html).toContain("Traffic protection is blocking");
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
    expect(unknown).toContain("Status unavailable");
    expect(unknown).toContain("Controller status is unavailable.");
    expect(unknown).toContain("Traffic protection is unverified");
    expect(unknown).not.toContain("Disconnected");
    expect(unknown).not.toContain("Traffic protection is off");
    const idle = render(snapshot, false, profile);
    expect(idle).toContain("Disconnected");
    expect(idle).toContain("Traffic protection is off");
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
    expect(blocked).toContain("Traffic protection is blocking");
    expect(blocked).toContain('role="alert"');
    expect(blocked).toContain("Networking cleanup is incomplete.");
    const unprotected = render({ ...active, phase: "connected" });
    expect(unprotected).toContain("Connected");
    expect(unprotected).toContain("Traffic protection is off");
    expect(unprotected).not.toContain("Traffic protection is active");
    expect(unprotected).not.toContain("not connected");
  });
});
