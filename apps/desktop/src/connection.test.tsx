import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  ConnectionSnapshot,
  ProfileRecord,
  RuntimeStatus,
  SessionIdentity,
} from "./bindings/models";
import {
  ALL_FEATURES,
  connectionControl,
  connectionDescription,
  connectionFailure,
  installCommand,
  offersDtls,
  profileFeatures,
  supportedFeatures,
  unavailableRemedy,
  unavailableTag,
  unavailableText,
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
    unavailableProtocols: [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    appRules: null,
    controllerReachable: Boolean(connection),
    checks: [],
    lockdown: null,
    message: "Test",
  };
}

function render(
  connection: ConnectionSnapshot | null,
  available = false,
  selected?: ProfileRecord,
  session: SessionIdentity | null = connection?.session ?? null,
) {
  return renderToStaticMarkup(
    <Overview
      profileLoadState="ready"
      onRetryProfiles={() => {}}
      onDiagnostics={() => {}}
      status={runtime(connection, available)}
      session={session}
      selected={selected}
      activeProfile={selected?.id === session?.profileId ? selected : undefined}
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

describe("protocols the controller cannot run", () => {
  const missing = {
    kind: "missingPackages" as const,
    packages: ["charon-systemd", "xl2tpd"],
  };

  it("installs only the missing packages and stops the services they start", () => {
    expect(installCommand(missing)).toBe(
      "sudo apt install charon-systemd xl2tpd && sudo systemctl disable --now strongswan xl2tpd && sudo systemctl reset-failed xl2tpd",
    );
    expect(
      installCommand({ kind: "missingPackages", packages: ["pptp-linux"] }),
    ).toBe("sudo apt install pptp-linux");
    // IKEv2 alone: strongswan stops cleanly, so there is nothing to reset.
    expect(
      installCommand({
        kind: "missingPackages",
        packages: ["charon-systemd", "libcharon-extra-plugins"],
      }),
    ).toBe(
      "sudo apt install charon-systemd libcharon-extra-plugins && sudo systemctl disable --now strongswan",
    );
    expect(installCommand({ kind: "notInBuild" })).toBeUndefined();
  });

  it("names the reason once, as a tag or one line", () => {
    expect(unavailableTag(missing)).toBe("Not installed");
    expect(unavailableTag({ kind: "notInBuild" })).toBe("Not in this build");
    expect(unavailableTag(undefined)).toBe("Unavailable");
    expect(unavailableText("IKEv2", { kind: "notInBuild" })).toBe(
      "IKEv2 is not in this build.",
    );
    expect(
      unavailableText("L2TP", {
        kind: "untrustedHelper",
        path: "/usr/sbin/xl2tpd",
      }),
    ).toBe(
      "/usr/sbin/xl2tpd must be owned by root and not writable by others.",
    );
    expect(
      unavailableText("AnyConnect", {
        kind: "unsuitableHelper",
        path: "/usr/sbin/openconnect",
      }),
    ).toBe(
      "/usr/sbin/openconnect must be version 9.1 or newer, built with GnuTLS.",
    );
    const restricted = {
      kind: "missingCapabilities" as const,
      capabilities: ["CAP_SETUID"],
    };
    expect(unavailableTag(restricted)).toBe("Missing privileges");
    expect(unavailableRemedy(restricted)).toBe("CAP_SETUID");
    expect(unavailableText("AnyConnect", restricted)).toBe(
      "AnyConnect needs CAP_SETUID.",
    );
  });

  it("shows the install command on Overview instead of a sentence", () => {
    const l2tp: ProfileRecord = {
      ...profile,
      summary: { ...profile.summary, protocol: "L2TP" },
    };
    const status = {
      ...runtime(snapshot, true),
      unavailableProtocols: [{ protocol: "L2TP" as const, reason: missing }],
    };
    expect(connectionControl(status, true, false, "L2TP")).toMatchObject({
      disabled: true,
      reason: "L2TP needs charon-systemd, xl2tpd.",
    });
    const html = renderToStaticMarkup(
      <Overview
        profileLoadState="ready"
        onRetryProfiles={() => {}}
        onDiagnostics={() => {}}
        status={status}
        selected={l2tp}
        pending={false}
        onConnect={() => {}}
        onDisconnect={() => {}}
        onImport={() => {}}
      />,
    );
    const text = panel(html);
    // The state is a tag beside the protocol; the command follows the status.
    expect(text).toContain(" L2TP Not installed ");
    expect(text).toContain(
      "sudo apt install charon-systemd xl2tpd &amp;&amp; sudo systemctl disable --now strongswan xl2tpd &amp;&amp; sudo systemctl reset-failed xl2tpd Leaves the system strongswan and xl2tpd services off; MasterVPN runs its own. Copy install command",
    );
    // What is shown is what is copied.
    const shown = [...html.matchAll(/<code[^>]*>(.*?)<\/code>/g)]
      .map((match) => match[1].replace(/<[^>]+>/g, ""))
      .join(" ")
      .replaceAll("&amp;", "&");
    expect(shown).toBe(installCommand(missing));
    // Package names stand out on the install line only, not as service names.
    expect(
      [
        ...html.matchAll(
          /<span class="[^"]*text-foreground[^"]*">([^<]+)<\/span>/g,
        ),
      ].map((match) => match[1]),
    ).toEqual(["charon-systemd", "xl2tpd"]);
    expect(html).toContain('aria-describedby="protocol-state connection-note"');
    expect(html).not.toContain("L2TP needs");
  });
});

describe("controller features", () => {
  it("uses the reported list, and everything while the controller is unknown", () => {
    expect(supportedFeatures(null)).toEqual(ALL_FEATURES);
    const unreachable = { ...runtime(null), supportedFeatures: [] };
    expect(supportedFeatures({ ...unreachable, platform: "linux" })).toEqual(
      ALL_FEATURES,
    );
    // No phone's guard decides about what comes in.
    expect(supportedFeatures({ ...unreachable, platform: "android" })).toEqual(
      ALL_FEATURES.filter((feature) => feature !== "incomingConnections"),
    );
    // The others cannot have it, so there it is not unknown.
    for (const platform of ["macos", "windows", "ios"])
      expect(supportedFeatures({ ...unreachable, platform })).not.toContain(
        "appRules",
      );
    const reachable = { ...runtime(snapshot, true), supportedFeatures: [] };
    expect(supportedFeatures(reachable)).toEqual([]);
  });

  it("offers DTLS on Linux only", () => {
    const on = (platform: RuntimeStatus["platform"]) =>
      offersDtls({ ...runtime(null), platform });
    expect(offersDtls(null)).toBe(true);
    expect(on("linux")).toBe(true);
    for (const other of ["windows", "macos", "android", "ios"])
      expect(on(other)).toBe(false);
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
        incomingAllowed: false,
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
          incomingAllowed: false,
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
          incomingAllowed: false,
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
              incomingAllowed: false,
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
  it("shows the host and time of a web sign-in, and asks only for a new host", () => {
    const signIn = {
      host: "login.example.com",
      remainingSeconds: 65,
      siteCount: 0,
      needsApproval: true,
      open: false,
    };
    const waiting: ConnectionSnapshot = {
      ...snapshot,
      session: { id: "session", profileId: "profile", profileRevision: 1 },
      phase: "authenticating",
      protection: "blocking",
      webSignIn: signIn,
    };
    const html = render(waiting, true);
    for (const text of [
      "Signing in",
      "login.example.com",
      "1:05",
      "Cancel connection",
      "every program can reach login.example.com outside the VPN",
    ])
      expect(html).toContain(text);
    const known = { ...signIn, needsApproval: false };
    expect(render({ ...waiting, webSignIn: known }, true)).not.toContain(
      "every program",
    );
    expect(
      render(
        {
          ...waiting,
          webSignIn: undefined,
          phase: "failed",
          failure: "signInTimedOut",
        },
        true,
      ),
    ).toContain("not finished in time");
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

  it("offers Disconnect for the last reported session while the status is unreadable", () => {
    const session = { id: "session", profileId: "profile", profileRevision: 0 };
    const html = render(null, false, profile, session);
    expect(panel(html)).toMatch(
      /Office WireGuard Session only Status unreadable Disconnect $/,
    );
    expect(html).not.toContain('disabled=""');
    // Deleted here, or never stored: the session is still the controller's.
    expect(panel(render(null, false, undefined, session))).toContain(
      "VPN session Status unreadable Disconnect",
    );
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

it("names Private DNS as what keeps names from being routed", () => {
  const failed = { ...snapshot, failure: "privateDns" as const };
  expect(connectionFailure(failed)).toBe(
    "Private DNS is on. Turn it off to route names.",
  );
});

describe("IKEv2 that the phone's system runs", () => {
  const session = { id: "one", profileId: "profile", profileRevision: 1 };

  it("is unavailable with one short reason", () => {
    const old = { kind: "needsSystemVersion" as const, version: 14 };
    expect(unavailableTag(old)).toBe("Needs Android 14");
    expect(unavailableText("IKEv2", old)).toBe("IKEv2 needs Android 14.");
    const none = { kind: "notOnThisDevice" as const };
    expect(unavailableTag(none)).toBe("Not on this device");
    expect(unavailableRemedy(old) ?? unavailableRemedy(none)).toBeUndefined();
  });

  it("says what to change when others could vouch for the server", () => {
    const failure = "serverAuthorityNeeded" as const;
    expect(connectionFailure({ ...snapshot, failure }, true)).toBe(
      "This device has added CA certificates. Add the server's CA to the profile.",
    );
  });

  it("does not say which of the two proofs failed", () => {
    const failed = {
      ...snapshot,
      session,
      phase: "failed" as const,
      failure: "authenticationRejected" as const,
    };
    expect(connectionFailure(failed, true)).toBe(
      "The server refused the sign-in, or its certificate was not accepted.",
    );
    expect(connectionFailure(failed)).toBe(
      "The VPN server rejected authentication.",
    );
  });

  it("does not offer DNS servers or speak of protection", () => {
    const missing = { ...snapshot, failure: "dnsMissing" as const };
    expect(connectionFailure(missing, true)).not.toContain("Add DNS servers");
    const status = runtime({ ...snapshot, session, phase: "preparing" }, true);
    expect(connectionDescription(status, true)).toBe("Preparing the tunnel.");
    expect(connectionDescription(status)).toContain("traffic protection");
  });

  it("builds nothing of the routing map but its networks", () => {
    expect(profileFeatures(ALL_FEATURES, "IKEv2", true)).toEqual([]);
    expect(profileFeatures(ALL_FEATURES, "SSTP", true)).toBe(ALL_FEATURES);
    expect(profileFeatures(ALL_FEATURES, "IKEv2", false)).toBe(ALL_FEATURES);
  });
});
