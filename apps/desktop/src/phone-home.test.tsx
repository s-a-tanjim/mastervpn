import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type {
  ConnectionSnapshot,
  FailureCode,
  ProfileRecord,
  Protocol,
  RuntimeStatus,
  TrafficStatistics,
} from "./bindings/models";
import { PhoneContext } from "./platform";
import { buttonTag, roleTags } from "./test-markup";
import { connectionView } from "./views/connection-view";
import { HomeActions } from "./views/phone/HomeActions";
import { PhoneHome } from "./views/phone/PhoneHome";

const profile = (id: string, protocol: Protocol): ProfileRecord => ({
  id,
  name: id,
  revision: 1,
  storage: "keychain",
  summary: {
    protocol,
    routing: "full",
    peerCount: 1,
    routes: ["0.0.0.0/0"],
    addresses: ["192.0.2.14/32"],
    endpoints: ["vpn.example.com:51820"],
    dnsServers: ["192.0.2.53"],
    legacyCrypto: false,
    warnings: [],
  },
});

const office = profile("Office", "WireGuard");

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

const inSession = (
  change: Partial<ConnectionSnapshot>,
): ConnectionSnapshot => ({
  ...idle,
  session: { id: "session", profileId: "Office", profileRevision: 1 },
  ...change,
});

const statistics: TrafficStatistics = {
  sequence: "1",
  elapsedMillis: "1000",
  connectedMillis: "5040000",
  receivedBytes: "1288490189",
  sentBytes: "90177536",
  downloadBytesPerSecond: "2516582",
  uploadBytesPerSecond: "317440",
  totalsComplete: true,
  current: true,
  handshake: null,
  direct: {
    receivedBytes: "2048",
    sentBytes: "1024",
    downloadBytesPerSecond: "2048",
    uploadBytesPerSecond: "1024",
    totalsComplete: true,
  },
};

const measured = (change: Partial<TrafficStatistics> = {}) =>
  inSession({
    phase: "connected",
    protection: "enforcing",
    statistics: { ...statistics, ...change },
  });

/** The runtime status of a phone whose controller reports `connection`. */
const runtime = (
  connection: ConnectionSnapshot,
  change: Partial<RuntimeStatus> = {},
): RuntimeStatus => ({
  platform: "android",
  version: "test",
  connection,
  controllerAvailable: true,
  controllerReachable: true,
  supportedProtocols: ["WireGuard", "IKEv2"],
  unavailableProtocols: [],
  supportedFeatures: [],
  appRules: null,
  checks: [],
  lockdown: null,
  message: "",
  ...change,
});

function render(
  connection: ConnectionSnapshot | null,
  profiles = [office],
  status: Partial<RuntimeStatus> = {},
) {
  return renderToStaticMarkup(
    <PhoneContext value={true}>
      <PhoneHome
        profiles={profiles}
        selected={profiles[0]}
        onSelect={() => {}}
        activeProfile={connection?.session ? profiles[0] : undefined}
        status={connection && runtime(connection, status)}
        session={connection?.session ?? null}
        pending={false}
        onAppSettings={() => {}}
        history={{
          now: 1000,
          points: connection?.statistics
            ? [
                {
                  at: 1000,
                  download: 2_516_582n,
                  upload: 317_440n,
                  directDownload: connection.statistics.direct ? 2048n : null,
                  directUpload: connection.statistics.direct ? 1024n : null,
                  breakBefore: false,
                },
              ]
            : [],
        }}
        profileLoadState="ready"
        onRetryProfiles={() => {}}
        onDiagnostics={() => {}}
        onConnect={() => {}}
        onDisconnect={() => {}}
        onImport={() => {}}
        routing="Routing summary"
      />
    </PhoneContext>,
  );
}

/** The dock's buttons, which the page puts into the shell. */
function renderActions(status: RuntimeStatus | null, selected = office) {
  const session = status?.connection?.session ?? null;
  return renderToStaticMarkup(
    <HomeActions
      status={status}
      view={connectionView({
        status,
        session,
        selected,
        activeProfile: session ? selected : undefined,
        pending: false,
        phone: true,
      })}
      pending={false}
      onConnect={() => {}}
      onDisconnect={() => {}}
      onDiagnostics={() => {}}
      onPauseLockdown={() => {}}
      onSignIn={() => {}}
    />,
  );
}

/** The marker beside the state, or "spinner". */
const marker = (html: string) => {
  const title = html.match(/<h2[^>]*>.*?<\/h2>/s)?.[0] ?? "";
  if (title.includes('data-slot="spinner"')) return "spinner";
  const [, phase, protection] =
    title.match(/data-phase="(\w+)"(?: data-protection="(\w+)")?/) ?? [];
  return protection ? `${phase} ${protection}` : phase;
};

describe("a phone's Home", () => {
  it.each([
    ["unknown", null],
    ["disconnected off", idle],
    ["spinner", inSession({ phase: "authenticating", protection: "blocking" })],
    ["spinner", inSession({ phase: "reconnecting", protection: "blocking" })],
    [
      "awaitingAuthentication blocking",
      inSession({ phase: "awaitingAuthentication", protection: "blocking" }),
    ],
    [
      "connected enforcing",
      inSession({ phase: "connected", protection: "enforcing" }),
    ],
    [
      "connected degraded",
      inSession({ phase: "connected", protection: "degraded" }),
    ],
    ["failed blocking", inSession({ phase: "failed", protection: "blocking" })],
  ])("marks the state %s", (expected, connection) => {
    const html = render(connection);
    expect(marker(html)).toBe(expected);
    expect(html.includes("bg-success")).toBe(
      connection?.protection === "enforcing",
    );
  });

  it("says that nothing reports the connection", () => {
    const html = render(null);
    expect(html).toContain("Controller unavailable");
    expect(html).not.toContain("Disconnected");
    expect(html).not.toContain("Protection");
    expect(buttonTag(renderActions(null), "Connect")).toContain('disabled=""');
  });

  it("shows a session's figures and chart in place of the connection", () => {
    const html = render(measured({ latency: { roundTripMicros: 23_000 } }));
    for (const text of [
      "2.4 MiB/s",
      "310.0 KiB/s",
      "1.2 GiB in all",
      "1h 24m",
      "23 ms",
    ])
      expect(html).toContain(text);
    expect(html).toContain("last 1 min, Tunnel and Direct.");
    expect(html).not.toContain("vpn.example.com");
  });

  it("claims no more of the figures than was measured", () => {
    const html = render(measured({ direct: undefined, totalsComplete: false }));
    expect(html).toContain("1.2 GiB · incomplete");
    expect(html).not.toContain("Direct");
    expect(html).not.toContain("latency");
    const paused = render(measured({ current: false }));
    expect(paused).toContain("Paused");
    expect(paused).not.toContain("2.4 MiB/s");
  });

  it("shows the connection, not figures, with the system's own client", () => {
    const html = render(inSession({ phase: "connected", protection: "off" }), [
      profile("Office", "IKEv2"),
    ]);
    // phone.css draws this one in the text's colour.
    expect(marker(html)).toBe("connected off");
    expect(html).toContain("Protection off");
    expect(html).not.toContain("success");
    for (const text of ["vpn.example.com:51820", "192.0.2.14/32", "192.0.2.53"])
      expect(html).toContain(text);
    expect(html).not.toContain('aria-label="Traffic"');
  });

  it("says what the server decides", () => {
    const server = profile("Office", "IKEv2");
    const html = render(idle, [
      { ...server, summary: { ...server.summary, addresses: [] } },
    ]);
    expect(html.match(/Assigned on connection/g)).toHaveLength(1);
  });

  it("leaves the protection out while nothing runs or blocks", () => {
    expect(render(idle)).not.toContain("Protection off");
    expect(render({ ...idle, protection: "blocking" })).toContain(
      "Blocking traffic",
    );
  });

  it("says that a failed connection still blocks", () => {
    const connection = inSession({
      phase: "failed",
      protection: "blocking",
      failure: "authenticationRejected",
    });
    const html = render(connection);
    expect(roleTags(html, "alert")).toHaveLength(1);
    expect(html).toContain("Blocking traffic");
    expect(html).not.toContain("Protection off");
    expect(
      buttonTag(renderActions(runtime(connection)), "Restore networking"),
    ).not.toContain('disabled=""');
  });

  it("leads to the system's settings only for a refused permission", () => {
    const failed = (failure: FailureCode) =>
      render(inSession({ phase: "failed", failure }));
    const denied = failed("localNetworkDenied");
    expect(denied).toContain("Local network access is off.");
    expect(buttonTag(denied, "Open settings")).toBeTruthy();
    expect(failed("peerUnreachable")).not.toContain("Open settings");
  });

  it("offers a pause of the standing guard beside Connect", () => {
    const status = runtime(idle, {
      lockdown: {
        enabled: true,
        enforced: true,
        allowLan: false,
        pausedSeconds: null,
        settingLost: false,
      },
    });
    expect(render(idle, [office], status)).toContain("<span>Blocking</span>");
    const actions = renderActions(status);
    expect(buttonTag(actions, "Allow 5 min")).toBeTruthy();
    expect(buttonTag(actions, "Connect")).toBeTruthy();
  });

  it("chooses between a few profiles in rows, and between more in a list", () => {
    const names = ["Office", "Home", "Lab", "Branch", "Travel"];
    const some = names.map((name) => profile(name, "WireGuard"));
    expect(roleTags(render(idle, some.slice(0, 1)), "radio")).toHaveLength(0);
    const radios = roleTags(render(idle, some.slice(0, 4)), "radio");
    expect(radios).toHaveLength(4);
    expect(
      radios.filter((radio) => radio.includes('aria-checked="true"')),
    ).toHaveLength(1);
    const list = render(idle, some);
    expect(roleTags(list, "radio")).toHaveLength(0);
    expect(list).toMatch(/<select[^>]*aria-label="Profile"/);
    // A session keeps the profile it has.
    expect(roleTags(render(measured(), some.slice(0, 4)), "radio")).toEqual([]);
  });

  it("says beside each profile why it cannot connect", () => {
    const status: Partial<RuntimeStatus> = {
      supportedProtocols: ["WireGuard"],
      unavailableProtocols: [
        {
          protocol: "IKEv2",
          reason: { kind: "needsSystemVersion", version: 14 },
        },
        { protocol: "SSTP", reason: { kind: "notInBuild" } },
      ],
    };
    const html = render(
      idle,
      [office, profile("Branch", "IKEv2"), profile("Lab", "SSTP")],
      status,
    );
    expect(html).toContain("Needs Android 14");
    expect(html).toContain("Not in this build");
    expect(html).not.toContain('id="protocol-state"');
    expect(
      buttonTag(renderActions(runtime(idle, status)), "Connect"),
    ).not.toContain('disabled=""');
    const branch = profile("Branch", "IKEv2");
    expect(render(idle, [branch], status)).toContain('id="protocol-state"');
    expect(
      buttonTag(renderActions(runtime(idle, status), branch), "Connect"),
    ).toContain('disabled=""');
  });

  it("does not show newer settings as the session's", () => {
    const html = render(inSession({ phase: "connected", protection: "off" }), [
      { ...office, revision: 2 },
    ]);
    expect(html).toContain("Connected with older settings.");
    expect(html).not.toContain("vpn.example.com");
    expect(html).toContain("Routing summary");
  });
});
