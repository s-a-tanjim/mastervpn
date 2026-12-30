import { expect, test, type Page } from "@playwright/test";
import type { ConnectionSnapshot } from "../../apps/desktop/src/bindings/models";
import { quitFixture } from "./quit-fixture";

// Native credential access and lifecycle decisions are tested separately in Rust.
async function networkFixture(
  page: Page,
  recover = false,
  openvpn = false,
  hostname = false,
  proxy = false,
) {
  await quitFixture(page);
  await page.addInitScript(
    ({ recover, openvpn, hostname, proxy }) => {
      Object.defineProperty(window, "isTauri", { value: true });
      const id = "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17";
      const session = {
        id: "22222222-2222-4222-8222-222222222222",
        profileId: id,
        profileRevision: 1,
      };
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
      let snapshot: ConnectionSnapshot = recover
        ? {
            ...idle,
            session,
            phase: "failed",
            protection: "degraded",
            cleanupRequired: true,
            routing: null,
            history: { events: [], truncated: false },
            failure: "cleanupIncomplete",
            sequence: "1",
          }
        : idle;
      let records = recover
        ? []
        : [
            {
              id,
              name: "Office",
              storage: "session",
              revision: 1,
              summary: {
                protocol: openvpn ? "OpenVPN" : "WireGuard",
                addresses: ["10.8.0.2/32", "fd00::2/128"],
                endpoints: [
                  hostname ? "vpn.example.com:51820" : "192.0.2.2:51820",
                ],
                dnsServers: ["10.8.0.1"],
                routes: ["0.0.0.0/0", "::/0"],
                peerCount: 1,
                routing: "full",
                warnings: [],
                ...(proxy && {
                  randomServer: true,
                  proxy: { endpoint: "192.0.2.8:3128", basicAuth: true },
                }),
              },
            },
          ];
      const calls: Array<{ command: string; args: Record<string, unknown> }> =
        [];
      // The DNS choice every connection carries; `servers` is OpenVPN's alone.
      const dnsChoice = (value: unknown, servers: boolean) => {
        if (typeof value !== "object" || value === null) return false;
        const dns = value as Record<string, unknown>;
        return (
          Object.keys(dns).sort().join() ===
            "assignments,blockAppDns,fallback,resolvers,servers,split" &&
          typeof dns.split === "boolean" &&
          typeof dns.blockAppDns === "boolean" &&
          Array.isArray(dns.servers) &&
          Array.isArray(dns.resolvers) &&
          Array.isArray(dns.assignments) &&
          (servers || dns.servers.length === 0)
        );
      };
      Object.defineProperty(window, "__CONNECTION_CALLS__", { value: calls });
      // Lockdown as the controller reports it; a pause counts down from 300.
      const lockdown = {
        enabled: false,
        allowLan: true,
        pausedSeconds: null as number | null,
        enforced: true,
        settingLost: false,
      };
      // Each read of a measured session is a new sample at the same rates.
      let samples = 0;
      const status = () => {
        if (snapshot.statistics)
          snapshot.statistics = {
            ...snapshot.statistics,
            sequence: String(++samples),
            elapsedMillis: String(samples * 1000),
          };
        const connection = structuredClone(snapshot);
        // An older controller, or one whose counter read failed.
        if (Reflect.get(window, "__NO_CONTROLLER_DIRECT__"))
          delete connection.statistics?.direct;
        return {
          platform: "linux",
          version: "test",
          controllerAvailable: true,
          supportedProtocols: [openvpn ? "OpenVPN" : "WireGuard"],
          unavailableProtocols: [],
          supportedFeatures: [
            "nameRules",
            "splitDns",
            "blockAppDns",
            "dnsServers",
            "lockdown",
            "incomingConnections",
          ],
          appRules: null,
          controllerReachable: true,
          checks: [],
          connection,
          lockdown: structuredClone(lockdown),
          message: "Experimental Linux lab mode.",
        };
      };
      Object.defineProperty(window, "__TAURI_INTERNALS__", {
        value: {
          transformCallback: (
            callback: Parameters<typeof window.__QUIT__.register>[0],
          ) => window.__QUIT__.register(callback),
          invoke: async (
            command: string,
            args: Record<string, unknown> = {},
          ) => {
            if (window.__QUIT__.handles(command))
              return window.__QUIT__.invoke(command, args);
            switch (command) {
              case "profile_storage_status":
                return false;
              case "cleanup_profile_credentials":
                return;
              case "runtime_status":
                if (Reflect.get(window, "__STATUS_UNREADABLE__"))
                  return {
                    ...status(),
                    controllerAvailable: false,
                    controllerReachable: false,
                    supportedProtocols: [],
                    connection: null,
                    lockdown: null,
                  };
                return status();
              case "direct_statistics":
                // The interface carries the tunnel's packets and the rest.
                return Reflect.get(window, "__NO_DIRECT__")
                  ? null
                  : {
                      interface: "eth0",
                      downloadBytesPerSecond: "4194304",
                      uploadBytesPerSecond: "393216",
                      latency: { roundTripMicros: 3200 },
                    };
              case "list_profiles":
                return structuredClone(records);
              case "wireguard_connection_options":
                if (
                  openvpn ||
                  args.id !== id ||
                  args.expectedRevision !== records[0]?.revision
                )
                  throw "The profile changed. Reopen connection options.";
                return {
                  profile: structuredClone(records[0]),
                  requiresBootstrapDns: hostname,
                };
              case "openvpn_connection_options":
                if (!openvpn || args.id !== id || args.expectedRevision !== 1)
                  throw "The profile changed. Reopen connection options.";
                return {
                  profile: structuredClone(records[0]),
                  proxy: proxy
                    ? {
                        endpoint: "192.0.2.8:3128",
                        requiresBootstrapDns: false,
                        requiresPassword: true,
                        savedUsername: null,
                      }
                    : null,
                  requiresPassword: true,
                  staticChallenge: { prompt: "Provider code", echo: false },
                  savedUsername: null,
                  remotes: [
                    {
                      endpoint: "192.0.2.1:1194",
                      transport: "udp",
                      requiresBootstrapDns: false,
                    },
                    {
                      endpoint: "[2001:db8::4]:443",
                      transport: "tcp6-client",
                      requiresBootstrapDns: false,
                    },
                    {
                      endpoint: "vpn.example.com:1194",
                      transport: "udp",
                      requiresBootstrapDns: !proxy,
                    },
                  ],
                };
              case "connect_openvpn_profile":
              case "connect_profile":
                if (command === "connect_openvpn_profile") {
                  if (
                    !openvpn ||
                    Object.keys(args).sort().join() !== "id,input" ||
                    args.id !== id
                  )
                    throw "Expected a saved profile and explicit connection input.";
                  const input = args.input as {
                    expectedRevision: number;
                    remote: number | null;
                    allowBootstrapDns: boolean;
                    allowLan: boolean;
                    allowIncoming: boolean;
                    destinations: string[];
                    domains: null;
                    dns: unknown;
                    username: string;
                    password: string;
                    response: string;
                    proxyUsername: string;
                    proxyPassword: string;
                    rememberCredentials: boolean;
                  };
                  if (
                    Object.keys(input).sort().join() !==
                      "allowBootstrapDns,allowIncoming,allowLan,appRules,destinations,dns,domains,expectedRevision,otherVpns,password,proxyPassword,proxyUsername,rememberCredentials,remote,response,username" ||
                    typeof input.allowLan !== "boolean" ||
                    typeof input.allowIncoming !== "boolean" ||
                    typeof input.rememberCredentials !== "boolean" ||
                    !dnsChoice(input.dns, true) ||
                    input.expectedRevision !== 1 ||
                    input.domains !== null ||
                    ![proxy ? null : 0, 0, 1, 2].includes(input.remote) ||
                    proxy !== !!input.proxyUsername ||
                    proxy !== !!input.proxyPassword ||
                    typeof input.allowBootstrapDns !== "boolean" ||
                    (input.remote === 2 && !input.allowBootstrapDns) ||
                    !input.username ||
                    !input.password ||
                    !input.response
                  )
                    throw "Invalid connection input.";
                  // Test-only capture of synthetic values, never used by the application.
                  calls.push({ command, args: structuredClone(args) });
                  if (input.destinations.includes("invalid"))
                    throw "Use valid protected CIDRs.";
                } else {
                  const input = args.input as {
                    expectedRevision: number;
                    allowBootstrapDns: boolean;
                    allowLan: boolean;
                    allowIncoming: boolean;
                    destinations: string[] | null;
                    domains: null;
                    dns: unknown;
                  };
                  if (
                    Object.keys(args).sort().join() !== "id,input" ||
                    args.id !== id ||
                    input?.expectedRevision !== records[0]?.revision ||
                    Object.keys(input).sort().join() !==
                      "allowBootstrapDns,allowIncoming,allowLan,appRules,destinations,dns,domains,expectedRevision,otherVpns" ||
                    typeof input.allowBootstrapDns !== "boolean" ||
                    !dnsChoice(input.dns, false) ||
                    typeof input.allowLan !== "boolean" ||
                    typeof input.allowIncoming !== "boolean" ||
                    (input.destinations !== null &&
                      !Array.isArray(input.destinations)) ||
                    input.domains !== null ||
                    (hostname && !input.allowBootstrapDns)
                  )
                    throw "Review the current profile and its DNS lookup first.";
                  calls.push({ command, args: structuredClone(args) });
                  if (input.destinations?.includes("invalid"))
                    throw "Use valid protected CIDRs.";
                }
                snapshot = {
                  ...idle,
                  session,
                  phase: "preparing",
                  cleanupRequired: true,
                  routing: {
                    mode: (
                      (args.input as { destinations: string[] | null })
                        .destinations ?? records[0].summary.routes
                    ).includes("0.0.0.0/0")
                      ? "full"
                      : "split",
                    destinationCount: (
                      (args.input as { destinations: string[] | null })
                        .destinations ?? records[0].summary.routes
                    ).length,
                    localNetworksExcluded: false,
                    incomingAllowed: (args.input as { allowIncoming: boolean })
                      .allowIncoming,
                  },
                  history: { events: [], truncated: false },
                  sequence: "1",
                };
                setTimeout(() => {
                  if (snapshot.phase === "preparing")
                    snapshot = {
                      ...snapshot,
                      phase: "connected",
                      protection: "enforcing",
                      cleanupRequired: false,
                      history: { events: [], truncated: false },
                      sequence: "2",
                      statistics: {
                        sequence: "0",
                        elapsedMillis: "0",
                        connectedMillis: "1000",
                        receivedBytes: "22544384",
                        sentBytes: "1258291",
                        downloadBytesPerSecond: "1048576",
                        uploadBytesPerSecond: "131072",
                        totalsComplete: true,
                        current: true,
                        handshake: null,
                        latency: { roundTripMicros: 42000 },
                        // Counted by the guard in the same sample.
                        direct: {
                          receivedBytes: "104857600",
                          sentBytes: "10485760",
                          downloadBytesPerSecond: "2097152",
                          uploadBytesPerSecond: "196608",
                          totalsComplete: true,
                        },
                      },
                    };
                }, 200);
                return status();
              case "disconnect_session":
                if (
                  Object.keys(args).join() !== "sessionId" ||
                  args.sessionId !== session.id
                )
                  throw "Expected only the current session ID.";
                calls.push({ command, args });
                snapshot = {
                  ...snapshot,
                  phase: "disconnecting",
                  sequence: "3",
                };
                setTimeout(() => {
                  snapshot = { ...idle, sequence: "4" };
                }, 200);
                return status();
              case "delete_profile":
                records = records.filter((record) => record.id !== args.id);
                return;
              case "set_lockdown":
                if (Object.keys(args).sort().join() !== "allowLan,enabled")
                  throw "Expected only the lockdown setting.";
                calls.push({ command, args });
                lockdown.enabled = args.enabled === true;
                lockdown.allowLan = args.allowLan === true;
                lockdown.pausedSeconds = null;
                return status();
              case "pause_lockdown":
                if (Object.keys(args).join() !== "seconds" || !lockdown.enabled)
                  throw "Expected a pause of lockdown.";
                calls.push({ command, args });
                lockdown.pausedSeconds =
                  args.seconds === 0 ? null : Number(args.seconds);
                return status();
              default:
                throw `Unexpected command: ${command}`;
            }
          },
        },
      });
    },
    { recover, openvpn, hostname, proxy },
  );
}

/** What a connection sends before any DNS setting is changed. */
const DEFAULT_DNS_CHOICE = {
  split: true,
  blockAppDns: true,
  servers: [],
  resolvers: [],
  assignments: [],
  fallback: null,
};

test("WireGuard selected destinations are reviewed, reset on cancel, and shown as the session scope", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("profile");
  // The local network and incoming choices: this profile needs no DNS lookup approval.
  await expect(dialog.getByRole("checkbox")).toHaveCount(2);
  await expect(
    dialog.getByLabel("Allow access to my local network"),
  ).not.toBeChecked();
  await dialog.getByLabel("Traffic to protect").selectOption("selected");
  await dialog
    .getByLabel("Protected destinations")
    .fill("10.8.0.0/24, fd00::/64");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([]);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("profile");
  await dialog.getByLabel("Traffic to protect").selectOption("selected");
  await expect(dialog.getByLabel("Protected destinations")).toHaveValue("");
  await dialog.getByLabel("Protected destinations").fill("invalid");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText(
    "Use valid protected CIDRs",
  );
  await dialog
    .getByLabel("Protected destinations")
    .fill("10.8.0.0/24\nfd00::/64");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByLabel("Session routing").locator('[data-slot="badge"]'),
  ).toHaveText(["Selected destinations", "2 routes"]);
  await expect(page.getByLabel("Connection status")).not.toContainText(
    "Full tunnel",
  );
  const calls = await page.evaluate(() =>
    Reflect.get(window, "__CONNECTION_CALLS__"),
  );
  expect(calls).toHaveLength(2);
  expect(calls[1]).toEqual({
    command: "connect_profile",
    args: {
      id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      input: {
        expectedRevision: 1,
        allowBootstrapDns: false,
        allowLan: false,
        allowIncoming: false,
        destinations: ["10.8.0.0/24", "fd00::/64"],
        domains: null,
        otherVpns: [],
        appRules: null,
        appRules: null,
        dns: DEFAULT_DNS_CHOICE,
      },
    },
  });
});

test("hostname lookup is ticked to begin with and a WireGuard connect request needs it", async ({
  page,
}) => {
  await networkFixture(page, false, false, true);
  await page.goto("/");
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await connect.click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  const approval = dialog.getByLabel(
    "Allow system DNS lookup for this connection",
  );
  const submit = dialog.getByRole("button", { name: "Connect", exact: true });
  await expect(approval).toBeChecked();
  await expect(submit).toBeEnabled();
  await expect(dialog).toContainText("traffic protection is off");
  // Cleared, nothing can be sent; reopening starts ticked again.
  await approval.uncheck();
  await expect(submit).toBeDisabled();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([]);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await connect.click();
  await expect(approval).toBeChecked();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Disconnect", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([
    {
      command: "connect_profile",
      args: {
        id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
        input: {
          expectedRevision: 1,
          allowBootstrapDns: true,
          allowLan: false,
          allowIncoming: false,
          destinations: null,
          domains: null,
          otherVpns: [],
          appRules: null,
          appRules: null,
          dns: DEFAULT_DNS_CHOICE,
        },
      },
    },
  ]);
});

test("tray profile review rejects stale revisions and never reuses unsubmitted credentials", async ({
  page,
}) => {
  await networkFixture(page, false, true);
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await page.evaluate(() =>
    window.__QUIT__.tray({
      type: "connect",
      profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      profileRevision: 2,
    }),
  );
  await expect(page.getByRole("alert")).toContainText("profile changed");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const choose = () =>
    page.evaluate(() =>
      window.__QUIT__.tray({
        type: "connect",
        profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
        profileRevision: 1,
      }),
    );
  await choose();
  const form = page.getByRole("dialog", { name: "Connect Office" });
  await expect(form).toBeVisible();
  await expect(form.getByLabel("Password", { exact: true })).toHaveValue("");
  await form
    .getByLabel("Password", { exact: true })
    .fill("unsubmitted-test-password");
  await choose();
  await expect(page.getByRole("alert")).toContainText("Finish or close");
  await expect(form.getByLabel("Password", { exact: true })).toHaveValue(
    "unsubmitted-test-password",
  );
  const password = form.getByLabel("Password", { exact: true });
  await expect(password).toHaveAttribute("type", "password");
  await form.getByRole("button", { name: "Show password" }).click();
  await expect(password).toHaveAttribute("type", "text");
  await form.getByRole("button", { name: "Hide password" }).click();
  await expect(password).toHaveAttribute("type", "password");
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  await choose();
  await expect(form.getByLabel("Password", { exact: true })).toHaveValue("");
  await expect(form.getByLabel("Provider code", { exact: true })).toHaveValue(
    "",
  );
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([]);
});

test("tray WireGuard actions connect once and refuse cleanup of a replacement session", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await page.evaluate(() => {
    const action = {
      type: "connect" as const,
      profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      profileRevision: 1,
    };
    window.__QUIT__.tray(action);
    window.__QUIT__.tray(action);
  });
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog).toBeVisible();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([]);
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(page.getByText("Protection on", { exact: true })).toBeVisible();
  await page.evaluate(() =>
    window.__QUIT__.tray({
      type: "disconnect",
      sessionId: "33333333-3333-4333-8333-333333333333",
    }),
  );
  await expect(page.getByRole("alert")).toContainText("session changed");
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([
    {
      command: "connect_profile",
      args: {
        id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
        input: {
          expectedRevision: 1,
          allowBootstrapDns: false,
          allowLan: false,
          allowIncoming: false,
          destinations: null,
          domains: null,
          otherVpns: [],
          appRules: null,
          appRules: null,
          dns: DEFAULT_DNS_CHOICE,
        },
      },
    },
  ]);
  await page.evaluate(() =>
    window.__QUIT__.tray({
      type: "disconnect",
      sessionId: "22222222-2222-4222-8222-222222222222",
    }),
  );
  await expect(page.getByText("Protection off", { exact: true })).toBeVisible();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toHaveLength(2);
});

test("tray restore networking uses the controller session without a local profile", async ({
  page,
}) => {
  await networkFixture(page, true);
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Restore networking", exact: true }),
  ).toBeEnabled();
  await page.evaluate(() =>
    window.__QUIT__.tray({
      type: "disconnect",
      sessionId: "22222222-2222-4222-8222-222222222222",
    }),
  );
  await expect(
    page.getByRole("heading", { name: "Add your first connection" }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([
    {
      command: "disconnect_session",
      args: { sessionId: "22222222-2222-4222-8222-222222222222" },
    },
  ]);
});

test("lockdown is one switch in Settings, a Blocking tag on Overview, and pauses from the window and tray", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(
    page.getByRole("switch", { name: "Allow local network" }),
  ).toHaveCount(0);
  await page.getByRole("switch", { name: "Block traffic without VPN" }).click();
  await expect(
    page.getByRole("switch", { name: "Block traffic without VPN" }),
  ).toBeChecked();
  const lan = page.getByRole("switch", { name: "Allow local network" });
  await expect(lan).toBeChecked();
  await lan.click();
  await expect(lan).not.toBeChecked();
  // Off and on again keeps local networks blocked.
  const blocking = page.getByRole("switch", {
    name: "Block traffic without VPN",
  });
  await blocking.click();
  await expect(blocking).not.toBeChecked();
  await blocking.click();
  await expect(lan).not.toBeChecked();

  await page.getByRole("button", { name: "Overview", exact: true }).click();
  const tag = page.locator("[data-lockdown]");
  await expect(tag).toHaveText("Blocking");
  // Connect stays the main action.
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await page.getByRole("button", { name: "Allow 5 min", exact: true }).click();
  await expect(tag).toHaveText("Blocking paused · 5 min");
  await page.evaluate(() =>
    window.__QUIT__.tray({ type: "pauseLockdown", seconds: 0 }),
  );
  await expect(tag).toHaveText("Blocking");
  await expect(
    page.getByRole("button", { name: "Allow 5 min", exact: true }),
  ).toBeVisible();
  // From the tray, only after a question.
  const question = page.getByRole("dialog", {
    name: "Allow traffic without VPN?",
  });
  for (const answer of ["Cancel", "Allow"]) {
    await page.evaluate(() =>
      window.__QUIT__.tray({ type: "pauseLockdown", seconds: 300 }),
    );
    await expect(question).toBeVisible();
    await expect(tag).toHaveText("Blocking");
    await question.getByRole("button", { name: answer, exact: true }).click();
    await expect(question).toHaveCount(0);
  }
  await expect(tag).toHaveText("Blocking paused · 5 min");
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([
    { command: "set_lockdown", args: { enabled: true, allowLan: true } },
    { command: "set_lockdown", args: { enabled: true, allowLan: false } },
    { command: "set_lockdown", args: { enabled: false, allowLan: false } },
    { command: "set_lockdown", args: { enabled: true, allowLan: false } },
    { command: "pause_lockdown", args: { seconds: 300 } },
    { command: "pause_lockdown", args: { seconds: 0 } },
    { command: "pause_lockdown", args: { seconds: 300 } },
  ]);
});

test("incoming connections need the switch in Settings and the profile's own choice", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  const incoming = dialog.getByLabel("Allow incoming connections");
  await connect.click();
  await expect(incoming).toBeDisabled();
  await expect(incoming).not.toBeChecked();
  await expect(dialog.getByText("Off in Settings")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();

  const everyProfile = page.getByRole("switch", {
    name: "Allow incoming connections",
  });
  const switchAll = async (enabled: boolean) => {
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await everyProfile.click();
    await expect(everyProfile).toBeChecked({ checked: enabled });
    await page.getByRole("button", { name: "Overview", exact: true }).click();
  };
  await switchAll(true);
  await connect.click();
  await expect(incoming).not.toBeChecked();
  await incoming.click();
  await expect(incoming).toBeChecked();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();

  // Off for every profile, which keeps its own choice.
  await switchAll(false);
  await connect.click();
  await expect(incoming).toBeDisabled();
  await expect(incoming).toBeChecked();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();

  await switchAll(true);
  await connect.click();
  await expect(incoming).toBeEnabled();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByLabel("Session routing")).toContainText(
    "Incoming allowed",
  );
  const calls = await page.evaluate(() =>
    Reflect.get(window, "__CONNECTION_CALLS__"),
  );
  expect(calls.at(-1).args.input.allowIncoming).toBe(true);

  // The session stays as it was made.
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await everyProfile.click();
  await expect(page.getByText("Reconnect to apply")).toBeVisible();
});

const OFFICE = "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17";

/** The app starts with Office marked, as an earlier run left it. */
async function markOffice(page: Page, patch = {}) {
  await page.addInitScript(
    ([profileId, patch]) => {
      window.__QUIT__.autoConnect = {
        profileId: profileId as string,
        traffic: "profile",
        destinations: [],
        allowLan: true,
        serverNames: [],
        lookupApproved: false,
        stayOffTrusted: false,
        knownVpns: [],
        block: null,
        ...(patch as object),
      };
    },
    [OFFICE, patch] as const,
  );
}
const commands = (page: Page) =>
  page.evaluate(() =>
    (
      Reflect.get(window, "__CONNECTION_CALLS__") as Array<{ command: string }>
    ).map(({ command }) => command),
  );
/** Wakes the app as the desktop does and lets the run finish. */
async function wake(page: Page) {
  await page.evaluate(() => window.__QUIT__.wake());
  await page.waitForTimeout(150);
}

test("a marked profile connects at start with its stored choices, and not again after Disconnect until the network changes", async ({
  page,
}) => {
  await networkFixture(page, false, false, true);
  await markOffice(page, {
    serverNames: ["vpn.example.com"],
    lookupApproved: true,
  });
  await page.goto("/");
  const state = page.getByLabel("Connection status");
  await expect(state).toContainText("Connected");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(
    await page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__")),
  ).toEqual([
    {
      command: "connect_profile",
      args: {
        id: OFFICE,
        input: {
          expectedRevision: 1,
          allowBootstrapDns: true,
          allowLan: true,
          allowIncoming: false,
          destinations: null,
          domains: null,
          otherVpns: [],
          appRules: null,
          appRules: null,
          dns: DEFAULT_DNS_CHOICE,
        },
      },
    },
  ]);

  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await wake(page);
  await wake(page);
  expect(await commands(page)).toEqual([
    "connect_profile",
    "disconnect_session",
  ]);

  await page.evaluate(() => {
    window.__QUIT__.network.generation = 2;
  });
  await wake(page);
  await expect.poll(() => commands(page)).toHaveLength(3);
  await expect(state).toContainText("Connected");
});

test("nothing connects at start without the lookup approval", async ({
  page,
}) => {
  await networkFixture(page, false, false, true);
  await markOffice(page, { serverNames: ["vpn.example.com"] });
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await wake(page);
  expect(await commands(page)).toEqual([]);
});

test("a rejected sign-in keeps auto-connect stopped after a restart and on another network", async ({
  page,
}) => {
  await networkFixture(page);
  await markOffice(page);
  await page.addInitScript(
    (office) =>
      localStorage.setItem(
        "mastervpn.autoSignIns",
        JSON.stringify({
          rejected: {
            [office]: { revision: 1, failure: "authenticationRejected" },
          },
          attempts: {},
        }),
      ),
    OFFICE,
  );
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await page.evaluate(() => {
    window.__QUIT__.network.generation = 2;
  });
  await wake(page);
  expect(await commands(page)).toEqual([]);
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  const tag = page.getByText("Sign-in rejected", { exact: true });
  await expect(tag).toBeVisible();
});

test("an approval dropped by an edit counts even before Settings shows it", async ({
  page,
}) => {
  await networkFixture(page, false, false, true);
  await markOffice(page, {
    serverNames: ["vpn.example.com"],
    lookupApproved: true,
  });
  // Trusted at first, so nothing connects at the start.
  await page.addInitScript(() => {
    window.__QUIT__.network.trusted = true;
    window.__QUIT__.autoConnect!.stayOffTrusted = true;
  });
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await wake(page);
  await page.evaluate(() => {
    window.__QUIT__.autoConnect!.lookupApproved = false;
    window.__QUIT__.network.trusted = false;
  });
  await wake(page);
  expect(await commands(page)).toEqual([]);
});

test("a trusted network ends an automatic session and leaves a manual one", async ({
  page,
}) => {
  await networkFixture(page);
  await markOffice(page, { stayOffTrusted: true });
  await page.goto("/");
  const state = page.getByLabel("Connection status");
  await expect(state).toContainText("Connected");
  await page.evaluate(() => {
    window.__QUIT__.network = {
      ...window.__QUIT__.network,
      generation: 2,
      name: "Home",
      trusted: true,
    };
  });
  await wake(page);
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await wake(page);
  expect(await commands(page)).toEqual([
    "connect_profile",
    "disconnect_session",
  ]);
  expect(await page.evaluate(() => window.__QUIT__.notices)).toEqual([
    "trusted",
  ]);

  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Connect Office" })
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  await expect(state).toContainText("Connected");
  await wake(page);
  await expect(state).toContainText("Connected");
  expect(await commands(page)).toHaveLength(3);
});

test("a dialog left open holds auto-connect back only while the window shows", async ({
  page,
}) => {
  await networkFixture(page);
  await markOffice(page, { stayOffTrusted: true });
  // Trusted at first, so nothing connects at the start.
  await page.addInitScript(() => {
    window.__QUIT__.network.trusted = true;
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog).toBeVisible();
  await page.evaluate(() => {
    window.__QUIT__.network.trusted = false;
  });
  await wake(page);
  expect(await commands(page)).toEqual([]);
  await page.evaluate(() => {
    window.__QUIT__.hidden = true;
  });
  await wake(page);
  await expect(page.getByLabel("Connection status")).toContainText("Connected");
  await expect(dialog).toHaveCount(0);
  expect(await commands(page)).toEqual(["connect_profile"]);
});

test("a one-time code brings the window up with the Connect dialog once", async ({
  page,
}) => {
  await networkFixture(page, false, true);
  await markOffice(page, { traffic: "full" });
  await page.goto("/");
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog).toBeVisible();
  expect(await page.evaluate(() => window.__QUIT__.surfaced)).toBe(1);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await wake(page);
  await expect(dialog).toHaveCount(0);
  expect(await commands(page)).toEqual([]);
});

test("auto-connect settings: login, the marked profile, its approval, trusted networks and always-on", async ({
  page,
}) => {
  await networkFixture(page, false, false, true);
  await page.addInitScript(() => {
    window.__QUIT__.serverNames = ["vpn.example.com"];
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("switch", { name: "Open at login" }).click();
  expect(await page.evaluate(() => window.__QUIT__.openAtLogin)).toBe(true);

  // Blocking without a profile leaves the computer offline after a restart.
  const lockdown = page.getByRole("switch", {
    name: "Block traffic without VPN",
  });
  await lockdown.click();
  const rail = page.getByRole("list", { name: "After a restart" });
  await expect(
    page.getByRole("heading", { name: "After a restart" }),
  ).toBeVisible();
  await expect(rail).toContainText("Stays blocked");
  const login = page.getByRole("switch", { name: "Open at login" });
  await login.click();
  const picker = page.getByLabel("Connect automatically");
  await picker.selectOption({ label: "Office" });
  // Only the open app connects, so choosing a profile opens it at login.
  await expect(login).toBeChecked();
  expect(await page.evaluate(() => window.__QUIT__.openAtLogin)).toBe(true);
  await expect(rail).toContainText("Cannot connect");
  await page.screenshot({ path: test.info().outputPath("not-allowed.png") });
  await page.getByRole("button", { name: "Allow lookup" }).click();
  await expect(rail).toContainText("Connects");
  await expect(rail).not.toContainText("Cannot connect");
  await page.screenshot({ path: test.info().outputPath("connects.png") });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: test.info().outputPath("narrow.png") });
  await page.setViewportSize({ width: 1180, height: 900 });
  const stayOff = page.getByRole("switch", {
    name: "Stay off on trusted networks",
  });
  await expect(stayOff).toBeDisabled();
  await expect(page.getByText("Off while blocking")).toBeVisible();
  await lockdown.click();
  await expect(page.getByText("Off while blocking")).toHaveCount(0);

  // It may also wait until the user opens the app.
  await login.click();
  await expect(rail).toContainText("When you open MasterVPN");
  await page.emulateMedia({ colorScheme: "dark" });
  await page.evaluate(() =>
    Promise.allSettled(
      document.getAnimations().map(({ finished }) => finished),
    ).then(() => undefined),
  );
  await page.screenshot({ path: test.info().outputPath("by-hand-dark.png") });
  await page.emulateMedia({ colorScheme: "light" });

  await expect(page.getByText("vpn.example.com")).toBeVisible();
  await expect(page.getByText("Lookup approved")).toBeVisible();
  await page.getByRole("switch", { name: "Local network access" }).click();
  await expect(page.getByText("Lookup approved")).toBeVisible();

  await page
    .getByRole("switch", { name: "Stay off on trusted networks" })
    .click();
  await page.getByRole("button", { name: "Trust this network" }).click();
  await expect(
    page.getByRole("list", { name: "Trusted networks" }),
  ).toContainText("Cafe");
  await page.getByRole("button", { name: "Remove Cafe" }).click();
  await expect(
    page.getByRole("button", { name: "Trust this network" }),
  ).toBeVisible();

  await picker.selectOption({ label: "Off" });
  await expect(page.getByText("vpn.example.com")).toHaveCount(0);
  // Changing settings starts nothing by itself.
  await wake(page);
  expect(await commands(page)).toEqual(["set_lockdown", "set_lockdown"]);
});

test("quitting explains retained protection and requires explicit confirmation without disconnecting", async ({
  page,
}) => {
  await networkFixture(page, true);
  await page.goto("/");
  await page.getByRole("button", { name: "Quit MasterVPN…" }).click();
  const dialog = page.getByRole("dialog", { name: "Quit MasterVPN?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Traffic may remain blocked");
  await expect(
    dialog.getByRole("button", { name: "Stay", exact: true }),
  ).toBeFocused();
  await page.evaluate(() => window.__QUIT__.request());
  await expect(
    page.getByRole("dialog", { name: "Quit MasterVPN?" }),
  ).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
  await expect
    .poll(() => page.evaluate(() => window.__QUIT__.cancelled))
    .toBe(1);
  await page.evaluate(() => {
    window.__QUIT__.failConfirm = true;
    window.__QUIT__.request();
  });
  await dialog
    .getByRole("button", { name: "Quit desktop", exact: true })
    .click();
  await expect(dialog.getByRole("alert")).toContainText(
    "profile operation is still running",
  );
  await page.evaluate(() => {
    window.__QUIT__.failConfirm = false;
  });
  await dialog
    .getByRole("button", { name: "Quit desktop", exact: true })
    .click();
  await expect
    .poll(() => page.evaluate(() => window.__QUIT__.confirmed))
    .toBe(1);
  const calls = await page.evaluate(
    () =>
      Reflect.get(window, "__CONNECTION_CALLS__") as Array<{ command: string }>,
  );
  expect(calls.some(({ command }) => command === "disconnect_session")).toBe(
    false,
  );
});

test("Stay after a native close preserves the unsubmitted credential form", async ({
  page,
}) => {
  await networkFixture(page, false, true);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Connect Office" });
  await form
    .getByLabel("Password", { exact: true })
    .fill("unsubmitted-test-password");
  await page.evaluate(() => window.__QUIT__.request());
  const quit = page.getByRole("dialog", { name: "Quit MasterVPN?" });
  await expect(
    quit.getByRole("button", { name: "Quit desktop", exact: true }),
  ).toBeEnabled();
  await expect(quit).not.toContainText("unsubmitted-test-password");
  await quit.getByRole("button", { name: "Stay", exact: true }).click();
  await expect(form).toBeVisible();
  await expect(form.getByLabel("Password", { exact: true })).toHaveValue(
    "unsubmitted-test-password",
  );
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.evaluate(() => window.__QUIT__.request());
  await expect(
    quit.getByRole("button", { name: "Quit desktop", exact: true }),
  ).toBeEnabled();
  await quit.getByRole("button", { name: "Stay", exact: true }).click();
});

test("OpenVPN hostname lookup is ticked again on server changes and reopening", async ({
  page,
}) => {
  await networkFixture(page, false, true);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await dialog.getByLabel("VPN server").selectOption("2");
  const approval = dialog.getByLabel(
    "Allow system DNS lookup for this connection",
  );
  const connect = dialog.getByRole("button", { name: "Connect", exact: true });
  await expect(approval).toBeChecked();
  await approval.uncheck();
  await expect(connect).toBeDisabled();
  await dialog.getByLabel("VPN server").selectOption("1");
  await expect(approval).not.toBeVisible();
  await dialog.getByLabel("VPN server").selectOption("2");
  await expect(approval).toBeChecked();
  await approval.uncheck();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await dialog.getByLabel("VPN server").selectOption("2");
  await expect(approval).toBeChecked();
  await dialog.getByLabel("Username", { exact: true }).fill("synthetic-user");
  await dialog
    .getByLabel("Password", { exact: true })
    .fill("synthetic-password");
  await dialog
    .getByLabel("Provider code", { exact: true })
    .fill("synthetic-code");
  await connect.click();
  await expect(dialog).not.toBeVisible();
  const calls = await page.evaluate(
    () =>
      (
        window as unknown as {
          __CONNECTION_CALLS__: Array<{
            command: string;
            args: { input?: { remote: number; allowBootstrapDns: boolean } };
          }>;
        }
      ).__CONNECTION_CALLS__,
  );
  expect(calls).toHaveLength(1);
  expect(calls[0].command).toBe("connect_openvpn_profile");
  expect(calls[0].args.input).toMatchObject({
    remote: 2,
    allowBootstrapDns: true,
    allowLan: false,
  });
});

test("OpenVPN sends a proxy its own sign-in and leaves a random server to the controller", async ({
  page,
}) => {
  await networkFixture(page, false, true, false, true);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog.getByLabel("VPN server")).toHaveValue("random");
  await expect(dialog).toContainText("Proxy 192.0.2.8:3128");
  await expect(dialog).not.toContainText("Allow system DNS lookup");
  await expect(
    dialog.getByText("Basic proxy auth", { exact: true }),
  ).toBeVisible();
  for (const [label, value] of [
    ["Username", "synthetic-user"],
    ["Password", "synthetic-password"],
    ["Proxy username", "proxy-user"],
    ["Proxy password", "proxy-secret"],
    ["Provider code", "synthetic-code"],
  ])
    await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  const calls = await page.evaluate(
    () =>
      Reflect.get(window, "__CONNECTION_CALLS__") as Array<{
        args: { input: unknown };
      }>,
  );
  expect(calls).toHaveLength(1);
  expect(calls[0].args.input).toMatchObject({
    remote: null,
    username: "synthetic-user",
    password: "synthetic-password",
    proxyUsername: "proxy-user",
    proxyPassword: "proxy-secret",
  });
});

test("OpenVPN reviews routes, retains choices after rejection, and clears credentials and challenge responses", async ({
  page,
}) => {
  await networkFixture(page, false, true);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await dialog.getByLabel("VPN server").selectOption("1");
  await dialog.getByLabel("Traffic to protect").selectOption("split");
  await dialog.getByLabel("Protected destinations").fill("invalid");
  await dialog.getByLabel("Username", { exact: true }).fill("synthetic-user");
  await dialog
    .getByLabel("Password", { exact: true })
    .fill("synthetic-password");
  await dialog
    .getByLabel("Provider code", { exact: true })
    .fill("synthetic-code");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText(
    "Use valid protected CIDRs",
  );
  await expect(dialog.getByLabel("VPN server")).toHaveValue("1");
  await expect(dialog.getByLabel("Protected destinations")).toHaveValue(
    "invalid",
  );
  await expect(dialog.getByLabel("Password", { exact: true })).toHaveValue("");
  await expect(dialog.getByLabel("Provider code", { exact: true })).toHaveValue(
    "",
  );
  await dialog
    .getByLabel("Protected destinations")
    .fill("10.20.0.0/16,\n2001:db8:20::/48");
  await dialog.getByLabel("Username", { exact: true }).fill("synthetic-user");
  await dialog
    .getByLabel("Password", { exact: true })
    .fill("synthetic-password");
  await dialog
    .getByLabel("Provider code", { exact: true })
    .fill("fresh-synthetic-code");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  await expect(
    page.getByRole("button", { name: "Disconnect", exact: true }),
  ).toBeEnabled();
  const calls = await page.evaluate(
    () =>
      (
        window as unknown as {
          __CONNECTION_CALLS__: Array<{ command: string; args: unknown }>;
        }
      ).__CONNECTION_CALLS__,
  );
  expect(calls).toHaveLength(2);
  expect(calls[1]).toEqual({
    command: "connect_openvpn_profile",
    args: {
      id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      input: {
        expectedRevision: 1,
        remote: 1,
        allowBootstrapDns: false,
        allowLan: false,
        allowIncoming: false,
        destinations: ["10.20.0.0/16", "2001:db8:20::/48"],
        domains: null,
        otherVpns: [],
        appRules: null,
        appRules: null,
        dns: DEFAULT_DNS_CHOICE,
        username: "synthetic-user",
        password: "synthetic-password",
        response: "fresh-synthetic-code",
        proxyUsername: "",
        proxyPassword: "",
        rememberCredentials: false,
      },
    },
  });
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog.getByLabel("Password", { exact: true })).toHaveValue("");
  await expect(dialog.getByLabel("Provider code", { exact: true })).toHaveValue(
    "",
  );
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
});

test("connects by profile ID, polls verified state, and can disconnect after deleting the local profile", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Connect Office" })
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Disconnect", exact: true }),
  ).toBeEnabled();
  await expect(page.getByText("Protection on", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Connections", exact: true }).click();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText(
    "The active VPN session will continue.",
  );
  await page
    .getByRole("button", { name: "Delete connection", exact: true })
    .click();
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "VPN session", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Add your first connection" }),
  ).toBeVisible();
  const calls = await page.evaluate(
    () =>
      (window as unknown as { __CONNECTION_CALLS__: unknown })
        .__CONNECTION_CALLS__,
  );
  expect(calls).toEqual([
    {
      command: "connect_profile",
      args: {
        id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
        input: {
          expectedRevision: 1,
          allowBootstrapDns: false,
          allowLan: false,
          allowIncoming: false,
          destinations: null,
          domains: null,
          otherVpns: [],
          appRules: null,
          appRules: null,
          dns: DEFAULT_DNS_CHOICE,
        },
      },
    },
    {
      command: "disconnect_session",
      args: { sessionId: "22222222-2222-4222-8222-222222222222" },
    },
  ]);
});

test("Disconnect stays available while the status cannot be read", async ({
  page,
}) => {
  const readable = (value: boolean) =>
    page.evaluate(
      (unreadable) => Reflect.set(window, "__STATUS_UNREADABLE__", unreadable),
      !value,
    );
  await networkFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Connect Office" })
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  const status = page.getByRole("region", { name: "Connection status" });
  const disconnect = status.getByRole("button", { name: "Disconnect" });
  await expect(status.getByText("Connected", { exact: true })).toBeVisible();
  await readable(false);
  await expect(status.getByText("Status unreadable")).toBeVisible();
  await expect(status.getByRole("heading", { name: "Office" })).toBeVisible();
  await expect(status.getByText("Protection on")).toHaveCount(0);
  await expect(disconnect).toBeEnabled();
  await disconnect.click();
  await expect
    .poll(() =>
      page.evaluate(() => Reflect.get(window, "__CONNECTION_CALLS__").at(-1)),
    )
    .toEqual({
      command: "disconnect_session",
      args: { sessionId: "22222222-2222-4222-8222-222222222222" },
    });
  await readable(true);
  await expect(status.getByText("Disconnected", { exact: true })).toBeVisible();
  await expect(
    status.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
});

test("the traffic card shows the controller's Tunnel and Direct figures", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  const traffic = page.getByRole("region", { name: "Traffic", exact: true });
  await expect(traffic).toHaveCount(0);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Connect Office" })
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  const tunnel = traffic.getByRole("region", { name: "Tunnel" });
  const direct = traffic.getByRole("region", { name: "Direct" });
  await expect(tunnel).toContainText("1.0 MiB/s");
  await expect(tunnel).toContainText("128.0 KiB/s");
  await expect(tunnel).toContainText("Total21.5 MiB1.2 MiB");
  await expect(tunnel).toContainText("VPN DNS latency42 ms");
  // The controller's count, not the interface's 4 MiB/s and 384 KiB/s.
  await expect(direct).toContainText("2.0 MiB/s");
  await expect(direct).toContainText("192.0 KiB/s");
  await expect(direct).toContainText("Total100.0 MiB10.0 MiB");
  await expect(direct).toContainText("eth0");
  await expect(direct).not.toContainText("Estimated");
  await expect(direct).toContainText("Gateway latency3.2 ms");
  await expect(
    traffic.getByRole("img", {
      name: "Tunnel 34% and Direct 66% of the traffic now",
    }),
  ).toBeVisible();
  await expect(traffic.locator(".recharts-area-area")).toHaveCount(4);
});

test("without the controller's Direct figures the card estimates them", async ({
  page,
}) => {
  await networkFixture(page);
  await page.addInitScript(() =>
    Reflect.set(window, "__NO_CONTROLLER_DIRECT__", true),
  );
  await page.goto("/");
  const traffic = page.getByRole("region", { name: "Traffic", exact: true });
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Connect Office" })
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  const tunnel = traffic.getByRole("region", { name: "Tunnel" });
  const direct = traffic.getByRole("region", { name: "Direct" });
  await expect(tunnel).toContainText("1.0 MiB/s");
  // The interface's 4 MiB/s and 384 KiB/s, less the tunnel's.
  await expect(direct).toContainText("3.0 MiB/s");
  await expect(direct).toContainText("256.0 KiB/s");
  await expect(direct).toContainText("eth0");
  await expect(direct).toContainText("Estimated");
  await expect(direct).toContainText("Gateway latency3.2 ms");
  await expect(tunnel).toContainText("26%");
  await expect(direct).toContainText("74%");
  await expect(
    traffic.getByRole("img", {
      name: "Tunnel 26% and Direct 74% of the traffic now",
    }),
  ).toBeVisible();
  // Download and upload, each with Direct stacked on Tunnel.
  await expect(traffic.locator(".recharts-area-area")).toHaveCount(4);

  await expect(direct).not.toContainText("Total");

  // Without a reading of the interface only the tunnel shows, and the
  // share bar's place stays.
  await page.evaluate(() => Reflect.set(window, "__NO_DIRECT__", true));
  await expect(direct).toHaveCount(0);
  await expect(tunnel).toContainText("1.0 MiB/s");
  await expect(tunnel).not.toContainText("%");
  await expect(traffic.getByTestId("share-track")).toBeVisible();

  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(traffic).toHaveCount(0);
});

test("restores a controller-owned session without importing its missing profile", async ({
  page,
}) => {
  await networkFixture(page, true);
  await page.goto("/");
  await expect(
    page.getByText("Protection needs attention", { exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("alert")).toContainText(
    "Networking cleanup is incomplete.",
  );
  await page
    .getByRole("button", { name: "Restore networking", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Add your first connection" }),
  ).toBeVisible();
});

test("the traffic choice a profile last connected with is selected the next time", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await connect.click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  const traffic = dialog.getByLabel("Traffic to protect");
  const destinations = dialog.getByLabel("Protected destinations");
  const submit = dialog.getByRole("button", { name: "Connect", exact: true });
  await expect(traffic).toHaveValue("profile");
  // A rejected choice is not kept.
  await traffic.selectOption("selected");
  await destinations.fill("invalid");
  await submit.click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await connect.click();
  await expect(traffic).toHaveValue("profile");
  await traffic.selectOption("selected");
  await destinations.fill("10.8.0.0/24");
  await submit.click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(connect).toBeEnabled();
  await connect.click();
  await expect(traffic).toHaveValue("selected");
  await expect(destinations).toHaveValue("10.8.0.0/24");
});

test("local network access is sent with the connection and remembered for the profile", async ({
  page,
}) => {
  await networkFixture(page);
  await page.goto("/");
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await connect.click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  const lan = dialog.getByLabel("Allow access to my local network");
  await expect(lan).not.toBeChecked();
  await expect(dialog).toContainText("Printers, file shares");
  await lan.check();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  const calls = await page.evaluate(() =>
    Reflect.get(window, "__CONNECTION_CALLS__"),
  );
  expect(calls.at(-1).args.input.allowLan).toBe(true);
  // The dialog reads the stored choice when it opens again.
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(connect).toBeEnabled();
  await connect.click();
  await expect(lan).toBeChecked();
});
