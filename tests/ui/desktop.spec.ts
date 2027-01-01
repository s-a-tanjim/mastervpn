import { expect, test, type Page } from "@playwright/test";
import type { EditableSettings } from "../../apps/desktop/src/bindings/models";
import { quitFixture } from "./quit-fixture";

// This exercises presentation and IPC arguments. Native parser/storage tests run in Rust.
async function desktopFixture(
  page: Page,
  lockedCleanup = false,
  failProfiles = false,
) {
  await quitFixture(page);
  await page.addInitScript(
    ({ lockedCleanup, failProfiles }) => {
      Object.defineProperty(window, "isTauri", { value: true });
      const summary = {
        protocol: "WireGuard",
        addresses: ["10.8.0.2/32", "fd00::2/128"],
        endpoints: ["vpn.example.com:51820"],
        dnsServers: ["10.8.0.1"],
        routes: ["0.0.0.0/0", "::/0"],
        peerCount: 1,
        routing: "full",
        warnings: [],
      };
      let records: Array<{
        id: string;
        name: string;
        summary: typeof summary;
        storage: string;
        revision: number;
      }> = [];
      let cleanupRequired = false;
      const settings = new Map<string, EditableSettings>();
      let edit: {
        id: string;
        revision: number;
        settings: EditableSettings;
        summary: typeof summary;
        token: string;
      } | null = null;
      const supportCalls: Array<{
        command: string;
        args: Record<string, unknown>;
      }> = [];
      Object.defineProperty(window, "__SUPPORT_CALLS__", {
        value: supportCalls,
      });
      // The controller's log: three records at first, an error later.
      const logCalls: Array<string | null> = [];
      Object.defineProperty(window, "__LOG_CALLS__", { value: logCalls });
      const logRecord = (sequence: number, level: string, message: string) => ({
        sequence: String(sequence),
        unixMillis: String(1_700_000_000_000 + sequence * 1000),
        level,
        source: "session",
        message,
      });
      const logRecords = [
        logRecord(1, "info", "Session 0a1b2c3d: Disconnected → Preparing."),
        logRecord(2, "debug", "polkit authorized connect for UID 1000."),
        logRecord(3, "warn", "The Linux networking operation failed."),
        logRecord(4, "error", "Session 0a1b2c3d: Connecting → Failed."),
      ];
      const importCalls: Array<{
        command: string;
        args: Record<string, unknown>;
      }> = [];
      let materialToken: string | null = null;
      Object.defineProperty(window, "__IMPORT_CALLS__", { value: importCalls });
      Object.defineProperty(window, "__ALLOW_PROFILES__", {
        value: () => {
          failProfiles = false;
        },
      });
      Object.defineProperty(window, "__TAURI_INTERNALS__", {
        value: {
          transformCallback: (
            callback: Parameters<typeof window.__QUIT__.register>[0],
          ) => window.__QUIT__.register(callback),
          invoke: async (command: string, args: Record<string, unknown>) => {
            if (window.__QUIT__.handles(command))
              return window.__QUIT__.invoke(command, args);
            if (
              [
                "preview_import",
                "complete_import",
                "complete_import_files",
                "save_import",
                "discard_import",
                "preview_profile_edit",
                "save_profile_edit",
              ].includes(command)
            )
              importCalls.push({ command, args });
            switch (command) {
              case "profile_storage_status":
                return cleanupRequired;
              case "cleanup_profile_credentials":
                cleanupRequired = false;
                return;
              case "profile_settings": {
                const profile = records.find((record) => record.id === args.id);
                if (!profile) throw "Missing profile";
                return { profile, settings: settings.get(profile.id) };
              }
              case "preview_profile_edit": {
                const profile = records.find((record) => record.id === args.id);
                if (!profile || profile.revision !== args.expectedRevision)
                  throw "Stale revision";
                const updated = structuredClone(
                  args.settings as EditableSettings,
                );
                if (
                  updated.protocol === "OpenVPN" &&
                  updated.advanced.proxy?.endpoint.includes(" ")
                )
                  throw {
                    message:
                      "Use an HTTP proxy's address or hostname with its port.",
                    field: "proxy",
                  };
                edit = {
                  id: profile.id,
                  revision: profile.revision,
                  token: "edit-token",
                  settings: updated,
                  summary: {
                    ...profile.summary,
                    ...(updated.protocol === "WireGuard"
                      ? {
                          addresses: updated.addresses,
                          dnsServers: updated.dnsServers,
                          endpoints: updated.peers.map((peer) => peer.endpoint),
                          routes: updated.peers.flatMap(
                            (peer) => peer.allowedIps,
                          ),
                        }
                      : {
                          endpoints: updated.remotes.map(
                            (remote) =>
                              `${remote.endpoint} (${remote.transport})`,
                          ),
                        }),
                  },
                };
                return {
                  token: edit.token,
                  settings: updated,
                  summary: edit.summary,
                };
              }
              case "save_profile_edit": {
                if (
                  !edit ||
                  args.token !== edit.token ||
                  Object.keys(args).join() !== "token"
                )
                  throw "Invalid edit token";
                const pending = edit;
                const profile = records.find(
                  (record) => record.id === pending.id,
                );
                if (!profile || profile.revision !== pending.revision)
                  throw "Stale revision";
                const updated = {
                  ...profile,
                  revision: profile.revision + 1,
                  summary: pending.summary,
                };
                records = records.map((record) =>
                  record.id === updated.id ? updated : record,
                );
                settings.set(updated.id, pending.settings);
                edit = null;
                return updated;
              }
              case "controller_logs": {
                const after = (args.after as string | null) ?? null;
                logCalls.push(after);
                const available = logRecords.slice(
                  0,
                  logCalls.length > 2 ? 4 : 3,
                );
                const records = available.filter(
                  (record) => Number(record.sequence) > Number(after ?? 0),
                );
                return {
                  records,
                  next: records.at(-1)?.sequence ?? after ?? "0",
                  missed: false,
                  more: false,
                };
              }
              case "diagnostics_report":
                supportCalls.push({ command, args });
                return '{\n  "schemaVersion": 1,\n  "controllerAccess": "notRunning"\n}';
              case "runtime_status": {
                // A running controller built without SSTP.
                const noSstp = Boolean(Reflect.get(window, "__NO_SSTP__"));
                return {
                  platform: "linux",
                  version: "0.1.0",
                  controllerAvailable: false,
                  supportedProtocols: [],
                  unavailableProtocols: noSstp
                    ? [
                        {
                          protocol: "SSTP",
                          reason: { kind: "notInBuild" },
                        },
                      ]
                    : [],
                  supportedFeatures: [
                    "nameRules",
                    "splitDns",
                    "blockAppDns",
                    "dnsServers",
                  ],
                  appRules: null,
                  controllerReachable: noSstp,
                  connection: null,
                  checks: [
                    {
                      id: "controller",
                      label: "VPN controller",
                      state: "missing",
                      detail: "The VPN controller is not running.",
                    },
                    {
                      id: "wireguard-tools",
                      label: "WireGuard tools",
                      state: "missing",
                      detail:
                        "Install the wireguard-tools package on the test machine.",
                    },
                  ],
                  message:
                    "VPN connections are not available in this development build. You can securely prepare your profiles.",
                };
              }
              case "list_profiles":
                // Keep failing until the test allows it: StrictMode repeats the
                // mount effect, so failing only the first call is not enough.
                if (failProfiles) throw "The profile list could not be read.";
                return records;
              case "preview_import":
                materialToken = null;
                if (String(args.content).includes("PostUp"))
                  throw "Executable hooks are not allowed.";
                if (String(args.content).includes("AES-128-CBC")) {
                  if (!args.allowLegacyCrypto)
                    return {
                      kind: "needsLegacyCrypto",
                      algorithms: ["AES-128-CBC", "SHA1"],
                    };
                  Object.assign(summary, {
                    protocol: "OpenVPN",
                    addresses: [],
                    routes: [],
                    dnsServers: [],
                    routing: "serverAssigned",
                    legacyCrypto: true,
                    warnings: [
                      "Legacy encryption allowed for this profile: AES-128-CBC, SHA1.",
                    ],
                  });
                }
                if (String(args.content).includes("ca external.pem")) {
                  materialToken = "material-token";
                  return {
                    kind: "needsMaterial",
                    token: materialToken,
                    required: ["ca"],
                  };
                }
                const remote = /^remote (\S+) (\d+) udp$/m.exec(
                  String(args.content),
                );
                if (remote)
                  Object.assign(summary, {
                    protocol: "OpenVPN",
                    addresses: [],
                    endpoints: [`${remote[1]}:${remote[2]} (udp)`],
                    routes: [],
                    dnsServers: [],
                    routing: "serverAssigned",
                  });
                // Like the importer: a profile without a server check gains one.
                const serverChecks =
                  summary.protocol === "OpenVPN"
                    ? [
                        {
                          option: "remote-cert-tls server",
                          added: !String(args.content).includes(
                            "remote-cert-tls",
                          ),
                        },
                        ...(String(args.content).includes("verify-x509-name")
                          ? [
                              {
                                option: "verify-x509-name opengw.net name",
                                added: false,
                              },
                            ]
                          : []),
                      ]
                    : [];
                return {
                  kind: "ready",
                  preview: {
                    token: "test-token",
                    summary,
                    serverChecks,
                    ignored: String(args.content).includes("verb 3")
                      ? [{ option: "verb", reason: "Logging only" }]
                      : [],
                    proxySignIn: null,
                  },
                };
              case "complete_import": {
                if (!materialToken || args.token !== materialToken)
                  throw "Expired material request";
                const files = args.materials as Array<{
                  kind: string;
                  content: string;
                }>;
                if (
                  files.length !== 1 ||
                  files[0].kind !== "ca" ||
                  files[0].content !== "PUBLIC TEST CA"
                )
                  throw "Wrong CA material";
                materialToken = null;
                summary.protocol = "OpenVPN";
                summary.addresses = [];
                summary.routes = [];
                summary.dnsServers = [];
                summary.routing = "serverAssigned";
                return {
                  token: "test-token",
                  summary,
                  serverChecks: [],
                  ignored: [],
                  proxySignIn: null,
                };
              }
              case "complete_import_files": {
                if (!materialToken || args.token !== materialToken)
                  throw "Expired material request";
                const contents = args.contents as string[];
                if (!contents.includes("-----BEGIN CERTIFICATE-----\nCA\n"))
                  throw "Also select the server CA certificate.";
                materialToken = null;
                summary.protocol = "OpenVPN";
                summary.addresses = [];
                summary.routes = [];
                summary.dnsServers = [];
                summary.routing = "serverAssigned";
                return {
                  token: "test-token",
                  summary,
                  serverChecks: [],
                  ignored: [],
                  proxySignIn: null,
                };
              }
              case "discard_import":
                if (materialToken === args.token) materialToken = null;
                if (edit?.token === args.token) edit = null;
                return;
              case "save_import": {
                if (args.token !== "test-token") throw "Invalid token";
                const record = {
                  id: "test-id",
                  name: String(args.name),
                  summary,
                  storage: args.remember ? "keychain" : "session",
                  revision: 1,
                };
                records = [...records, record];
                settings.set(
                  record.id,
                  summary.protocol === "OpenVPN"
                    ? {
                        protocol: "OpenVPN",
                        remotes: [
                          { endpoint: "192.0.2.1:1194", transport: "udp" },
                        ],
                        advanced: {
                          remoteRandom: false,
                          randomHostname: false,
                          proxy: null,
                          dataCiphers: [],
                          cipher: null,
                          auth: null,
                          tlsVersionMin: "1.2",
                          serverName: null,
                          tunMtu: null,
                          mssfix: null,
                          renegotiateSeconds: null,
                          connectTimeoutSeconds: null,
                          silenceSeconds: null,
                          pushPeerInfo: false,
                          webSignIn: null,
                        },
                      }
                    : {
                        protocol: "WireGuard",
                        addresses: summary.addresses,
                        dnsServers: summary.dnsServers,
                        mtu: 1420,
                        listenPort: null,
                        peers: [
                          {
                            endpoint: summary.endpoints[0],
                            allowedIps: summary.routes,
                            persistentKeepalive: 25,
                          },
                        ],
                      },
                );
                return record;
              }
              case "rename_profile":
                records = records.map((r) =>
                  r.id === args.id ? { ...r, name: String(args.name) } : r,
                );
                return;
              case "delete_profile":
                records = records.filter((r) => r.id !== args.id);
                if (lockedCleanup) {
                  cleanupRequired = true;
                  throw "The local profile was removed, but unused keychain entries remain. Unlock your keychain and retry credential cleanup.";
                }
                return;
              default:
                throw `Unexpected command: ${command}`;
            }
          },
        },
      });
    },
    { lockedCleanup, failProfiles },
  );
}

/** Import lives on the Connections page. */
async function openImport(page: Page) {
  await page.getByRole("button", { name: "Connections", exact: true }).click();
  await page
    .getByRole("button", { name: /^Import (profile|your first profile)$/ })
    .click();
}

async function importOffice(page: Page) {
  await openImport(page);
  await page.getByLabel("Choose VPN configuration").setInputFiles({
    name: "Office.conf",
    mimeType: "text/plain",
    buffer: Buffer.from("fixture"),
  });
  await page
    .getByRole("button", { name: "Save connection", exact: true })
    .click();
  await page
    .getByRole("button", { name: "Connections", exact: false })
    .first()
    .click();
}

test("first-run guidance exposes setup checks and opens the existing import flow", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  const guide = page.getByRole("region", { name: "Getting started" });
  await expect(guide).toBeVisible();
  await expect(guide).toContainText("WireGuard .conf or OpenVPN .ovpn");
  await expect(guide).toContainText("The VPN controller is not running.");
  await guide.getByRole("button", { name: "View setup checks" }).click();
  await expect(
    page.getByRole("heading", { name: "App readiness" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await guide
    .getByRole("button", { name: "Add a connection", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await importOffice(page);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Office", exact: true }),
  ).toBeVisible();
  await expect(guide).toHaveCount(0);
});

test("failed profile loading offers retry before showing first-run guidance", async ({
  page,
}) => {
  await desktopFixture(page, false, true);
  await page.goto("/");
  await expect(
    page.getByRole("region", { name: "Getting started" }),
  ).toHaveCount(0);
  await page.evaluate(() =>
    (Reflect.get(window, "__ALLOW_PROFILES__") as () => void)(),
  );
  await page.getByRole("button", { name: "Retry profile loading" }).click();
  await expect(
    page.getByRole("region", { name: "Getting started" }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => Reflect.get(window, "__IMPORT_CALLS__")),
  ).toEqual([]);
});

test("profile settings are reviewed before replacing a saved revision", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await importOffice(page);
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  const dialog = page.getByRole("dialog", { name: "Edit Office" });
  // getByLabel's exact text includes a wrapped textarea's value; match by role.
  await dialog
    .getByRole("textbox", { name: "DNS servers", exact: true })
    .fill("10.8.0.53");
  await dialog.getByLabel("MTU", { exact: true }).fill("1380");
  await expect(
    dialog.getByRole("button", { name: "Save settings", exact: true }),
  ).not.toBeVisible();
  await dialog.getByRole("button", { name: "Review changes" }).click();
  await expect(dialog).toContainText("10.8.0.53");
  await expect(dialog).toContainText("1380");
  await expect(dialog).toContainText("Saving creates revision 2");
  await dialog
    .getByRole("button", { name: "Save settings", exact: true })
    .click();
  await expect(dialog).not.toBeVisible();
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  await expect(
    dialog.getByRole("textbox", { name: "DNS servers", exact: true }),
  ).toHaveValue("10.8.0.53");
  await expect(dialog.getByLabel("MTU", { exact: true })).toHaveValue("1380");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
});

test("partial deletion refreshes the profile list and offers credential cleanup", async ({
  page,
}) => {
  await desktopFixture(page, true);
  await page.goto("/");
  await importOffice(page);
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page
    .getByRole("button", { name: "Delete connection", exact: true })
    .click();
  await expect(page.getByRole("dialog")).not.toBeVisible();
  await expect(
    page.getByRole("heading", { name: "No connections yet" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Retry credential cleanup" }).click();
  await expect(
    page.getByRole("button", { name: "Retry credential cleanup" }),
  ).not.toBeVisible();
});

test("close to tray is offered only with a tray and saved through the desktop", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  const openSettings = () =>
    page.getByRole("button", { name: "Settings", exact: true }).click();
  const toggle = page.getByRole("switch", { name: "Close to tray" });
  await openSettings();
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  expect(await page.evaluate(() => window.__QUIT__.closeToTray)).toBe(false);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await openSettings();
  await expect(toggle).not.toBeChecked();

  await page.evaluate(() => {
    window.__QUIT__.failCloseToTray = true;
  });
  await toggle.click();
  await expect(page.getByText("The setting could not be saved.")).toBeVisible();
  await expect(toggle).not.toBeChecked();

  // No tray host (e.g. GNOME without the AppIndicator extension).
  await page.evaluate(() => {
    window.__QUIT__.closeToTray = null;
  });
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await openSettings();
  await expect(page.getByRole("switch")).not.toHaveCount(0);
  await expect(toggle).toHaveCount(0);
});

test("browser preview is honest, responsive, and supports theme preference", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Add your first connection" }),
  ).toBeVisible();
  await expect(page.getByText("This is a browser preview.")).toBeVisible();
  await page.screenshot({ path: "test-results/overview.png", fullPage: true });
  await openImport(page);
  await expect(
    page.getByRole("button", { name: "Choose files", exact: true }),
  ).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).not.toBeVisible();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("button", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.screenshot({ path: "test-results/dark.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("heading", { name: "Add your first connection" }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({ path: "test-results/narrow.png", fullPage: true });
  expect(errors).toEqual([]);
});

test("choosing a page closes the narrow window's sidebar", async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 800 });
  await desktopFixture(page);
  await page.goto("/");
  const sheet = page.getByRole("dialog", { name: "Sidebar" });
  for (const choose of [
    sheet.getByRole("button", { name: "Settings", exact: true }),
    sheet.getByRole("link", { name: "Pyxis overview" }),
    // The page already shown closes it too.
    sheet.getByRole("button", { name: "Overview", exact: true }),
  ]) {
    await page.getByRole("button", { name: "Toggle Sidebar" }).click();
    await expect(sheet).toBeVisible();
    await choose.click();
    await expect(sheet).toBeHidden();
  }
});

test("diagnostics are copied to the clipboard for a bug report", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await desktopFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await page
    .getByRole("button", { name: "Copy diagnostics", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Copied", exact: true }),
  ).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain(
    '"controllerAccess": "notRunning"',
  );
  const calls = await page.evaluate(
    () =>
      (window as unknown as { __SUPPORT_CALLS__: Array<{ command: string }> })
        .__SUPPORT_CALLS__,
  );
  expect(calls).toEqual([{ command: "diagnostics_report", args: {} }]);
});

test("import, inspect, rename and delete a session profile through typed commands", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page
    .getByLabel("Choose VPN configuration")
    .setInputFiles("tests/fixtures/wireguard-test.conf");
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  await expect(
    page.getByText("vpn.example.com:51820", { exact: true }),
  ).toBeVisible();
  await expect(page.locator("dialog")).not.toContainText("AQEBAQE");
  await page.getByLabel("Connection name", { exact: true }).fill("Office");
  await page.getByRole("checkbox").uncheck();
  await page.screenshot({ path: "test-results/import.png", fullPage: true });
  await page
    .getByRole("button", { name: "Save connection", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Office", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeDisabled();
  await expect(page.getByText("Session only", { exact: true })).toBeVisible();
  await page
    .getByRole("button", { name: "Connections", exact: false })
    .first()
    .click();
  await page.getByRole("button", { name: "Rename", exact: true }).click();
  await page
    .getByLabel("Connection name", { exact: true })
    .fill("Work network");
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.getByText("Work network", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page
    .getByRole("button", { name: "Delete connection", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "No connections yet" }),
  ).toBeVisible();
});

test("a profile and its files can be selected together", async ({ page }) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  const pem = (text: string) => ({
    mimeType: "text/plain",
    buffer: Buffer.from(text),
  });
  await page.getByLabel("Choose VPN configuration").setInputFiles([
    { name: "Office.ovpn", ...pem("client\nca external.pem\n") },
    { name: "private-client.key", ...pem("-----BEGIN PRIVATE KEY-----\nK\n") },
    { name: "notes.txt", ...pem("private-notes") },
  ]);
  // The CA is missing: the picker opens with the reason, keeping the request.
  await expect(page.getByRole("alert")).toContainText(
    "Also select the server CA certificate.",
  );
  await page.getByLabel("Certificate and key files").setInputFiles([
    { name: "private-ca.pem", ...pem("-----BEGIN CERTIFICATE-----\nCA\n") },
    { name: "private-client.key", ...pem("-----BEGIN PRIVATE KEY-----\nK\n") },
  ]);
  await page.getByRole("button", { name: "Review combined profile" }).click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  const calls = await page.evaluate(() =>
    JSON.stringify(
      (window as unknown as { __IMPORT_CALLS__: unknown[] }).__IMPORT_CALLS__,
    ),
  );
  expect(calls).not.toContain("private-");
  expect(calls).toContain("complete_import_files");
});

test("separate files are selected explicitly and reviewed before saving", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page.getByLabel("Choose VPN configuration").setInputFiles({
    name: "Office.ovpn",
    mimeType: "text/plain",
    buffer: Buffer.from("client\nca external.pem\n"),
  });
  await expect(
    page.getByRole("heading", { name: "Select certificate files" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Save connection", exact: true }),
  ).toHaveCount(0);
  const review = page.getByRole("button", { name: "Review combined profile" });
  await expect(review).toBeDisabled();
  await page
    .getByRole("button", { name: "Choose each file separately" })
    .click();
  await page.getByLabel("Server CA certificate").setInputFiles({
    name: "wrong.pem",
    mimeType: "text/plain",
    buffer: Buffer.from("wrong"),
  });
  await review.click();
  await expect(page.getByRole("alert")).toContainText("Wrong CA material");
  await page.getByLabel("Server CA certificate").setInputFiles({
    name: "private-filename.pem",
    mimeType: "text/plain",
    buffer: Buffer.from("PUBLIC TEST CA"),
  });
  await review.click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  await expect(page.locator("dialog")).not.toContainText("PUBLIC TEST CA");
  await page.getByRole("checkbox").uncheck();
  await page
    .getByRole("button", { name: "Save connection", exact: true })
    .click();
  const calls = await page.evaluate(
    () =>
      (
        window as unknown as {
          __IMPORT_CALLS__: Array<{
            command: string;
            args: Record<string, unknown>;
          }>;
        }
      ).__IMPORT_CALLS__,
  );
  expect(
    calls.filter((call) => call.command === "complete_import").at(-1)?.args,
  ).toEqual({
    token: "material-token",
    materials: [{ kind: "ca", content: "PUBLIC TEST CA" }],
  });
  expect(calls.at(-1)?.args).toEqual({
    token: "test-token",
    name: "Office",
    remember: false,
  });
  expect(JSON.stringify(calls)).not.toContain("private-filename");
  await page
    .getByRole("button", { name: "Connections", exact: false })
    .first()
    .click();
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  const editor = page.getByRole("dialog", { name: "Edit Office" });
  await editor.getByLabel("Server endpoint").fill("[2001:db8::4]:443");
  // getByLabel's exact text includes a wrapped select's options; match by role.
  await editor
    .getByRole("combobox", { name: "Transport", exact: true })
    .selectOption("tcp6-client");
  await editor.getByRole("button", { name: "Add server" }).click();
  await editor
    .getByRole("group", { name: "Server 2" })
    .getByLabel("Server endpoint")
    .fill("192.0.2.12:1194");
  await editor.getByRole("button", { name: "Review changes" }).click();
  await expect(editor.getByRole("definition")).toHaveText([
    /changed to\[2001:db8::4\]:443 · TCP · IPv6$/,
    /^None.*changed to192\.0\.2\.12:1194 · UDP$/,
  ]);
  await editor.getByRole("button", { name: "Back to settings" }).click();
  await expect(
    editor.getByRole("group", { name: "Server 1" }).getByLabel("Transport"),
  ).toHaveValue("tcp6-client");
  await editor.getByRole("button", { name: "Review changes" }).click();
  await editor
    .getByRole("button", { name: "Save settings", exact: true })
    .click();
  await expect(editor).not.toBeVisible();
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  await expect(
    editor
      .getByRole("group", { name: "Server 1" })
      .getByLabel("Server endpoint"),
  ).toHaveValue("[2001:db8::4]:443");
  await expect(
    editor
      .getByRole("group", { name: "Server 2" })
      .getByLabel("Server endpoint"),
  ).toHaveValue("192.0.2.12:1194");
  await editor.getByRole("button", { name: "Cancel", exact: true }).click();
});

test("advanced OpenVPN options are validated, reviewed and saved with the profile", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  // Allowing legacy ciphers at import is what offers them in the editor.
  await page.getByLabel("Choose VPN configuration").setInputFiles({
    name: "Gate.ovpn",
    mimeType: "text/plain",
    buffer: Buffer.from("client\ncipher AES-128-CBC\nauth SHA1\n"),
  });
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page
    .getByRole("button", { name: "Save connection", exact: true })
    .click();
  await page
    .getByRole("button", { name: "Connections", exact: false })
    .first()
    .click();
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  const editor = page.getByRole("dialog", { name: "Edit Gate" });
  const proxy = editor.getByLabel("HTTP proxy", { exact: true });
  await expect(proxy).not.toBeVisible();
  const advanced = editor.getByText("Advanced", { exact: true });
  await advanced.click();
  await expect(
    editor.getByRole("checkbox", { name: "AES-256-CBC" }),
  ).not.toBeChecked();
  await editor.getByRole("checkbox", { name: "AES-128-GCM" }).uncheck();
  await editor.getByLabel("Tunnel MTU").fill("1000");
  await editor.getByLabel("Renew keys").fill("10");
  const review = editor.getByRole("button", { name: "Review changes" });
  await expect(editor.getByRole("alert")).toHaveText([
    "Use 1280 to 1500.",
    "Use 300 to 43200.",
  ]);
  await expect(review).toBeDisabled();
  // A closed section says that it holds the review back.
  await advanced.click();
  await expect(editor.getByText("Invalid", { exact: true })).toBeVisible();
  await advanced.click();
  await editor.getByLabel("Tunnel MTU").fill("1400");
  await editor.getByLabel("Renew keys").fill("600");
  await editor.getByRole("checkbox", { name: "Random name prefix" }).check();
  await proxy.fill("proxy.example.com:3128");
  await expect(
    editor.getByRole("checkbox", { name: "Random name prefix" }),
  ).toBeDisabled();
  const signIn = editor.getByRole("combobox", { name: "Proxy sign-in" });
  const basic = editor.getByRole("checkbox", {
    name: "Allow Basic proxy auth",
  });
  await expect(basic).toHaveCount(0);
  await signIn.selectOption("password");
  await expect(basic).not.toBeChecked();
  await basic.check();
  // A refusal shows at the field it names, and opens the section for it.
  await proxy.fill("bad proxy");
  await advanced.click();
  await review.click();
  await expect(proxy).toBeFocused();
  await expect(proxy).toHaveAccessibleDescription(
    "Use an HTTP proxy's address or hostname with its port.",
  );
  await expect(review).toBeDisabled();
  await proxy.fill("proxy.example.com:3128");
  await expect(editor.getByRole("alert")).toHaveCount(0);
  await review.click();
  await expect(editor.getByRole("term")).toHaveText([
    "HTTP proxy",
    "Proxy sign-in",
    "Data ciphers",
    "Tunnel MTU",
    "Renew keys",
  ]);
  await expect(
    editor.getByText("Unencrypted password", { exact: true }),
  ).toBeVisible();
  await editor
    .getByRole("button", { name: "Save settings", exact: true })
    .click();
  await expect(editor).not.toBeVisible();
  const saved = await page.evaluate(() =>
    (
      Reflect.get(window, "__IMPORT_CALLS__") as Array<{
        command: string;
        args: { settings?: unknown };
      }>
    )
      .filter((call) => call.command === "preview_profile_edit")
      .map((call) => call.args.settings),
  );
  expect(saved).toHaveLength(2);
  expect(saved[1]).toMatchObject({
    advanced: {
      dataCiphers: ["AES-256-GCM", "CHACHA20-POLY1305"],
      tunMtu: 1400,
      renegotiateSeconds: 600,
      randomHostname: false,
      proxy: { endpoint: "proxy.example.com:3128", signIn: "basic" },
      pushPeerInfo: false,
    },
  });
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  await advanced.click();
  await expect(basic).toBeChecked();
  await signIn.selectOption("none");
  await expect(basic).toHaveCount(0);
});

test("legacy encryption needs explicit per-profile consent before review", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page.getByLabel("Choose VPN configuration").setInputFiles({
    name: "Gate.ovpn",
    mimeType: "text/plain",
    buffer: Buffer.from("client\ncipher AES-128-CBC\nauth SHA1\nverb 3\n"),
  });
  await expect(
    page.getByRole("heading", { name: "Allow legacy encryption?" }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toContainText("AES-128-CBC, SHA1");
  const next = page.getByRole("button", { name: "Continue", exact: true });
  await expect(next).toBeDisabled();
  await page
    .getByRole("checkbox", { name: /Allow legacy encryption for this profile/ })
    .check();
  await next.click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toContainText(
    "Legacy encryption allowed",
  );
  // The file had no server check; the review names the one the import added.
  const check = page
    .getByRole("dialog")
    .getByRole("listitem")
    .filter({ hasText: "remote-cert-tls server" });
  await expect(check).toContainText("Added");
  await expect(page.getByText("verb", { exact: false })).toHaveAttribute(
    "title",
    "Logging only",
  );
  const calls = await page.evaluate(
    () =>
      (
        window as unknown as {
          __IMPORT_CALLS__: Array<{
            command: string;
            args: Record<string, unknown>;
          }>;
        }
      ).__IMPORT_CALLS__,
  );
  expect(
    calls
      .filter((call) => call.command === "preview_import")
      .map((call) => call.args.allowLegacyCrypto),
  ).toEqual([false, true]);
  await page
    .getByRole("button", { name: "Save connection", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toHaveCount(0);
});

test("an SSTP server is added with its port and pinned certificate where nothing runs it", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.addInitScript(() =>
    Object.defineProperty(window, "__NO_SSTP__", { value: true }),
  );
  await page.goto("/");
  await openImport(page);
  await page.getByRole("button", { name: "Add server" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Port", { exact: true })).toHaveCount(0);
  await dialog.getByLabel("Type", { exact: true }).selectOption("SSTP");
  await expect(
    dialog.getByText("Not in this build", { exact: true }),
  ).toBeVisible();
  await expect(dialog.getByText("Legacy algorithms")).toHaveCount(0);
  await dialog.getByLabel("Server", { exact: true }).fill("vpn.example.com");
  const fingerprint = Array(32).fill("0A").join(":");
  await dialog.getByLabel("Certificate SHA-256").fill(fingerprint);
  await expect(dialog.getByLabel("CA certificate")).toBeDisabled();
  await expect(dialog.getByLabel("Port", { exact: true })).toHaveValue("443");
  await dialog.getByLabel("Port", { exact: true }).fill("8443");
  await page.screenshot({ path: "test-results/sstp.png" });
  await dialog.getByRole("button", { name: "Continue" }).click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  const documents = await page.evaluate(() =>
    (
      Reflect.get(window, "__IMPORT_CALLS__") as Array<{
        command: string;
        args: Record<string, unknown>;
      }>
    )
      .filter((call) => call.command === "preview_import")
      .map((call) => JSON.parse(String(call.args.content))),
  );
  expect(documents).toEqual([
    {
      format: "pyxis-remote-access",
      version: 1,
      protocol: "SSTP",
      server: "vpn.example.com",
      dnsServers: [],
      legacyCrypto: false,
      sstp: {
        port: 8443,
        certificateSha256: Array(32).fill("0A").join(":"),
      },
    },
  ]);
});

test("an AnyConnect server is added with its group and browser sign-in", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page.getByRole("button", { name: "Add server" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Type", { exact: true }).selectOption("AnyConnect");
  await dialog.getByLabel("Server", { exact: true }).fill("vpn.example.com");
  await dialog.getByLabel("Sign in with").selectOption("browser");
  await expect(dialog.getByText("Untested", { exact: true })).toBeVisible();
  await expect(dialog.getByLabel("Client certificate")).toHaveCount(0);
  await dialog.getByLabel("Group", { exact: true }).fill("Staff");
  await dialog.getByLabel("Sign-in sites").fill("idp.example, *.idp.example");
  await dialog.getByLabel("DTLS").click();
  // GlobalProtect has no browser sign-in, so the choice goes back.
  const type = dialog.getByLabel("Type", { exact: true });
  await type.selectOption("GlobalProtect");
  await expect(dialog.getByLabel("Sign in with")).toHaveValue("password");
  await type.selectOption("AnyConnect");
  await dialog.getByLabel("Sign in with").selectOption("browser");
  await dialog.getByRole("button", { name: "Continue" }).click();
  await expect(
    page.getByRole("heading", { name: "Review your connection" }),
  ).toBeVisible();
  const [content] = await page.evaluate(() =>
    (
      Reflect.get(window, "__IMPORT_CALLS__") as Array<{
        command: string;
        args: Record<string, unknown>;
      }>
    )
      .filter((call) => call.command === "preview_import")
      .map((call) => String(call.args.content)),
  );
  expect(JSON.parse(content)).toMatchObject({
    protocol: "AnyConnect",
    server: "vpn.example.com",
    openconnect: {
      port: 443,
      signIn: "browser",
      authGroup: "Staff",
      signInSites: ["idp.example", "*.idp.example"],
      dtls: true,
    },
  });
});

test("the add form keeps its buttons in view in the smallest window", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page.getByRole("button", { name: "Add server" }).click();
  await page.setViewportSize({ width: 760, height: 620 });
  const dialog = page.getByRole("dialog");
  const next = dialog.getByRole("button", { name: "Continue" });
  for (const protocol of [
    "IKEv2",
    "L2TP",
    "PPTP",
    "SSTP",
    "AnyConnect",
    "GlobalProtect",
    "Fortinet",
  ]) {
    await dialog.getByLabel("Type", { exact: true }).selectOption(protocol);
    if (protocol === "IKEv2")
      await dialog.getByLabel("Sign in with").selectOption("certificate");
    for (const end of [0, 10_000]) {
      await dialog.evaluate((element, top) => element.scrollTo({ top }), end);
      await expect(next).toBeInViewport({ ratio: 1 });
    }
  }
});

test("invalid import reports the backend error without creating a profile", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await openImport(page);
  await page.getByLabel("Choose VPN configuration").setInputFiles({
    name: "unsafe.conf",
    mimeType: "text/plain",
    buffer: Buffer.from("[Interface]\nPostUp = command"),
  });
  await expect(page.getByRole("alert")).toContainText(
    "Executable hooks are not allowed.",
  );
  await expect(
    page.getByRole("button", { name: "Save connection", exact: true }),
  ).not.toBeVisible();
  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("heading", { name: "No connections yet" }),
  ).toBeVisible();
});

for (const { length, server, whole } of [
  { length: "usual", server: "vpn.company-region.example", whole: true },
  {
    length: "very long",
    server: `${"gateway-".repeat(7)}1.vpn.example.com`,
    whole: false,
  },
])
  test(`the import review keeps a ${length} server name clear of the next column`, async ({
    page,
  }) => {
    await desktopFixture(page);
    await page.goto("/");
    await openImport(page);
    await page.getByLabel("Choose VPN configuration").setInputFiles({
      name: "office.ovpn",
      mimeType: "text/plain",
      buffer: Buffer.from(`client\nremote ${server} 1194 udp\n`),
    });
    const dialog = page.getByRole("dialog");
    const transport = (await dialog
      .getByText("UDP", { exact: true })
      .boundingBox())!;
    const routing = (await dialog
      .getByText("Negotiated on connection")
      .boundingBox())!;
    expect(transport.x + transport.width).toBeLessThan(routing.x);
    const fits = await dialog
      .getByTitle(`${server}:1194`)
      .evaluate((element) => element.scrollWidth <= element.clientWidth);
    expect(fits).toBe(whole);
  });

test("the controller log streams new records at the chosen level", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  const log = page.getByRole("region", { name: "Controller log" });
  const rows = log.getByRole("listitem");
  // The records are old, so their day heads them.
  await expect(log.getByRole("heading", { name: /2023/ })).toBeVisible();
  // Info and above by default; the error arrives on a later read.
  await expect(rows).toHaveCount(3);
  await expect(rows.last()).toContainText(
    "ErrorsessionSession 0a1b2c3d: Connecting → Failed.",
  );
  await expect(rows.first()).toContainText("Info");
  await expect(log).not.toContainText("polkit authorized");
  const calls = () =>
    page.evaluate(() => Reflect.get(window, "__LOG_CALLS__") as string[]);
  // Reads continue from the last record seen. (Development mode starts the
  // reader twice; the first one's records are discarded, as the count shows.)
  const cursors = (await calls()).filter((after) => after !== null);
  expect(cursors[0]).toBe("3");
  await expect.poll(async () => (await calls()).at(-1)).toBe("4");

  const level = log.getByLabel("Lowest level shown");
  await level.selectOption("debug");
  await expect(rows).toHaveCount(4);
  const filter = log.getByLabel("Filter records");
  await filter.fill("POLKIT");
  await expect(rows).toHaveCount(1);
  await filter.fill("no such record");
  await expect(log).toContainText("No records match.");
  await filter.fill("");
  await level.selectOption("error");
  await expect(rows).toHaveCount(1);

  await log.getByRole("button", { name: "Pause" }).click();
  const paused = (await calls()).length;
  await page.waitForTimeout(1500);
  expect(await calls()).toHaveLength(paused);
  await log.getByRole("button", { name: "Resume" }).click();
  await expect.poll(async () => (await calls()).length).toBeGreaterThan(paused);
  // The level is remembered.
  await page.reload();
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await expect(log.getByLabel("Lowest level shown")).toHaveValue("error");
});

test("diagnostics displays native prerequisite failures without implying protection", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await expect(
    page.getByText("The VPN controller is not running.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Install the wireguard-tools package on the test machine.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByText("Missing", { exact: true })).toHaveCount(2);
  // The protection row reports no state it was not given.
  await expect(page.getByText("No controller report")).toBeVisible();
});

test("a file dropped beside the import's drop zone does nothing", async ({
  page,
}) => {
  await desktopFixture(page);
  await page.goto("/");
  const drop = (selector: string) =>
    page.locator(selector).evaluate((element) => {
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(new File(["[Interface]"], "office.conf"));
      const dropped = (type: string) => {
        const event = new DragEvent(type, {
          dataTransfer,
          bubbles: true,
          cancelable: true,
        });
        element.dispatchEvent(event);
        return event.defaultPrevented;
      };
      return [dropped("dragover"), dropped("drop")];
    });
  expect(await drop("body")).toEqual([true, true]);
  await expect(page.getByRole("dialog")).toHaveCount(0);
});
