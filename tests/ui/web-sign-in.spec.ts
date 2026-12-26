import { expect, test, type Page } from "@playwright/test";
import type {
  ConnectionSnapshot,
  OpenVpnAdvanced,
  WebSignInStatus,
} from "../../apps/desktop/src/bindings/models";
import { quitFixture } from "./quit-fixture";

type Call = { command: string; args: Record<string, unknown> };

/** A session that waits for a web sign-in, or none and a profile to edit. */
async function fixture(
  page: Page,
  waiting: boolean,
  supported = true,
  saved: OpenVpnAdvanced["webSignIn"] = null,
) {
  await quitFixture(page);
  await page.addInitScript(
    ({ waiting, supported, saved }) => {
      Object.defineProperty(window, "isTauri", { value: true });
      const session = {
        id: "22222222-2222-4222-8222-222222222222",
        profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
        profileRevision: 1,
      };
      const profile = {
        id: session.profileId,
        name: "Office",
        storage: "session",
        revision: 1,
        summary: {
          protocol: "OpenVPN",
          addresses: [],
          endpoints: ["192.0.2.1:1194"],
          dnsServers: [],
          routes: [],
          peerCount: 1,
          routing: "serverManaged",
          legacyCrypto: false,
          warnings: [],
        },
      };
      const advanced: OpenVpnAdvanced = {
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
        webSignIn: saved,
      };
      const signIn: WebSignInStatus = {
        host: "login.example.com",
        remainingSeconds: 245,
        siteCount: 0,
        needsApproval: true,
        open: false,
      };
      let snapshot: ConnectionSnapshot = {
        phase: waiting ? "authenticating" : "disconnected",
        sequence: "1",
        session: waiting ? session : null,
        protection: waiting ? "blocking" : "off",
        cleanupRequired: false,
        retryCount: 0,
        failure: null,
        statistics: null,
        routing: null,
        history: { events: [], truncated: false },
        ...(waiting && { webSignIn: signIn }),
      };
      const calls: Call[] = [];
      Object.defineProperty(window, "__SIGN_IN_CALLS__", { value: calls });
      const status = () => ({
        platform: "linux",
        version: "test",
        controllerAvailable: true,
        controllerReachable: true,
        supportedProtocols: ["OpenVPN"],
        unavailableProtocols: [],
        supportedFeatures: supported ? ["webSignIn"] : [],
        checks: [],
        lockdown: null,
        message: "",
        connection: structuredClone(snapshot),
      });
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
            calls.push({ command, args: structuredClone(args) });
            switch (command) {
              case "profile_storage_status":
                return false;
              case "list_profiles":
                return [profile];
              case "runtime_status":
                return status();
              case "open_sign_in":
                snapshot = {
                  ...snapshot,
                  webSignIn: { ...signIn, needsApproval: false, open: true },
                };
                return null;
              case "disconnect_session":
                snapshot = {
                  ...snapshot,
                  webSignIn: undefined,
                  phase: "disconnected",
                  session: null,
                  protection: "off",
                };
                return status();
              case "profile_settings":
                return {
                  profile,
                  settings: {
                    protocol: "OpenVPN",
                    remotes: [{ endpoint: "192.0.2.1:1194", transport: "udp" }],
                    advanced,
                  },
                };
              case "preview_profile_edit":
                return {
                  token: "edit",
                  summary: profile.summary,
                  settings: args.settings,
                };
              case "discard_import":
                return null;
              default:
                throw `Unexpected command: ${command}`;
            }
          },
        },
      });
    },
    { waiting, supported, saved },
  );
}

const sent = (page: Page, command: string) =>
  page.evaluate(
    (command) =>
      (Reflect.get(window, "__SIGN_IN_CALLS__") as Call[])
        .filter((call) => call.command === command)
        .map((call) => call.args),
    command,
  );

test("a waiting sign-in shows its host and time, and opens only when pressed", async ({
  page,
}) => {
  await fixture(page, true);
  await page.goto("/");
  const panel = page.getByRole("region", { name: "Connection status" });
  await expect(panel.getByRole("status")).toHaveText("Signing in");
  await expect(
    panel.getByText("login.example.com", { exact: true }),
  ).toBeVisible();
  await expect(panel.getByText("4:05", { exact: true })).toBeVisible();
  const open = panel.getByRole("button", { name: "Open sign-in" });
  await expect(open).toHaveAccessibleDescription(
    "While you sign in, every program can reach login.example.com outside the VPN.",
  );
  expect(await sent(page, "open_sign_in")).toEqual([]);
  await open.click();
  await expect(panel.getByText(/every program/)).toHaveCount(0);
  await open.click();
  const target = {
    sessionId: "22222222-2222-4222-8222-222222222222",
    host: "login.example.com",
  };
  // The host was approved with the first press.
  await expect
    .poll(() => sent(page, "open_sign_in"))
    .toEqual([
      { ...target, approve: true },
      { ...target, approve: false },
    ]);
  await panel.getByRole("button", { name: "Cancel connection" }).click();
  await expect(open).toHaveCount(0);
  await expect(panel.getByRole("status")).toHaveText("Disconnected");
});

async function edit(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: "Connections" }).first().click();
  await page
    .getByRole("button", { name: "Edit settings", exact: true })
    .click();
  const editor = page.getByRole("dialog", { name: "Edit Office" });
  await editor.getByText("Advanced", { exact: true }).click();
  return editor;
}

test("a profile allows web sign-in and lists its sites", async ({ page }) => {
  await fixture(page, false);
  const editor = await edit(page);
  const sites = editor.getByLabel("Sign-in sites", { exact: true });
  await expect(sites).toHaveCount(0);
  await editor.getByRole("checkbox", { name: "Web sign-in" }).check();
  await sites.fill("login.example.com, *.idp.example,");
  await editor.getByRole("button", { name: "Review changes" }).click();
  await expect(editor.getByRole("term")).toHaveText(["Web sign-in"]);
  await expect(
    editor.getByText("Outside the VPN", { exact: true }),
  ).toBeVisible();
  expect(await sent(page, "preview_profile_edit")).toMatchObject([
    {
      settings: {
        advanced: {
          webSignIn: { sites: ["login.example.com", "*.idp.example"] },
        },
      },
    },
  ]);
});

test("a controller without web sign-in hides its setting", async ({ page }) => {
  await fixture(page, false, false);
  const without = await edit(page);
  await expect(
    without.getByLabel("Server certificate name", { exact: true }),
  ).toBeVisible();
  await expect(
    without.getByRole("checkbox", { name: "Web sign-in" }),
  ).toHaveCount(0);
});

test("a controller without web sign-in still lets a profile turn it off", async ({
  page,
}) => {
  await fixture(page, false, false, { sites: ["login.example.com"] });
  const editor = await edit(page);
  const box = editor.getByRole("checkbox", { name: "Web sign-in" });
  await expect(box).toBeChecked();
  await box.uncheck();
  await expect(editor.getByLabel("Sign-in sites", { exact: true })).toHaveCount(
    0,
  );
  await editor.getByRole("button", { name: "Review changes" }).click();
  await expect(editor.getByRole("term")).toHaveText(["Web sign-in"]);
  expect(await sent(page, "preview_profile_edit")).toMatchObject([
    { settings: { advanced: { webSignIn: null } } },
  ]);
});
