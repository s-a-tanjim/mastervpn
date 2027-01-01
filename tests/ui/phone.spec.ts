import { expect, test, type Locator, type Page } from "@playwright/test";
import encodeQR from "qr";
import type {
  AppMode,
  ConnectionPhase,
  ConnectionSnapshot,
  DnsChoice,
  DomainRulesInput,
  FailureCode,
  LogRecord,
  ProfileRecord,
  UnavailableReason,
} from "../../apps/desktop/src/bindings/models";
import type { SavedSettings, SystemStart } from "../../apps/desktop/src/bridge";
import { IPHONE, PHONE, quitFixture, type Host } from "./quit-fixture";

declare global {
  interface Window {
    __PHONE__: {
      /** The arguments of each import preview and of each connection. */
      previews: string[];
      connections: Array<{
        destinations: string[] | null;
        appRules: AppMode | null;
        apps?: string[];
        domains: DomainRulesInput | null;
        dns: DnsChoice;
        username?: string;
        password?: string;
      }>;
      profiles: ProfileRecord[];
      phase: ConnectionPhase;
      /** What Android says of its setting; null as on iOS. */
      alwaysOn: string | null;
      vpnSettingsOpened: number;
      appSettingsOpened: number;
      photosDiscarded: number;
      /** What the system starts by itself, and each request left for it. */
      systemStart: SystemStart;
      /** Each copy of the settings that the window sent. */
      settingsCopies: SavedSettings[];
      /** The system does not take what the window leaves it. */
      refusesPrepared: boolean;
      prepared: Array<{
        profileId: string;
        input: {
          destinations: string[] | null;
          allowLan: boolean;
          allowBootstrapDns: boolean;
          apps?: string[];
          password?: string;
          response?: string;
        } | null;
      }>;
    };
  }
}

const WIREGUARD =
  "[Interface]\nPrivateKey = test\n\n[Peer]\nPublicKey = test\n";
const OPENVPN = "# Office\nclient\ndev tun\nremote vpn.example.com 1194 udp\n";
const PAGES = ["Home", "Connections", "Routing", "Diagnostics", "Settings"];
const LONG_MESSAGE =
  "Session 0a1b2c3d: the server at vpn-gateway.frankfurt.example.com:51820 has not answered a handshake for 45 seconds, so the tunnel is started again.";

async function phoneFixture(
  page: Page,
  {
    host = PHONE,
    phase = "disconnected",
    second,
    protocol = "WireGuard",
    noIkev2,
    failure,
    savedSettings = null,
    noProfiles = false,
  }: {
    host?: Host;
    phase?: ConnectionPhase;
    /** The name of a second profile. */
    second?: string;
    protocol?: "WireGuard" | "OpenVPN" | "SSTP" | "IKEv2";
    /** Why the controller has no IKEv2. */
    noIkev2?: UnavailableReason;
    failure?: FailureCode;
    /** The app's copy of the settings, or an app that never answers. */
    savedSettings?: SavedSettings | "silent" | null;
    /** As the app is first opened. */
    noProfiles?: boolean;
  } = {},
) {
  await quitFixture(page, host);
  await page.addInitScript(
    ({
      phase,
      second,
      protocol,
      noIkev2,
      failure,
      savedSettings,
      noProfiles,
      longMessage,
    }) => {
      Object.defineProperty(window, "isTauri", { value: true });
      const summary: ProfileRecord["summary"] = {
        protocol,
        addresses: ["10.8.0.2/32", "fd00::2/128"],
        endpoints: [
          "vpn-gateway.frankfurt.example.com:51820",
          "192.0.2.2:51820",
          "[2001:db8::4]:51820",
        ],
        dnsServers: ["10.8.0.1"],
        routes: ["0.0.0.0/0", "::/0"],
        peerCount: 1,
        routing: "full",
        warnings: ["The profile's PostUp command was left out."],
        legacyCrypto: false,
      };
      const state: Window["__PHONE__"] = {
        previews: [],
        connections: [],
        phase,
        alwaysOn: "unknown",
        vpnSettingsOpened: 0,
        appSettingsOpened: 0,
        photosDiscarded: 0,
        systemStart: { refused: null, paused: false },
        settingsCopies: [],
        prepared: [],
        refusesPrepared: false,
        profiles: [
          {
            id: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
            name: "Office with a rather long connection name",
            storage: "keychain",
            revision: 1,
            summary,
          },
        ],
      };
      if (second)
        state.profiles.push({
          ...state.profiles[0],
          id: "8d0f4c5e-4a43-4f0b-9d3b-0d4b8f3f7a11",
          name: second,
        });
      if (noProfiles) state.profiles = [];
      Object.defineProperty(window, "__PHONE__", { value: state });
      const connection = (): ConnectionSnapshot => ({
        phase: state.phase,
        session:
          state.phase === "disconnected"
            ? null
            : {
                id: "22222222-2222-4222-8222-222222222222",
                profileId: state.profiles[0].id,
                profileRevision: 1,
              },
        protection:
          state.phase === "disconnected" || protocol === "IKEv2"
            ? "off"
            : state.phase === "connected"
              ? "enforcing"
              : "blocking",
        sequence: "1",
        cleanupRequired: false,
        retryCount: 0,
        failure: state.phase === "failed" ? (failure ?? null) : null,
        statistics: null,
        history: { events: [], truncated: false },
        routing: null,
      });
      const status = () => ({
        ...window.__QUIT__.host,
        version: "test",
        controllerAvailable: true,
        controllerReachable: true,
        unavailableProtocols: noIkev2
          ? [{ protocol: "IKEv2" as const, reason: noIkev2 }]
          : [],
        appRules: null,
        lockdown: null,
        checks: [],
        message: "",
        connection: connection(),
      });
      const logs = (
        [
          ["info", "Session 0a1b2c3d: Disconnected → Preparing."],
          ["warn", longMessage],
        ] as const
      ).map(([level, message], index): LogRecord => ({
        sequence: String(index + 1),
        unixMillis: String(1_700_000_000_000 + index * 1000),
        level,
        source: "session",
        message,
      }));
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
              case "runtime_status":
                return status();
              case "always_on_vpn":
                return state.alwaysOn;
              case "open_vpn_settings":
                state.vpnSettingsOpened += 1;
                return;
              case "open_app_settings":
                state.appSettingsOpened += 1;
                return;
              case "system_start":
                return structuredClone(state.systemStart);
              case "saved_settings":
                return savedSettings === "silent"
                  ? new Promise(() => {})
                  : savedSettings;
              case "save_settings":
                state.settingsCopies.push(
                  structuredClone(args as SavedSettings),
                );
                return;
              case "prepare_system_start":
                state.prepared.push(
                  structuredClone(
                    args as Window["__PHONE__"]["prepared"][number],
                  ),
                );
                if (state.refusesPrepared) throw "The keychain is locked.";
                return;
              case "discard_photos":
                state.photosDiscarded += 1;
                return;
              case "list_apps":
                return [
                  ["org.example.browser", "Browser"],
                  [
                    "org.example.maps",
                    "Maps with a rather long name for a row",
                  ],
                ].map(([id, name]) => ({
                  id,
                  name,
                  kind: "native",
                  refusal: null,
                }));
              case "app_icon":
                // As from an app that Android no longer shows.
                return args.id === "org.example.maps"
                  ? "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
                  : null;
              case "place_apps":
                return;
              case "list_profiles":
                return structuredClone(state.profiles);
              case "direct_network":
                return {
                  interface: "wlan0",
                  address: "192.0.2.20",
                  gateway: "192.0.2.1",
                };
              case "direct_statistics":
              case "host_network":
                return null;
              case "controller_logs":
                return {
                  records: args.after === null ? logs : [],
                  next: "2",
                  missed: false,
                  more: false,
                };
              case "authentication_prompt":
                return {
                  sessionId: args.sessionId,
                  challengeId: "33333333-3333-4333-8333-333333333333",
                  prompt: "Enter the code from your authenticator app",
                  echo: false,
                  responseRequired: true,
                  expiresInMillis: 120_000,
                };
              case "preview_import": {
                const content = String(args.content);
                state.previews.push(content);
                return {
                  kind: "ready",
                  preview: {
                    token: "test-token",
                    summary: {
                      ...summary,
                      protocol: content.startsWith("[")
                        ? "WireGuard"
                        : content.startsWith("{")
                          ? "SSTP"
                          : "OpenVPN",
                    },
                    serverChecks: [],
                    ignored: [
                      { option: "verb", reason: "Logging only" },
                      { option: "float", reason: "One address is used" },
                    ],
                    proxySignIn: null,
                  },
                };
              }
              case "discard_import":
                return;
              case "wireguard_connection_options":
                return {
                  profile: structuredClone(state.profiles[0]),
                  requiresBootstrapDns: true,
                };
              case "remote_access_connection_options":
                return {
                  profile: structuredClone(state.profiles[0]),
                  requiresBootstrapDns: true,
                  requiresPassword: true,
                  requiresCode: false,
                  savedUsername: null,
                  unavailable: null,
                };
              case "openvpn_connection_options":
                return {
                  profile: structuredClone(state.profiles[0]),
                  remotes: [
                    {
                      endpoint: "vpn-gateway.frankfurt.example.com:1194",
                      transport: "udp",
                      requiresBootstrapDns: true,
                    },
                  ],
                  proxy: null,
                  requiresPassword: true,
                  staticChallenge: { prompt: "Token code", echo: false },
                  savedUsername: null,
                };
              case "connect_openvpn_profile":
              case "connect_remote_access_profile":
              case "connect_profile":
                state.connections.push(
                  structuredClone(
                    args.input as Window["__PHONE__"]["connections"][number],
                  ),
                );
                state.phase = "connected";
                return status();
              default:
                throw `Unexpected command: ${command}`;
            }
          },
        },
      });
    },
    {
      phase,
      second,
      protocol,
      noIkev2,
      failure,
      savedSettings,
      noProfiles,
      longMessage: LONG_MESSAGE,
    },
  );
  await page.goto("/");
}

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const tabs = (page: Page) =>
  page.getByRole("navigation", { name: "Main navigation" });
const openTab = (page: Page, name: string) =>
  tabs(page).getByRole("button", { name, exact: true }).tap();

/** Opens a page. The desktop's Overview is Home here. */
async function visit(page: Page, name: string) {
  const title = name === "Overview" ? "Home" : name;
  if (title === "Diagnostics") {
    await openTab(page, "Settings");
    await page.getByRole("button", { name: title }).tap();
  } else await openTab(page, title);
  await expect(heading(page)).toHaveText(title);
}

/** Opens a profile's sheet on the Connections page. */
async function openConnection(page: Page, name = "Office") {
  await page
    .locator("main main")
    .getByRole("button", { name: new RegExp(`^${name}`) })
    .tap();
  const sheet = page.getByRole("dialog", { name: new RegExp(`^${name}`) });
  await expect(sheet).toBeVisible();
  return sheet;
}

/** What the system's back button does while the webview has history. */
const goBack = (page: Page) => page.evaluate(() => history.back());

/** What reaches past the sides of the screen, or of the card it is in. */
const overflow = (page: Page) =>
  page.evaluate(() => {
    const main = document.querySelector("main main")!;
    const wide = [document.documentElement, document.body, main]
      .filter((item) => item.scrollWidth > item.clientWidth)
      .map((item) => `${item.tagName} ${item.scrollWidth}`);
    const cards = document.querySelectorAll(
      "[data-slot=card], .routing-areas, [data-area], [role=dialog], dialog[open]",
    );
    const cut = [...cards].flatMap((card) => {
      const edge = card.getBoundingClientRect().right;
      return [...card.querySelectorAll<HTMLElement>("*")]
        .filter(
          (item) =>
            item.getBoundingClientRect().right > edge + 1 &&
            !item.closest(".overflow-x-auto, .sr-only"),
        )
        .map((item) => `${item.tagName} ${item.textContent}`);
    });
    return [...wide, ...cut];
  });

async function expectInViewport(page: Page, name: string | RegExp) {
  const dialog = page.getByRole("dialog", { name });
  await expect(dialog).toBeVisible();
  const box = (await dialog.boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.y).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
  expect(box.y + box.height).toBeLessThanOrEqual(844);
  expect(
    await dialog.evaluate((item) => item.scrollWidth <= item.clientWidth),
  ).toBe(true);
  return dialog;
}

/** Controls a finger can hit on less than 44px. */
const tooSmall = (page: Page) =>
  page.evaluate(() =>
    [
      ...document.querySelectorAll<HTMLElement>(
        "button, a[href], summary, select, input, [role=option]",
      ),
    ]
      .filter(
        (item) =>
          item.checkVisibility({ visibilityProperty: true }) &&
          !item.closest("[aria-hidden=true], .sr-only"),
      )
      .flatMap((item) => {
        const box = item.getBoundingClientRect();
        const area = getComputedStyle(item, "::after");
        const widened = area.content === '""' && area.position === "absolute";
        const width = widened ? parseFloat(area.width) : box.width;
        const height = widened ? parseFloat(area.height) : box.height;
        return Math.min(width, height) < 43.5
          ? [
              `${item.getAttribute("aria-label") ?? item.textContent} ${width}x${height}`,
            ]
          : [];
      }),
  );

test("every page fits the screen, and has nothing of the desktop's", async ({
  page,
}) => {
  await phoneFixture(page);
  for (const name of PAGES) {
    if (name !== "Home") await visit(page, name);
    await expect(heading(page)).toHaveText(name);
    await page.screenshot({
      path: test.info().outputPath(`${name}.png`),
      fullPage: true,
    });
    expect(await overflow(page), name).toEqual([]);
    expect(await tooSmall(page), name).toEqual([]);
    await expect(page.getByRole("alert"), name).toHaveCount(0);
  }
  await expect(page.getByText("Close to")).toHaveCount(0);
  await expect(page.getByText("Open at login")).toHaveCount(0);
  await expect(tabs(page).getByRole("button")).toHaveText([
    "Home",
    "Routing",
    "Connections",
    "Settings",
  ]);
  await expect(tabs(page).locator("[aria-current=page]")).toHaveText(
    "Settings",
  );
  await expect(page.getByRole("button", { name: /Sidebar/ })).toHaveCount(0);
  await expect(page.getByText("Quit Pyxis…")).toHaveCount(0);
  await expect(page.getByText("Desktop client")).toHaveCount(0);
});

test("back closes what is open, then returns to the previous page", async ({
  page,
}) => {
  await phoneFixture(page);
  const start = await page.evaluate(() => history.length);
  await visit(page, "Connections");
  const connection = await openConnection(page);
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(2);
  await goBack(page);
  await expect(connection).toHaveCount(0);
  await expect(heading(page)).toHaveText("Connections");

  // The dialog takes the place of the sheet it was opened from.
  await openConnection(page);
  await connection.getByRole("button", { name: "Rename" }).tap();
  const dialog = page.getByRole("dialog", { name: "Rename connection" });
  await expect(dialog).toBeVisible();
  await expect(connection).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(2);
  await goBack(page);
  await expect(dialog).toHaveCount(0);
  await expect(heading(page)).toHaveText("Connections");

  // A dialog closed by its own button leaves nothing to go back over.
  await openConnection(page);
  await connection.getByRole("button", { name: "Rename" }).tap();
  await dialog.getByRole("button", { name: "Cancel" }).tap();
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(1);

  await visit(page, "Routing");
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(2);
  await page.getByRole("button", { name: "Groups" }).tap();
  const groups = page.getByRole("dialog", { name: "Groups" });
  await expect(groups).toBeVisible();
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(3);
  await goBack(page);
  await expect(groups).toBeHidden();
  await expect(heading(page)).toHaveText("Routing");

  await goBack(page);
  await expect(heading(page)).toHaveText("Connections");
  await goBack(page);
  await expect(heading(page)).toHaveText("Home");
  // The next one leaves the app.
  expect(await page.evaluate(() => history.state)).toBeNull();
  expect(await page.evaluate(() => history.length)).toBeGreaterThan(start);
});

test("the status is on every page, and leads Home", async ({ page }) => {
  await phoneFixture(page, {
    host: { ...PHONE, supportedProtocols: ["WireGuard", "SSTP", "IKEv2"] },
    protocol: "IKEv2",
    phase: "connected",
  });
  for (const name of PAGES.slice(1)) {
    await visit(page, name);
    const strip = page.getByRole("button", { name: /^Connected Office/ });
    await expect(strip, name).toContainText("Protection off");
    // A session without protection is not shown in green.
    const [dot, text] = await strip.evaluate((item) => [
      getComputedStyle(item.querySelector(".status-dot")!).backgroundColor,
      getComputedStyle(item).color,
    ]);
    expect(dot).toBe(text);
  }
  await visit(page, "Diagnostics");
  await page.getByRole("button", { name: "Back" }).tap();
  await expect(heading(page)).toHaveText("Settings");
  await page.getByRole("button", { name: /^Connected Office/ }).tap();
  await expect(heading(page)).toHaveText("Home");
});

test("the profile to connect is chosen on Home", async ({ page }) => {
  await phoneFixture(page, { second: "Home lab" });
  const profiles = page.getByRole("radiogroup", { name: "Profile" });
  await expect(profiles.getByRole("radio", { name: /^Office/ })).toBeChecked();
  const status = page.getByRole("region", { name: "Connection status" });
  await expect(status).toContainText("Office");
  await profiles.getByText("Home lab").tap();
  await expect(
    profiles.getByRole("radio", { name: /^Home lab/ }),
  ).toBeChecked();
  // The headline names it, and its row gives way to the other's.
  await expect(status).toContainText("Home lab");
  await expect(profiles.getByText("Home lab")).not.toBeInViewport();
  await expect(profiles.getByText(/^Office/)).toBeInViewport();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  // The choice is kept while another page shows.
  await visit(page, "Connections");
  await visit(page, "Home");
  await expect(
    profiles.getByRole("radio", { name: /^Home lab/ }),
  ).toBeChecked();
  await page.getByRole("button", { name: "Routing" }).first().tap();
  await expect(heading(page)).toHaveText("Routing");
});

test("a pasted profile is recognised and previewed", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await phoneFixture(page);
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const add = await expectInViewport(page, "Add a connection");
  await expect(add).not.toContainText("Drop");
  await expect(add.getByLabel("Choose VPN configuration")).not.toHaveAttribute(
    "accept",
  );
  const copy = (text: string) =>
    page.evaluate((text) => navigator.clipboard.writeText(text), text);

  await copy("Notes from the administrator");
  await add.getByRole("button", { name: "Paste" }).tap();
  await expect(add.getByRole("alert")).toContainText("Choose a WireGuard");
  expect(await page.evaluate(() => window.__PHONE__.previews)).toEqual([]);

  await copy(WIREGUARD);
  await add.getByRole("button", { name: "Paste" }).tap();
  const review = await expectInViewport(page, "Review your connection");
  await expect(review.getByText("WireGuard configuration")).toBeVisible();
  await expect(review.getByLabel("Connection name")).toHaveValue(
    "Pasted profile",
  );
  expect(await page.evaluate(() => window.__PHONE__.previews)).toEqual([
    WIREGUARD,
  ]);
  // Why an option was left out is a tap away.
  await expect(review.getByText("Logging only", { exact: true })).toHaveCount(
    0,
  );
  await review.getByRole("button", { name: "verb" }).tap();
  await expect(review.getByText("Logging only", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("review.png") });
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
});

test("a webview that cannot read the clipboard takes the text by hand", async ({
  page,
}) => {
  await phoneFixture(page);
  await page.evaluate(() =>
    Object.defineProperty(navigator, "clipboard", {
      value: { readText: () => Promise.reject(new Error("Not allowed")) },
    }),
  );
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const add = page.getByRole("dialog", { name: "Add a connection" });
  await add.getByRole("button", { name: "Paste" }).tap();
  await add.getByLabel("Configuration text").fill(OPENVPN);
  await page.screenshot({ path: test.info().outputPath("paste.png") });
  await add.getByRole("button", { name: "Continue" }).tap();
  await expect(
    page.getByRole("dialog", { name: "Review your connection" }),
  ).toContainText("OpenVPN configuration");
});

test("a file without an extension is recognised by its content", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const choose = (name: string, content: string) =>
    page.getByLabel("Choose VPN configuration").setInputFiles({
      name,
      mimeType: "application/octet-stream",
      buffer: Buffer.from(content),
    });
  await choose("1000004213", "Notes from the administrator");
  await expect(page.getByRole("dialog").getByRole("alert")).toContainText(
    "Include one WireGuard .conf",
  );
  await choose("Home", OPENVPN);
  const review = page.getByRole("dialog", { name: "Review your connection" });
  await expect(review).toContainText("OpenVPN configuration");
  await expect(review.getByLabel("Connection name")).toHaveValue("Home");
  expect(await page.evaluate(() => window.__PHONE__.previews)).toEqual([
    OPENVPN,
  ]);
});

test("a photo of a QR code is imported as a pasted profile is, and deleted", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const add = await expectInViewport(page, "Add a connection");
  await page.screenshot({ path: test.info().outputPath("scan.png") });
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
  const discarded = () => page.evaluate(() => window.__PHONE__.photosDiscarded);
  const before = await discarded();

  // The button opens the camera, whose photo is the input's file.
  const chooser = page.waitForEvent("filechooser");
  await add.getByRole("button", { name: "Scan QR code" }).tap();
  const camera = (await chooser).element();
  expect(await camera.getAttribute("capture")).toBe("environment");
  const photo = (name: string, buffer: Buffer) => ({
    name,
    mimeType: "image/gif",
    buffer,
  });
  await camera.setInputFiles(photo("blurred.gif", Buffer.from("no image")));
  await expect(add.getByRole("alert")).toHaveText(
    "No readable QR code in this image.",
  );
  expect(await discarded()).toBe(before + 1);
  expect(await page.evaluate(() => window.__PHONE__.previews)).toEqual([]);

  // Larger than what is decoded.
  const code = photo(
    "code.gif",
    Buffer.from(encodeQR(WIREGUARD, "gif", { scale: 40 })),
  );
  await camera.setInputFiles(code);
  const review = page.getByRole("dialog", { name: "Review your connection" });
  await expect(review.getByLabel("Connection name")).toHaveValue(
    "Scanned profile",
  );
  expect(await discarded()).toBe(before + 2);

  // An image that is there already is a file like any other.
  await review.getByRole("button", { name: "Choose another file" }).tap();
  await add.getByLabel("Choose VPN configuration").setInputFiles(code);
  await expect(review).toBeVisible();
  expect(await discarded()).toBe(before + 3);
  expect(await page.evaluate(() => window.__PHONE__.previews)).toEqual([
    WIREGUARD,
    WIREGUARD,
  ]);
  await review.getByRole("button", { name: "Close" }).tap();
  await expect.poll(discarded).toBeGreaterThan(before + 3);
});

test("a server is added with SSTP, the one such protocol a phone runs", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const add = page.getByRole("dialog", { name: "Add a connection" });
  await expect(add).toContainText("WireGuard .conf");
  await expect(add).not.toContainText("OpenVPN");
  await add.getByRole("button", { name: "Add server" }).tap();
  await expect(page.getByLabel("Type").locator("option")).toHaveText(["SSTP"]);
  await page.getByLabel("Server", { exact: true }).fill("vpn.example.com");
  await page.getByLabel("Port").fill("8443");
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("server.png") });
  await page.getByRole("button", { name: "Continue" }).tap();
  await expectInViewport(page, "Review your connection");
  const [sent] = await page.evaluate(() => window.__PHONE__.previews);
  expect(JSON.parse(sent)).toMatchObject({
    protocol: "SSTP",
    server: "vpn.example.com",
    sstp: { port: 8443 },
  });
});

const routingMap = (page: Page) =>
  page.getByRole("region", { name: "Routing map" });
/** A chip of the graph, by its name and by where it goes. */
const mapItem = (page: Page, name: string | RegExp) =>
  routingMap(page)
    .locator("[data-item]")
    .and(page.getByRole("button", { name }));
const area = (page: Page, name: string) =>
  routingMap(page).getByRole("group", { name, exact: true });
const pickBar = (page: Page, name: string) =>
  page.getByRole("group", { name: `Move ${name}`, exact: true });

/** Opens an item's sheet: a tap picks it, and the bar leads to the sheet. */
async function openItem(page: Page, name: string) {
  await mapItem(page, new RegExp(`^${name}`)).tap();
  await pickBar(page, name).getByRole("button", { name: "Edit" }).tap();
  const sheet = page.getByRole("dialog", { name });
  await expect(sheet).toBeVisible();
  return sheet;
}

/** The apps cannot be moved, so a tap on them opens their sheet. */
async function openApps(page: Page) {
  await routingMap(page).locator("[data-item=apps]").tap();
  const sheet = page.getByRole("dialog", { name: "Apps" });
  await expect(sheet).toBeVisible();
  return sheet;
}

async function closeItem(page: Page) {
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Close", exact: true })
    .tap();
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

/** Has only the app Maps use the VPN. */
async function chooseOneApp(page: Page) {
  await visit(page, "Routing");
  await routingMap(page).getByRole("button", { name: "Add app" }).tap();
  await page
    .getByRole("group", { name: "Installed apps" })
    .getByRole("button", { name: "Maps" })
    .tap();
  await closeItem(page);
  await sendEverythingElseDirect(page);
  await page.getByRole("button", { name: "Save routing" }).tap();
}

test("an OpenVPN profile connects with its sign-in and code, for chosen apps alone", async ({
  page,
}) => {
  await phoneFixture(page, {
    host: { ...PHONE, supportedProtocols: ["WireGuard", "OpenVPN", "SSTP"] },
    protocol: "OpenVPN",
  });
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  const add = page.getByRole("dialog", { name: "Add a connection" });
  await expect(add).toContainText("WireGuard .conf or OpenVPN .ovpn");
  await goBack(page);
  await expect(add).toHaveCount(0);
  await chooseOneApp(page);
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await expect(dialog.getByText("Apps on the VPN: 1")).toBeVisible();
  await dialog.getByRole("textbox", { name: "Username" }).fill("alice");
  await dialog.getByRole("textbox", { name: "Password" }).fill("secret");
  await dialog.getByLabel("Token code").fill("123456");
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("connect.png") });
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({
    destinations: ["0.0.0.0/0"],
    appRules: "tunnelOnly",
    apps: ["org.example.maps"],
    username: "alice",
    password: "secret",
    response: "123456",
  });
});

test("an SSTP profile connects with its credentials, for chosen apps alone", async ({
  page,
}) => {
  await phoneFixture(page, { protocol: "SSTP" });
  await chooseOneApp(page);
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await expect(dialog.getByText("Apps on the VPN: 1")).toBeVisible();
  await dialog.getByRole("textbox", { name: "Username" }).fill("alice");
  await dialog.getByRole("textbox", { name: "Password" }).fill("secret");
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("connect.png") });
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({
    destinations: ["0.0.0.0/0"],
    appRules: "tunnelOnly",
    apps: ["org.example.maps"],
    username: "alice",
    password: "secret",
  });
});

const IKEV2: Host = {
  ...PHONE,
  supportedProtocols: ["WireGuard", "SSTP", "IKEv2"],
};

test("an IKEv2 server is added with what Android's client takes", async ({
  page,
}) => {
  await phoneFixture(page, { host: IKEV2 });
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  await page
    .getByRole("dialog", { name: "Add a connection" })
    .getByRole("button", { name: "Add server" })
    .tap();
  const type = page.getByLabel("Type");
  await expect(type.locator("option")).toHaveText(["IKEv2/IPsec", "SSTP"]);
  await expect(page.getByLabel("Sign in with").locator("option")).toHaveText([
    "Username and password",
    "Pre-shared key",
  ]);
  await expect(page.getByLabel("DNS servers")).toHaveCount(0);
  await expect(page.getByText("Legacy algorithms")).toHaveCount(0);
  // What another protocol was given does not come along unseen.
  await type.selectOption("SSTP");
  await page.getByLabel("DNS servers").fill("10.8.0.1");
  await type.selectOption("IKEv2");
  await page.getByLabel("Server", { exact: true }).fill("vpn.example.com");
  expect(await tooSmall(page)).toEqual([]);
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("server.png") });
  await page.getByRole("button", { name: "Continue" }).tap();
  await expectInViewport(page, "Review your connection");
  const [sent] = await page.evaluate(() => window.__PHONE__.previews);
  expect(JSON.parse(sent)).toEqual({
    format: "pyxis-remote-access",
    version: 1,
    protocol: "IKEv2",
    server: "vpn.example.com",
    dnsServers: [],
    legacyCrypto: false,
    ikev2: { auth: "eapMschapv2" },
  });
});

test("an IKEv2 session has no protection and no traffic to show", async ({
  page,
}) => {
  await phoneFixture(page, { host: IKEV2, protocol: "IKEv2" });
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await dialog.getByRole("textbox", { name: "Username" }).fill("alice");
  await dialog.getByRole("textbox", { name: "Password" }).fill("secret");
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const status = page.getByRole("region", { name: "Connection status" });
  await expect(status).toContainText("Connected");
  await expect(status).toContainText("Protection off");
  await expect(page.getByRole("region", { name: /traffic/i })).toHaveCount(0);
  await expect(
    page.getByText("vpn-gateway.frankfurt.example.com:51820"),
  ).toBeVisible();
  const [dot, text] = await status.evaluate((item) => [
    getComputedStyle(item.querySelector(".status-dot")!).backgroundColor,
    getComputedStyle(item).color,
  ]);
  expect(dot).toBe(text);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({ appRules: null, domains: null });
  expect(sent.dns).toMatchObject({ split: false, blockAppDns: false });
});

test("chosen apps do not go into an IKEv2 session unsaid", async ({ page }) => {
  await phoneFixture(page, { host: IKEV2, protocol: "IKEv2" });
  await chooseOneApp(page);
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await expect(dialog).toContainText("App rules unsupported");
  await expect(
    dialog.getByRole("button", { name: "Connect", exact: true }),
  ).toBeDisabled();
});

test("a refused IKEv2 sign-in may be a refused certificate", async ({
  page,
}) => {
  await phoneFixture(page, {
    host: IKEV2,
    protocol: "IKEv2",
    phase: "failed",
    failure: "authenticationRejected",
  });
  await expect(page.getByRole("alert")).toHaveText(
    "The server refused the sign-in, or its certificate was not accepted.",
  );
});

test("a refused local network leads to the app's settings", async ({
  page,
}) => {
  await phoneFixture(page, { phase: "failed", failure: "localNetworkDenied" });
  await expect(page.getByRole("alert")).toHaveText(
    "Local network access is off. Turn it on to reach this server.",
  );
  await page.getByRole("button", { name: "Open settings" }).tap();
  expect(await page.evaluate(() => window.__PHONE__.appSettingsOpened)).toBe(1);
  expect(await overflow(page)).toEqual([]);
});

test("a phone without IKEv2 says why beside the profile", async ({ page }) => {
  await phoneFixture(page, {
    protocol: "IKEv2",
    noIkev2: { kind: "needsSystemVersion", version: 14 },
  });
  await expect(page.locator("#protocol-state")).toHaveText("Needs Android 14");
  await expect(
    page.getByRole("button", { name: "Connect", exact: true }),
  ).toBeDisabled();
  await visit(page, "Diagnostics");
  await expect(page.locator("main main")).toContainText("Needs Android 14.");
});

test("a destination's exit is chosen in its sheet and sent on connect", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const map = routingMap(page);
  await expect(map.locator(".routing-wires")).toBeVisible();
  await map.getByRole("button", { name: "Add destination" }).tap();
  const destination = page.getByRole("dialog", { name: "Destination 1" });
  await destination
    .getByLabel("Networks, names and groups")
    .fill("192.0.2.0/25");
  await destination.getByLabel("Networks, names and groups").press("Enter");
  await destination.getByRole("radio", { name: "Direct" }).tap();
  await page.waitForTimeout(600);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("open.png") });
  await closeItem(page);
  await expect(mapItem(page, /^Destination 1.*goes Direct/)).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await map.screenshot({ path: test.info().outputPath("graph.png") });

  await map.getByRole("button", { name: "DNS", exact: true }).tap();
  await expect(mapItem(page, /^Everything else.*looked up by/)).toBeVisible();
  // A destination of networks alone has no names to look up.
  await expect(mapItem(page, /^Destination 1/)).toHaveCount(0);
  await expect(map.getByText("1 destination has no names.")).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  await map.screenshot({ path: test.info().outputPath("dns.png") });

  await page.getByRole("button", { name: "Save routing" }).tap();
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
  await page.screenshot({ path: test.info().outputPath("connect.png") });
  expect(await tooSmall(page)).toEqual([]);
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  // Everything but 192.0.2.0/25, and no wider.
  expect(sent.destinations).toContain("192.0.2.128/25");
  expect(sent.destinations).not.toContain("192.0.2.0/25");
  expect(sent.destinations).not.toContain("0.0.0.0/0");
});

test("chosen apps are sent by name, apart from everything else or alone", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const map = routingMap(page);
  await map.getByRole("button", { name: "Add app" }).tap();
  const apps = page.getByRole("dialog", { name: "Apps" });
  const installed = apps.getByRole("group", { name: "Installed apps" });
  await expect(installed.locator("img")).toHaveCount(1);
  await installed.getByRole("button", { name: "Maps" }).tap();
  const chosen = apps.getByRole("group", { name: "Chosen apps" });
  await expect(chosen.locator("img")).toHaveJSProperty("naturalWidth", 1);
  await apps.getByLabel("Add app").fill("bro");
  await installed.getByRole("button", { name: "Browser" }).tap();
  // The system applies the rules: nothing has to be opened from here.
  await expect(apps.getByRole("button", { name: /^Open/ })).toHaveCount(0);
  await expect(apps.getByText("Open from Pyxis")).toHaveCount(0);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("apps.png") });
  await closeItem(page);
  await expect(mapItem(page, /^2 apps.*goes Direct/)).toBeVisible();

  const connect = async () => {
    await page.getByRole("button", { name: "Save routing" }).tap();
    await visit(page, "Overview");
    await page.getByRole("button", { name: "Connect", exact: true }).tap();
    const dialog = await expectInViewport(page, /^Connect Office/);
    await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
    return dialog;
  };
  const review = await connect();
  await expect(review.getByText("Apps sent direct: 2")).toBeVisible();
  await review.getByRole("button", { name: "Cancel" }).tap();

  await visit(page, "Routing");
  await sendEverythingElseDirect(page);
  await expect(mapItem(page, /^2 apps.*goes through Tunnel/)).toBeVisible();
  await expect(page.getByText("Only the apps use the VPN.")).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  const dialog = await connect();
  await expect(dialog.getByText("Apps on the VPN: 2")).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("connect.png") });
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({
    destinations: null,
    appRules: "tunnelOnly",
    apps: ["org.example.maps", "org.example.browser"],
  });

  // A session keeps the apps it was started with.
  await visit(page, "Routing");
  await expect(map.getByText("In use", { exact: true })).toBeVisible();
  await openApps(page);
  await apps.getByRole("button", { name: "Remove Browser" }).tap();
  await closeItem(page);
  await page.getByRole("button", { name: "Save routing" }).tap();
  await expect(map.getByText("Not in use yet")).toBeVisible();
  await expect(map.getByText(/Disconnect and connect again/)).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("changed.png") });
});

const PLAIN_DNS = {
  split: false,
  blockAppDns: false,
  servers: [],
  resolvers: [],
  assignments: [],
  fallback: null,
};

/** Adds a destination with these entries, for one exit. */
async function addDestination(page: Page, entries: string, exit: string) {
  await routingMap(page).getByRole("button", { name: "Add destination" }).tap();
  const sheet = page.getByRole("dialog");
  const input = sheet.getByLabel("Networks, names and groups");
  await input.fill(entries);
  await input.press("Enter");
  await sheet.getByRole("radio", { name: exit }).tap();
  await closeItem(page);
}

async function sendEverythingElseDirect(page: Page) {
  const sheet = await openItem(page, "Everything else");
  await sheet.getByRole("radio", { name: "Direct" }).tap();
  await closeItem(page);
}

async function connectWithMap(page: Page) {
  await page.getByRole("button", { name: "Save routing" }).tap();
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
  return dialog;
}

test("a phone's session has no resolver of ours unless something needs one", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "DNS", exact: true }).tap();
  await expect(map.getByRole("switch", { name: /app DNS/i })).not.toBeChecked();
  await visit(page, "Overview");
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({ domains: null, dns: PLAIN_DNS });
});

test("names go through the tunnel, and lookups where they are wired", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const map = page.getByRole("region", { name: "Routing map" });
  await addDestination(page, "wiki.example.com", "Tunnel");
  await sendEverythingElseDirect(page);
  await expect(map.getByText(/unsupported|full tunnel/)).toHaveCount(0);

  await map.getByRole("button", { name: "DNS", exact: true }).tap();
  const appDns = map.getByRole("switch", { name: /app DNS/i });
  await appDns.tap();
  await expect(appDns).toBeChecked();
  const fallback = await openItem(page, "Everything else");
  await fallback
    .getByLabel("Look up with")
    .selectOption({ label: "This network's DNS" });
  await closeItem(page);
  await expect(
    mapItem(page, /^Everything else.*looked up by Network DNS/),
  ).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await map.screenshot({ path: test.info().outputPath("names-dns.png") });

  const dialog = await connectWithMap(page);
  await expect(dialog.getByText(/1 pattern through the tunnel/)).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("connect.png") });
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent).toMatchObject({
    destinations: [],
    domains: { tunnel: ["wiki.example.com"], direct: [] },
    dns: { ...PLAIN_DNS, split: true, blockAppDns: true, fallback: "network" },
  });
});

for (const { system, host, reason } of [
  {
    system: "Android",
    host: PHONE,
    reason: "No direct names in a full tunnel",
  },
  { system: "iOS", host: IPHONE, reason: "Name rules unsupported" },
])
  test(`${system} refuses a direct name in a full tunnel before Connect`, async ({
    page,
  }) => {
    await phoneFixture(page, { host });
    await visit(page, "Routing");
    await addDestination(page, "video.test", "Direct");
    await expect(page.getByText(reason)).toBeVisible();
    expect(await overflow(page)).toEqual([]);
    await page.screenshot({ path: test.info().outputPath("map.png") });
    const dialog = await connectWithMap(page);
    await expect(dialog.getByText(reason)).toBeVisible();
    await expect(
      dialog.getByRole("button", { name: "Connect", exact: true }),
    ).toBeDisabled();
    await page.screenshot({ path: test.info().outputPath("connect.png") });
  });

test("overlapping destinations scroll in their own table", async ({ page }) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  await addDestination(page, "YouTube", "Tunnel");
  await addDestination(page, "youtube.com", "Direct");
  await expect(
    page.getByRole("region", { name: "Applied where destinations overlap" }),
  ).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({
    path: test.info().outputPath("overlap.png"),
    fullPage: true,
  });
});

/** Destinations for every exit of two profiles, one of them not wired. */
const LARGE_MAP = {
  fallback: "tunnel",
  apps: [{ id: "org.example.maps", name: "Maps" }],
  rules: [
    ["tools", "tools.example.com", "tunnel"],
    ["wiki", "wiki.example.com", "tunnel"],
    ["build", "203.0.113.0/27", "tunnel"],
    ["storage", "203.0.113.32/27", "tunnel"],
    ["archive", "203.0.113.64/27", "tunnel"],
    [
      "Headquarters finance and reporting",
      "198.51.100.0/24",
      "8d0f4c5e-4a43-4f0b-9d3b-0d4b8f3f7a11",
    ],
    ["printer", "192.0.2.0/25", "direct"],
    ["idle", "192.0.2.128/25", null],
  ].map(([name, networks, exit]) => ({ id: name, name, networks, exit })),
};

async function openLargeMap(page: Page) {
  await page.addInitScript(
    (map) => localStorage.setItem("pyxis-routing-map", JSON.stringify(map)),
    LARGE_MAP,
  );
  await phoneFixture(page, { second: "Home lab" });
  await visit(page, "Routing");
  await expect(mapItem(page, /^printer/)).toBeVisible();
}

/** Wires that do not run from the phone to the head of their own area. */
const looseWires = (page: Page) =>
  page.evaluate(() => {
    const graph = document.querySelector(".routing-areas")!;
    const edge = graph.getBoundingClientRect();
    const phone = [...graph.querySelectorAll("p")]
      .find((item) => item.textContent === "This phone")!
      .getBoundingClientRect();
    return [
      ...graph.querySelectorAll<SVGPathElement>("path.routing-wire"),
    ].flatMap((wire) => {
      const area = graph.querySelector(`[data-area="${wire.dataset.exit}"]`)!;
      const box = area.getBoundingClientRect();
      const head = area.querySelector("[data-exit]")!.getBoundingClientRect();
      const from = wire.getPointAtLength(0);
      const to = wire.getPointAtLength(wire.getTotalLength());
      const x = from.x + edge.x;
      const leaves =
        x > phone.left + 4 &&
        x < phone.right - 4 &&
        Math.abs(from.y + edge.y - phone.bottom) < 1.5;
      const arrives =
        Math.abs(to.x + edge.x - box.left) < 1.5 &&
        Math.abs(to.y + edge.y - (head.top + head.height / 2)) < 1.5;
      const clear = from.x < box.left - edge.x - 8 && wire.getBBox().x >= 0;
      return leaves && arrives && clear ? [] : [wire.getAttribute("d")];
    });
  });

for (const width of [360, 390, 430])
  test(`every area in use has its wire at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await openLargeMap(page);
    const map = routingMap(page);
    for (const { lens, items, wires } of [
      { lens: "Traffic", items: 10, wires: 3 },
      { lens: "DNS", items: 3, wires: 1 },
    ]) {
      await map.getByRole("button", { name: lens, exact: true }).tap();
      await expect(map.locator("[data-item]")).toHaveCount(items);
      await expect(map.locator(".routing-areas path.routing-wire")).toHaveCount(
        wires,
      );
      await expect.poll(() => looseWires(page)).toEqual([]);
      expect(await overflow(page)).toEqual([]);
      expect(await tooSmall(page)).toEqual([]);
      await map.screenshot({ path: test.info().outputPath(`${lens}.png`) });
    }
    // The wires follow as areas are added to move an item to.
    await mapItem(page, /^tools/).tap();
    await expect(area(page, "Network DNS")).toBeVisible();
    await expect.poll(() => looseWires(page)).toEqual([]);
    expect(await overflow(page)).toEqual([]);
    expect(await tooSmall(page)).toEqual([]);
  });

test("a question lights one path", async ({ page }) => {
  await openLargeMap(page);
  const map = routingMap(page);
  await map.getByRole("button", { name: "Where does this go?" }).tap();
  const question = map.getByRole("searchbox", { name: "Where does this go?" });
  await question.fill("203.0.113.70");
  const lit = map.locator("[data-item][data-lit]");
  await expect(lit).toHaveCount(1);
  await expect(lit).toContainText("archive");
  await expect(lit).toBeInViewport();
  await expect(map.locator("path.routing-wire[data-lit]")).toHaveCount(1);
  await expect(map.locator("button[data-exit][data-lit]")).toContainText(
    "Tunnel",
  );
  await expect(question).toBeInViewport();
  await page.screenshot({ path: test.info().outputPath("asked.png") });

  // The question is put away before the page is left.
  await goBack(page);
  await expect(question).toHaveCount(0);
  await expect(lit).toHaveCount(0);
  await expect(heading(page)).toHaveText("Routing");
});

test("an item is picked and moved to another area", async ({ page }) => {
  await openLargeMap(page);
  const map = routingMap(page);
  const printer = mapItem(page, /^printer/);
  await expect(printer).toHaveAccessibleName(/goes Direct$/);
  await printer.tap();
  await expect(printer).toHaveAttribute("aria-pressed", "true");
  await expect(pickBar(page, "printer")).toContainText("192.0.2.0/25");
  await expect(
    area(page, "Direct").getByRole("button", { name: /^Direct/ }),
  ).toHaveAttribute("aria-current", "true");
  // Every other exit is offered, and one of them can be reached at once.
  const offered = map.locator("[data-offer=offered]");
  await expect(offered).toHaveCount(4);
  await expect(offered.getByText("Move here").last()).toBeInViewport();
  await page.screenshot({ path: test.info().outputPath("picked.png") });

  // Its own area is no target.
  await area(page, "Direct")
    .getByRole("button", { name: /^Direct/ })
    .tap();
  await expect(printer).toHaveAttribute("aria-pressed", "true");

  await map.getByRole("button", { name: /^Home lab.*Move here/ }).tap();
  await expect(
    map
      .getByRole("status")
      .filter({ hasText: "printer goes through Home lab" }),
  ).toHaveCount(1);
  await expect(pickBar(page, "printer")).toHaveCount(0);
  await expect(
    area(page, "Home lab").getByRole("button", { name: /^printer/ }),
  ).toHaveAccessibleName(/goes through Home lab\. Unsaved, was Direct$/);
  await expect(printer).toBeInViewport();
  await expect(printer).toBeFocused();
  await expect(
    page.getByRole("button", { name: "Save routing" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Discard changes" }).tap();
  await expect(printer).toHaveAccessibleName(/goes Direct$/);
});

test("a moved destination is sent on connect", async ({ page }) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  await addDestination(page, "192.0.2.0/25", "Tunnel");
  await mapItem(page, /^Destination 1/).tap();
  await routingMap(page)
    .getByRole("button", { name: /^Direct.*Move here/ })
    .tap();
  await expect(mapItem(page, /^Destination 1.*goes Direct/)).toBeVisible();
  const dialog = await connectWithMap(page);
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  const [sent] = await page.evaluate(() => window.__PHONE__.connections);
  expect(sent.destinations).toContain("192.0.2.128/25");
  expect(sent.destinations).not.toContain("192.0.2.0/25");
  expect(sent.destinations).not.toContain("0.0.0.0/0");
});

test("a pick ends with back, Close or a second tap, and changes nothing", async ({
  page,
}) => {
  await openLargeMap(page);
  const bar = pickBar(page, "wiki");
  const wiki = mapItem(page, /^wiki/);
  await wiki.tap();
  await expect(bar).toBeVisible();
  await expect.poll(() => page.evaluate(() => history.state?.depth)).toBe(2);
  await goBack(page);
  await expect(bar).toHaveCount(0);
  await expect(heading(page)).toHaveText("Routing");

  await wiki.tap();
  await bar.getByRole("button", { name: "Close" }).tap();
  await expect(bar).toHaveCount(0);
  await wiki.tap();
  await expect(bar).toBeVisible();
  await wiki.tap();
  await expect(bar).toHaveCount(0);
  await expect(wiki).not.toHaveAttribute("aria-pressed");
  await expect(page.getByRole("button", { name: "Save routing" })).toHaveCount(
    0,
  );
  // With nothing picked, an exit opens its facts again.
  await routingMap(page).locator("button[data-exit=tunnel]").tap();
  await expect(page.getByRole("dialog", { name: "Tunnel" })).toBeVisible();
});

test("a destination is unwired, and everything else cannot be", async ({
  page,
}) => {
  await openLargeMap(page);
  const unwired = area(page, "Not wired");
  await mapItem(page, /^Everything else/).tap();
  await expect(
    unwired.getByRole("button", { name: /^Not wired/ }),
  ).toBeDisabled();
  await mapItem(page, /^build/).tap();
  await unwired.getByRole("button", { name: /^Not wired.*Move here/ }).tap();
  const build = unwired.getByRole("button", { name: /^build/ });
  await expect(build).toHaveAccessibleName(
    /is not wired\. Not connected, so it has no effect\. Unsaved, was Tunnel$/,
  );
  // The note is not written in the graph.
  await build.tap();
  await expect(pickBar(page, "build")).toContainText(
    "Not connected, so it has no effect.",
  );
  await expect(pickBar(page, "build")).toContainText("Unsaved, was Tunnel");
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
});

test("names are moved to a resolver, and follow their traffic again", async ({
  page,
}) => {
  await openLargeMap(page);
  const map = routingMap(page);
  await map.getByRole("button", { name: "DNS", exact: true }).tap();
  const wiki = mapItem(page, /^wiki/);
  await expect(wiki).toHaveAccessibleName(/Follows traffic$/);
  const follow = page.getByRole("button", { name: "Follow traffic" });
  await wiki.tap();
  await expect(area(page, "Not wired")).toHaveCount(0);
  await expect(follow).toHaveCount(0);
  await map.getByRole("button", { name: /^Network DNS.*Move here/ }).tap();
  await expect(wiki).toHaveAccessibleName(
    /is looked up by Network DNS.*Unsaved, was following traffic$/,
  );
  await wiki.tap();
  await page.screenshot({ path: test.info().outputPath("picked.png") });
  await follow.tap();
  await expect(
    map.getByRole("status").filter({ hasText: "wiki follows its traffic" }),
  ).toHaveCount(1);
  await expect(wiki).toHaveAccessibleName(
    /is looked up by Tunnel DNS\. Follows traffic$/,
  );
  await expect(page.getByRole("button", { name: "Save routing" })).toHaveCount(
    0,
  );
});

test("destinations are put in another order", async ({ page }) => {
  await openLargeMap(page);
  await expect(page.getByText("When destinations overlap")).toHaveCount(0);
  await page.getByRole("button", { name: "Order" }).tap();
  const order = page.getByRole("dialog", { name: "Order" });
  const places = order.getByRole("listitem");
  await expect(places.first()).toContainText("tools");
  await expect(order.getByText("When destinations overlap")).toBeVisible();
  await expect(
    order.getByRole("button", { name: "Move tools up" }),
  ).toBeDisabled();
  await page.waitForTimeout(600);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("order.png") });
  await order.getByRole("button", { name: "Move tools down" }).tap();
  await expect(places.first()).toContainText("wiki");
  await closeItem(page);
  await page.getByRole("button", { name: "Save routing" }).tap();
  const saved = await page.evaluate(
    () =>
      JSON.parse(localStorage.getItem("pyxis-routing-map")!).rules as Array<{
        id: string;
      }>,
  );
  expect(saved.slice(0, 2).map(({ id }) => id)).toEqual(["wiki", "tools"]);
});

test("the order has no row for fewer than two destinations", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const order = page.getByRole("button", { name: "Order" });
  await addDestination(page, "192.0.2.0/25", "Direct");
  await expect(order).toHaveCount(0);
  await addDestination(page, "198.51.100.0/24", "Direct");
  await expect(order).toBeVisible();
});

test("a problem is written in the area of its destination", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  await addDestination(page, "not an entry!", "Direct");
  const direct = area(page, "Direct");
  await expect(direct.getByText(/^Destination 1: /)).toBeVisible();
  await expect(mapItem(page, /^Destination 1/)).toHaveAccessibleName(
    /goes Direct\. .*entry.*Unsaved$/,
  );
  await expect(
    page.getByRole("button", { name: "Save routing" }),
  ).toBeDisabled();
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("problem.png") });
});

test("what Connect refuses for IKEv2 is said at the profile's exit", async ({
  page,
}) => {
  await phoneFixture(page, { host: IKEV2, protocol: "IKEv2" });
  await chooseOneApp(page);
  await visit(page, "Routing");
  await expect(
    area(page, "Tunnel").getByText("App rules unsupported"),
  ).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("refused.png") });
});

test("a session marks what it does not use", async ({ page }) => {
  // Connecting to a profile with wires of its own leaves out Tunnel's.
  const own = "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17";
  await page.addInitScript(
    (map) => localStorage.setItem("pyxis-routing-map", JSON.stringify(map)),
    {
      fallback: "tunnel",
      rules: [
        { id: "lab", name: "lab", networks: "203.0.113.0/27", exit: own },
        {
          id: "wiki",
          name: "wiki",
          networks: "198.51.100.0/24",
          exit: "tunnel",
        },
      ],
    },
  );
  await phoneFixture(page, { second: "Home lab" });
  await page.getByRole("button", { name: "Connect", exact: true }).tap();
  const dialog = await expectInViewport(page, /^Connect Office/);
  await dialog.getByRole("button", { name: "Connect", exact: true }).tap();
  await expect(dialog).toHaveCount(0);
  await visit(page, "Routing");
  const map = routingMap(page);
  await expect(map.getByText("In use", { exact: true })).toBeVisible();
  // The long name of the profile beside them does not break their line.
  const top = async (state: string) =>
    (await map.getByText(state, { exact: true }).boundingBox())!.y;
  expect(await top("In use")).toBe(await top("Saved"));
  await expect(mapItem(page, /^lab/)).toHaveAccessibleName(
    /^lab.*goes through Office[^.]*$/,
  );
  await expect(mapItem(page, /^wiki/)).toHaveAccessibleName(
    /Not used by Office/,
  );
  await expect(mapItem(page, /^Everything else/)).toHaveAccessibleName(
    /Direct with Office/,
  );
  await expect(area(page, "Tunnel")).toContainText("Not connected");
  await expect(map.locator("path.routing-wire[data-idle]")).toHaveCount(1);
  await page.screenshot({ path: test.info().outputPath("in-use.png") });
});

test("back closes an item's sheet, which keeps what was typed", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const add = routingMap(page).getByRole("button", { name: "Add destination" });
  const dialog = page.getByRole("dialog");
  await add.tap();
  await dialog.getByLabel("Networks, names and groups").fill("192.0.2.0/25");
  await goBack(page);
  await expect(dialog).toHaveCount(0);
  await mapItem(page, /^Destination 1.*not wired/).tap();
  await expect(pickBar(page, "Destination 1")).toContainText("192.0.2.0/25");
  await goBack(page);

  // One left as it was added goes away again.
  await add.tap();
  await expect(dialog).toBeVisible();
  await goBack(page);
  await expect(dialog).toHaveCount(0);
  await expect(mapItem(page, /^Destination/)).toHaveCount(1);
  await expect(heading(page)).toHaveText("Routing");
});

test("a group is chosen from the list over a sheet", async ({ page }) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  await routingMap(page).getByRole("button", { name: "Add destination" }).tap();
  await page.getByRole("button", { name: "Show groups" }).tap();
  const option = page.getByRole("option", { name: /YouTube/ });
  await option.scrollIntoViewIfNeeded();
  await option.tap();
  await expect(page.getByRole("dialog")).toBeVisible();
  await closeItem(page);
  await mapItem(page, /^Destination 1/).tap();
  await expect(pickBar(page, "Destination 1")).toContainText("YouTube");
});

test("an exit's facts and an added resolver open in sheets", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Routing");
  const map = routingMap(page);
  await map.locator("button[data-exit=tunnel]").tap();
  const exit = page.getByRole("dialog", { name: "Tunnel" });
  await expect(exit).toContainText("vpn-gateway.frankfurt.example.com:51820");
  await page.waitForTimeout(600);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await goBack(page);
  await expect(exit).toHaveCount(0);

  await map.getByRole("button", { name: "DNS", exact: true }).tap();
  await map.getByRole("button", { name: "Add resolver" }).tap();
  const added = page.getByRole("dialog", { name: "Add resolver" });
  await added.getByLabel("Resolver name").fill("Filter");
  await added.getByLabel("Server addresses").fill("192.0.2.53");
  await added.getByRole("button", { name: "Add", exact: true }).tap();
  await expect(added).toHaveCount(0);
  // It shows before anything is wired to it, so that it can be changed.
  await map.getByRole("button", { name: /^Filter/ }).tap();
  const resolver = page.getByRole("dialog", { name: "Filter" });
  await expect(resolver).toContainText("192.0.2.53");
  await resolver.getByRole("button", { name: "Edit Filter" }).tap();
  await page.waitForTimeout(600);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await resolver.getByRole("button", { name: "Remove" }).tap();
  await expect(resolver).toHaveCount(0);
  await expect(map.getByRole("button", { name: /^Filter/ })).toHaveCount(0);
});

test("a connection's details and actions are in its sheet", async ({
  page,
}) => {
  await phoneFixture(page, { second: "Home lab" });
  await visit(page, "Connections");
  await expect(
    page.getByRole("button", { name: /^Office.*Has profile notes$/ }),
  ).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);

  const sheet = await openConnection(page, "Home lab");
  await expect(sheet.getByText("[2001:db8::4]:51820")).toBeVisible();
  await expect(sheet.getByText("The profile's PostUp command")).toBeVisible();
  await page.waitForTimeout(600);
  await page.screenshot({ path: test.info().outputPath("open.png") });
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);

  await sheet.getByRole("button", { name: "Rename" }).tap();
  const rename = page.getByRole("dialog", { name: "Rename connection" });
  await expect(rename.getByRole("textbox")).toHaveValue("Home lab");
  await rename.getByRole("button", { name: "Cancel" }).tap();
  await openConnection(page, "Home lab");
  await sheet.getByRole("button", { name: "Delete" }).tap();
  await expect(
    page.getByRole("dialog", { name: /^Delete|^Remove/ }),
  ).toContainText("Home lab");
});

test("the first page names the app and the ways to add a connection", async ({
  page,
}) => {
  await phoneFixture(page, { noProfiles: true });
  await expect(page.getByRole("img", { name: "Pyxis VPN" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "No connection yet" }),
  ).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("first.png") });
  const add = page.getByRole("dialog", { name: "Add a connection" });
  await page.getByRole("button", { name: /^Scan QR code/ }).tap();
  await expect(add).toBeVisible();
  await goBack(page);
  await expect(add).toHaveCount(0);
  await page.getByRole("button", { name: "Add a connection" }).tap();
  await expect(add).toBeVisible();
});

/** How many lines the text of `locator` takes. */
const lines = (locator: Locator) =>
  locator.evaluate((item) => {
    const range = document.createRange();
    range.selectNodeContents(item);
    return new Set(
      [...range.getClientRects()].map(({ top }) => Math.round(top)),
    ).size;
  });

test("a long server name stays on one line", async ({ page }) => {
  await phoneFixture(page);
  await visit(page, "Connections");
  const server = page.getByTitle("vpn-gateway.frankfurt.example.com:51820", {
    exact: true,
  });
  expect(await lines(server)).toBe(1);
  const box = (await server.boundingBox())!;
  const lineHeight = await server.evaluate((item) =>
    parseFloat(getComputedStyle(item).lineHeight),
  );
  expect(box.height).toBeLessThan(lineHeight * 1.5);
  await page.screenshot({ path: test.info().outputPath("server.png") });
});

test("the profile to connect is chosen under the heading", async ({ page }) => {
  await phoneFixture(page, { second: "Home" });
  await visit(page, "Routing");
  await page.getByRole("button", { name: "When you connect" }).tap();
  const card = page.getByRole("dialog", { name: "When you connect" });
  const title = card.getByRole("heading", { name: "When you connect" });
  await page.waitForTimeout(600);
  expect(await lines(title)).toBe(1);
  const above = (await title.boundingBox())!;
  const select = (await card.getByLabel("Profile").boundingBox())!;
  expect(select.y).toBeGreaterThanOrEqual(above.y + above.height);
  expect(await overflow(page)).toEqual([]);
  await card.screenshot({ path: test.info().outputPath("card.png") });
});

test("always-on VPN shows its state and opens the system's settings", async ({
  page,
}) => {
  await phoneFixture(page);
  await visit(page, "Settings");
  await expect(page.getByText("Always-on VPN")).toBeVisible();
  await expect(page.getByText("Blocks without VPN")).toHaveCount(0);
  await page.getByRole("button", { name: "Open settings" }).tap();
  expect(await page.evaluate(() => window.__PHONE__.vpnSettingsOpened)).toBe(1);

  // Back from the settings, where the user turned it on.
  await page.evaluate(() => {
    window.__PHONE__.alwaysOn = "blocking";
    window.dispatchEvent(new Event("focus"));
  });
  await expect(page.getByText("On", { exact: true })).toBeVisible();
  await expect(page.getByText("Blocks without VPN")).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("always-on.png") });

  await page.evaluate(() => {
    window.__PHONE__.alwaysOn = null;
    window.dispatchEvent(new Event("focus"));
  });
  await expect(page.getByText("Always-on VPN")).toHaveCount(0);
});

const prepared = (page: Page) =>
  page.evaluate(() => window.__PHONE__.prepared.at(-1));

test("the profile that Android connects is chosen beside its setting", async ({
  page,
}) => {
  await phoneFixture(page, { protocol: "SSTP" });
  await page.evaluate(
    () => (window.__QUIT__.serverNames = ["vpn.example.com"]),
  );
  await visit(page, "Settings");
  await expect(page.getByText("Connect automatically")).toHaveCount(0);
  const profile = page.getByLabel("Always-on profile");
  await profile.selectOption({ index: 1 });
  await page.getByRole("button", { name: "Allow lookup" }).tap();
  await expect(page.getByText("Lookup approved")).toBeVisible();
  await page.getByRole("switch", { name: "Local network access" }).tap();
  await expect
    .poll(() => prepared(page))
    .toMatchObject({
      profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      input: { destinations: ["0.0.0.0/0"], allowLan: true, password: "" },
    });
  await expect(page.getByText(/trusted networks/i)).toHaveCount(0);
  expect(await overflow(page)).toEqual([]);
  expect(await tooSmall(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("always-on.png") });

  // The system's start was refused while the window was away.
  await page.evaluate(() => {
    window.__PHONE__.systemStart.refused = "authenticationRejected";
    window.dispatchEvent(new Event("focus"));
  });
  await expect(page.getByText("Sign-in rejected")).toBeVisible();

  await profile.selectOption({ label: "Off" });
  await expect(page.getByText("Lookup approved")).toHaveCount(0);
  expect(await page.evaluate(() => window.__QUIT__.autoConnect)).toBeNull();
});

test("what the system connects with follows the routing map", async ({
  page,
}) => {
  await phoneFixture(page, { protocol: "SSTP" });
  await chooseOneApp(page);
  const map = routingMap(page);
  await visit(page, "Settings");
  await page.getByLabel("Always-on profile").selectOption({ index: 1 });
  await expect(page.getByLabel("Traffic")).toHaveValue("map");
  await expect
    .poll(() => prepared(page))
    .toMatchObject({
      input: {
        destinations: ["0.0.0.0/0"],
        appRules: "tunnelOnly",
        apps: ["org.example.maps"],
      },
    });

  // A later change of the map reaches it too.
  await visit(page, "Routing");
  const apps = await openApps(page);
  await apps.getByLabel("Add app").fill("bro");
  await apps
    .getByRole("group", { name: "Installed apps" })
    .getByRole("button", { name: "Browser" })
    .tap();
  await closeItem(page);
  await page.getByRole("button", { name: "Save routing" }).tap();
  await expect
    .poll(async () => (await prepared(page))?.input?.apps)
    .toEqual(["org.example.maps", "org.example.browser"]);

  // Without the map nothing says which traffic to take.
  await map.getByRole("button", { name: "Remove saved map" }).tap();
  await expect.poll(async () => (await prepared(page))?.input).toBeNull();
  await visit(page, "Settings");
  await expect(page.getByText("Not on the routing map")).toBeVisible();
});

test("the system gets the request again that it did not take", async ({
  page,
}) => {
  await phoneFixture(page);
  await page.evaluate(() => (window.__PHONE__.refusesPrepared = true));
  await visit(page, "Settings");
  await page.getByLabel("Always-on profile").selectOption({ index: 1 });
  const failure = page.getByText("The keychain is locked.");
  await expect(failure).toBeVisible();
  const requests = () => page.evaluate(() => window.__PHONE__.prepared.length);
  const change = () =>
    page.evaluate(() => window.dispatchEvent(new Event("focus")));
  expect(await requests()).toBe(1);
  await change();
  await expect.poll(requests).toBe(2);

  await page.evaluate(() => (window.__PHONE__.refusesPrepared = false));
  await change();
  await expect.poll(requests).toBe(3);
  const [first, , last] = await page.evaluate(() => window.__PHONE__.prepared);
  expect(last).toEqual(first);

  // It has it now.
  await change();
  await change();
  expect(await requests()).toBe(3);
});

test("iOS's Connect On Demand says that a disconnect paused it", async ({
  page,
}) => {
  await phoneFixture(page, { host: IPHONE });
  await page.evaluate(() => (window.__PHONE__.alwaysOn = null));
  await visit(page, "Settings");
  await expect(page.getByText("Always-on")).toHaveCount(0);
  await page.getByLabel("Connect On Demand").selectOption({ index: 1 });
  await expect(page.getByText("Paused")).toHaveCount(0);
  await page.evaluate(() => {
    window.__PHONE__.systemStart.paused = true;
    window.dispatchEvent(new Event("focus"));
  });
  await expect(page.getByText("Paused")).toBeVisible();
  expect(await overflow(page)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("on-demand.png") });
});

test("a log record's message has the width of the screen", async ({ page }) => {
  await phoneFixture(page);
  await visit(page, "Diagnostics");
  const log = page.getByRole("region", { name: "Controller log" });
  const message = log.getByText(LONG_MESSAGE);
  await message.scrollIntoViewIfNeeded();
  const box = (await message.boundingBox())!;
  const time = (await log.locator("li time").last().boundingBox())!;
  expect(box.width).toBeGreaterThan(260);
  expect(box.y).toBeGreaterThanOrEqual(time.y + time.height - 1);
  await log.screenshot({ path: test.info().outputPath("log.png") });
});

test("the authentication dialog fits the screen", async ({ page }) => {
  await phoneFixture(page, {
    host: { ...PHONE, supportedProtocols: ["WireGuard", "OpenVPN"] },
    phase: "awaitingAuthentication",
  });
  await page.getByRole("button", { name: "Answer challenge" }).tap();
  const dialog = await expectInViewport(page, "VPN authentication");
  await expect(dialog.getByLabel("Response", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("dialog.png") });
  expect(await tooSmall(page)).toEqual([]);
});

test("nothing is under the status bar or the gesture bar", async ({ page }) => {
  await phoneFixture(page);
  await page.addStyleTag({
    content: ":root { --inset-top: 47px; --inset-bottom: 34px; }",
  });
  const within = async (locator: ReturnType<Page["locator"]>) => {
    const box = (await locator.boundingBox())!;
    expect(box.y).toBeGreaterThanOrEqual(47);
    expect(box.y + box.height).toBeLessThanOrEqual(844 - 34);
  };
  await within(page.getByRole("region", { name: "Connection status" }));
  await within(tabs(page).getByRole("button", { name: "Home" }));
  await visit(page, "Settings");
  await within(heading(page));
  await page.getByRole("link", { name: "Pyxis on GitHub" }).focus();
  await within(page.getByRole("link", { name: "Pyxis on GitHub" }));
  await visit(page, "Routing");
  await page.getByRole("button", { name: "Groups" }).tap();
  const groups = page.getByRole("dialog", { name: "Groups" });
  await within(groups.getByRole("button", { name: "Close" }));
  await within(groups.getByRole("heading", { name: "Groups", exact: true }));
  await page.waitForTimeout(600);
  await page.screenshot({ path: test.info().outputPath("groups.png") });
  expect(await tooSmall(page)).toEqual([]);
  await goBack(page);
  await expect(groups).toHaveCount(0);
  await visit(page, "Connections");
  await page.getByRole("button", { name: "Import profile" }).tap();
  await within(page.getByRole("dialog", { name: "Add a connection" }));
});

test("a setting that the webview lost comes back before anything is drawn", async ({
  page,
}) => {
  await phoneFixture(page, {
    savedSettings: { revision: 7, values: { "pyxis-theme": "dark" } },
  });
  await expect(heading(page)).toHaveText("Home");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});

test("a changed setting is copied, and an app that does not answer delays the window only briefly", async ({
  page,
}) => {
  await phoneFixture(page, { savedSettings: "silent" });
  await expect(heading(page)).toHaveText("Home");
  await visit(page, "Settings");
  await page.getByRole("button", { name: "Dark" }).tap();
  await expect
    .poll(() =>
      page.evaluate(() => window.__PHONE__.settingsCopies.at(-1)?.values),
    )
    .toMatchObject({ "pyxis-theme": "dark" });
});
