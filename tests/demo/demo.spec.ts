import { test, type Locator, type Page } from "@playwright/test";
import type {
  AppRulesStatus,
  ConnectionSnapshot,
} from "../../apps/desktop/src/bindings/models";
import { quitFixture } from "../ui/quit-fixture";

// Synthetic profile and documentation addresses only (RFC 5737 / RFC 1918 examples).
async function demoFixture(page: Page) {
  await quitFixture(page);
  await page.addInitScript(() => {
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
    let snapshot = idle;
    const records = [
      {
        id,
        name: "Office",
        storage: "session",
        revision: 1,
        summary: {
          protocol: "WireGuard",
          addresses: ["10.8.0.2/32", "fd00::2/128"],
          endpoints: ["192.0.2.2:51820"],
          dnsServers: ["10.8.0.1"],
          routes: ["0.0.0.0/0", "::/0"],
          peerCount: 1,
          routing: "full",
          warnings: [],
        },
      },
    ];
    let appRules: AppRulesStatus | null = null;
    let samples = 0;
    let connectedAt = 0;
    const status = () => {
      if (snapshot.phase === "connected") {
        samples++;
        const t = samples;
        const wave = (base: number, swing: number) =>
          String(Math.round(base + swing * Math.sin(t / 2)));
        snapshot = {
          ...snapshot,
          statistics: {
            sequence: String(t),
            elapsedMillis: String(t * 1000),
            connectedMillis: String(Date.now() - connectedAt),
            receivedBytes: String(2_000_000 + t * 1_400_000),
            sentBytes: String(300_000 + t * 190_000),
            downloadBytesPerSecond: wave(1_400_000, 500_000),
            uploadBytesPerSecond: wave(190_000, 60_000),
            totalsComplete: true,
            current: true,
            handshake: null,
            latency: { roundTripMicros: 23000 + (t % 3) * 1500 },
            direct: {
              receivedBytes: String(40_000_000 + t * 3_000_000),
              sentBytes: String(4_000_000 + t * 300_000),
              downloadBytesPerSecond: wave(3_000_000, 900_000),
              uploadBytesPerSecond: wave(300_000, 90_000),
              totalsComplete: true,
            },
          },
        };
      }
      return {
        platform: "linux",
        version: "demo",
        controllerAvailable: true,
        controllerReachable: true,
        supportedProtocols: ["WireGuard", "OpenVPN"],
        supportedFeatures: [
          "nameRules",
          "splitDns",
          "blockAppDns",
          "dnsServers",
          "appRules",
        ],
        checks: [],
        connection: structuredClone(snapshot),
        appRules,
        message: "",
      };
    };
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      value: {
        transformCallback: (
          callback: Parameters<typeof window.__QUIT__.register>[0],
        ) => window.__QUIT__.register(callback),
        invoke: async (command: string, args: Record<string, unknown> = {}) => {
          if (window.__QUIT__.handles(command))
            return window.__QUIT__.invoke(command, args);
          switch (command) {
            case "profile_storage_status":
              return false;
            case "runtime_status":
              return status();
            case "direct_network":
              return {
                interface: "wlan0",
                address: "192.0.2.77",
                gateway: "192.0.2.1",
              };
            case "host_network":
            case "app_icon":
              return null;
            case "list_apps":
              return ["Browser", "Mail", "Music", "Photos"].map((name) => ({
                id: `org.example.${name}`,
                name,
                kind: "native",
                refusal: null,
              }));
            case "place_apps":
            case "open_app":
              return;
            case "apps_outside":
              return [];
            case "direct_statistics":
              return {
                interface: "wlan0",
                downloadBytesPerSecond: "40960",
                uploadBytesPerSecond: "8192",
                latency: { roundTripMicros: 4100 },
              };
            case "list_profiles":
              return structuredClone(records);
            case "wireguard_connection_options":
              return {
                profile: structuredClone(records[0]),
                requiresBootstrapDns: false,
              };
            case "connect_profile": {
              const input = args.input as { destinations: string[] | null };
              snapshot = {
                ...idle,
                session,
                phase: "preparing",
                cleanupRequired: true,
                routing: {
                  mode: "split",
                  destinationCount: input.destinations?.length ?? 2,
                  localNetworksExcluded: false,
                },
                sequence: "1",
              };
              await new Promise((done) => setTimeout(done, 1100));
              connectedAt = Date.now();
              appRules = { mode: "tunnelOnly", attached: true };
              snapshot = {
                ...snapshot,
                phase: "connected",
                protection: "enforcing",
                cleanupRequired: false,
                sequence: "2",
              };
              return status();
            }
            case "disconnect_session":
              appRules = null;
              snapshot = { ...snapshot, phase: "disconnecting", sequence: "3" };
              setTimeout(() => {
                snapshot = { ...idle, sequence: "4" };
              }, 700);
              return status();
            default:
              throw `Unexpected command: ${command}`;
          }
        },
      },
    });
    // A pointer the recording can show: Chromium's video omits the real cursor.
    window.addEventListener("DOMContentLoaded", () => {
      const dot = document.createElement("div");
      dot.style.cssText =
        "position:fixed;z-index:2147483647;width:18px;height:18px;margin:-3px 0 0 -3px;" +
        "border-radius:50%;background:rgba(20,20,20,.55);border:2px solid #fff;" +
        "box-shadow:0 1px 4px rgba(0,0,0,.4);pointer-events:none;left:-40px;top:-40px;" +
        "transition:transform .08s";
      document.body.append(dot);
      document.addEventListener(
        "mousemove",
        (event) => {
          dot.style.left = `${event.clientX}px`;
          dot.style.top = `${event.clientY}px`;
        },
        true,
      );
      document.addEventListener(
        "mousedown",
        () => (dot.style.transform = "scale(.7)"),
        true,
      );
      document.addEventListener(
        "mouseup",
        () => (dot.style.transform = ""),
        true,
      );
    });
  });
}

const pause = (page: Page, ms: number) => page.waitForTimeout(ms);

/** Moves the pointer onto an element in visible steps, then clicks it. */
async function press(page: Page, target: Locator) {
  const box = (await target.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, {
    steps: 18,
  });
  await pause(page, 250);
  await target.click();
}

async function drag(page: Page, rule: Locator, exit: Locator) {
  const dot = (await rule.locator(".routing-port-out").boundingBox())!;
  const to = (await exit.boundingBox())!;
  await page.mouse.move(dot.x + dot.width / 2, dot.y + dot.height / 2, {
    steps: 12,
  });
  await page.mouse.down();
  await page.mouse.move(to.x + to.width / 2 - 40, to.y + to.height / 2, {
    steps: 30,
  });
  await page.mouse.move(to.x + to.width / 2, to.y + to.height / 2, {
    steps: 10,
  });
  await pause(page, 300);
  await page.mouse.up();
  await pause(page, 500);
}

test("README demo", async ({ page }) => {
  test.setTimeout(120_000);
  await demoFixture(page);
  await page.goto("/");
  await pause(page, 1500);

  await press(page, page.getByRole("button", { name: "Routing", exact: true }));
  const map = page.getByRole("region", { name: "Routing map" });
  await pause(page, 1000);

  await press(page, map.getByRole("button", { name: "Add destination" }));
  await map.getByLabel("Name", { exact: true }).fill("");
  await map
    .getByLabel("Name", { exact: true })
    .pressSequentially("Work", { delay: 80 });
  const entries = map.getByLabel("Networks, names and groups");
  for (const entry of ["*.example.com", "10.20.0.0/16"]) {
    await entries.pressSequentially(entry, { delay: 70 });
    await entries.press("Enter");
    await pause(page, 400);
  }
  await pause(page, 600);

  const rule = map.getByRole("listitem").filter({ hasText: "Work" });
  await drag(page, rule, map.locator('.routing-exit[data-exit="tunnel"]'));
  // Closed, so that the row below it is in view.
  await press(page, rule.locator(".routing-node-face"));
  await pause(page, 500);
  const rest = map.locator(".routing-fallback");
  await drag(page, rest, map.locator('.routing-exit[data-exit="direct"]'));
  await pause(page, 800);

  // Everything else goes direct, so the chosen app uses the tunnel.
  await press(page, map.getByRole("button", { name: "Add app" }));
  await pause(page, 900);
  const search = map.getByLabel("Add app", { exact: true });
  await search.pressSequentially("Mail", { delay: 90 });
  await pause(page, 500);
  await search.press("Enter");
  await pause(page, 1500);

  await press(page, map.getByRole("button", { name: "Save routing" }));
  await pause(page, 1000);

  await press(
    page,
    page.getByRole("button", { name: "Overview", exact: true }),
  );
  await pause(page, 800);
  await press(page, page.getByRole("button", { name: "Connect", exact: true }));
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await pause(page, 1500);
  await press(
    page,
    dialog.getByRole("button", { name: "Connect", exact: true }),
  );
  await page
    .getByRole("button", { name: "Disconnect", exact: true })
    .waitFor({ timeout: 15_000 });
  await pause(page, 4500);

  await press(page, page.getByRole("button", { name: "Routing", exact: true }));
  await pause(page, 1500);
  const apps = map.locator(".routing-rule").filter({ hasText: "Apps" });
  await press(page, apps.locator(".routing-node-face"));
  await pause(page, 700);
  await press(page, map.getByRole("button", { name: "Open Mail" }));
  await pause(page, 3000);
  await page.close();
});
