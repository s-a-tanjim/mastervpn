import { expect, test, type Locator, type Page } from "@playwright/test";
import type {
  AppMode,
  AppRulesStatus,
  ConnectionSnapshot,
  DnsChoice,
  DomainRulesInput,
  HostEditProblem,
  HostEditState,
  HostNetwork,
  HostRoute,
  InstalledApp,
  RuntimeStatus,
  SessionDns,
} from "../../apps/desktop/src/bindings/models";
import catalog from "../../apps/desktop/src/domain-groups.json";
import { quitFixture } from "./quit-fixture";

declare global {
  interface Window {
    __ROUTING_CALLS__: Array<{
      destinations: string[] | null;
      domains: DomainRulesInput | null;
      dns: DnsChoice;
      otherVpns: string[];
      appRules: AppMode | null;
    }>;
    /** A controller that sets apps apart, and this computer's apps. */
    __APPS__?: {
      installed: InstalledApp[];
      /** By app; the others have none. */
      icons: Record<string, string>;
      outside: string[];
      calls: [command: string, args: unknown][];
      status: AppRulesStatus | null;
    };
    /** The DNS a session reports; none unless a test sets it. */
    __SESSION_DNS__?: SessionDns;
    /** A controller that builds no DNS routes. */
    __NO_DNS_ROUTES__?: boolean;
    /** What `host_network` answers; null unless a test sets it. */
    __HOST_NETWORK__?: HostNetwork;
    /** The controller of `hostEditFixture`. */
    __HOST_EDIT__: {
      calls: [command: string, args: unknown][];
      /** The password dialog is dismissed. */
      dismissed: boolean;
      keepSeconds: number;
      problems: HostEditProblem[];
      /** Null while locked. */
      state: HostEditState | null;
      connected: boolean;
    };
  }
}

const ENTRIES = "Networks, names and groups";

/** Types into a destination's one field and adds what was typed. */
async function addEntries(map: Locator, text: string) {
  await map.getByLabel(ENTRIES).fill(text);
  await map.getByLabel(ENTRIES).press("Enter");
}

// This exercises the map's wiring and the connection input it produces.
// Route authorization and DNS coverage are enforced and tested natively in Rust.
async function routingFixture(page: Page, others: string[] = []) {
  await quitFixture(page);
  await page.addInitScript((others) => {
    Object.defineProperty(window, "isTauri", { value: true });
    const id = "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17";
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
    const record = {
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
    };
    // Further full-tunnel profiles, each with its own DNS server.
    const records = [
      record,
      ...others.map((name, index) => ({
        ...record,
        id: `00000000-0000-4000-8000-00000000000${index + 1}`,
        name,
        summary: { ...record.summary, dnsServers: [`10.9.${index}.1`] },
      })),
    ];
    const byId = (value: unknown) =>
      records.find((profile) => profile.id === value);
    const calls: typeof window.__ROUTING_CALLS__ = [];
    Object.defineProperty(window, "__ROUTING_CALLS__", { value: calls });
    const status = () => ({
      platform: "linux",
      version: "test",
      controllerAvailable: true,
      supportedProtocols: ["WireGuard"],
      unavailableProtocols: [],
      supportedFeatures: [
        "nameRules",
        "splitDns",
        "blockAppDns",
        "dnsServers",
        "otherVpns",
        ...(window.__NO_DNS_ROUTES__ ? [] : ["dnsRoutes"]),
        ...(window.__APPS__ ? ["appRules"] : []),
      ],
      appRules: window.__APPS__?.status ?? null,
      controllerReachable: true,
      checks: [],
      connection: structuredClone(snapshot),
      message: "Experimental Linux lab mode.",
    });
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
                interface: "eth0",
                address: "192.168.7.20",
                gateway: "192.168.7.1",
              };
            case "host_network":
              return structuredClone(window.__HOST_NETWORK__ ?? null);
            case "list_apps":
              return structuredClone(window.__APPS__!.installed);
            case "app_icon":
              return window.__APPS__?.icons[String(args?.id)] ?? null;
            case "apps_outside":
              return structuredClone(window.__APPS__!.outside);
            case "place_apps":
            case "hold_apps":
            case "open_app":
              window.__APPS__!.calls.push([command, structuredClone(args)]);
              return null;
            case "direct_statistics":
              return {
                interface: "eth0",
                downloadBytesPerSecond: "2048",
                uploadBytesPerSecond: "512",
                latency: { roundTripMicros: 3200 },
              };
            case "list_profiles":
              return structuredClone(records);
            case "wireguard_connection_options":
              return {
                profile: structuredClone(byId(args.id)),
                requiresBootstrapDns: false,
              };
            case "connect_profile": {
              const input = args.input as {
                expectedRevision: number;
                destinations: string[] | null;
                domains: DomainRulesInput | null;
                dns: DnsChoice;
                otherVpns: string[];
                appRules: AppMode | null;
              };
              if (!byId(args.id) || input.expectedRevision !== 1)
                throw "Review the current profile first.";
              calls.push({
                destinations: input.destinations,
                domains: input.domains,
                dns: input.dns,
                otherVpns: input.otherVpns,
                appRules: input.appRules,
              });
              snapshot = {
                ...idle,
                session: {
                  id: "22222222-2222-4222-8222-222222222222",
                  profileId: args.id as string,
                  profileRevision: 1,
                },
                phase: "connected",
                protection: "enforcing",
                routing: {
                  mode: input.destinations?.includes("::/0")
                    ? "exceptSelected"
                    : "split",
                  destinationCount: input.destinations?.length ?? 2,
                  localNetworksExcluded: false,
                  incomingAllowed: false,
                  dns: window.__SESSION_DNS__,
                  ...(input.domains && {
                    domains: {
                      patterns:
                        input.domains.tunnel.length +
                        input.domains.direct.length,
                      tunnelAddresses: 0,
                      directAddresses: 2,
                      withheld: 0,
                    },
                  }),
                },
                sequence: "1",
                statistics: {
                  sequence: "1",
                  elapsedMillis: "1000",
                  connectedMillis: "1000",
                  receivedBytes: "4096",
                  sentBytes: "1024",
                  downloadBytesPerSecond: "1048576",
                  uploadBytesPerSecond: "30720",
                  totalsComplete: true,
                  current: true,
                  handshake: null,
                  latency: { roundTripMicros: 42000 },
                },
              };
              return status();
            }
            default:
              throw `Unexpected command: ${command}`;
          }
        },
      },
    });
  }, others);
}

/** The "When you connect" card and the tag for what an exit takes unlisted. */
const outcomeOf = (page: Page) =>
  page.getByRole("region", { name: "When you connect" });
const scope = (page: Page, exit: "tunnel" | "direct") =>
  outcomeOf(page).locator(`[data-scope="${exit}"]`);

/** Drag a destination's dot the way a person does: press, travel, release. */
async function dragDot(
  page: Page,
  rule: ReturnType<Page["locator"]>,
  to: { x: number; y: number },
) {
  const dot = (await rule.locator(".routing-port-out").boundingBox())!;
  await page.mouse.move(dot.x + dot.width / 2, dot.y + dot.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x - 40, to.y, { steps: 6 });
  await page.mouse.move(to.x, to.y, { steps: 4 });
}

test("a destination wired to Direct is carved out of the tunnel and offered on connect", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await expect(map.locator(".routing-state")).toHaveText("No saved map");
  await expect(map.locator(".routing-wire")).toHaveCount(1);
  const address = map.locator(
    '.routing-exit[data-exit="direct"] .routing-tagged',
  );
  await expect(address).toContainText("192.168.7.20");
  await expect(address.locator(".routing-tag")).toHaveText("eth0");
  const save = map.getByRole("button", { name: "Save routing" });
  await expect(save).toBeDisabled();

  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Home network");
  await addEntries(map, "192.168.7.9/16");
  const rule = map.getByRole("listitem").filter({ hasText: "Home network" });
  await expect(rule).toContainText("Not connected");
  await expect(rule).toContainText("192.168.0.0/16");
  await expect(map.locator(".routing-wire")).toHaveCount(1);

  const direct = map.locator('.routing-exit[data-exit="direct"]');
  const target = (await direct.boundingBox())!;
  await dragDot(page, rule, {
    x: target.x + target.width / 2,
    y: target.y + target.height / 2,
  });
  await expect(direct).toHaveAttribute("data-over", "");
  await expect(map.locator(".routing-wire-held")).toHaveCount(1);
  await page.mouse.up();
  await expect(rule.locator(".routing-via")).toHaveText("Direct");
  await expect(map.locator('.routing-wire[data-exit="direct"]')).toHaveCount(1);
  await expect(map.getByText("Unsaved changes")).toBeVisible();
  await expect(scope(page, "tunnel")).toHaveText("All traffic");
  await expect(outcomeOf(page).locator("[data-kind]")).toHaveText([
    "192.168.0.0/16",
  ]);

  await save.click();
  await expect(map.locator(".routing-state")).toHaveText("Saved");
  expect(
    await page.evaluate(() => localStorage.getItem("mastervpn-routing-map")),
  ).toContain("192.168.7.9/16");

  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
  await expect(dialog.getByText("192.169.0.0/16")).toBeVisible();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toBeHidden();
  const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
  // 16 IPv4 networks around the carved-out /16, plus all of IPv6.
  expect(call.destinations).toHaveLength(17);
  expect(call.destinations).toContain("::/0");
  expect(call.destinations).toContain("192.169.0.0/16");
  expect(call.destinations).not.toContain("192.168.0.0/16");
  expect(call.destinations).not.toContain("0.0.0.0/0");
  expect(call.domains).toBeNull();

  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await expect(
    map.locator(".routing-state").getByText("In use", { exact: true }),
  ).toBeVisible();
  await expect(map.getByText("connected without this map")).toBeHidden();

  // Each exit's speed and latency: the session's for Tunnel, the
  // interface's own for Direct.
  const tunnel = map.locator('.routing-exit[data-exit="tunnel"]');
  await expect(tunnel).toContainText("Speed1.0 MiB/s30.0 KiB/s");
  await expect(tunnel).toContainText("Latency42 ms");
  await expect(direct).toContainText("Speed2.0 KiB/s512 B/s");
  await expect(direct).toContainText("Latency3.2 ms");
});

test("an exit shows no speed or latency until they are measured", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const direct = map.locator('.routing-exit[data-exit="direct"]');
  await expect(direct).toContainText("Latency3.2 ms");
  // Disconnected: the tunnel has nothing to show.
  const tunnel = map.locator('.routing-exit[data-exit="tunnel"]');
  await expect(tunnel).not.toContainText("Speed");
  await expect(tunnel).not.toContainText("Latency");
});

test("a dot dropped away from an exit unplugs, and the keyboard choice rewires it", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "Add destination" }).click();
  await addEntries(map, "10.20.0.0/16");
  const rule = map.getByRole("listitem").filter({ hasText: "Destination 1" });
  await map.getByRole("radio", { name: "Direct" }).check();
  await expect(rule.locator(".routing-via")).toHaveText("Direct");
  await expect(map.locator(".routing-wire")).toHaveCount(2);

  const board = (await map.locator(".routing-board").boundingBox())!;
  await dragDot(page, rule, {
    x: board.x + board.width / 2 + 60,
    y: board.y + board.height - 12,
  });
  await page.mouse.up();
  await expect(rule.locator(".routing-via")).toHaveText("Not connected");
  await expect(map.locator(".routing-wire")).toHaveCount(1);

  // "Everything else" always has an exit: an empty drop leaves it wired.
  const fallback = map
    .getByRole("listitem")
    .filter({ hasText: "Everything else" });
  await dragDot(page, fallback, {
    x: board.x + board.width / 2 + 60,
    y: board.y + board.height - 12,
  });
  await page.mouse.up();
  await expect(fallback.locator(".routing-via")).toHaveText("Tunnel");

  await addEntries(map, "www.*.example.com");
  // The problem is reported under the field it is about.
  await expect(rule.locator(".routing-editor")).toContainText(
    "A wildcard must be a whole first label",
  );
  await expect(map.getByLabel(ENTRIES)).toHaveAttribute("aria-invalid", "true");
  await expect(rule.locator('[data-kind="invalid"]')).toHaveText(
    "www.*.example.com",
  );
  await expect(
    map.getByRole("button", { name: "Save routing" }),
  ).toBeDisabled();
  await map.getByRole("button", { name: "Discard changes" }).click();
  await expect(
    map.getByRole("list", { name: "Destinations" }).getByRole("listitem"),
  ).toHaveCount(2);
});

test("names in a destination become domain rules and are offered on connect", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await expect(map.getByText("Limits of domain rules")).toBeVisible();
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Streaming");
  await addEntries(
    map,
    "https://Video.test/watch?v=1, *.cdn.test, 192.0.2.0/24",
  );
  const rule = map.getByRole("listitem").filter({ hasText: "Streaming" });
  await expect(rule).toContainText("is read as video.test");
  await expect(rule.locator('[data-kind="name"]')).toHaveText([
    "video.test",
    "*.cdn.test",
  ]);
  await expect(rule.locator('[data-kind="network"]')).toHaveText([
    "192.0.2.0/24",
  ]);
  await map.getByRole("radio", { name: "Direct" }).check();
  await expect(scope(page, "tunnel")).toHaveText("All traffic");
  await expect(outcomeOf(page).locator("[data-kind]")).toHaveText([
    "192.0.2.0/24",
    "*.cdn.test",
    "video.test",
  ]);
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect(map.locator(".routing-state")).toHaveText("Saved");

  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(
    dialog.getByText("Domain rules: 2 patterns direct."),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toBeHidden();
  const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
  expect(call.domains).toEqual({
    tunnel: [],
    direct: ["*.cdn.test", "video.test"],
    fixed: ["192.0.2.0/24"],
  });
  expect(call.destinations).not.toContain("192.0.2.0/24");
  const session = page.getByLabel("Session routing");
  await expect(session).toContainText("Domain rules");
  await expect(session.locator('[data-slot="badge"]')).toHaveText([
    "All except selected destinations",
    "25 routes",
    "0 via tunnel",
    "2 direct",
  ]);
});

test("one map serves several profiles: a profile's own wires, else Tunnel's", async ({
  page,
}) => {
  await routingFixture(page, ["Japan"]);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const office = map.locator(
    '.routing-exit[data-exit="c3222a71-d5b3-4bee-960e-3c4e2a1c6c17"]',
  );
  const japan = map.locator(
    '.routing-exit[data-exit="00000000-0000-4000-8000-000000000001"]',
  );
  await expect(office).toContainText("Follows Tunnel");
  await expect(japan).toContainText("Follows Tunnel");
  await expect(
    map.locator('.routing-exit[data-exit="tunnel"] .routing-exit-line'),
  ).toContainText("Used by");
  await expect(
    map.locator(
      '.routing-exit[data-exit="tunnel"] .routing-exit-line .routing-tag',
    ),
  ).toHaveText(["Office", "Japan"]);

  // Wire a destination to Office by dragging its dot onto Office's exit.
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Lab");
  await addEntries(map, "10.20.0.0/16, 10.8.0.1");
  const lab = map.getByRole("listitem").filter({ hasText: "Lab" });
  const target = (await office.boundingBox())!;
  await dragDot(page, lab, {
    x: target.x + target.width / 2,
    y: target.y + 20,
  });
  await expect(office).toHaveAttribute("data-over", "");
  await page.mouse.up();
  await expect(lab.locator(".routing-via")).toHaveText("Office");
  await expect(office).toContainText("Only what is wired here");
  await expect(map.locator(".routing-wire[data-path='vpn']")).toHaveCount(2);

  // A Direct destination applies to both; the select does what a drag does.
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Home");
  await addEntries(map, "192.168.0.0/16");
  await map.getByLabel("Send through").selectOption({ label: "Direct" });
  const home = map.getByRole("listitem").filter({ hasText: "Home" });
  await expect(home.locator(".routing-via")).toHaveText("Direct");
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect(map.locator(".routing-state")).toHaveText("Saved");

  const outcome = outcomeOf(page);
  await expect(outcome.locator("[data-kind]")).toHaveText([
    "10.8.0.1/32",
    "10.20.0.0/16",
  ]);
  await expect(scope(page, "direct")).toHaveText("Everything else");
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  let dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
  await expect(dialog.getByText("From your routing map")).toBeVisible();
  await expect(dialog.getByText("10.8.0.1/32")).toBeVisible();
  await expect(dialog.getByText("10.20.0.0/16")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();

  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await outcome.getByLabel("Profile").selectOption({ label: "Japan" });
  await expect(scope(page, "tunnel")).toHaveText("All traffic");
  await expect(outcome.locator("[data-kind]")).toHaveText(["192.168.0.0/16"]);
  await expect(scope(page, "direct")).toHaveCount(0);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Connect Japan" });
  await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toBeHidden();
  const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
  // Tunnel's part: everything, minus the Direct network; not Office's Lab.
  expect(call.destinations).toHaveLength(17);
  expect(call.destinations).toContain("::/0");
  expect(call.destinations).not.toContain("192.168.0.0/16");
  expect(call.destinations).not.toContain("10.20.0.0/16");
});

test("long entries and profile names stay inside the destinations column", async ({
  page,
}) => {
  await routingFixture(page, [
    "Server 203.0.113.126 tcp 443",
    "Relay relay.example.net udp 1194",
  ]);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "Add destination" }).click();
  await addEntries(map, "192.0.2.90/32");
  // A URL is read as its hostname, and the hint quotes the whole URL.
  await addEntries(
    map,
    "https://downloads.example.com/releases/stable/latest/notes.html",
  );
  await expect(map.locator(".routing-issue").first()).toContainText(
    "downloads.example.com",
  );

  const exits = (await map.locator(".routing-column-exits").boundingBox())!;
  const field = (await map.getByLabel(ENTRIES).boundingBox())!;
  for (const card of await map.locator(".routing-rule").all()) {
    const box = (await card.boundingBox())!;
    expect(box.x + box.width).toBeLessThan(exits.x);
  }
  const editor = (await map.locator(".routing-editor").boundingBox())!;
  const select = (await map.getByLabel("Send through").boundingBox())!;
  expect(select.x + select.width).toBeLessThanOrEqual(editor.x + editor.width);
  expect(field.x + field.width).toBeLessThanOrEqual(editor.x + editor.width);
});

test("an open destination collapses on an outside click or Escape", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const destinations = map
    .getByRole("list", { name: "Destinations" })
    .getByRole("listitem");
  const add = map.getByRole("button", { name: "Add destination" });

  // An added destination left untouched goes away when it collapses,
  // even when the outside click adds the next one.
  await add.click();
  await expect(destinations).toHaveCount(3);
  await add.click();
  await expect(destinations).toHaveCount(3);
  // Typed text is added when the field is left.
  await map.getByLabel(ENTRIES).fill("10.20.0.0/16");
  const rule = destinations.filter({ hasText: "Destination 2" });
  await expect(destinations.filter({ hasText: "Destination 1" })).toHaveCount(
    0,
  );
  const face = rule.locator(".routing-node-face");
  await expect(face).toHaveAttribute("aria-expanded", "true");

  // Clicks inside the card keep it open.
  await map.getByLabel("Name", { exact: true }).click();
  await expect(face).toHaveAttribute("aria-expanded", "true");

  await map.getByRole("heading", { name: "Routing map" }).click();
  await expect(face).toHaveAttribute("aria-expanded", "false");
  await expect(destinations).toHaveCount(3);

  // Escape collapses without reverting and returns focus to the card.
  await face.click();
  await map.getByLabel(ENTRIES).fill("10.30.0.0/16");
  await page.keyboard.press("Escape");
  await expect(face).toHaveAttribute("aria-expanded", "false");
  await expect(face).toBeFocused();
  await expect(rule.locator(".routing-node-text")).toContainText(
    "10.30.0.0/16",
  );

  // Opening another card closes this one.
  await face.click();
  await destinations
    .filter({ hasText: "Everything else" })
    .locator(".routing-node-face")
    .click();
  await expect(face).toHaveAttribute("aria-expanded", "false");
});

test("a built-in group attached to a destination is offered on connect", async ({
  page,
}) => {
  const netflix = catalog.groups.find(
    (group) => group.id === "builtin:netflix",
  )!.entries;
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("TV");
  await map.getByLabel(ENTRIES).fill("netf");
  await page
    .getByRole("listbox", { name: "Suggestions" })
    .getByRole("option", { name: "Netflix" })
    .click();
  await expect(map.getByLabel(ENTRIES)).toBeFocused();
  const rule = map.getByRole("listitem").filter({ hasText: "TV" });
  await expect(rule.locator(".routing-group-chip")).toHaveText(
    `Netflix${netflix.length}`,
  );
  await map.getByRole("radio", { name: "Direct" }).check();
  await expect(rule.locator(".routing-node-text small")).toHaveText("Netflix");
  await expect(scope(page, "tunnel")).toHaveText("All traffic");
  // A long list folds behind a tag that opens it in place.
  const names = outcomeOf(page).locator('[data-kind="name"]');
  await expect(names).toHaveCount(6);
  await outcomeOf(page)
    .getByRole("button", { name: `Show all ${netflix.length} domains` })
    .click();
  await expect(names).toHaveCount(netflix.length);
  await outcomeOf(page)
    .getByRole("button", { name: "Show fewer domains" })
    .click();
  await expect(names).toHaveCount(6);
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect(map.locator(".routing-state")).toHaveText("Saved");

  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await expect(
    dialog.getByText(`Domain rules: ${netflix.length} patterns direct.`),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toBeHidden();
  const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
  expect(call.domains).toEqual({ tunnel: [], direct: netflix, fixed: [] });
});

test("a new destination holding only a group stays after an outside click", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const destinations = map.getByRole("list", { name: "Destinations" });
  const rules = destinations.locator(".routing-rule");
  // Left as added, it goes away again.
  const before = await rules.count();
  await map.getByRole("button", { name: "Add destination" }).click();
  await expect(rules).toHaveCount(before + 1);
  await map.getByRole("heading", { name: "Routing map" }).click();
  await expect(rules).toHaveCount(before);

  await map.getByRole("button", { name: "Add destination" }).click();
  await addEntries(map, "Netflix");
  await map.getByRole("heading", { name: "Routing map" }).click();
  await expect(rules).toHaveCount(before + 1);
  const added = rules.filter({ hasText: /Destination \d+/ });
  await expect(added.locator(".routing-node-text small")).toHaveText("Netflix");
  await expect(added.locator(".routing-node-face")).toHaveAttribute(
    "aria-expanded",
    "false",
  );
});

test("one field takes a destination's networks, names and groups", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "Add destination" }).click();
  const field = map.getByLabel(ENTRIES);
  const rule = map.locator(".routing-rule[data-open]");
  const list = page.getByRole("listbox", { name: "Suggestions" });
  const options = list.getByRole("option");
  const groups = rule.locator(".routing-group-chip");

  // A name that a group holds suggests the group; Enter adds what was typed.
  await field.fill("www.netflix.com");
  await expect(options).toHaveText(["Netflixnetflix.com"]);
  await field.press("Enter");
  await expect(rule.locator('[data-kind="name"]')).toHaveText([
    "www.netflix.com",
  ]);
  await expect(groups).toHaveCount(0);
  await expect(field).toHaveValue("");

  // The arrow keys reach the suggestion instead.
  await field.fill("netflix.com");
  await field.press("ArrowDown");
  await field.press("Enter");
  await expect(groups).toHaveCount(1);
  await expect(field).toHaveValue("");

  // A comma adds too, and a group's exact name attaches the group.
  await field.pressSequentially("10.20.0.0/16,youtube,");
  await expect(groups).toContainText(["Netflix", "YouTube"]);
  await expect(rule.locator('[data-kind="network"]')).toHaveText([
    "10.20.0.0/16",
  ]);

  // Backspace in the empty input takes the last entry back to change it,
  // and so does clicking an entry.
  await field.press("Backspace");
  await expect(field).toHaveValue("10.20.0.0/16");
  await field.fill("10.30.0.0/16");
  await rule.getByRole("button", { name: "Edit www.netflix.com" }).click();
  await expect(field).toHaveValue("www.netflix.com");
  await expect(field).toBeFocused();
  await field.press("Enter");
  await expect(rule.locator('[data-kind="network"]')).toHaveText([
    "10.30.0.0/16",
  ]);

  // Pasted lines each become an entry or a group.
  await field.evaluate((element, text) => {
    const data = new DataTransfer();
    data.setData("text", text);
    element.dispatchEvent(
      new ClipboardEvent("paste", {
        clipboardData: data,
        bubbles: true,
        cancelable: true,
      }),
    );
  }, "192.0.2.0/24\n*.example.com\nZoom");
  await expect(rule.locator('[data-kind="network"]')).toHaveText([
    "10.30.0.0/16",
    "192.0.2.0/24",
  ]);
  await expect(rule.locator('[data-kind="name"]')).toHaveText([
    "www.netflix.com",
    "*.example.com",
  ]);
  await expect(groups).toHaveCount(3);

  // The arrow button lists the groups still free. Escape closes the list
  // and leaves the card open.
  await rule.getByRole("button", { name: "Show groups" }).click();
  await expect(list.getByRole("option", { name: "GitHub" })).toBeVisible();
  await expect(list.getByRole("option", { name: "Netflix" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(options).toHaveCount(0);
  await expect(rule).toHaveCount(1);
  await rule.getByRole("button", { name: "Remove Zoom" }).click();
  await expect(groups).toHaveCount(2);

  // Text still in the input is kept when a click outside closes the card.
  const rules = map.locator(".routing-rule");
  const count = await rules.count();
  await map.getByRole("button", { name: "Add destination" }).click();
  await expect(rules).toHaveCount(count + 1);
  await map.getByLabel(ENTRIES).fill("example.org");
  await map.getByRole("heading", { name: "Routing map" }).click();
  await expect(rules).toHaveCount(count + 1);
  await expect(
    rules.filter({ hasText: /Destination \d+/ }).last(),
  ).toContainText("example.org");
});

test("custom groups are edited in the groups sheet, and overlaps follow map order", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const groupsButton = map.locator(".routing-groups-button");
  await groupsButton.click();
  const sheet = page.getByRole("dialog", { name: "Groups" });
  await sheet.getByRole("button", { name: "Netflix" }).click();
  await expect(sheet.locator('[data-kind="name"]').first()).toBeVisible();
  await sheet.getByRole("button", { name: /^Netflix/ }).click();
  await expect(sheet.locator('[data-kind="name"]')).toHaveCount(0);
  // A full hostname finds the group whose entry covers it, and opens it.
  const search = sheet.getByRole("searchbox", { name: "Search groups" });
  await search.fill("www.netflix.com");
  await expect(sheet.locator(".routing-group-row")).toHaveCount(1);
  await expect(sheet.locator('[data-kind="name"]')).toHaveText(["netflix.com"]);
  await search.fill("no-such-group");
  await expect(sheet).toContainText("No group has “no-such-group”.");
  // A new group opens at once, with the search cleared.
  await sheet.getByRole("button", { name: "New group" }).click();
  await expect(search).toHaveValue("");
  await expect(sheet.getByLabel("Name", { exact: true })).toBeFocused();
  await expect(sheet.locator(".routing-group-row[data-open]")).toHaveCount(1);
  const entries = sheet.getByLabel("Networks and names");
  await entries.fill("a.*.test");
  await expect(sheet).toContainText("A wildcard must be a whole first label");
  await expect(entries).toHaveAttribute("aria-invalid", "true");
  // The page behind the open sheet is hidden from the accessibility tree.
  await expect(page.locator(".routing-groups-button")).toHaveAttribute(
    "data-issue",
    "",
  );
  await sheet.getByLabel("Name", { exact: true }).fill("Lab");
  await entries.fill("lab.test, 192.0.2.0/24");
  await expect(entries).not.toHaveAttribute("aria-invalid");
  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
  await expect(groupsButton).not.toHaveAttribute("data-issue");

  const destinations = map.getByRole("list", { name: "Destinations" });
  for (const [name, exit] of [
    ["Home", "Direct"],
    ["Work", "Tunnel"],
  ]) {
    await map.getByRole("button", { name: "Add destination" }).click();
    await map.getByLabel("Name", { exact: true }).fill(name);
    await addEntries(map, "lab");
    await map.getByRole("radio", { name: exit }).check();
  }
  const outcome = page.getByRole("region", { name: "When you connect" });
  const rows = outcome.getByRole("row");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(1)).toHaveText(
    "lab.testHome, DirectWorkHigher on the map",
  );
  const work = destinations.getByRole("listitem").filter({ hasText: "Work" });
  await expect(work).toContainText(
    "2 entries of “Lab” are also in “Home”, which is applied.",
  );

  // Work is open: moving it up makes it the one applied.
  await map.getByRole("button", { name: "Move up" }).click();
  await expect(destinations.getByRole("listitem").first()).toContainText(
    "Work",
  );
  await expect(rows.nth(1)).toHaveText(
    "lab.testWork, TunnelHomeHigher on the map",
  );
  await expect(map.getByRole("button", { name: "Move up" })).toBeDisabled();
  await map.getByRole("button", { name: "Move down" }).click();
  await expect(rows.nth(1)).toHaveText(
    "lab.testHome, DirectWorkHigher on the map",
  );

  await map.getByRole("button", { name: "Remove Lab" }).click();
  await expect(
    outcome.getByText("Applied where destinations overlap"),
  ).toBeHidden();
  await expect(work.locator(".routing-group-chip")).toHaveCount(0);

  await groupsButton.click();
  await expect(sheet).toContainText("Used by Home");
  // Groups start closed; one in use asks before it is deleted.
  await expect(sheet.getByLabel("Networks and names")).toHaveCount(0);
  await sheet.getByRole("button", { name: /^Lab / }).click();
  await sheet.getByRole("button", { name: "Delete Lab" }).click();
  await expect(sheet).toContainText("Removes it from Home.");
  await sheet.getByRole("button", { name: "Keep" }).click();
  await sheet.getByRole("button", { name: "Delete Lab" }).click();
  await sheet.getByRole("button", { name: "Delete group" }).click();
  await expect(sheet.locator('[data-group^="group-"]')).toHaveCount(0);

  // A built-in is read-only; its copy is an ordinary group.
  await sheet.getByRole("button", { name: "Zoom" }).click();
  await sheet.getByRole("button", { name: "Copy Zoom to your groups" }).click();
  await expect(sheet.getByLabel("Name", { exact: true })).toHaveValue(
    "Zoom copy",
  );
  await expect(sheet.getByLabel("Networks and names")).toHaveValue(/zoom/);
  await sheet.getByRole("button", { name: "Delete Zoom copy" }).click();
  await expect(sheet.getByLabel("Networks and names")).toHaveCount(0);
  await page.keyboard.press("Escape");
  const home = destinations.getByRole("listitem").filter({ hasText: "Home" });
  await expect(home.locator(".routing-node-text small")).toHaveText(
    "Nothing added yet",
  );
});

/** A laptop's main table with a container bridge and Tailscale's own table. */
function hostNetwork(): HostNetwork {
  const route = (
    destination: string,
    iface: string,
    owner: HostRoute["owner"],
    rest: Partial<HostRoute> = {},
  ): HostRoute => ({
    destination,
    kind: "unicast",
    gateway: null,
    interface: iface,
    table: 254,
    metric: 0,
    origin: "kernel",
    owner,
    ...rest,
  });
  const rule = (priority: number, table: number) => ({
    priority,
    ipv6: false,
    action: "lookup" as const,
    table,
    goto: null,
    inverted: false,
    mark: null,
    destination: null,
    limited: false,
    suppressPrefixLength: null,
    owner: table === 52 ? ("tailscale" as const) : ("kernel" as const),
  });
  return {
    routes: [
      route("0.0.0.0/0", "eth0", "dhcp", {
        gateway: "192.168.7.1",
        origin: "dhcp",
      }),
      route("172.17.0.0/16", "docker0", "docker"),
      route("192.168.7.0/24", "eth0", "kernel"),
      route("100.64.0.7/32", "tailscale0", "tailscale", { table: 52 }),
    ],
    rules: [rule(0, 255), rule(5270, 52), rule(32766, 254)],
    resolvers: [],
    vpns: [],
    incomplete: false,
  };
}

test("this computer's routes and what connecting changes, read again on a network change", async ({
  page,
}) => {
  await routingFixture(page);
  await page.addInitScript((host) => {
    window.__HOST_NETWORK__ = host;
  }, hostNetwork());
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const direct = map.locator('.routing-exit[data-exit="direct"]');
  const computer = map.getByRole("region", { name: "This computer" });
  await expect(computer).toHaveCount(0);
  await direct.getByRole("button", { name: "This computer" }).click();
  await expect(computer.getByRole("row")).toHaveText([
    /^Default.*eth0 · 192\.168\.7\.1.*DHCP$/,
    /^172\.17\.0\.0\/16.*docker0.*Docker$/,
    /^100\.64\.0\.7\/32.*tailscale0.*Tailscale$/,
  ]);
  const changes = outcomeOf(page).getByRole("region", {
    name: "Now and after Connect",
  });
  const rows = changes.locator("tbody tr");
  await expect(rows).toHaveText([
    /^Everything else\s*IPv4.*eth0 · 192\.168\.7\.1.*Tunnel$/,
    /^Everything else\s*IPv6.*No route.*Tunnel$/,
    /^172\.17\.0\.0\/16.*docker0.*Tunnel$/,
    /^192\.168\.7\.0\/24.*eth0.*Tunnel$/,
  ]);

  // A destination sent direct stays as it is and sinks below the changes.
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Home network");
  await addEntries(map, "192.168.7.0/24");
  await map.getByRole("radio", { name: "Direct" }).click();
  await expect(rows.last()).toHaveText(
    /^Home network\s*192\.168\.7\.0\/24.*eth0.*Direct$/,
  );
  await expect(rows).toHaveCount(4);
  await expect(changes.locator("tr[data-changed]")).toHaveCount(3);

  await page.evaluate(() => {
    window.__HOST_NETWORK__!.routes = window.__HOST_NETWORK__!.routes.filter(
      (route) => route.interface === "eth0",
    );
    window.__QUIT__.wake();
  });
  await expect(computer).toHaveCount(0);
  await expect(direct.getByRole("button")).toHaveCount(0);
  await expect(rows).toHaveCount(3);
  // Opening the list is remembered.
  await page.reload();
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await expect(computer.getByRole("row")).toHaveCount(3);
});

test("another VPN is a read-only exit with one remembered switch", async ({
  page,
}) => {
  const tailnet = "100.64.0.0/10";
  await routingFixture(page);
  await page.addInitScript(
    (host) => {
      window.__HOST_NETWORK__ = host;
    },
    {
      ...hostNetwork(),
      routes: hostNetwork().routes.map((route) =>
        route.interface === "tailscale0"
          ? { ...route, destination: tailnet }
          : route,
      ),
      vpns: [
        {
          interface: "tailscale0",
          program: "tailscale" as const,
          destinations: [tailnet],
          everything: false,
          tooWide: false,
        },
      ],
      resolvers: [
        {
          interface: "tailscale0",
          servers: ["198.51.100.100"],
          domains: ["corp.example", "lab.example", "64.100.in-addr.arpa"].map(
            (name) => ({ name, routeOnly: true }),
          ),
          owner: "tailscale" as const,
        },
      ],
    },
  );
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  // Above the map's own destinations, as the system applies them first.
  const first = map.getByRole("list", { name: "Destinations" }).locator("li");
  await expect(first.first()).toContainText("Tailscale");
  await expect(first.first()).toContainText(tailnet);
  await expect(first.first()).toContainText("Own exit");
  await first.first().getByRole("button").click();
  await expect(first.first().getByRole("button")).toHaveCount(1);
  // Its networks, then the names its DNS answers.
  await expect(first.first().locator("li")).toHaveText([
    tailnet,
    "corp.example",
    "lab.example",
  ]);
  const exit = map.locator('.routing-exit[data-exit="other:tailscale0"]');
  await expect(exit).toContainText("Managed by Tailscale");
  await expect(exit.locator("dd")).toHaveText("corp.example, lab.example");
  const reachable = exit.getByLabel("Reachable while connected");
  await expect(reachable).toBeChecked();
  await expect(exit).not.toContainText("Blocked while connected");
  const row = outcomeOf(page)
    .getByRole("region", { name: "Now and after Connect" })
    .locator("tbody tr")
    .filter({ hasText: tailnet });
  await expect(row).toHaveText(/tailscale0.*Tailscale$/);

  // Seen now, so an automatic connection may leave it reachable.
  await expect(exit.getByText("New", { exact: true })).toBeVisible();
  const known = () => page.evaluate(() => window.__QUIT__.knownVpns);
  const tailscale = { program: "tailscale", interface: "tailscale0" };
  expect(await known()).toEqual([{ ...tailscale, reachable: true }]);

  await reachable.click();
  expect(await known()).toEqual([{ ...tailscale, reachable: false }]);
  await expect(exit).toContainText("Blocked while connected");
  await expect(row).toHaveText(/tailscale0.*Blocked$/);
  await expect(first.first().locator(".routing-via")).toHaveText("Blocked");
  await page.reload();
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await expect(reachable).not.toBeChecked();

  const sent = async () => {
    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Connect", exact: true })
      .click();
    await expect
      .poll(() => page.evaluate(() => window.__ROUTING_CALLS__.length))
      .toBe(1);
    return page.evaluate(() => window.__ROUTING_CALLS__[0].otherVpns);
  };
  expect(await sent()).toEqual([]);
  await page.reload();
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await reachable.click();
  expect(await sent()).toEqual(["tailscale0"]);
});

test("a blocked unknown VPN's networks are wired to where they go", async ({
  page,
}) => {
  const network = "198.51.100.0/24";
  await routingFixture(page);
  await page.addInitScript(
    ({ host, network }) => {
      localStorage.setItem("mastervpn.blockedVpns", '["interface:wg0"]');
      window.__HOST_NETWORK__ = {
        ...host,
        routes: [
          ...host.routes,
          {
            ...host.routes[0],
            destination: network,
            gateway: null,
            interface: "wg0",
          },
        ],
        vpns: [
          {
            interface: "wg0",
            program: "unknown" as const,
            destinations: [network],
            everything: false,
            tooWide: false,
          },
        ],
      };
    },
    { host: hostNetwork(), network },
  );
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const exit = map.locator('.routing-exit[data-exit="other:wg0"]');
  await expect(exit.getByText("Other VPN (wg0)")).toBeVisible();
  await expect(exit).toContainText("Blocked while connected");
  await expect(
    map.locator('li[data-exit="other:wg0"] .routing-via'),
  ).toHaveText("Tunnel");
  await expect(map.locator('path[data-exit="other:wg0"]')).toHaveCount(0);
  await expect(
    outcomeOf(page).locator("tbody tr").filter({ hasText: network }),
  ).toHaveText(/wg0.*Tunnel$/);
});

test("another VPN that is too wide is blocked and does not stop Connect", async ({
  page,
}) => {
  await routingFixture(page);
  await page.addInitScript(
    (host) => {
      window.__HOST_NETWORK__ = host;
    },
    {
      ...hostNetwork(),
      vpns: [
        {
          interface: "wg0",
          program: "unknown" as const,
          destinations: ["64.0.0.0/2"],
          everything: false,
          tooWide: true,
        },
      ],
    },
  );
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const exit = page
    .getByRole("region", { name: "Routing map" })
    .locator('.routing-exit[data-exit="other:wg0"]');
  await expect(exit).toHaveAttribute("data-path", "blocked");
  await expect(exit.locator(".routing-tag")).toHaveText(["Too wide"]);
  const reachable = exit.getByLabel("Reachable while connected");
  await expect(reachable).toBeDisabled();
  await expect(reachable).not.toBeChecked();
  // Without a choice to make, none is recorded, until its networks shrink.
  const known = () => page.evaluate(() => window.__QUIT__.knownVpns);
  expect(await known()).toEqual([]);
  const setWide = (wide: boolean) =>
    page.evaluate((wide) => {
      window.__HOST_NETWORK__!.vpns[0].tooWide = wide;
      window.__QUIT__.wake();
    }, wide);
  await setWide(false);
  await expect(reachable).toBeChecked();
  await expect(exit.locator(".routing-tag")).toHaveText(["New"]);
  expect(await known()).toEqual([
    { program: "unknown", interface: "wg0", reachable: true },
  ]);
  await setWide(true);
  await expect(exit.locator(".routing-tag")).toHaveText(["Too wide"]);

  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Connect", exact: true })
    .click();
  await expect
    .poll(() => page.evaluate(() => window.__ROUTING_CALLS__[0]?.otherVpns))
    .toEqual([]);
});

test("an exit node marks everything else and disables Connect in the same words", async ({
  page,
}) => {
  const conflict = "Tailscale exit node is on. Turn it off to connect.";
  await routingFixture(page);
  await page.addInitScript(
    (host) => {
      window.__HOST_NETWORK__ = host;
    },
    {
      ...hostNetwork(),
      vpns: [
        {
          interface: "tailscale0",
          program: "tailscale" as const,
          destinations: ["100.64.0.0/10"],
          everything: true,
          tooWide: false,
        },
      ],
    },
  );
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  const fallback = map.locator("li.routing-fallback");
  await expect(fallback).toContainText(conflict);
  await expect(map.locator("path[data-conflict]")).toHaveCount(1);
  // Nothing describes a session that cannot start.
  const outcome = outcomeOf(page);
  await expect(outcome.getByRole("alert")).toHaveText(conflict);
  await expect(outcome).not.toContainText("Through the tunnel");
  await expect(outcome.getByRole("table")).toHaveCount(0);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(conflict);
  await expect(
    dialog.getByRole("button", { name: "Connect", exact: true }),
  ).toBeDisabled();

  await page.evaluate(() => {
    window.__HOST_NETWORK__!.vpns[0].everything = false;
    window.__QUIT__.wake();
  });
  await expect(
    dialog.getByRole("button", { name: "Connect", exact: true }),
  ).toBeEnabled();
});

test("a host whose routes cannot be read shows neither list", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await expect(scope(page, "tunnel")).toHaveText("All traffic");
  await expect(page.getByRole("button", { name: "This computer" })).toHaveCount(
    0,
  );
  await expect(outcomeOf(page).getByRole("table")).toHaveCount(0);
});

test.describe("the DNS lens", () => {
  /** This network's DNS server on eth0 and Tailscale's own. */
  function hostWithDns(): HostNetwork {
    const domain = (name: string, routeOnly: boolean) => ({ name, routeOnly });
    return {
      ...hostNetwork(),
      resolvers: [
        {
          interface: "eth0",
          servers: ["192.168.7.1"],
          domains: [domain("home.arpa", false)],
          owner: "unknown",
        },
        {
          interface: "tailscale0",
          servers: ["198.51.100.100"],
          domains: [domain("tail.example", true)],
          owner: "tailscale",
        },
      ],
    };
  }

  async function open(page: Page) {
    await routingFixture(page);
    await page.addInitScript((host) => {
      window.__HOST_NETWORK__ = host;
      window.__SESSION_DNS__ = {
        tunnel: [{ address: "10.8.0.1", answered: 12, failed: 1 }],
        direct: [
          {
            address: "192.168.7.1",
            interface: "eth0",
            answered: 3,
            failed: 0,
          },
        ],
        split: true,
        vpnNames: [],
        networkNames: ["home.arpa"],
        added: [{ id: "home", answered: 4, failed: 0 }],
        blocked: 2,
      };
    }, hostWithDns());
    await page.goto("/");
    await page.getByRole("button", { name: "Routing", exact: true }).click();
    const map = page.getByRole("region", { name: "Routing map" });
    const lens = map.getByRole("group", { name: "Show on the map" });
    const search = map.getByRole("button", { name: "Where does this go?" });
    return {
      map,
      dns: lens.getByRole("button", { name: "DNS" }),
      traffic: lens.getByRole("button", { name: "Traffic" }),
      search,
      ask: map.getByRole("searchbox", { name: "Where does this go?" }),
      rule: (name: string) =>
        map
          .getByRole("list", { name: "Destinations" })
          .getByRole("listitem")
          .filter({ hasText: name }),
      resolver: (id: string) =>
        map.locator(`.routing-exit[data-resolver="${id}"]`),
    };
  }

  async function addDestination(
    map: Locator,
    name: string,
    entries: string,
    exit: string,
  ) {
    await map.getByRole("button", { name: "Add destination" }).click();
    await map.getByLabel("Name", { exact: true }).fill(name);
    await addEntries(map, entries);
    await map.getByRole("radio", { name: exit }).check();
    await map.getByRole("heading", { name: "Routing map" }).click();
  }

  test("draws who answers each destination's names, and is remembered", async ({
    page,
  }) => {
    const { map, dns, traffic, rule, resolver } = await open(page);
    await addDestination(map, "Media", "video.test", "Direct");
    await addDestination(map, "Lab", "10.20.0.0/16", "Tunnel");
    await expect(traffic).toHaveAttribute("aria-pressed", "true");
    await dns.click();
    await expect(dns).toHaveAttribute("aria-pressed", "true");
    await expect(map.locator('.routing-exit[data-exit="direct"]')).toHaveCount(
      0,
    );

    await expect(resolver("tunnel")).toContainText("Tunnel DNS");
    await expect(resolver("tunnel")).toContainText("10.8.0.1");
    await expect(resolver("network")).toContainText("192.168.7.1 (eth0)");
    await expect(resolver("other")).toHaveText(
      /Tailscale DNS.*Read-only.*198\.51\.100\.100.*tail\.example/,
    );
    await expect(rule("Media").locator(".routing-via")).toHaveText(
      "Network DNS",
    );
    await expect(rule("Media").locator(".routing-tag")).toHaveCount(0);
    await expect(rule("Lab")).toHaveAttribute("data-dimmed", "");
    await expect(rule("Lab").locator(".routing-tag")).toHaveText(
      "Reverse lookups: Tunnel DNS",
    );
    // Media, Block app DNS and everything else; Lab has no names.
    await expect(map.locator(".routing-wire")).toHaveCount(3);
    await expect(map.locator('.routing-wire[data-exit="network"]')).toHaveCount(
      1,
    );

    await page.reload();
    await page.getByRole("button", { name: "Routing", exact: true }).click();
    await expect(dns).toHaveAttribute("aria-pressed", "true");
    await traffic.click();
    await expect(map.locator('.routing-exit[data-exit="direct"]')).toHaveCount(
      1,
    );
  });

  test("says where a name or an address goes, and lights its way", async ({
    page,
  }) => {
    const { map, dns, search, ask, rule, resolver } = await open(page);
    await addDestination(map, "Media", "*.video.test, YouTube", "Direct");
    await addDestination(map, "Lab", "192.0.2.0/24", "Direct");
    const answer = map.locator(".routing-answer");
    await expect(answer).toHaveText("");

    await search.click();
    await ask.fill("https://live.video.test/watch");
    await expect(answer).toHaveText(
      "Matched by Media, Looked up by This network's DNS, Leaves through Direct",
    );
    await expect(rule("Media")).toHaveAttribute("data-lit", "");
    await expect(
      map.locator('.routing-exit[data-exit="direct"]'),
    ).toHaveAttribute("data-lit", "");
    await expect(map.locator(".routing-wire[data-lit]")).toHaveAttribute(
      "data-exit",
      "direct",
    );

    // The same question in the other lens lights the resolver instead.
    await dns.click();
    await expect(resolver("network")).toHaveAttribute("data-lit", "");
    await expect(map.locator(".routing-wire[data-lit]")).toHaveAttribute(
      "data-exit",
      "network",
    );

    await ask.fill("www.youtube.com");
    await expect(answer).toContainText("Matched by Media YouTube");
    await ask.fill("dns.google");
    await expect(answer).toHaveText("Matched by Block app DNS, Blocked");
    await expect(resolver("blocked")).toHaveAttribute("data-lit", "");
    await ask.fill("video.test");
    await expect(answer).toHaveText(
      "Matched by Everything else, Looked up by Tunnel DNS, Leaves through Tunnel",
    );
    await ask.fill("192.0.2.7");
    await expect(answer).toHaveText(
      "Matched by Lab, Leaves through Direct, Now eth0 · 192.168.7.1",
    );
    await expect(rule("Lab")).toHaveAttribute("data-lit", "");
    // An address has no resolver, so no wire is singled out or faded.
    await expect(map.locator(".routing-wire[data-lit]")).toHaveCount(0);
    await expect(map.locator(".routing-board")).not.toHaveAttribute(
      "data-asked",
    );
    await ask.fill("*.video.test");
    await expect(answer).toHaveText("Not a hostname or an address.");
    await ask.fill("");
    await expect(map.locator("[data-lit]")).toHaveCount(0);
  });

  test("keeps the question behind an icon, and closing it clears the map", async ({
    page,
  }) => {
    const { map, dns, search, ask } = await open(page);
    const board = map.locator(".routing-board");
    const lit = map.locator("[data-lit]");
    const top = async () => (await board.boundingBox())!.y;
    await expect(search).toHaveAttribute("aria-expanded", "false");
    await expect(ask).toHaveCount(0);

    // The field opens in the row, so the map stays where it is.
    const closedTop = await top();
    await search.click();
    await expect(ask).toBeFocused();
    await expect(search).toHaveAttribute("aria-expanded", "true");
    expect(await top()).toBe(closedTop);
    await search.click();
    await expect(ask).toHaveCount(0);
    await expect(search).toBeFocused();

    // Without a question it closes when it is left; with one it stays.
    await search.click();
    await map.getByRole("heading", { name: "Routing map" }).click();
    await expect(ask).toHaveCount(0);
    await search.click();
    await ask.fill("example.com");
    await expect(lit).not.toHaveCount(0);
    await dns.click();
    await expect(dns).toHaveAttribute("aria-pressed", "true");
    await expect(ask).toHaveValue("example.com");
    // Emptied while in use, it stays open.
    await ask.fill("");
    await expect(ask).toBeFocused();
    await ask.fill("example.com");

    await ask.press("Escape");
    await expect(ask).toHaveCount(0);
    await expect(lit).toHaveCount(0);
    await expect(map.locator(".routing-answer")).toHaveText("");
    await expect(search).toBeFocused();
    await search.click();
    await expect(ask).toHaveValue("");
    await ask.press("Escape");

    await page.keyboard.press("Control+f");
    await expect(ask).toBeFocused();
    await ask.fill("example.com");
    await dns.click();
    await page.keyboard.press("Control+f");
    await expect(ask).toBeFocused();
    await page.keyboard.type("dns.google");
    await expect(ask).toHaveValue("dns.google");
  });

  test("Ctrl+F is the map's only while the map is shown", async ({ page }) => {
    const { map, search, ask } = await open(page);
    const pressFind = () =>
      page.evaluate(() => {
        const find = new KeyboardEvent("keydown", {
          key: "f",
          ctrlKey: true,
          bubbles: true,
          cancelable: true,
        });
        document.activeElement!.dispatchEvent(find);
        return find.defaultPrevented;
      });
    expect(await pressFind()).toBe(true);
    await ask.press("Escape");
    await page.evaluate(() => {
      const dialog = document.createElement("dialog");
      document.body.append(dialog);
      dialog.showModal();
    });
    expect(await pressFind()).toBe(false);
    await page.evaluate(() => document.querySelector("dialog[open]")!.remove());
    await expect(search).toHaveAttribute("aria-expanded", "false");

    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await expect(map).toHaveCount(0);
    expect(await pressFind()).toBe(false);
  });

  test("Block app DNS is set here, applies at once and reaches Connect", async ({
    page,
  }) => {
    const { map, dns, rule, resolver } = await open(page);
    await dns.click();
    const toggle = map.getByRole("switch", { name: "Block app DNS" });
    await expect(toggle).toBeChecked();
    await expect(map.locator('.routing-wire[data-path="blocked"]')).toHaveCount(
      1,
    );
    await toggle.click();
    await expect(toggle).not.toBeChecked();
    // A control, so it is never set back.
    await expect(rule("Block app DNS")).not.toHaveAttribute("data-dimmed");
    await expect(map.locator('.routing-wire[data-path="blocked"]')).toHaveCount(
      0,
    );
    // It is not part of the map, so there is nothing to save.
    await expect(map.locator(".routing-state")).toHaveText("No saved map");

    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await expect(page.getByText("Block app DNS")).toHaveCount(0);

    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Connect Office" });
    await dialog.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(dialog).toBeHidden();
    const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
    expect(call.dns).toEqual({
      split: true,
      blockAppDns: false,
      servers: [],
      resolvers: [],
      assignments: [],
      fallback: null,
    });

    // Connected: each resolver counts its lookups, and the network's own
    // names are looked up outside the tunnel that carries their traffic.
    await page.getByRole("button", { name: "Routing", exact: true }).click();
    await expect(resolver("tunnel")).toContainText("12 answered, 1 failed");
    await expect(resolver("network")).toContainText("3 answered");
    await expect(rule("From this network").locator(".routing-tag")).toHaveText(
      "Lookup outside tunnel",
    );
  });

  /** Adds a resolver and returns its card. */
  async function addResolver(
    map: Locator,
    name: string,
    servers: string,
    exit: "Tunnel" | "Direct",
  ) {
    await map.getByRole("button", { name: "Add resolver" }).click();
    await map.getByLabel("Resolver name").fill(name);
    await map.getByLabel("Server addresses").fill(servers);
    await map
      .getByRole("radiogroup", { name: "Ask through" })
      .getByRole("radio", { name: exit })
      .click();
    await map.getByRole("button", { name: "Add", exact: true }).click();
    return map.locator(".routing-exit").filter({ hasText: servers });
  }

  async function dropOn(page: Page, rule: Locator, card: Locator) {
    const target = (await card.boundingBox())!;
    await dragDot(page, rule, { x: target.x + 60, y: target.y + 20 });
    await expect(card).toHaveAttribute("data-over", "");
    await page.mouse.up();
  }

  test("adds a resolver, wires names to it and sends the wires on Connect", async ({
    page,
  }) => {
    const { map, dns, search, ask, rule, resolver } = await open(page);
    await addDestination(map, "Mail", "example.com", "Tunnel");
    await addDestination(map, "Media", "video.test", "Direct");
    await dns.click();
    const wire = (name: string) => rule(name).locator(".routing-via");
    // Every wire follows its traffic until it is set.
    await expect(map.locator(".routing-wire[data-follows]")).toHaveCount(3);

    // An address nobody can be asked at is refused where it is typed.
    await map.getByRole("button", { name: "Add resolver" }).click();
    await map.getByLabel("Server addresses").fill("127.0.0.1");
    await map.getByRole("button", { name: "Add", exact: true }).click();
    await expect(map.getByText("127.0.0.1 cannot be used here.")).toBeVisible();
    await map.getByRole("button", { name: "Cancel" }).click();

    const home = await addResolver(map, "Home", "192.0.2.53", "Direct");
    await expect(home).toContainText("Direct");
    await expect(map.getByText("Unsaved changes")).toBeVisible();

    await dropOn(page, rule("Mail"), home);
    await expect(wire("Mail")).toHaveText("Home");
    await expect(rule("Mail").locator(".routing-tag")).toHaveText(
      "Lookup outside tunnel",
    );
    await dropOn(page, rule("Media"), resolver("blocked"));
    await expect(wire("Media")).toHaveText("Blocked");
    await dropOn(page, rule("Everything else"), resolver("network"));
    await expect(wire("Everything else")).toHaveText("Network DNS");
    await expect(map.locator(".routing-wire[data-follows]")).toHaveCount(0);

    // Dropped elsewhere, a wire follows its traffic again.
    const dot = (await rule("Everything else")
      .locator(".routing-port-out")
      .boundingBox())!;
    await dragDot(page, rule("Everything else"), {
      x: dot.x + 60,
      y: dot.y + 10,
    });
    await page.mouse.up();
    await expect(wire("Everything else")).toHaveText("Tunnel DNS");
    await expect(map.locator(".routing-wire[data-follows]")).toHaveCount(1);

    const answer = map.locator(".routing-answer");
    await search.click();
    await ask.fill("video.test");
    await expect(answer).toHaveText("Matched by Media, Blocked");
    await ask.fill("example.com");
    await expect(answer).toHaveText(
      "Matched by Mail, Looked up by Home, Leaves through Tunnel",
    );
    await expect(home).toHaveAttribute("data-lit", "");
    await ask.fill("");

    await map.getByRole("button", { name: "Save routing" }).click();
    await expect(map.locator(".routing-state")).toHaveText("Saved");
    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Connect Office" });
    await dialog.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(dialog).toBeHidden();
    const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
    const { id } = call.dns.resolvers[0];
    expect(call.dns).toEqual({
      split: true,
      blockAppDns: true,
      servers: [],
      resolvers: [{ id, addresses: ["192.0.2.53"], exit: "direct" }],
      assignments: [
        { resolver: "blocked", patterns: ["video.test"] },
        { resolver: id, patterns: ["example.com"] },
      ],
      fallback: null,
    });
    await page.getByRole("button", { name: "Routing", exact: true }).click();
    await expect(
      map.locator(".routing-state").getByText("In use", { exact: true }),
    ).toBeVisible();
    await expect(resolver("blocked")).toContainText("2 refused");
  });

  test("wires by keyboard, edits and removes a resolver, and discards", async ({
    page,
  }) => {
    const { map, dns, rule } = await open(page);
    await addDestination(map, "Media", "video.test", "Direct");
    await dns.click();
    const home = await addResolver(map, "Home", "192.0.2.53", "Direct");
    await map.getByRole("button", { name: "Save routing" }).click();

    const rest = rule("Everything else");
    await rest
      .getByRole("button", { name: /Everything else/ })
      .first()
      .click();
    const choice = map.getByLabel("Look up with");
    await expect(choice).toHaveValue("");
    await choice.selectOption({ label: "Home" });
    await expect(rest.locator(".routing-via")).toHaveText("Home");
    await choice.selectOption({ label: "Follows traffic" });
    await expect(map.locator(".routing-state")).toHaveText("Saved");
    await choice.selectOption({ label: "Home" });

    await map.getByRole("button", { name: "Edit Home" }).click();
    await map
      .getByRole("radiogroup", { name: "Ask through" })
      .getByRole("radio", { name: "Tunnel" })
      .click();
    await map.getByRole("button", { name: "Done", exact: true }).click();
    await expect(home).toHaveAttribute("data-path", "vpn");
    await expect(home.locator(".routing-tag")).toHaveCount(0);

    // What a removed resolver answered follows its traffic.
    await map.getByRole("button", { name: "Edit Home" }).click();
    await map
      .locator(".routing-resolver-form")
      .getByRole("button", { name: "Remove" })
      .click();
    await expect(home).toHaveCount(0);
    await expect(rest.locator(".routing-via")).toHaveText("Tunnel DNS");
    await map.getByRole("button", { name: "Discard changes" }).click();
    await expect(home).toHaveAttribute("data-path", "direct");
    await expect(rest.locator(".routing-via")).toHaveText("Tunnel DNS");
  });

  test("moves the old choice for direct names onto the map", async ({
    page,
  }) => {
    await page.addInitScript(() =>
      localStorage.setItem(
        "mastervpn-routing-dns",
        JSON.stringify({ direct: "tunnel", blockAppDns: true, servers: {} }),
      ),
    );
    const { map, dns, rule } = await open(page);
    await dns.click();
    await expect(map.getByLabel("Names sent direct")).toHaveCount(0);
    await expect(rule("Everything else").locator(".routing-via")).toHaveText(
      "Tunnel DNS",
    );
    // A wire of the map now: solid.
    await expect(map.locator(".routing-wire[data-follows]")).toHaveCount(0);
  });

  test("is view-only where the controller builds no DNS routes", async ({
    page,
  }) => {
    await page.addInitScript(() => {
      window.__NO_DNS_ROUTES__ = true;
      localStorage.setItem(
        "mastervpn-routing-map",
        JSON.stringify({
          fallback: "tunnel",
          rules: [
            {
              id: "a",
              name: "Media",
              networks: "video.test",
              exit: "direct",
              resolver: "blocked",
            },
          ],
        }),
      );
    });
    const { map, dns, rule } = await open(page);
    await dns.click();
    await expect(map.getByRole("button", { name: "Add resolver" })).toHaveCount(
      0,
    );
    // Said once; the wire shows what this controller would do.
    await expect(page.getByText("DNS routes unsupported")).toHaveCount(1);
    await expect(map.locator(".routing-state")).toContainText(
      "DNS routes unsupported",
    );
    await expect(rule("Media").locator(".routing-via")).toHaveText(
      "Network DNS",
    );
    await expect(map.locator(".routing-wire[data-follows]")).toHaveCount(2);
    await expect(map.getByText("Drag a dot")).toHaveCount(0);
    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    // Such a map is not started; connecting without it is a choice.
    const dialog = page.getByRole("dialog", { name: "Connect Office" });
    const connect = dialog.getByRole("button", { name: "Connect" });
    await expect(dialog.getByText("DNS routes unsupported")).toBeVisible();
    await expect(dialog.getByLabel("Traffic to protect")).toHaveValue("map");
    await expect(connect).toBeDisabled();
    await dialog.getByLabel("Traffic to protect").selectOption("profile");
    await expect(connect).toBeEnabled();
  });

  test("shows every resolver at once, and scrolls to one that answers below", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const { map, dns, search, ask, resolver } = await open(page);
    await page.evaluate(() => {
      window.__HOST_NETWORK__!.resolvers.length = 1;
    });
    await dns.click();
    for (const n of [1, 2, 3])
      await addResolver(map, `Resolver ${n}`, `192.0.2.5${n}`, "Direct");
    const visible = async (card: Locator, height: number) => {
      const box = (await card.boundingBox())!;
      return box.y >= 0 && box.y + box.height <= height;
    };
    await page.mouse.wheel(0, -2000);
    await expect
      .poll(async () => {
        const box = (await map
          .getByRole("heading", { name: "Routing map" })
          .boundingBox())!;
        return box.y > 0 && (await visible(resolver("blocked"), 800));
      })
      .toBe(true);

    await page.setViewportSize({ width: 1280, height: 500 });
    await search.click();
    await ask.fill("dns.google");
    await expect(resolver("blocked")).toBeInViewport({ ratio: 1 });
  });
});

/** A controller that edits one connection, with the feature reported. */
async function hostEditFixture(page: Page) {
  await routingFixture(page);
  await page.addInitScript((host) => {
    window.__HOST_NETWORK__ = host;
    const mock: typeof window.__HOST_EDIT__ = {
      calls: [],
      dismissed: false,
      keepSeconds: 30,
      problems: [],
      state: null,
      connected: false,
    };
    window.__HOST_EDIT__ = mock;
    const values = {
      routes: [
        { destination: "10.1.0.0/16", gateway: "192.168.7.1", metric: null },
      ],
      neverDefault: false,
      metric: null,
      dnsServers: [],
      ignoreAutoDns: false,
      searchDomains: [],
    };
    const unlocked = (): HostEditState => ({
      unlockedSeconds: 300,
      connections: [
        {
          id: "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c01",
          name: "Wired",
          interface: "eth0",
          ipv4: { values, fixedRoutes: [], fixedGateway: false },
          ipv6: null,
        },
      ],
      incomplete: false,
      pending: null,
      restorable: false,
      notRestored: [],
    });
    const internals = (
      window as unknown as {
        __TAURI_INTERNALS__: {
          invoke: (command: string, args?: unknown) => Promise<unknown>;
        };
      }
    ).__TAURI_INTERNALS__;
    const { invoke } = internals;
    internals.invoke = async (command, args) => {
      const pending = (seconds: number) => ({ id: "change-1", seconds });
      if (command === "runtime_status") {
        const status = (await invoke(command, args)) as RuntimeStatus;
        status.supportedFeatures.push("hostNetwork");
        if (mock.connected)
          status.connection = {
            ...status.connection!,
            phase: "connected",
            protection: "enforced",
            session: {
              id: "6e0fb0a8-3f0b-4d6c-9f2e-1b7a5d1c2e3f",
              profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
              profileRevision: 1,
            },
          };
        return status;
      }
      if (!/_host_network$|^host_network_state$/.test(command))
        return invoke(command, args);
      if (command !== "host_network_state") mock.calls.push([command, args]);
      switch (command) {
        case "unlock_host_network":
          if (!mock.dismissed) mock.state = unlocked();
          break;
        case "lock_host_network":
          mock.state = null;
          break;
        case "preview_host_network":
          return {
            review: mock.problems.length ? null : "review-1",
            rows: [
              {
                connection: "Wired",
                ipv6: false,
                field: "route",
                destination: "10.9.0.0/16",
                before: null,
                after: "eth0 · 192.168.7.1",
              },
            ],
            problems: mock.problems,
          };
        case "apply_host_network":
        case "restore_host_network":
          mock.state!.pending = pending(mock.keepSeconds);
          break;
        case "keep_host_network":
          mock.state!.pending = null;
          mock.state!.restorable = true;
          break;
        case "revert_host_network":
          mock.state!.pending = null;
          break;
      }
      return structuredClone(mock.state);
    };
  }, hostNetwork());
}

async function openComputer(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  await page.getByRole("button", { name: "This computer" }).click();
  return page.getByRole("region", { name: "This computer" });
}

const hostCalls = (page: Page) =>
  page.evaluate(() => window.__HOST_EDIT__.calls.map(([name]) => name));

test("a route is added, reviewed, applied and kept", async ({ page }) => {
  await hostEditFixture(page);
  const computer = await openComputer(page);
  const unlock = computer.getByRole("button", { name: "Unlock" });
  await expect(computer.getByRole("textbox")).toHaveCount(0);

  // A dismissed password dialog is not an error.
  await page.evaluate(() => (window.__HOST_EDIT__.dismissed = true));
  await unlock.click();
  await expect(unlock).toBeEnabled();
  await expect(computer.getByRole("alert")).toHaveCount(0);
  await page.evaluate(() => (window.__HOST_EDIT__.dismissed = false));
  await unlock.click();
  await expect(computer.getByText("Editing unlocked")).toBeVisible();
  await expect(computer.getByRole("timer")).toHaveText(/^(5:00|4:5\d)$/);
  // Rows of other programs stay as they were, with their owner.
  await expect(
    computer.getByRole("row").filter({ hasText: "docker0" }),
  ).toHaveText(/Docker$/);

  const review = computer.getByRole("button", { name: "Review" });
  await expect(review).toBeDisabled();
  await computer.getByRole("button", { name: "Add route to Wired" }).click();
  await computer.getByLabel("Destination in Wired").last().fill("10.9.0.0/16");
  await computer.getByLabel("Gateway for 10.9.0.0/16").fill("192.168.7.1");
  await computer.getByLabel("Metric of Wired").fill("x");
  await expect(review).toBeDisabled();
  await computer.getByLabel("Metric of Wired").fill("50");
  await computer.getByLabel("Never use Wired as default").click();
  await computer
    .getByLabel("DNS servers of Wired", { exact: true })
    .fill("203.0.113.53");
  await computer.getByLabel("Search domains of Wired").fill("example.com");
  await review.click();
  const changes = computer.getByRole("region", { name: "Now and after Apply" });
  await expect(changes.locator("tbody tr")).toHaveText([
    /^10\.9\.0\.0\/16\s*IPv4\s*Wired\s*None\s*eth0 · 192\.168\.7\.1$/,
  ]);
  await expect(computer.getByRole("textbox")).toHaveCount(0);
  await computer.getByRole("button", { name: "Apply" }).click();
  const waits = computer.getByRole("status");
  await expect(waits.getByText(/^Reverts in (30|29) s$/)).toBeVisible();
  await computer.getByRole("button", { name: "Keep changes" }).click();
  await expect(computer.getByText(/Reverts in/)).toHaveCount(0);

  const calls = await page.evaluate(() => window.__HOST_EDIT__.calls);
  expect(calls.slice(2)).toEqual([
    [
      "preview_host_network",
      {
        connections: [
          {
            id: "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c01",
            ipv4: {
              routes: [
                {
                  destination: "10.1.0.0/16",
                  gateway: "192.168.7.1",
                  metric: null,
                },
                {
                  destination: "10.9.0.0/16",
                  gateway: "192.168.7.1",
                  metric: null,
                },
              ],
              neverDefault: true,
              metric: 50,
              dnsServers: ["203.0.113.53"],
              ignoreAutoDns: false,
              searchDomains: ["example.com"],
            },
            ipv6: null,
          },
        ],
      },
    ],
    ["apply_host_network", { review: "review-1" }],
    ["keep_host_network", { change: "change-1" }],
  ]);
});

test("a refused route says why, and an applied one can be reverted", async ({
  page,
}) => {
  await hostEditFixture(page);
  const computer = await openComputer(page);
  await computer.getByRole("button", { name: "Unlock" }).click();
  await page.evaluate(() => {
    window.__HOST_EDIT__.problems = [
      {
        connection: "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c01",
        ipv6: false,
        field: "routeGateway",
        index: 0,
        reason: "notOnLink",
      },
    ];
  });
  const gateway = computer.getByLabel("Gateway for 10.1.0.0/16");
  await gateway.fill("198.51.100.1");
  await computer.getByRole("button", { name: "Review" }).click();
  await expect(computer.getByText("Gateway not on this network")).toBeVisible();
  await expect(gateway).toHaveAttribute("aria-invalid", "true");
  await expect(computer.getByRole("button", { name: "Apply" })).toHaveCount(0);

  await page.evaluate(() => (window.__HOST_EDIT__.problems = []));
  await gateway.fill("192.168.7.2");
  await expect(computer.getByText("Gateway not on this network")).toHaveCount(
    0,
  );
  await computer.getByRole("button", { name: "Review" }).click();
  await computer.getByRole("button", { name: "Back" }).click();
  await computer.getByRole("button", { name: "Review" }).click();
  await computer.getByRole("button", { name: "Apply" }).click();
  await computer.getByRole("button", { name: "Revert", exact: true }).click();
  await expect(computer.getByText(/Reverts in/)).toHaveCount(0);
  expect((await hostCalls(page)).slice(-2)).toEqual([
    "apply_host_network",
    "revert_host_network",
  ]);

  // Left alone, the controller reverts it; the page only counts.
  await page.evaluate(() => (window.__HOST_EDIT__.keepSeconds = 2));
  await gateway.fill("192.168.7.2");
  await computer.getByRole("button", { name: "Review" }).click();
  await computer.getByRole("button", { name: "Apply" }).click();
  await page.evaluate(() => (window.__HOST_EDIT__.state!.pending = null));
  await expect(computer.getByText(/Revert/)).toHaveCount(0, { timeout: 6000 });
  expect((await hostCalls(page)).at(-1)).toBe("apply_host_network");
});

test("editing locks by itself, and the original is restored after a confirm", async ({
  page,
}) => {
  await hostEditFixture(page);
  const computer = await openComputer(page);
  await computer.getByRole("button", { name: "Unlock" }).click();
  await page.evaluate(() => {
    window.__HOST_EDIT__.state!.restorable = true;
    window.__QUIT__.wake();
  });
  await computer.getByRole("button", { name: "Restore original" }).click();
  await computer.getByRole("button", { name: "Cancel" }).click();
  expect(await hostCalls(page)).toEqual(["unlock_host_network"]);
  await computer.getByRole("button", { name: "Restore original" }).click();
  await computer
    .getByRole("button", { name: "Restore original settings" })
    .click();
  await expect(
    computer.getByRole("status").getByText(/^Reverts in/),
  ).toBeVisible();
  await computer.getByRole("button", { name: "Keep changes" }).click();

  await computer.getByRole("button", { name: "Lock", exact: true }).click();
  await expect(computer.getByRole("button", { name: "Unlock" })).toBeEnabled();
  await expect(computer.getByRole("textbox")).toHaveCount(0);

  await computer.getByRole("button", { name: "Unlock" }).click();
  await page.evaluate(() => {
    window.__HOST_EDIT__.state = null;
    window.__QUIT__.wake();
  });
  await expect(computer.getByRole("button", { name: "Unlock" })).toBeEnabled();
});

test("this computer is view-only beside a session and without the feature", async ({
  page,
}) => {
  await hostEditFixture(page);
  await page.addInitScript(() => (window.__HOST_EDIT__.connected = true));
  const computer = await openComputer(page);
  await expect(computer.getByText("Disconnect to edit")).toBeVisible();
  await expect(computer.getByRole("button", { name: "Unlock" })).toBeDisabled();
});

test("without the feature this computer has no lock", async ({ page }) => {
  await routingFixture(page);
  await page.addInitScript((host) => {
    window.__HOST_NETWORK__ = host;
  }, hostNetwork());
  const computer = await openComputer(page);
  await expect(computer.getByRole("row")).toHaveCount(3);
  await expect(computer.getByRole("button")).toHaveCount(0);
});

test("nothing in the editor, its review or the countdown is cut off", async ({
  page,
}) => {
  await hostEditFixture(page);
  const computer = await openComputer(page);
  await computer.getByRole("button", { name: "Unlock" }).click();
  await page.evaluate(() => {
    window.__HOST_EDIT__.problems = (
      ["route", "routeGateway", "routeMetric", "dnsServers"] as const
    ).map((field) => ({
      connection: "0b9a6a0e-6f4c-4f0e-9d5e-3f1c2a7b8c01",
      ipv6: false,
      field,
      index: 0,
      reason: "notOnLink",
    }));
  });
  await computer.getByLabel("Metric of Wired").fill("50");
  await computer.getByRole("button", { name: "Review" }).click();
  await expect(computer.getByText("Gateway not on this network")).toHaveCount(
    4,
  );
  const fits = async () => {
    for (const width of [1180, 900, 780, 760]) {
      await page.setViewportSize({ width, height: 620 });
      const cut = await computer.evaluate((section) => {
        const edge = section.getBoundingClientRect().right;
        return [section, ...section.querySelectorAll<HTMLElement>("*")]
          .filter(
            (item) =>
              item.getBoundingClientRect().right > edge + 1 ||
              (item.clientWidth > 1 &&
                item.tagName !== "INPUT" &&
                item.scrollWidth > item.clientWidth + 1),
          )
          .map((item) => `${item.tagName} ${item.textContent}`);
      });
      expect(cut, `at ${width}`).toEqual([]);
    }
  };
  await fits();
  await page.evaluate(() => (window.__HOST_EDIT__.problems = []));
  await computer.getByLabel("Metric of Wired").fill("51");
  await computer.getByRole("button", { name: "Review" }).click();
  await expect(computer.getByRole("button", { name: "Apply" })).toBeVisible();
  await fits();
  await computer.getByRole("button", { name: "Apply" }).click();
  await expect(computer.getByRole("status")).toBeVisible();
  await fits();
});

/** Apps of every kind, on a controller that can set them apart. */
async function appsFixture(page: Page) {
  await routingFixture(page);
  await page.addInitScript(() => {
    const app = (
      id: string,
      name: string,
      kind: InstalledApp["kind"] = "native",
      refusal: InstalledApp["refusal"] = null,
    ) => ({ id, name, kind, refusal });
    window.__APPS__ = {
      installed: [
        app("org.example.Browser", "Browser"),
        app("org.example.Chat", "Chat", "flatpak"),
        app("player_player", "Music player with a rather long name", "snap"),
        app("org.example.Monitor", "System monitor", "native", "terminal"),
      ],
      icons: {
        "org.example.Browser": `data:image/svg+xml;base64,${btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><circle cx="10" cy="10" r="9" fill="teal"/></svg>')}`,
      },
      outside: [],
      calls: [],
      status: null,
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  return page.getByRole("region", { name: "Routing map" });
}
const appCalls = (page: Page) => page.evaluate(() => window.__APPS__!.calls);

test("chosen apps leave the other way than everything else", async ({
  page,
}) => {
  const map = await appsFixture(page);
  await map.getByRole("button", { name: "Add app" }).click();
  const apps = map.locator(".routing-rule").filter({ hasText: "Apps" });
  const installed = apps.getByRole("group", { name: "Installed apps" });
  await expect(installed.getByRole("button")).toHaveCount(4);
  await expect(installed.locator("img")).toHaveCount(1);
  await expect(
    installed.getByRole("button", { name: "System monitor" }),
  ).toBeDisabled();
  await installed.getByRole("button", { name: "Browser" }).click();
  await apps.getByLabel("Add app").fill("cha");
  await apps.getByLabel("Add app").press("Enter");
  const chosen = apps.getByRole("group", { name: "Chosen apps" });
  await expect(chosen.locator(".routing-app")).toHaveCount(2);
  await expect(apps.locator(".routing-via")).toHaveText("Direct");
  await expect(map.locator('.routing-wire[data-exit="direct"]')).toHaveCount(1);
  // Only the saved map decides where an app opens.
  const open = apps.getByRole("button", { name: "Open Browser" });
  await expect(open).toBeDisabled();
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect
    .poll(async () => (await appCalls(page)).at(-1))
    .toEqual([
      "place_apps",
      { ids: ["org.example.Browser", "org.example.Chat"], mode: "direct" },
    ]);
  if ((await apps.getAttribute("data-open")) === null)
    await apps.locator(".routing-node-face").click();
  await open.click();
  await expect
    .poll(async () => (await appCalls(page)).at(-1))
    .toEqual(["open_app", { id: "org.example.Browser", mode: "direct" }]);
  await page.evaluate(() => (window.__APPS__!.outside = ["org.example.Chat"]));
  await expect(chosen.getByText("Restart needed")).toHaveCount(1, {
    timeout: 8000,
  });

  // Everything else direct: the same apps now use the tunnel alone.
  await map
    .locator(".routing-fallback")
    .getByRole("button", { name: /Everything else/ })
    .click();
  await map.getByRole("radio", { name: "Direct" }).click();
  await expect(apps.locator(".routing-via")).toHaveText("Tunnel");
});

test("a connection says which apps are set apart, and lost apps are held again", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem(
      "mastervpn-routing-map",
      JSON.stringify({
        fallback: "direct",
        rules: [
          { id: "lab", name: "Lab", networks: "10.8.0.0/16", exit: "tunnel" },
        ],
        apps: [{ id: "org.example.Browser", name: "Browser" }],
      }),
    ),
  );
  const map = await appsFixture(page);
  const apps = map.locator(".routing-rule").filter({ hasText: "Apps" });
  await expect(apps).toContainText("Open from MasterVPN");
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Office" });
  await page.evaluate(
    () => (window.__APPS__!.status = { mode: "tunnelOnly", attached: false }),
  );
  await dialog.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(dialog).toBeHidden();
  const [call] = await page.evaluate(() => window.__ROUTING_CALLS__);
  expect(call.appRules).toBe("tunnelOnly");
  await expect
    .poll(async () => (await appCalls(page)).map(([command]) => command))
    .toContain("hold_apps");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  // Only once asking again has not helped.
  await expect(apps.getByText("Not applied")).toBeVisible({ timeout: 9000 });
  await page.evaluate(() => (window.__APPS__!.status!.attached = true));
  await expect(apps.getByText("Not applied")).toBeHidden({ timeout: 9000 });
  await expect(
    map.locator(".routing-state").getByText("In use", { exact: true }),
  ).toBeVisible();
});

test("without the feature a map with apps is not used, and they can be removed", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem(
      "mastervpn-routing-map",
      JSON.stringify({
        fallback: "tunnel",
        rules: [],
        apps: [{ id: "org.example.Browser", name: "Browser" }],
      }),
    ),
  );
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await expect(
    map.locator(".routing-state").getByText("App rules unsupported"),
  ).toBeVisible();
  const apps = map.locator(".routing-rule").filter({ hasText: "Apps" });
  await expect(apps.getByText("App rules unsupported")).toBeVisible();
  await apps.locator(".routing-node-face").click();
  await expect(apps.getByLabel("Add app")).toHaveCount(0);
  await expect(apps.getByRole("button", { name: /^Open/ })).toHaveCount(0);
  await expect(apps.getByText("Not installed")).toHaveCount(0);
  await apps.getByRole("button", { name: "Remove Browser" }).click();
  await expect(apps).toHaveCount(0);
  await expect(map.getByText("App rules unsupported")).toHaveCount(0);
  await expect(map.getByRole("button", { name: /app/i })).toHaveCount(0);
});

test("the apps card fits every width", async ({ page }) => {
  const map = await appsFixture(page);
  await map.getByRole("button", { name: "Add app" }).click();
  const apps = map.locator(".routing-rule").filter({ hasText: "Apps" });
  for (const name of ["Browser", "cha", "mus"]) {
    await apps.getByLabel("Add app").fill(name);
    await apps.getByLabel("Add app").press("Enter");
  }
  await page.evaluate(
    () =>
      (window.__APPS__!.outside = [
        "org.example.Browser",
        "org.example.Chat",
        "player_player",
      ]),
  );
  await map.getByRole("button", { name: "Save routing" }).click();
  if ((await apps.getAttribute("data-open")) === null)
    await apps.locator(".routing-node-face").click();
  await expect(apps.getByText("Restart needed")).toHaveCount(3, {
    timeout: 8000,
  });
  for (const width of [1180, 900, 780, 480]) {
    await page.setViewportSize({ width, height: 900 });
    const cut = await apps.evaluate((card) => {
      const edge = card.getBoundingClientRect().right;
      return [...card.querySelectorAll<HTMLElement>(".routing-app *")]
        .filter((item) => item.getBoundingClientRect().right > edge)
        .map((item) => item.textContent);
    });
    expect(cut, `at ${width}`).toEqual([]);
    // A name keeps 88px, or all it needs, whatever tags it has.
    const names = await apps
      .locator(".routing-app-name")
      .evaluateAll((all) =>
        all.map((name) => name.clientWidth >= Math.min(88, name.scrollWidth)),
      );
    expect(names, `at ${width}`).toEqual([true, true, true]);
    await apps.screenshot({
      path: test.info().outputPath(`apps-${width}.png`),
    });
  }
});
