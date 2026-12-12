import { expect, test, type Page } from "@playwright/test";
import type {
  ConnectionSnapshot,
  DomainRulesInput,
} from "../../apps/desktop/src/bindings/models";
import { quitFixture } from "./quit-fixture";

declare global {
  interface Window {
    __ROUTING_CALLS__: Array<{
      destinations: string[] | null;
      domains: DomainRulesInput | null;
    }>;
  }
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
    const calls: Array<{
      destinations: string[] | null;
      domains: DomainRulesInput | null;
    }> = [];
    Object.defineProperty(window, "__ROUTING_CALLS__", { value: calls });
    const status = () => ({
      platform: "linux",
      version: "test",
      controllerAvailable: true,
      supportedProtocols: ["WireGuard"],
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
              };
              if (!byId(args.id) || input.expectedRevision !== 1)
                throw "Review the current profile first.";
              calls.push({
                destinations: input.destinations,
                domains: input.domains,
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
  await expect(
    map.getByText("No saved map. Each VPN uses its profile's own routing."),
  ).toBeVisible();
  await expect(map.locator(".routing-wire")).toHaveCount(1);
  await expect(map.locator('.routing-exit[data-exit="direct"]')).toContainText(
    "192.168.7.20 (eth0)",
  );
  const save = map.getByRole("button", { name: "Save routing" });
  await expect(save).toBeDisabled();

  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Home network");
  await map.getByLabel("Networks and names").fill("192.168.7.9/16");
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
  await expect(
    map.getByText("All traffic uses the tunnel except 1 network."),
  ).toBeVisible();

  await save.click();
  await expect(
    map.getByText("Saved. Offered each time you connect."),
  ).toBeVisible();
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
  await expect(map.getByText("Saved. In use now.")).toBeVisible();
  await expect(map.getByText("connected without this map")).toBeHidden();
});

test("a dot dropped away from an exit unplugs, and the keyboard choice rewires it", async ({
  page,
}) => {
  await routingFixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Routing", exact: true }).click();
  const map = page.getByRole("region", { name: "Routing map" });
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Networks and names").fill("10.20.0.0/16");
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

  await map.getByLabel("Networks and names").fill("www.*.example.com");
  // The problem is reported under the field it is about.
  await expect(rule.locator(".routing-editor")).toContainText(
    "A wildcard must be a whole first label",
  );
  await expect(map.getByLabel("Networks and names")).toHaveAttribute(
    "aria-invalid",
    "true",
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
  await map
    .getByLabel("Networks and names")
    .fill("https://Video.test/watch?v=1\n*.cdn.test, 192.0.2.0/24");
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
  await expect(
    map.getByText(
      "All traffic uses the tunnel except 1 network and 2 domains.",
    ),
  ).toBeVisible();
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect(
    map.getByText("Saved. Offered each time you connect."),
  ).toBeVisible();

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
  await expect(
    page.getByText("Domain rules: 0 addresses via tunnel, 2 direct"),
  ).toBeVisible();
  await expect(
    page.getByText("All except selected destinations, 25 protected routes"),
  ).toBeVisible();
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
  await expect(map.locator('.routing-exit[data-exit="tunnel"]')).toContainText(
    "Used by Office, Japan",
  );

  // Wire a destination to Office by dragging its dot onto Office's exit.
  await map.getByRole("button", { name: "Add destination" }).click();
  await map.getByLabel("Name", { exact: true }).fill("Lab");
  await map.getByLabel("Networks and names").fill("10.20.0.0/16, 10.8.0.1");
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
  await map.getByLabel("Networks and names").fill("192.168.0.0/16");
  await map.getByLabel("Send through").selectOption({ label: "Direct" });
  const home = map.getByRole("listitem").filter({ hasText: "Home" });
  await expect(home.locator(".routing-via")).toHaveText("Direct");
  await map.getByRole("button", { name: "Save routing" }).click();
  await expect(
    map.getByText("Saved. Offered each time you connect."),
  ).toBeVisible();

  const outcome = page.getByRole("region", { name: "When you connect" });
  await expect(outcome).toContainText(
    "2 networks use the tunnel; everything else goes direct.",
  );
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
  await expect(outcome).toContainText(
    "All traffic uses the tunnel except 1 network.",
  );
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
  await map.getByLabel("Networks and names").fill("10.20.0.0/16");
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
  await map.getByLabel("Networks and names").fill("10.30.0.0/16");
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
