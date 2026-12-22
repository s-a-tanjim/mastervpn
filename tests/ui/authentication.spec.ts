import { expect, test, type Page } from "@playwright/test";
import { quitFixture } from "./quit-fixture";
import type {
  AuthenticationResponse,
  ConnectionSnapshot,
} from "../../apps/desktop/src/bindings/models";

type Controls = {
  reads: number;
  seenSequence: string;
  answers: AuthenticationResponse[];
  delayRead: boolean;
  releaseReads: () => void;
  next: (required: boolean, echo: boolean, lifetime?: number) => void;
};
declare global {
  interface Window {
    __AUTHENTICATION__: Controls;
  }
}

async function fixture(page: Page) {
  await quitFixture(page);
  await page.addInitScript(() => {
    Object.defineProperty(window, "isTauri", { value: true });
    const session = {
      id: "22222222-2222-4222-8222-222222222222",
      profileId: "c3222a71-d5b3-4bee-960e-3c4e2a1c6c17",
      profileRevision: 1,
    };
    let generation = 1;
    let deadline = Date.now() + 120_000;
    let required = true;
    let echo = false;
    let release: Array<() => void> = [];
    let snapshot: ConnectionSnapshot = {
      phase: "awaitingAuthentication",
      sequence: "1",
      session,
      protection: "blocking",
      cleanupRequired: false,
      retryCount: 0,
      failure: null,
      statistics: null,
      routing: null,
      history: { events: [], truncated: false },
    };
    const control: Controls = {
      reads: 0,
      seenSequence: "",
      answers: [],
      delayRead: false,
      releaseReads: () => {
        control.delayRead = false;
        release.forEach((done) => done());
        release = [];
      },
      next: (responseRequired, visible, lifetime = 120_000) => {
        generation++;
        deadline = Date.now() + lifetime;
        required = responseRequired;
        echo = visible;
        snapshot = {
          ...snapshot,
          phase: "awaitingAuthentication",
          protection: "blocking",
          sequence: String(Number(snapshot.sequence) + 1),
        };
      },
    };
    Object.defineProperty(window, "__AUTHENTICATION__", { value: control });
    const status = () => ({
      platform: "linux",
      version: "test",
      controllerAvailable: true,
      controllerReachable: true,
      supportedProtocols: ["OpenVPN"],
      unavailableProtocols: [],
      supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
      appRules: null,
      checks: [],
      message: "Experimental Linux lab mode.",
      connection: structuredClone(snapshot),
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
            case "list_profiles":
              return []; // Active authentication survives deletion of the saved profile.
            case "runtime_status":
              control.seenSequence = snapshot.sequence;
              return status();
            case "authentication_prompt": {
              if (
                args.sessionId !== session.id ||
                snapshot.phase !== "awaitingAuthentication"
              )
                throw "Stale session";
              control.reads++;
              const prompt = {
                sessionId: session.id,
                challengeId: `33333333-3333-4333-8333-${String(generation).padStart(12, "0")}`,
                prompt: '<a href="https://invalid">Enter the provider code</a>',
                echo,
                responseRequired: required,
                expiresInMillis: Math.max(1, deadline - Date.now()),
              };
              if (control.delayRead)
                await new Promise<void>((resolve) => release.push(resolve));
              return prompt;
            }
            case "answer_authentication": {
              const input = args.input as AuthenticationResponse;
              if (
                input.sessionId !== session.id ||
                input.challengeId !==
                  `33333333-3333-4333-8333-${String(generation).padStart(12, "0")}`
              )
                throw "Stale challenge";
              if (Date.now() >= deadline || (required && !input.response))
                throw "Expired or missing response";
              control.answers.push(structuredClone(input));
              snapshot = {
                ...snapshot,
                phase: required ? "authenticating" : "connected",
                protection: required ? "blocking" : "enforcing",
                sequence: String(Number(snapshot.sequence) + 1),
              };
              await new Promise((resolve) => setTimeout(resolve, 250));
              if (required) throw "Acknowledgement lost. Check current status.";
              return status();
            }
            case "disconnect_session":
              if (args.sessionId !== session.id) throw "Stale session";
              snapshot = {
                ...snapshot,
                phase: "disconnected",
                session: null,
                protection: "off",
                sequence: String(Number(snapshot.sequence) + 1),
              };
              return status();
            default:
              throw `Unexpected command: ${command}`;
          }
        },
      },
    });
  });
}

test("tray authentication opens the private prompt without sending or replaying a response", async ({
  page,
}) => {
  await fixture(page);
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: "Answer challenge" }),
  ).toBeEnabled();
  const choose = () =>
    page.evaluate(() =>
      window.__QUIT__.tray({
        type: "authentication",
        sessionId: "22222222-2222-4222-8222-222222222222",
      }),
    );
  await choose();
  const dialog = page.getByRole("dialog", { name: "VPN authentication" });
  await expect(dialog).toBeVisible();
  await dialog
    .getByLabel("Response", { exact: true })
    .fill("unsubmitted-tray-response");
  await choose();
  await expect(page.getByRole("alert")).toContainText("Finish or close");
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveValue(
    "unsubmitted-tray-response",
  );
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await choose();
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveValue("");
  expect(await page.evaluate(() => window.__AUTHENTICATION__.answers)).toEqual(
    [],
  );
});

test("private responses clear on close and submit, recover a lost reply, and support a later acknowledgement", async ({
  page,
}) => {
  await fixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Answer challenge" }),
  ).toBeEnabled();
  expect(await page.evaluate(() => window.__AUTHENTICATION__.reads)).toBe(0);
  await page.getByRole("button", { name: "Answer challenge" }).click();
  const dialog = page.getByRole("dialog", { name: "VPN authentication" });
  await expect(
    dialog.getByText('<a href="https://invalid">Enter the provider code</a>', {
      exact: true,
    }),
  ).toBeVisible();
  await expect(dialog.locator("a")).toHaveCount(0);
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveAttribute(
    "type",
    "password",
  );
  await dialog.getByLabel("Response", { exact: true }).fill("discard-on-close");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", { name: "Answer challenge" }).click();
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveValue("");
  await dialog.getByLabel("Response", { exact: true }).fill("synthetic-answer");
  await dialog.getByRole("button", { name: "Send response" }).click();
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveValue("");
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("alert")).toContainText("Acknowledgement lost");
  expect(await page.evaluate(() => window.__AUTHENTICATION__.answers)).toEqual([
    expect.objectContaining({ response: "synthetic-answer" }),
  ]);
  await page.evaluate(() => window.__AUTHENTICATION__.next(false, true));
  await page.getByRole("button", { name: "Answer challenge" }).click();
  await expect(
    dialog.getByText("This prompt only needs your acknowledgement.", {
      exact: false,
    }),
  ).toBeVisible();
  await expect(dialog.locator("input")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(
    await page.evaluate(() =>
      window.__AUTHENTICATION__.answers.map((value) => value.response),
    ),
  ).toEqual(["synthetic-answer", ""]);
});

test("a dismissed late prompt cannot reopen the dialog and expired visible input permits cancellation", async ({
  page,
}) => {
  await fixture(page);
  await page.goto("/");
  await page.evaluate(() => {
    window.__AUTHENTICATION__.delayRead = true;
  });
  await page.getByRole("button", { name: "Answer challenge" }).click();
  const dialog = page.getByRole("dialog", { name: "VPN authentication" });
  await expect(dialog.getByText("Loading the server's prompt…")).toBeVisible();
  await expect
    .poll(() => page.evaluate(() => window.__AUTHENTICATION__.reads))
    .toBeGreaterThan(0);
  await dialog.getByRole("button", { name: "Close dialog" }).click();
  await page.evaluate(() => window.__AUTHENTICATION__.releaseReads());
  await expect(dialog).toHaveCount(0);
  await page.evaluate(() => window.__AUTHENTICATION__.next(true, true, 3000));
  await expect
    .poll(() => page.evaluate(() => window.__AUTHENTICATION__.seenSequence))
    .toBe("2");
  await page.getByRole("button", { name: "Answer challenge" }).click();
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveAttribute(
    "type",
    "text",
  );
  await dialog
    .getByLabel("Response", { exact: true })
    .fill("never-send-expired");
  await expect(
    dialog.getByRole("button", { name: "Send response" }),
  ).toBeDisabled();
  await expect(dialog.getByLabel("Response", { exact: true })).toHaveValue("");
  await expect(
    dialog.getByRole("button", { name: "Cancel connection" }),
  ).toBeEnabled();
  await dialog.getByRole("button", { name: "Cancel connection" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Answer challenge" }),
  ).toHaveCount(0);
  expect(await page.evaluate(() => window.__AUTHENTICATION__.answers)).toEqual(
    [],
  );
});

test("elapsed sleep time clears an unsent response without waiting for the performance clock", async ({
  page,
}) => {
  await fixture(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Answer challenge" }).click();
  const dialog = page.getByRole("dialog", { name: "VPN authentication" });
  const response = dialog.getByLabel("Response", { exact: true });
  await response.fill("discard-after-sleep");
  await page.evaluate(() => {
    const now = Date.now.bind(Date);
    Date.now = () => now() + 121_000;
  });
  await expect(response).toBeDisabled();
  await expect(response).toHaveValue("");
  await expect(
    dialog.getByRole("button", { name: "Send response" }),
  ).toBeDisabled();
  expect(await page.evaluate(() => window.__AUTHENTICATION__.answers)).toEqual(
    [],
  );
  await dialog.getByRole("button", { name: "Cancel connection" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Answer challenge" }),
  ).toHaveCount(0);
});
