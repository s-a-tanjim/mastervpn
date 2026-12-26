import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { EventCallback } from "@tauri-apps/api/event";
import { desktopQuit, quitMessage, watchQuit } from "./quit";
import { QuitContents } from "./QuitDialog";
import { Modal } from "./Modal";
import type { RuntimeStatus } from "./bindings/models";

const native = vi.hoisted(() => ({
  invoke: vi.fn(),
  listen: vi.fn(),
  isTauri: vi.fn(() => true),
}));
vi.mock("@tauri-apps/api/core", () => ({
  invoke: native.invoke,
  isTauri: native.isTauri,
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: native.listen }));
const TOKEN = "33333333-3333-4333-8333-333333333333";
const NEWER = "44444444-4444-4444-8444-444444444444";

function status(): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerReachable: true,
    controllerAvailable: true,
    supportedProtocols: ["OpenVPN"],
    unavailableProtocols: [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    appRules: null,
    checks: [],
    lockdown: null,
    message: "Lab",
    connection: {
      session: {
        id: "secret-session-id",
        profileId: "private-profile-id",
        profileRevision: 1,
      },
      phase: "connected",
      protection: "enforcing",
      cleanupRequired: false,
      sequence: "1",
      retryCount: 0,
      failure: null,
      statistics: null,
      routing: null,
      history: { events: [], truncated: false },
    },
  };
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}
const settle = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};
beforeEach(() => {
  vi.clearAllMocks();
  native.isTauri.mockReturnValue(true);
});

describe("explicit desktop quit", () => {
  it("describes active, waiting, retained and unknown controller state honestly", () => {
    const value = status();
    expect(quitMessage(value)).toContain("continue managing this VPN session");
    expect(quitMessage(value)).not.toContain("will stay connected");
    value.connection!.phase = "disconnecting";
    expect(quitMessage(value)).toContain("continue cleanup");
    value.connection!.phase = "awaitingAuthentication";
    value.connection!.protection = "blocking";
    expect(quitMessage(value)).toContain("until the challenge expires");
    value.connection!.phase = "failed";
    expect(quitMessage(value)).toContain("Traffic may remain blocked");
    value.connection!.protection = "degraded";
    expect(quitMessage(value)).toContain("Traffic may remain blocked");
    value.connection!.protection = "off";
    value.connection!.cleanupRequired = true;
    expect(quitMessage(value)).toContain("retains this session");
    expect(quitMessage(null)).toContain("status is unavailable");
    value.controllerReachable = false;
    expect(quitMessage(value)).toContain("may still have an active session");
    value.controllerReachable = true;
    value.connection = {
      ...value.connection!,
      phase: "disconnected",
      session: null,
      cleanupRequired: false,
    };
    expect(quitMessage(value)).toContain("no active VPN session");
    value.connection.phase = "preparing";
    expect(quitMessage(value)).toContain("has not confirmed");
  });

  it("keeps Stay usable, blocks premature quit and excludes private identifiers", () => {
    const markup = renderToStaticMarkup(
      <QuitContents
        status={status()}
        blocked
        submitting={false}
        error=""
        onStay={() => {}}
        onQuit={() => {}}
      />,
    );
    // Modal focuses data-autofocus after showModal(); the browser test checks focus.
    expect(markup).toMatch(
      /<button[^>]*data-autofocus="true"[^>]*>Stay<\/button>/,
    );
    expect(markup).toMatch(
      /<button[^>]*disabled=""[^>]*>Quit desktop<\/button>/,
    );
    expect(markup).toContain("Session-only profiles and unsaved changes");
    expect(markup).not.toContain("secret-session-id");
    expect(markup).not.toContain("private-profile-id");
    const dialogs = renderToStaticMarkup(
      <>
        <Modal title="Existing form" onClose={() => {}}>
          Form
        </Modal>
        <Modal title="Quit MasterVPN?" onClose={() => {}}>
          Quit
        </Modal>
      </>,
    );
    const ids = [...dialogs.matchAll(/aria-labelledby="([^"]+)"/g)].map(
      (match) => match[1],
    );
    expect(ids).toHaveLength(2);
    expect(new Set(ids).size).toBe(2);
  });

  it("recovers an early close and cleans up the native listener", async () => {
    const unlisten = vi.fn();
    native.listen.mockResolvedValue(unlisten);
    native.invoke.mockResolvedValue(TOKEN);
    const requested = vi.fn(),
      failed = vi.fn();
    const stop = watchQuit(requested, failed);
    await settle();
    expect(requested).toHaveBeenCalledExactlyOnceWith(TOKEN);
    expect(native.listen).toHaveBeenCalledWith(
      "desktop-quit-requested",
      expect.any(Function),
      { target: { kind: "WebviewWindow", label: "main" } },
    );
    expect(native.invoke).toHaveBeenCalledWith("pending_desktop_quit");
    expect(failed).not.toHaveBeenCalled();
    stop();
    expect(unlisten).toHaveBeenCalledOnce();
  });

  it("drops an old startup read after a newer event and all deliveries after unmount", async () => {
    const pending = deferred<string | null>();
    native.listen.mockResolvedValue(vi.fn());
    native.invoke.mockReturnValue(pending.promise);
    const requested = vi.fn();
    const stop = watchQuit(requested, vi.fn());
    await settle();
    const receive = native.listen.mock.calls[0][1] as EventCallback<string>;
    receive({ event: "desktop-quit-requested", id: 1, payload: NEWER });
    pending.resolve(TOKEN);
    await settle();
    expect(requested).toHaveBeenCalledExactlyOnceWith(NEWER);
    receive({
      event: "desktop-quit-requested",
      id: 1,
      payload: "unbounded-or-invalid",
    });
    stop();
    receive({ event: "desktop-quit-requested", id: 1, payload: TOKEN });
    expect(requested).toHaveBeenCalledOnce();
  });

  it("handles disposal during registration, failed registration and browser preview", async () => {
    const registration = deferred<() => void>(),
      unlisten = vi.fn(),
      failed = vi.fn();
    native.listen.mockReturnValue(registration.promise);
    const stop = watchQuit(vi.fn(), failed);
    stop();
    registration.resolve(unlisten);
    await settle();
    expect(unlisten).toHaveBeenCalledOnce();
    expect(native.invoke).not.toHaveBeenCalled();
    native.listen.mockRejectedValue(new Error("native detail"));
    const dispose = watchQuit(vi.fn(), failed);
    await settle();
    expect(failed).toHaveBeenCalledExactlyOnceWith();
    dispose();
    native.isTauri.mockReturnValue(false);
    native.listen.mockClear();
    watchQuit(vi.fn(), failed)();
    expect(native.listen).not.toHaveBeenCalled();
  });

  it("submits only desktop confirmation commands, without disconnecting or replaying credentials", async () => {
    native.invoke.mockResolvedValue(TOKEN);
    await desktopQuit.request();
    await desktopQuit.cancel(TOKEN);
    await desktopQuit.confirm(NEWER);
    expect(native.invoke.mock.calls).toEqual([
      ["request_desktop_quit"],
      ["cancel_desktop_quit", { token: TOKEN }],
      ["confirm_desktop_quit", { token: NEWER }],
    ]);
  });
});
