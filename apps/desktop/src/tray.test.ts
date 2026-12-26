import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EventCallback } from "@tauri-apps/api/event";
import type {
  ProfileRecord,
  RuntimeStatus,
  TrayAction,
} from "./bindings/models";
import { validateTrayAction, watchTray } from "./tray";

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
const profile: ProfileRecord = {
  id: "profile",
  name: "Office",
  revision: 2,
  storage: "session",
  summary: {
    protocol: "WireGuard",
    addresses: [],
    endpoints: [],
    dnsServers: [],
    routes: [],
    peerCount: 1,
    routing: "full",
    legacyCrypto: false,
    warnings: [],
  },
};
const connect: TrayAction = {
  type: "connect",
  profileId: profile.id,
  profileRevision: 2,
};
const disconnect: TrayAction = {
  type: "disconnect",
  sessionId: "owned-session",
};
function status(active = false): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerAvailable: true,
    controllerReachable: true,
    supportedProtocols: ["WireGuard", "OpenVPN"],
    unavailableProtocols: [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    appRules: null,
    checks: [],
    lockdown: null,
    message: "Test",
    connection: {
      session: active
        ? { id: "owned-session", profileId: profile.id, profileRevision: 2 }
        : null,
      phase: active ? "connected" : "disconnected",
      protection: active ? "enforcing" : "off",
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
  for (let i = 0; i < 8; i++) await Promise.resolve();
};
function notify() {
  const receive = native.listen.mock.calls[0][1] as EventCallback<null>;
  receive({ event: "desktop-tray-action", id: 1, payload: null });
}
beforeEach(() => {
  vi.resetAllMocks();
  native.isTauri.mockReturnValue(true);
  native.listen.mockResolvedValue(vi.fn());
  native.invoke.mockResolvedValue(null);
});

describe("tray intents", () => {
  it("requires the exact saved revision and an idle, capable controller", () => {
    expect(() =>
      validateTrayAction(connect, status(), [profile]),
    ).not.toThrow();
    expect(() => validateTrayAction(connect, status(), [])).toThrow(
      "profile changed",
    );
    expect(() =>
      validateTrayAction(connect, status(), [{ ...profile, revision: 3 }]),
    ).toThrow("profile changed");
    expect(() => validateTrayAction(connect, status(true), [profile])).toThrow(
      "already active",
    );
    const value = status();
    value.supportedProtocols = ["OpenVPN"];
    expect(() => validateTrayAction(connect, value, [profile])).toThrow(
      "does not support WireGuard",
    );
    value.supportedProtocols = ["WireGuard"];
    value.connection!.protection = "blocking";
    expect(() => validateTrayAction(connect, value, [profile])).toThrow(
      "idle connection",
    );
    value.connection!.protection = "off";
    value.connection!.cleanupRequired = true;
    expect(() => validateTrayAction(connect, value, [profile])).toThrow(
      "idle connection",
    );
    value.connection!.cleanupRequired = false;
    value.connection!.phase = "preparing";
    expect(() => validateTrayAction(connect, value, [profile])).toThrow(
      "idle connection",
    );
    expect(() => validateTrayAction(connect, null, [profile])).toThrow(
      "Refresh controller status",
    );
  });

  it("cleans up only the selected session even when its local profile is gone", () => {
    const value = status(true);
    expect(() => validateTrayAction(disconnect, value, [])).not.toThrow();
    value.connection!.phase = "failed";
    value.connection!.protection = "degraded";
    value.connection!.cleanupRequired = true;
    expect(() => validateTrayAction(disconnect, value, [])).not.toThrow();
    value.connection!.session!.id = "replacement-session";
    expect(() => validateTrayAction(disconnect, value, [])).toThrow(
      "session changed",
    );
    value.connection!.session!.id = "owned-session";
    value.connection!.phase = "disconnecting";
    expect(() => validateTrayAction(disconnect, value, [])).toThrow(
      "finish cleanup",
    );
    value.controllerReachable = false;
    expect(() => validateTrayAction(disconnect, value, [])).toThrow(
      "Refresh controller status",
    );
  });

  it("opens authentication only for the currently waiting protected session", () => {
    const action: TrayAction = {
      type: "authentication",
      sessionId: "owned-session",
    };
    const value = status(true);
    expect(() => validateTrayAction(action, value, [])).toThrow(
      "no longer waiting",
    );
    value.connection!.phase = "awaitingAuthentication";
    value.connection!.protection = "blocking";
    expect(() => validateTrayAction(action, value, [])).not.toThrow();
    value.connection!.cleanupRequired = true;
    expect(() => validateTrayAction(action, value, [])).toThrow(
      "no longer waiting",
    );
    value.connection!.cleanupRequired = false;
    value.supportedProtocols = ["WireGuard"];
    expect(() => validateTrayAction(action, value, [])).toThrow(
      "no longer waiting",
    );
  });

  it("drains a startup intent once and never submits a network command", async () => {
    native.invoke.mockResolvedValueOnce(connect);
    const received = vi.fn(),
      failed = vi.fn();
    const stop = watchTray(received, failed);
    await settle();
    expect(received).toHaveBeenCalledExactlyOnceWith(connect);
    expect(native.listen).toHaveBeenCalledWith(
      "desktop-tray-action",
      expect.any(Function),
      { target: { kind: "WebviewWindow", label: "main" } },
    );
    notify();
    notify();
    await settle();
    expect(received).toHaveBeenCalledOnce();
    expect(
      native.invoke.mock.calls.every(
        ([command]) => command === "take_tray_action",
      ),
    ).toBe(true);
    expect(failed).not.toHaveBeenCalled();
    stop();
    expect(await native.listen.mock.results[0].value).toHaveBeenCalledOnce();
  });

  it("coalesces notifications during a slow read without replaying consumed intents", async () => {
    const pending = deferred<TrayAction | null>();
    native.invoke
      .mockReturnValueOnce(pending.promise)
      .mockResolvedValueOnce(disconnect);
    const received = vi.fn();
    const stop = watchTray(received, vi.fn());
    await settle();
    notify();
    notify();
    notify();
    expect(native.invoke).toHaveBeenCalledOnce();
    pending.resolve(connect);
    await settle();
    expect(received.mock.calls).toEqual([[connect], [disconnect]]);
    expect(native.invoke).toHaveBeenCalledTimes(2);
    stop();
  });

  it("discards late reads and unregisters listeners even if disposal precedes registration", async () => {
    const registration = deferred<() => void>(),
      unlisten = vi.fn();
    native.listen.mockReturnValueOnce(registration.promise);
    const received = vi.fn(),
      failed = vi.fn();
    const stop = watchTray(received, failed);
    stop();
    registration.resolve(unlisten);
    await settle();
    expect(unlisten).toHaveBeenCalledOnce();
    expect(native.invoke).not.toHaveBeenCalled();
    const pending = deferred<TrayAction | null>();
    native.invoke.mockReturnValueOnce(pending.promise);
    const dispose = watchTray(received, failed);
    await settle();
    dispose();
    pending.resolve(connect);
    await settle();
    expect(received).not.toHaveBeenCalled();
    expect(failed).not.toHaveBeenCalled();
  });

  it("reports subscription/read failures without forwarding native detail and skips browser preview", async () => {
    const failed = vi.fn();
    native.listen.mockRejectedValueOnce(new Error("private native detail"));
    const stop = watchTray(vi.fn(), failed);
    await settle();
    expect(failed).toHaveBeenCalledExactlyOnceWith();
    stop();
    native.invoke.mockRejectedValueOnce(new Error("private native detail"));
    const dispose = watchTray(vi.fn(), failed);
    await settle();
    expect(failed.mock.calls).toEqual([[], []]);
    dispose();
    native.isTauri.mockReturnValue(false);
    native.listen.mockClear();
    watchTray(vi.fn(), failed)();
    expect(native.listen).not.toHaveBeenCalled();
  });
});
