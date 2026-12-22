import { afterEach, expect, it, vi } from "vitest";
import type { RuntimeStatus } from "./bindings/models";
import { AutoConnectRunner } from "./auto-connect-runner";
import { ControllerState } from "./controller";

const notify = vi.hoisted(() => vi.fn(() => Promise.resolve()));
const stored = vi.hoisted(() => ({ block: null as string | null }));
vi.mock("./bridge", () => ({
  isDesktop: () => true,
  errorMessage: String,
  backend: {
    autoConnectSettings: () =>
      Promise.resolve({
        profileId: "office",
        traffic: "profile",
        destinations: [],
        allowLan: false,
        serverNames: [],
        lookupApproved: false,
        stayOffTrusted: false,
        block: stored.block,
      }),
    networkState: () =>
      Promise.resolve({
        generation: 1,
        name: "Cafe",
        recognised: true,
        trusted: false,
        trustedNetworks: [],
      }),
    profiles: () => Promise.resolve([{ id: "office" }]),
    notifyAutoConnectFailed: notify,
  },
}));
afterEach(() => vi.unstubAllGlobals());

/** An automatic session that had connected, now failed and blocking. */
const failed: RuntimeStatus = {
  platform: "linux",
  version: "test",
  controllerAvailable: true,
  controllerReachable: true,
  supportedProtocols: ["WireGuard"],
  unavailableProtocols: [],
  supportedFeatures: [],
  checks: [],
  message: "Test",
  lockdown: null,
  connection: {
    session: { id: "s1", profileId: "office", profileRevision: 1 },
    phase: "failed",
    protection: "blocking",
    sequence: "3",
    cleanupRequired: false,
    routing: null,
    // Nothing older is known, so the session counts as one that worked.
    history: { events: [], truncated: true },
    retryCount: 0,
    failure: "transport",
    statistics: null,
  },
};

it("notifies once however often the desktop wakes it, and leaves the guard alone", async () => {
  vi.stubGlobal("localStorage", {
    getItem: () => "s1",
    setItem: () => {},
  });
  const disconnect = vi.fn(() => Promise.resolve(failed));
  const unused = () => Promise.reject(new Error("unused"));
  const runner = new AutoConnectRunner(
    new ControllerState({
      status: () => Promise.resolve(structuredClone(failed)),
      connect: unused,
      disconnect,
      setLockdown: unused,
      pauseLockdown: unused,
      authentication: unused,
      answerAuthentication: unused,
    }),
  );
  const connect = vi.fn(() => Promise.resolve("started" as const));
  runner.setHost({
    busy: () => false,
    problem: () => null,
    connect,
    authenticate: () => {},
    failed: () => {},
  });
  for (let wakes = 0; wakes < 3; wakes++) await runner.wake();
  expect(notify.mock.calls).toEqual([[true]]);
  expect(disconnect).not.toHaveBeenCalled();
  expect(connect).not.toHaveBeenCalled();
});

it("counts a locked keychain as an attempt without reading the profile again", async () => {
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {} });
  stored.block = "keychainLocked";
  const idle = structuredClone(failed);
  Object.assign(idle.connection!, {
    session: null,
    phase: "disconnected",
    protection: "off",
  });
  const unused = () => Promise.reject(new Error("unused"));
  const runner = new AutoConnectRunner(
    new ControllerState({
      status: () => Promise.resolve(structuredClone(idle)),
      connect: unused,
      disconnect: unused,
      setLockdown: unused,
      pauseLockdown: unused,
      authentication: unused,
      answerAuthentication: unused,
    }),
  );
  const connect = vi.fn(() => Promise.resolve("started" as const));
  const report = vi.fn();
  runner.setHost({
    busy: () => false,
    problem: () => null,
    connect,
    authenticate: () => {},
    failed: report,
  });
  await runner.wake();
  await runner.wake();
  expect(connect).not.toHaveBeenCalled();
  // The second wake-up waits for the next attempt.
  expect(report).toHaveBeenCalledTimes(1);
});
