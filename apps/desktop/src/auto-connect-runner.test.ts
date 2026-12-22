import { afterEach, expect, it, vi } from "vitest";
import type { RuntimeStatus } from "./bindings/models";
import { AutoConnectRunner } from "./auto-connect-runner";
import { ControllerState } from "./controller";

const notify = vi.hoisted(() => vi.fn((_: string) => Promise.resolve()));
const stored = vi.hoisted(() => ({
  block: null as string | null,
  damaged: false,
  hidden: false,
  trusted: false,
}));
vi.mock("./bridge", () => ({
  isDesktop: () => true,
  errorMessage: String,
  backend: {
    autoConnectSettings: () => {
      if (stored.damaged) return Promise.reject(new Error("damaged"));
      return Promise.resolve({
        profileId: "office",
        traffic: "profile",
        destinations: [],
        allowLan: false,
        serverNames: [],
        lookupApproved: false,
        stayOffTrusted: stored.trusted,
        knownVpns: [],
        block: stored.block,
      });
    },
    windowHidden: () => Promise.resolve(stored.hidden),
    networkState: () =>
      Promise.resolve({
        generation: 1,
        name: "Cafe",
        trustBlock: null,
        trusted: stored.trusted,
        trustedNetworks: [],
      }),
    profiles: () => Promise.resolve([{ id: "office" }]),
    notifyAutoConnect: notify,
  },
}));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  notify.mockClear();
  Object.assign(stored, {
    block: null,
    damaged: false,
    hidden: false,
    trusted: false,
  });
});

/** An automatic session that had connected, now failed and blocking. */
const failed: RuntimeStatus = {
  platform: "linux",
  version: "test",
  controllerAvailable: true,
  controllerReachable: true,
  supportedProtocols: ["WireGuard"],
  unavailableProtocols: [],
  supportedFeatures: [],
  appRules: null,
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
  expect(notify.mock.calls).toEqual([["failedBlocking"]]);
  expect(disconnect).not.toHaveBeenCalled();
  expect(connect).not.toHaveBeenCalled();
});

const unused = () => Promise.reject(new Error("unused"));

/** A runner with nothing connected. `dialog`: one is open in the window. */
function idleRunner(dialog = false) {
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {} });
  const idle = structuredClone(failed);
  Object.assign(idle.connection!, {
    session: null,
    phase: "disconnected",
    protection: "off",
  });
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
    busy: (hidden) => dialog && !hidden,
    problem: () => null,
    connect,
    authenticate: () => {},
    failed: report,
  });
  return { runner, connect, report };
}

it("counts a locked keychain as an attempt without reading the profile again", async () => {
  stored.block = "keychainLocked";
  const { runner, connect, report } = idleRunner();
  await runner.wake();
  await runner.wake();
  expect(connect).not.toHaveBeenCalled();
  // The second wake-up waits for the next attempt.
  expect(report).toHaveBeenCalledTimes(1);
});

it("tells once that the stored settings cannot be read", async () => {
  vi.useFakeTimers();
  stored.damaged = true;
  const { runner, connect, report } = idleRunner();
  for (let wakes = 0; wakes < 4; wakes++) {
    await runner.wake();
    vi.advanceTimersByTime(30_000);
  }
  expect(notify.mock.calls).toEqual([["stuck"]]);
  expect(report).toHaveBeenCalledTimes(1);
  expect(connect).not.toHaveBeenCalled();
});

it("waits for an open dialog and tells, but not for one in a hidden window", async () => {
  vi.useFakeTimers();
  const { runner, connect } = idleRunner(true);
  await runner.wake();
  vi.advanceTimersByTime(30_000);
  await runner.wake();
  expect(notify.mock.calls).toEqual([["stuck"]]);
  expect(connect).not.toHaveBeenCalled();
  stored.hidden = true;
  await runner.wake();
  expect(connect).toHaveBeenCalledTimes(1);
});

it("tells once when a trusted network ends the session", async () => {
  vi.stubGlobal("localStorage", { getItem: () => "s1", setItem: () => {} });
  stored.trusted = true;
  let status = structuredClone(failed);
  status.connection!.phase = "connected";
  const runner = new AutoConnectRunner(
    new ControllerState({
      status: () => Promise.resolve(structuredClone(status)),
      connect: unused,
      disconnect: () => {
        status = structuredClone(status);
        Object.assign(status.connection!, {
          session: null,
          phase: "disconnected",
          protection: "off",
        });
        return Promise.resolve(structuredClone(status));
      },
      setLockdown: unused,
      pauseLockdown: unused,
      authentication: unused,
      answerAuthentication: unused,
    }),
  );
  runner.setHost({
    busy: () => false,
    problem: () => null,
    connect: unused,
    authenticate: () => {},
    failed: () => {},
  });
  for (let wakes = 0; wakes < 3; wakes++) await runner.wake();
  expect(notify.mock.calls).toEqual([["trusted"]]);
});
