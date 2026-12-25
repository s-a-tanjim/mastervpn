import { afterEach, expect, it, vi } from "vitest";
import type { ConnectInput } from "./bridge";
import type { RuntimeStatus } from "./bindings/models";
import { AutoConnectRunner } from "./auto-connect-runner";
import { ControllerState } from "./controller";

const notify = vi.hoisted(() => vi.fn((_: string) => Promise.resolve()));
const stored = vi.hoisted(() => ({
  block: null as string | null,
  damaged: false,
  hidden: false,
  trusted: false,
  generation: 1,
  protocol: "OpenVPN",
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
        generation: stored.generation,
        name: "Cafe",
        trustBlock: null,
        trusted: stored.trusted,
        trustedNetworks: [],
      }),
    profiles: () =>
      Promise.resolve([
        { id: "office", revision: 1, summary: { protocol: stored.protocol } },
      ]),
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
    generation: 1,
    protocol: "OpenVPN",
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

const input = (login = {}) =>
  ({
    destinations: [],
    otherVpns: [],
    dns: null,
    domains: null,
    ...login,
  }) as unknown as ConnectInput;

/**
 * A runner whose Connect reaches a controller that starts `s1`, or answers
 * with what `there` shows. `store` is the storage of the app.
 */
function connectingRunner(
  store: Map<string, string>,
  there: RuntimeStatus | null = null,
) {
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, value),
  });
  const event = {
    sequence: "1",
    elapsedMillis: "0",
    unixMillis: null,
    phase: "preparing" as const,
    protection: "off" as const,
    cleanupRequired: false,
    retryCount: 0,
    failure: null,
  };
  let current = structuredClone(failed);
  Object.assign(current.connection!, {
    session: null,
    phase: "disconnected",
    protection: "off",
    failure: null,
  });
  const show = (patch: object) => {
    current = structuredClone(current);
    Object.assign(current.connection!, patch);
  };
  let answer = Promise.resolve();
  const connect = vi.fn(async () => {
    if (there) current = structuredClone(there);
    else
      show({
        session: failed.connection!.session,
        phase: "preparing",
        history: { events: [event], truncated: false },
      });
    const reply = structuredClone(current);
    await answer;
    return reply;
  });
  const controller = new ControllerState({
    status: () => Promise.resolve(structuredClone(current)),
    connect,
    disconnect: unused,
    setLockdown: unused,
    pauseLockdown: unused,
    authentication: unused,
    answerAuthentication: unused,
  });
  const runner = new AutoConnectRunner(controller);
  runner.setHost({
    busy: () => false,
    problem: () => null,
    connect: async (_, { id }) => {
      await runner.send(id, input());
      return "started";
    },
    authenticate: () => {},
    failed: () => {},
  });
  return {
    runner,
    controller,
    connect,
    show,
    hold: (until: Promise<void>) => (answer = until),
  };
}
const rejectedNow = { phase: "failed", failure: "authenticationRejected" };
const gone = { session: null, phase: "disconnected", failure: null };

it("never sends a rejected login again, also after a restart", async () => {
  const store = new Map<string, string>();
  const first = connectingRunner(store);
  await first.runner.wake();
  expect(first.connect).toHaveBeenCalledTimes(1);
  expect(store.get("mastervpn.autoSession")).toBe("s1");
  first.show(rejectedNow);
  await first.runner.wake();
  expect(first.runner.getSnapshot().rejected).toBe("authenticationRejected");
  expect(notify.mock.calls).toEqual([["failed"]]);
  const second = connectingRunner(store);
  await second.runner.wake();
  expect(second.connect).not.toHaveBeenCalled();
  expect(second.runner.getSnapshot().rejected).toBe("authenticationRejected");

  // A login the user types and saves is a new one.
  await second.controller.connect(
    "office",
    input({ username: "u", password: "typed", rememberCredentials: true }),
  );
  expect(second.runner.getSnapshot().rejected).toBeNull();
  // Rejected in turn, it stops auto-connect again.
  second.show(rejectedNow);
  await second.runner.wake();
  expect(second.runner.getSnapshot().rejected).toBe("authenticationRejected");
  second.show({ phase: "connected", failure: null });
  await second.runner.wake();
  expect(second.runner.getSnapshot().rejected).toBeNull();
});

it("leaves a session alone that its own Connect did not make", async () => {
  const there = structuredClone(failed);
  Object.assign(there.connection!, { phase: "connected", failure: null });
  const store = new Map<string, string>();
  const { runner, connect } = connectingRunner(store, there);
  await runner.wake();
  expect(connect).toHaveBeenCalledTimes(1);
  expect(store.has("mastervpn.autoSession")).toBe(false);
});

it("leaves the session to the user who pressed Connect meanwhile", async () => {
  const store = new Map<string, string>();
  const { runner, controller, connect, show, hold } = connectingRunner(store);
  let release = () => {};
  hold(new Promise((resolve) => (release = resolve)));
  const waking = runner.wake();
  await vi.waitFor(() => expect(connect).toHaveBeenCalled());
  await controller.connect("office");
  release();
  await waking;
  expect(connect).toHaveBeenCalledTimes(1);
  expect(store.has("mastervpn.autoSession")).toBe(false);
  // Its refusal still is one of the login saved here.
  show(rejectedNow);
  await runner.wake();
  expect(runner.getSnapshot().rejected).toBe("authenticationRejected");
  show(gone);
  await runner.wake();
  expect(connect).toHaveBeenCalledTimes(1);
});

it("tries a refused IKEv2 sign-in again on another network, not on this one", async () => {
  vi.useFakeTimers();
  stored.protocol = "IKEv2";
  const store = new Map<string, string>();
  const { runner, connect, show } = connectingRunner(store);
  await runner.wake();
  show(rejectedNow);
  await runner.wake();
  expect(runner.getSnapshot().rejected).toBe("authenticationRejected");
  show(gone);
  vi.advanceTimersByTime(3_600_000);
  await runner.wake();
  expect(connect).toHaveBeenCalledTimes(1);
  stored.generation = 2;
  await runner.wake();
  expect(connect).toHaveBeenCalledTimes(2);
  expect(runner.getSnapshot().rejected).toBeNull();
});
