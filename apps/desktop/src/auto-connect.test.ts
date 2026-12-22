import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AutoConnectSettings,
  ConnectionPhase,
  ConnectionSnapshot,
  NetworkState,
  ProfileRecord,
  Protocol,
  RuntimeStatus,
} from "./bindings/models";
import {
  attemptFailed,
  autoConnectInput,
  autoConnectProblem,
  candidateTag,
  connectedMillis,
  decide,
  failureNotice,
  firstChoice,
  freshMemory,
  observeNetwork,
  observeStatus,
  RETRY_DELAYS,
  STABLE_MILLIS,
  trafficOptions,
  type Facts,
  type Memory,
} from "./auto-connect";
import { storeAllowLan } from "./lan-access";
import { storeTrafficChoice } from "./traffic-choice";

const NOW = 1_000_000;
const settings: AutoConnectSettings = {
  profileId: "office",
  traffic: "full",
  destinations: [],
  allowLan: true,
  serverNames: [],
  lookupApproved: false,
  stayOffTrusted: true,
  block: null,
};
const network = (patch: Partial<NetworkState> = {}): NetworkState => ({
  generation: 1,
  name: "Cafe",
  recognised: true,
  trusted: false,
  trustedNetworks: [],
  ...patch,
});

/** History events, 1 s apart unless a time is given. */
function history(
  ...phases: Array<ConnectionPhase | [ConnectionPhase, number]>
) {
  return {
    truncated: false,
    events: phases.map((entry, index) => {
      const [phase, at] = Array.isArray(entry) ? entry : [entry, index * 1000];
      return {
        sequence: String(index),
        elapsedMillis: String(at),
        unixMillis: null,
        phase,
        protection: "off" as const,
        cleanupRequired: false,
        retryCount: 0,
        failure: null,
      };
    }),
  };
}

function status(
  connection: Partial<ConnectionSnapshot> = {},
  lockdown = false,
): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerAvailable: true,
    controllerReachable: true,
    supportedProtocols: ["WireGuard", "OpenVPN"],
    unavailableProtocols: [],
    supportedFeatures: ["lockdown"],
    checks: [],
    message: "Test",
    lockdown: {
      enabled: lockdown,
      allowLan: true,
      pausedSeconds: null,
      enforced: lockdown,
    },
    connection: {
      session: null,
      phase: "disconnected",
      protection: "off",
      sequence: "0",
      cleanupRequired: false,
      routing: null,
      history: history(),
      retryCount: 0,
      failure: null,
      statistics: null,
      ...connection,
    },
  };
}

const session = (phase: ConnectionPhase, patch = {}, lockdown = false) =>
  status(
    {
      session: { id: "s1", profileId: "office", profileRevision: 1 },
      phase,
      ...patch,
    },
    lockdown,
  );
const memory = (patch: Partial<Memory> = {}): Memory => ({
  ...freshMemory(),
  reachable: true,
  ...patch,
});
const auto = { session: { id: "s1", auto: true } };
const manual = { session: { id: "s1", auto: false } };
const unreachable = {
  ...status(),
  controllerReachable: false,
  controllerAvailable: false,
  connection: null,
  lockdown: null,
};
const worked = history("preparing", "connected", "reconnecting", "failed");
const never = history("disconnected", "preparing", "failed");

describe("decide", () => {
  const cases: Array<[string, Partial<Facts>, string]> = [
    // Nothing running: app start, reachable controller, another network.
    ["idle on an untrusted network", {}, "connect ready"],
    ["idle on an unknown network", { network: null }, "connect ready"],
    ["auto-connect off", { settings: null }, "nothing off"],
    ["another operation", { busy: true }, "nothing busy"],
    [
      "gave up while a dialog is open",
      { busy: true, memory: memory({ failures: RETRY_DELAYS.length + 1 }) },
      "nothing gaveUp",
    ],
    ["no status", { status: null }, "nothing unreachable"],
    ["controller not running", { status: unreachable }, "nothing unreachable"],
    [
      "diagnostics-only controller",
      { status: { ...status(), controllerAvailable: false } },
      "nothing unreachable",
    ],
    [
      "profile no longer qualifies",
      { problem: "Password not saved" },
      "nothing problem",
    ],
    [
      "trusted network",
      { network: network({ trusted: true }) },
      "nothing trusted",
    ],
    [
      "trusted network, rule off",
      {
        network: network({ trusted: true }),
        settings: { ...settings, stayOffTrusted: false },
      },
      "connect ready",
    ],
    [
      "trusted network under lockdown",
      { network: network({ trusted: true }), status: status({}, true) },
      "connect ready",
    ],
    ["lockdown on", { status: status({}, true) }, "connect ready"],
    [
      "after the user disconnected",
      { memory: memory({ stopped: true }) },
      "nothing stopped",
    ],
    [
      "after the user disconnected, lockdown on",
      { memory: memory({ stopped: true }), status: status({}, true) },
      "nothing stopped",
    ],
    [
      "retry not due",
      { memory: memory({ failures: 1, retryAt: NOW + 1 }) },
      "nothing waiting",
    ],
    [
      "retry due",
      { memory: memory({ failures: 3, retryAt: NOW }) },
      "connect ready",
    ],
    [
      "attempts used up",
      { memory: memory({ failures: RETRY_DELAYS.length + 1 }) },
      "nothing gaveUp",
    ],
    [
      "cleanup left behind",
      { status: status({ cleanupRequired: true }) },
      "nothing guarded",
    ],
    // A session the user started, of this or another profile.
    [
      "manual session",
      { status: session("connected"), memory: memory(manual) },
      "nothing manual",
    ],
    [
      "manual session on a trusted network",
      {
        status: session("connected"),
        memory: memory(manual),
        network: network({ trusted: true }),
      },
      "nothing manual",
    ],
    [
      "failed manual session",
      { status: session("failed"), memory: memory(manual) },
      "nothing manual",
    ],
    [
      "session never seen before",
      { status: session("connected") },
      "nothing manual",
    ],
    // A session auto-connect started.
    [
      "automatic session",
      { status: session("connected"), memory: memory(auto) },
      "nothing active",
    ],
    [
      "automatic session on a trusted network",
      {
        status: session("connected"),
        memory: memory(auto),
        network: network({ trusted: true }),
      },
      "disconnect trusted",
    ],
    [
      "automatic session on a trusted network under lockdown",
      {
        status: session("connected", {}, true),
        memory: memory(auto),
        network: network({ trusted: true }),
      },
      "nothing active",
    ],
    [
      "already disconnecting",
      {
        status: session("disconnecting"),
        memory: memory(auto),
        network: network({ trusted: true }),
      },
      "nothing active",
    ],
    [
      "failed before it ever connected",
      {
        status: session("failed", { protection: "blocking", history: never }),
        memory: memory({ ...auto, failures: 1, retryAt: NOW }),
      },
      "disconnect retry",
    ],
    [
      "failed, retry not due",
      {
        status: session("failed", { history: never }),
        memory: memory({ ...auto, failures: 1, retryAt: NOW + 1 }),
      },
      "nothing waiting",
    ],
    [
      "failed too often",
      {
        status: session("failed", { history: never }),
        memory: memory({ ...auto, failures: RETRY_DELAYS.length + 1 }),
      },
      "nothing gaveUp",
    ],
    [
      "failed after working: its traffic stays blocked",
      {
        status: session("failed", { protection: "blocking", history: worked }),
        memory: memory(auto),
      },
      "nothing guarded",
    ],
    [
      "failed after working, lockdown keeps blocking",
      {
        status: session(
          "failed",
          { protection: "blocking", history: worked },
          true,
        ),
        memory: memory(auto),
      },
      "disconnect retry",
    ],
    [
      "failed with cleanup left",
      {
        status: session("failed", { cleanupRequired: true, history: never }),
        memory: memory(auto),
      },
      "nothing guarded",
    ],
    [
      "failed session of the profile marked before",
      {
        status: session("failed", { history: never }),
        memory: memory(auto),
        settings: { ...settings, profileId: "other" },
      },
      "nothing active",
    ],
  ];
  it.each(cases)("%s", (_, patch, expected) => {
    const { action, reason } = decide({
      settings,
      problem: null,
      network: network(),
      status: status(),
      memory: memory(),
      busy: false,
      now: NOW,
      ...patch,
    });
    expect(`${action} ${reason}`).toBe(expected);
  });
});

describe("failure notice", () => {
  const spent = RETRY_DELAYS.length + 1;
  const about = (
    before: Memory,
    reason: "guarded" | "gaveUp" | "waiting" | "active",
    current: RuntimeStatus,
  ) => failureNotice(before, { action: "nothing", reason }, current);

  it("comes once per failed session", () => {
    const failed = session("failed", { protection: "blocking" });
    const first = about(memory(auto), "guarded", failed);
    expect(first.notice).toEqual({ blocking: true });
    expect(about(first.memory, "guarded", failed).notice).toBeNull();
    // The same session, now out of attempts because lockdown came on.
    const spentToo = { ...first.memory, failures: spent };
    expect(about(spentToo, "gaveUp", failed).notice).toBeNull();
    const other = structuredClone(failed);
    other.connection!.session!.id = "s2";
    expect(about(first.memory, "guarded", other).notice).not.toBeNull();
  });

  it("comes once per give-up, with or without a session", () => {
    const failed = session("failed");
    const first = about(memory({ failures: spent }), "gaveUp", failed);
    expect(first.notice).toEqual({ blocking: false });
    expect(about(first.memory, "gaveUp", failed).notice).toBeNull();
    expect(about(first.memory, "gaveUp", status()).notice).toBeNull();
    // Another network renewed the attempts, and they were used up again.
    const renewed = about({ ...first.memory, failures: 0 }, "active", status());
    expect(renewed.notice).toBeNull();
    const again = { ...renewed.memory, failures: spent };
    expect(about(again, "gaveUp", status()).notice).not.toBeNull();
  });

  it("says blocked only when the controller reports it", () => {
    const blocking = (current: RuntimeStatus) =>
      about(memory({ failures: spent }), "gaveUp", current).notice?.blocking;
    expect(blocking(status({}, true))).toBe(true);
    expect(blocking(session("failed", { protection: "degraded" }))).toBe(false);
    const paused = status({}, true);
    paused.lockdown!.pausedSeconds = 60;
    expect(blocking(paused)).toBe(false);
  });

  it("stays quiet while auto-connect still acts, and for leftovers without a session", () => {
    expect(about(memory(auto), "waiting", session("failed")).notice).toBeNull();
    const leftover = status({ cleanupRequired: true });
    expect(about(memory(), "guarded", leftover).notice).toBeNull();
  });
});

describe("memory", () => {
  const ended = (before: Partial<Memory>) =>
    observeStatus(memory(before), status(), NOW);

  it("takes the end of any session as the user's, except its own", () => {
    expect(ended(auto).stopped).toBe(true);
    expect(ended(manual).stopped).toBe(true);
    expect(ended({ ...auto, ending: "s1" }).stopped).toBe(false);
    // Lost with a controller that restarted.
    const away = observeStatus(memory(auto), unreachable, NOW);
    expect(observeStatus(away, status(), NOW).stopped).toBe(false);
  });

  it("owns only the sessions it starts or left running", () => {
    const seen = (patch: Partial<Memory>) =>
      observeStatus(memory(patch), session("connected"), NOW).session?.auto;
    expect(seen({})).toBe(false);
    expect(seen({ starting: true })).toBe(true);
    expect(seen({ adopted: "s1" })).toBe(true);
    expect(seen({ adopted: "s0" })).toBe(false);
  });

  it("clears the latch on another network only", () => {
    const stopped = memory({ stopped: true, failures: 4, generation: 1 });
    const same = observeNetwork(stopped, network());
    expect([same.stopped, same.failures]).toEqual([true, 4]);
    expect(observeNetwork(stopped, null)).toEqual(stopped);
    // Losing and regaining the same network renews the attempts, no more.
    const offline = observeNetwork(stopped, network({ name: null }));
    expect(offline.stopped).toBe(true);
    const back = observeNetwork(offline, network());
    expect([back.stopped, back.failures]).toEqual([true, 0]);
    const moved = observeNetwork(stopped, network({ generation: 2 }));
    expect([moved.stopped, moved.failures]).toEqual([false, 0]);
    // The first reading after the start is no move.
    const first = observeNetwork(memory({ stopped: true }), network());
    expect(first.stopped).toBe(true);
  });

  it("counts a failed automatic session once and spaces the attempts", () => {
    const failed = session("failed", { history: never });
    const once = observeStatus(memory(auto), failed, NOW);
    expect([once.failures, once.retryAt]).toEqual([1, NOW + RETRY_DELAYS[0]]);
    expect(observeStatus(once, failed, NOW + 5).failures).toBe(1);
    expect(observeStatus(memory(manual), failed, NOW).failures).toBe(0);
    let next = memory();
    const waits = [0, 1, 2, 3].map(() => {
      next = attemptFailed(next, NOW);
      return next.retryAt - NOW;
    });
    expect(waits).toEqual([...RETRY_DELAYS, RETRY_DELAYS.at(-1)]);
  });

  it("starts the attempts over only after a session that lasted", () => {
    const after = (millis: number) =>
      observeStatus(
        memory({ ...auto, failures: 3 }),
        session("failed", {
          history: history(["connected", 0], ["failed", millis]),
        }),
        NOW,
      ).failures;
    expect(after(STABLE_MILLIS)).toBe(1);
    expect(after(STABLE_MILLIS - 1)).toBe(4);
  });

  it("reads only the latest session from the history", () => {
    expect(connectedMillis(worked)).toBe(1000);
    expect(connectedMillis(never)).toBeNull();
    expect(
      connectedMillis(
        history("connected", ...(["disconnected", "failed"] as const)),
      ),
    ).toBeNull();
    expect(connectedMillis({ ...history("failed"), truncated: true })).toBe(0);
  });
});

const profile = (protocol: Protocol): ProfileRecord => ({
  id: "office",
  name: "Office",
  revision: 3,
  storage: "keychain",
  summary: {
    protocol,
    routing: "full",
    addresses: [],
    endpoints: ["vpn.example.com:51820"],
    dnsServers: [],
    routes: [],
    peerCount: 1,
    warnings: [],
    legacyCrypto: false,
  },
});
const mapped = {
  destinations: ["10.20.0.0/16"],
  domains: { tunnel: ["corp.example.com"], direct: [], fixed: [] },
};

describe("choices", () => {
  const values = new Map<string, string>();
  beforeEach(() =>
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
    }),
  );
  afterEach(() => {
    vi.unstubAllGlobals();
    values.clear();
  });

  it("starts from what the profile last connected with", () => {
    expect(firstChoice(profile("WireGuard"), false)).toEqual({
      profileId: "office",
      traffic: "profile",
      destinations: [],
      allowLan: false,
    });
    storeTrafficChoice("office", "split", "10.20.0.0/16, 10.30.0.0/16");
    storeAllowLan("office", true);
    expect(firstChoice(profile("OpenVPN"), false)).toEqual({
      profileId: "office",
      traffic: "selected",
      destinations: ["10.20.0.0/16", "10.30.0.0/16"],
      allowLan: true,
    });
    expect(firstChoice(profile("OpenVPN"), true).traffic).toBe("map");
  });

  it("offers each protocol its own traffic choices", () => {
    const offered = (protocol: Protocol, onMap = false) =>
      trafficOptions(profile(protocol), onMap).map((option) => option.value);
    expect(offered("WireGuard")).toEqual(["profile"]);
    expect(offered("IKEv2", true)).toEqual(["map", "full", "ipv4"]);
    expect(offered("PPTP")).toEqual(["ipv4"]);
  });

  it("names why a profile cannot connect on its own", () => {
    const problem = (patch: Partial<AutoConnectSettings>, routing = null) =>
      autoConnectProblem(
        { ...settings, ...patch },
        profile("OpenVPN"),
        routing,
        status(),
        null,
      );
    expect(problem({})).toBeNull();
    expect(problem({ block: "passwordNotSaved" })).toBe("Password not saved");
    expect(problem({ block: "keychainLocked" })).toBeNull();
    expect(problem({ serverNames: ["vpn.example.com"] })).toBe(
      "Lookup not allowed",
    );
    expect(problem({ traffic: "map" })).toBe("Not on the routing map");
    expect(autoConnectProblem(settings, undefined, null, status(), null)).toBe(
      "Profile missing",
    );
    expect(
      autoConnectProblem(
        settings,
        profile("OpenVPN"),
        null,
        status(),
        "tailscaleExitNode",
      ),
    ).toBe("Tailscale exit node on");
    expect(candidateTag(null, "L2TP", status())).toBe("Unavailable");
    expect(candidateTag(null, "L2TP", null)).toBeNull();
    expect(candidateTag("sessionOnly", "WireGuard", null)).toBe("Session only");
  });

  it("sends what the Connect dialogs send, with the approval as stored", () => {
    const dns = { split: true, blockAppDns: false, servers: ["10.20.0.53"] };
    const input = (
      protocol: Protocol,
      patch: Partial<AutoConnectSettings>,
      requiresPassword = false,
    ) =>
      autoConnectInput(
        { ...settings, ...patch },
        profile(protocol),
        requiresPassword,
        mapped,
        dns,
        ["tailscale0"],
      );
    expect(input("WireGuard", { traffic: "profile" })).toEqual({
      expectedRevision: 3,
      allowBootstrapDns: false,
      allowLan: true,
      otherVpns: ["tailscale0"],
      destinations: null,
      domains: null,
      dns: { ...dns, servers: [] },
    });
    expect(
      input("OpenVPN", { traffic: "map", lookupApproved: true }, true),
    ).toEqual({
      expectedRevision: 3,
      remote: 0,
      allowBootstrapDns: true,
      allowLan: true,
      otherVpns: ["tailscale0"],
      ...mapped,
      dns,
      username: "",
      password: "",
      response: "",
      rememberCredentials: true,
    });
    const remote = input("PPTP", { traffic: "ipv4" });
    expect(remote).toMatchObject({
      destinations: ["0.0.0.0/0"],
      domains: null,
      rememberCredentials: false,
    });
    expect("remote" in remote || "response" in remote).toBe(false);
  });
});
