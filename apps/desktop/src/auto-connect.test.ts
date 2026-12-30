import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NO_DNS_ROUTES, type ConnectRouting } from "./routing-plan";
import type {
  AutoConnectSettings,
  ConnectionPhase,
  ConnectionSnapshot,
  FailureCode,
  NetworkState,
  ProfileRecord,
  Protocol,
  RuntimeStatus,
} from "./bindings/models";
import {
  HOURLY_ATTEMPTS,
  MAX_UNPROVEN_REFUSALS,
  RETRY_DELAYS,
  ROUND_MILLIS,
  STABLE_MILLIS,
} from "./bindings/models";
import scenarios from "../../../crates/core/src/auto_connect/scenarios.json";
import {
  attemptFailed,
  attemptStarted,
  autoConnectInput,
  autoConnectProblem,
  candidateTag,
  claimSession,
  connectedByHand,
  connectedTime,
  currentSignIns,
  decide,
  failureNotice,
  firstChoice,
  freshMemory,
  isStuck,
  madeSession,
  observeNetwork,
  observeStatus,
  parseSignIns,
  reach,
  rejectionTag,
  STUCK_MILLIS,
  stuckNotice,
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
  knownVpns: [],
  block: null,
};
const network = (patch: Partial<NetworkState> = {}): NetworkState => ({
  generation: 1,
  name: "Cafe",
  trustBlock: null,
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
    appRules: null,
    checks: [],
    message: "Test",
    lockdown: {
      enabled: lockdown,
      allowLan: true,
      pausedSeconds: null,
      enforced: lockdown,
      settingLost: false,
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
  protocols: { office: "OpenVPN" },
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
    expect(first.notice).toEqual("failedBlocking");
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
    expect(first.notice).toEqual("failed");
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
      about(memory({ failures: spent }), "gaveUp", current).notice;
    expect(blocking(status({}, true))).toBe("failedBlocking");
    expect(blocking(session("failed", { protection: "degraded" }))).toBe(
      "failed",
    );
    const paused = status({}, true);
    paused.lockdown!.pausedSeconds = 60;
    expect(blocking(paused)).toBe("failed");
  });

  it("stays quiet while auto-connect still acts, and for leftovers without a session", () => {
    expect(about(memory(auto), "waiting", session("failed")).notice).toBeNull();
    const leftover = status({ cleanupRequired: true });
    expect(about(memory(), "guarded", leftover).notice).toBeNull();
  });
});

describe("stuck notice", () => {
  const stuck = (patch: Partial<Facts>) => {
    const facts: Facts = {
      settings,
      problem: null,
      network: network(),
      status: status(),
      memory: memory(),
      busy: false,
      now: NOW,
      ...patch,
    };
    return isStuck(facts, decide(facts));
  };
  const problem = { problem: "Password not saved" };
  const trusted = network({ trusted: true });

  it.each<[string, Partial<Facts>, boolean]>([
    ["a problem of the profile", problem, true],
    ["the controller is not running", { status: unreachable }, true],
    ["no status at all", { status: null }, true],
    ["a dialog or operation in the way", { busy: true }, true],
    [
      "cleanup left behind",
      { status: status({ cleanupRequired: true }) },
      true,
    ],
    [
      "a failed session that has a problem by now",
      {
        ...problem,
        status: session("failed", { history: never }),
        memory: memory(auto),
      },
      true,
    ],
    [
      "always-on ignores the trusted network",
      { ...problem, network: trusted, status: status({}, true) },
      true,
    ],
    ["about to connect", {}, false],
    ["auto-connect off", { ...problem, settings: null }, false],
    ["a trusted network", { ...problem, network: trusted }, false],
    [
      "a trusted network without the controller",
      { status: unreachable, network: trusted },
      false,
    ],
    [
      "the user disconnected",
      { ...problem, memory: memory({ stopped: true }) },
      false,
    ],
    [
      "a give-up has its own notice",
      { ...problem, memory: memory({ failures: RETRY_DELAYS.length + 1 }) },
      false,
    ],
    ["no network", { ...problem, memory: memory({ online: false }) }, false],
    [
      "a session of the user",
      { status: session("connected"), memory: memory(manual) },
      false,
    ],
    [
      "an automatic session",
      { status: session("connected"), memory: memory(auto) },
      false,
    ],
  ])("%s", (_, patch, expected) => {
    expect(stuck(patch)).toBe(expected);
  });

  it("comes once per stretch and network, after a while", () => {
    let current = memory({ generation: 1, online: true });
    const at = (millis: number, isStuck = true) => {
      const next = stuckNotice(current, isStuck, NOW + millis);
      current = next.memory;
      return next.notice;
    };
    expect(at(0)).toBeNull();
    expect(at(STUCK_MILLIS - 1)).toBeNull();
    expect(at(STUCK_MILLIS)).toBe("stuck");
    expect(at(10 * STUCK_MILLIS)).toBeNull();
    // Cleared, and back.
    expect(at(11 * STUCK_MILLIS, false)).toBeNull();
    expect(at(12 * STUCK_MILLIS)).toBeNull();
    expect(at(13 * STUCK_MILLIS)).toBe("stuck");
    // Another network; reading the same one again changes nothing.
    current = observeNetwork(current, network(), NOW);
    expect(at(20 * STUCK_MILLIS)).toBeNull();
    current = observeNetwork(current, network({ generation: 2 }), NOW);
    expect(at(21 * STUCK_MILLIS)).toBeNull();
    expect(at(22 * STUCK_MILLIS)).toBe("stuck");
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

  it("owns only the sessions it claims or left running", () => {
    const seen = (patch: Partial<Memory>) =>
      observeStatus(memory(patch), session("connected"), NOW);
    expect(seen({}).session?.auto).toBe(false);
    expect(seen({ adopted: "s1" }).session?.auto).toBe(true);
    expect(seen({ adopted: "s0" }).session?.auto).toBe(false);
    expect(claimSession(seen({}), "s1").session?.auto).toBe(true);
    expect(claimSession(seen({}), "s2").session?.auto).toBe(false);
  });

  it("takes only a session at its very start as made by the answered Connect", () => {
    const start = history("disconnected", "preparing");
    expect(madeSession(session("preparing", { history: start }))).toBe("s1");
    expect(madeSession(null)).toBeNull();
    expect(madeSession(status())).toBeNull();
    for (const there of [
      session("connected", { history: worked }),
      session("authenticating", { history: start }),
      session("preparing", { history: history("preparing", "preparing") }),
      session("preparing", { history: start, retryCount: 1 }),
    ])
      expect(madeSession(there)).toBeNull();
  });

  it("clears the latch on another network, and the attempts once per window", () => {
    const stopped = memory({
      stopped: true,
      failures: 4,
      retryAt: NOW + 1,
      roundStart: NOW,
      generation: 1,
    });
    const read = (before: Memory, patch: Partial<NetworkState>, at = NOW) =>
      observeNetwork(before, network(patch), at);
    const later = NOW + ROUND_MILLIS;
    const same = read(stopped, {}, later);
    expect([same.stopped, same.failures]).toEqual([true, 4]);
    expect(observeNetwork(stopped, null, NOW)).toEqual(stopped);
    // However often the network changes within the window.
    let moving = stopped;
    for (let generation = 2; generation < 50; generation++) {
      moving = read(moving, { name: null, generation });
      moving = read(moving, { generation }, later - 1);
    }
    expect([moving.stopped, moving.failures]).toEqual([false, 4]);
    expect(moving.retryAt).toBe(NOW + 1);
    // The change still counts when the window ends.
    const renewed = read(moving, { generation: 49 }, later);
    expect([renewed.failures, renewed.retryAt]).toEqual([0, 0]);
    // Losing and regaining the same network renews the attempts, no more.
    const back = read(read(stopped, { name: null }, later), {}, later);
    expect([back.stopped, back.failures]).toEqual([true, 0]);
    // The first reading after the start is no move.
    expect(read(memory({ stopped: true }), {}).stopped).toBe(true);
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

  it("starts the attempts over only after a session that was connected long enough", () => {
    const after = (...phases: Parameters<typeof history>) =>
      observeStatus(
        memory({ ...auto, failures: 3 }),
        session("failed", { history: history(...phases) }),
        NOW,
      ).failures;
    expect(after(["connected", 0], ["failed", STABLE_MILLIS])).toBe(1);
    expect(after(["connected", 0], ["failed", STABLE_MILLIS - 1])).toBe(4);
    // Time spent reconnecting does not count, separate connected times do.
    expect(
      after(
        ["connected", 0],
        ["reconnecting", 1000],
        ["failed", 2 * STABLE_MILLIS],
      ),
    ).toBe(4);
    expect(
      after(
        ["connected", 0],
        ["reconnecting", STABLE_MILLIS / 2],
        ["connected", STABLE_MILLIS],
        ["failed", STABLE_MILLIS * 1.5],
      ),
    ).toBe(1);
  });

  it("reads only the latest session from the history", () => {
    expect(connectedTime(worked)).toEqual({ connected: true, millis: 1000 });
    const none = { connected: false, millis: 0 };
    expect(connectedTime(never)).toEqual(none);
    const earlier = history("connected", "disconnected", "failed");
    expect(connectedTime(earlier)).toEqual(none);
    // The latest session is there from its start.
    expect(connectedTime({ ...earlier, truncated: true })).toEqual(none);
  });
});

describe("a session that failed while blocking", () => {
  const retries = (from: number) =>
    [0, 1, 2, 3, 4].map((retry): [ConnectionPhase, number] => [
      "reconnecting",
      from + retry * 60_000,
    ]);
  const failed = (events: ReturnType<typeof history>) =>
    session("failed", { protection: "blocking", history: events });
  const judge = (before: Memory, current: RuntimeStatus, now: number) => {
    const seen = observeStatus(before, current, now);
    const decision = decide({
      settings,
      problem: null,
      network: network(),
      status: current,
      memory: seen,
      busy: false,
      now: seen.retryAt,
    });
    const { notice } = failureNotice(seen, decision, current);
    return { memory: seen, reason: decision.reason, notice };
  };

  it("is retried when its server never answered, four attempts in all", () => {
    const silent = failed(
      history(["preparing", 0], ["authenticating", 1000], ...retries(46_000), [
        "failed",
        2 * STABLE_MILLIS,
      ]),
    );
    let before = memory();
    const seen = [1, 2, 3, 4].map((attempt) => {
      const id = `s${attempt}`;
      const current = structuredClone(silent);
      current.connection!.session!.id = id;
      const { memory: after, ...outcome } = judge(
        { ...before, session: { id, auto: true } },
        current,
        NOW * attempt,
      );
      before = after;
      return outcome;
    });
    const retry = { reason: "retry", notice: null };
    expect(seen).toEqual([
      retry,
      retry,
      retry,
      { reason: "gaveUp", notice: "failedBlocking" },
    ]);
  });

  it("keeps its guard once it had connected, however briefly", () => {
    const up = (millis: number) =>
      judge(
        memory({ ...auto, failures: 2 }),
        failed(
          history(
            ["preparing", 0],
            ["connected", 1000],
            ...retries(1000 + millis),
            ["failed", 1000 + millis + 300_000],
          ),
        ),
        NOW,
      );
    const guarded = { reason: "guarded", notice: "failedBlocking" };
    expect(up(360_000)).toMatchObject(guarded);
    expect(up(360_000).memory.failures).toBe(1);
    expect(up(10_000)).toMatchObject(guarded);
    expect(up(10_000).memory.failures).toBe(3);
  });

  it("keeps its guard and its attempts when the start is unknown", () => {
    const events = {
      ...history(...retries(0), ["failed", 2 * STABLE_MILLIS]),
      truncated: true,
    };
    const outcome = judge(
      memory({ ...auto, failures: 2 }),
      failed(events),
      NOW,
    );
    expect(outcome.reason).toBe("guarded");
    expect(outcome.memory.failures).toBe(3);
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
  const dns = {
    split: true,
    blockAppDns: false,
    servers: ["192.0.2.53"],
    ...NO_DNS_ROUTES,
  };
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
    expect(offered("SSTP")).toEqual(["ipv4"]);
    expect(offered("AnyConnect")).toEqual(["full", "ipv4"]);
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
    expect(problem({ block: "damaged" })).toBe("Import again");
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
    expect(
      autoConnectProblem(
        settings,
        profile("OpenVPN"),
        null,
        status(),
        "otherVpnInternet",
      ),
    ).toBe("Other VPN carries Internet");
    expect(candidateTag(null, "L2TP", status())).toBe("Unavailable");
    expect(candidateTag(null, "L2TP", null)).toBeNull();
    expect(candidateTag("sessionOnly", "WireGuard", null)).toBe("Session only");
    expect(problem({ block: "signInNeeded" })).toBe("Sign-in needed");
  });

  it("sends what the Connect dialogs send, with the approval as stored", () => {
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
        true,
      );
    expect(input("WireGuard", { traffic: "profile" })).toEqual({
      expectedRevision: 3,
      allowBootstrapDns: false,
      allowLan: true,
      allowIncoming: true,
      otherVpns: ["tailscale0"],
      appRules: null,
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
      allowIncoming: true,
      otherVpns: ["tailscale0"],
      appRules: null,
      ...mapped,
      dns,
      username: "",
      password: "",
      response: "",
      proxyUsername: "",
      proxyPassword: "",
      rememberCredentials: true,
    });
    const random = profile("OpenVPN");
    random.summary.randomServer = true;
    expect(
      autoConnectInput(settings, random, false, null, dns, [], false),
    ).toMatchObject({ remote: null });
    const remote = input("PPTP", { traffic: "ipv4" });
    expect(remote).toMatchObject({
      destinations: ["0.0.0.0/0"],
      domains: null,
      code: "",
      rememberCredentials: false,
    });
    expect("remote" in remote || "response" in remote).toBe(false);
  });

  it("takes a map of apps alone where the system goes by their packages", () => {
    const apps = ["org.example.maps"];
    const none = { destinations: null, domains: null };
    const alone = { ...none, appRules: "tunnelOnly" as const, apps };
    const map = { ...settings, traffic: "map" as const };
    const problem = (routing: ConnectRouting) =>
      autoConnectProblem(map, profile("WireGuard"), routing, status(), null);
    expect(problem(alone)).toBeNull();
    // A desktop starts its apps itself.
    expect(problem({ ...none, appRules: "tunnelOnly" })).toBe(
      "Not on the routing map",
    );
    const sent = (protocol: Protocol) =>
      autoConnectInput(map, profile(protocol), false, alone, dns, [], false);
    expect(sent("SSTP")).toMatchObject({ destinations: ["0.0.0.0/0"], apps });
    // Its own destinations.
    expect(sent("WireGuard")).toMatchObject({ destinations: null, apps });
  });
});

describe("a refused sign-in", () => {
  const refused = (failure: FailureCode, revision = 1) =>
    session("failed", {
      session: { id: "s1", profileId: "office", profileRevision: revision },
      history: never,
      failure,
    });
  const choose = (before: Memory, now = NOW, current = status()) =>
    decide({
      settings,
      problem: null,
      network: network(),
      status: current,
      memory: before,
      busy: false,
      now,
    });
  const after = (before: Memory, failure: FailureCode) =>
    observeStatus(before, refused(failure), NOW);
  const rejected = after(memory(auto), "authenticationRejected");

  it("stops auto-connect, unlike a failure of the network", () => {
    for (const failure of [
      "authenticationRejected",
      "authenticationExpired",
      "signInRejected",
      "signInTimedOut",
    ] as const) {
      const { signIns } = after(memory(auto), failure);
      expect(signIns.rejected).toEqual({ office: { revision: 1, failure } });
    }
    for (const failure of ["transport", "peerUnreachable"] as const)
      expect(after(memory(auto), failure).signIns.rejected).toEqual({});
    const current = refused("authenticationRejected");
    expect(choose(rejected, NOW + 1e9, current).reason).toBe("rejected");
  });

  it("is seen behind a later failure of the same session", () => {
    const events = history("preparing", "disconnecting", "failed");
    const [first] = events.events;
    const hidden = refused("cleanupIncomplete");
    hidden.connection!.history = {
      ...events,
      events: events.events.map((event) =>
        event === first
          ? event
          : { ...event, failure: "authenticationRejected" as const },
      ),
    };
    expect(
      observeStatus(memory(auto), hidden, NOW).signIns.rejected.office?.failure,
    ).toBe("authenticationRejected");
  });

  it("holds on other networks, over time and across a restart", () => {
    let moved = { ...rejected, session: null };
    for (let generation = 2; generation < 9; generation++)
      moved = {
        ...observeNetwork(moved, network({ generation }), NOW + 1e9),
        session: null,
      };
    expect(choose(moved, NOW + 1e9).reason).toBe("rejected");
    const text = JSON.stringify(rejected.signIns);
    const restarted = { ...freshMemory(null, parseSignIns(text)) };
    expect(choose(restarted).reason).toBe("rejected");
  });

  it("holds when a network then refuses something else", () => {
    const later = refused("certificateRejected");
    later.connection!.session!.id = "s2";
    const again = observeStatus({ ...rejected, byHand: "s2" }, later, NOW);
    const moved = observeNetwork(
      { ...again, generation: 1 },
      network({ generation: 2 }),
      NOW,
    );
    expect(moved.signIns.rejected.office).toEqual({
      revision: 1,
      failure: "authenticationRejected",
    });
  });

  it("ends with a login or session of the user, or an edited profile", () => {
    const idle = { ...rejected, session: null };
    const typed = connectedByHand(idle, "office", "s2", true);
    expect(typed.signIns.rejected).toEqual({});
    const unsaved = connectedByHand(idle, "office", "s1", false);
    expect(unsaved.signIns.rejected).not.toEqual({});
    const connected = session("connected");
    expect(observeStatus(unsaved, connected, NOW).signIns.rejected).toEqual({});
    // Someone else's session says nothing about this login.
    expect(observeStatus(idle, connected, NOW).signIns.rejected).not.toEqual(
      {},
    );
    const profiles = (revision: number) => [{ id: "office", revision }];
    const kept = (revision: number) =>
      currentSignIns(idle.signIns, profiles(revision), NOW).rejected;
    expect(kept(1)).toEqual(idle.signIns.rejected);
    expect(kept(2)).toEqual({});
    expect(currentSignIns(idle.signIns, [], NOW).rejected).toEqual({});
  });

  it("is not taken from a session of another user", () => {
    const seen = after(memory(manual), "authenticationRejected");
    expect(seen.signIns.rejected).toEqual({});
    const own = after(
      memory({ ...manual, byHand: "s1" }),
      "authenticationRejected",
    );
    expect(own.signIns.rejected).not.toEqual({});
  });

  it("is told once and is no stuck profile", () => {
    const current = refused("authenticationRejected");
    const facts = {
      settings,
      problem: "Password not saved",
      network: network(),
      status: status(),
      memory: { ...rejected, session: null },
      busy: false,
      now: NOW,
    };
    expect(isStuck(facts, decide(facts))).toBe(false);
    const decision = choose(rejected, NOW, current);
    const first = failureNotice(rejected, decision, current);
    expect(first.notice).toBe("failed");
    expect(failureNotice(first.memory, decision, current).notice).toBeNull();
  });

  it("has a tag", () => {
    expect(rejectionTag("authenticationRejected")).toBe("Sign-in rejected");
    expect(rejectionTag("certificateRejected")).toBe("Certificate rejected");
    expect(rejectionTag("signInTimedOut")).toBe("Sign-in timed out");
  });

  it("limits the attempts within an hour whatever the network does", () => {
    const hour = 3_600_000;
    let tried = memory();
    for (let attempt = 0; attempt < HOURLY_ATTEMPTS; attempt++) {
      expect(choose(tried).action).toBe("connect");
      tried = attemptStarted(tried, "office", NOW + attempt);
    }
    expect(choose(tried, NOW + 100).reason).toBe("gaveUp");
    expect(choose(tried, NOW + hour).action).toBe("connect");
    // Setting the clock back frees nothing and does not block for longer.
    const profiles = [{ id: "office", revision: 1 }];
    const back = currentSignIns(tried.signIns, profiles, NOW - 5 * hour);
    expect(back.attempts.office).toHaveLength(HOURLY_ATTEMPTS);
    expect(
      currentSignIns(back, profiles, NOW - 4 * hour).attempts.office,
    ).toEqual([]);
  });

  it("reads damaged storage as far as it goes", () => {
    const none = { rejected: {}, refusals: {}, attempts: {} };
    for (const text of [
      null,
      "",
      "{",
      "null",
      "1",
      '"x"',
      "[]",
      '{"rejected":1}',
    ])
      expect(parseSignIns(text)).toEqual(none);
    const mixed = {
      rejected: {
        office: { revision: 1, failure: "signInRejected" },
        a: null,
        b: { revision: 1, failure: "toString" },
        c: { failure: "signInRejected" },
      },
      refusals: {
        office: { revision: 1, session: "s1", unproven: 2 },
        a: null,
        b: { revision: 1, session: "s1", unproven: "2" },
        c: { revision: 1, unproven: 2 },
      },
      attempts: { office: [1, "2", null], a: 5 },
    };
    expect(parseSignIns(JSON.stringify(mixed))).toEqual({
      rejected: { office: mixed.rejected.office },
      refusals: { office: mixed.refusals.office },
      attempts: { office: [1] },
    });
  });
});

describe("a refusal anyone on the network path can send", () => {
  /** An app that meets networks, one after the other, that refuse `failure`. */
  function app(protocol: Protocol, failure: FailureCode) {
    let now = NOW;
    let generation = 1;
    let sessions = 0;
    let current = memory({ protocols: { office: protocol }, generation });
    let shown = status();
    const see = (next: RuntimeStatus) => {
      shown = next;
      current = observeStatus(current, shown, now);
    };
    const decision = () =>
      decide({
        settings,
        problem: null,
        network: network({ generation }),
        status: shown,
        memory: current,
        busy: false,
        now,
      });
    const start = (phase: ConnectionPhase, patch = {}) =>
      see(
        session(phase, {
          session: {
            id: `s${sessions}`,
            profileId: "office",
            profileRevision: 1,
          },
          ...patch,
        }),
      );
    const self = {
      reason: () => decision().reason,
      rejected: () => current.signIns.rejected.office,
      sessions: () => sessions,
      /** Wakes up until auto-connect has nothing to do for `millis`. */
      run(millis: number) {
        for (const end = now + millis; now < end; now += 30_000) {
          if (decision().action === "disconnect") {
            current = { ...current, ending: current.session!.id };
            see(status());
          }
          if (decision().action !== "connect") continue;
          current = attemptStarted(current, "office", now);
          sessions++;
          start("preparing");
          current = claimSession(current, `s${sessions}`);
          // Seen again and again while it stays failed.
          for (let seen = 0; seen < 3; seen++)
            start("failed", { failure, history: never });
        }
        return self;
      },
      move() {
        generation++;
        current = observeNetwork(current, network({ generation }), now);
        return self;
      },
      unknownNetwork() {
        current = observeNetwork(current, null, now);
        current = observeNetwork(
          current,
          network({ generation, name: null }),
          now,
        );
        current = observeNetwork(current, network({ generation }), now);
        return self;
      },
      restart() {
        const signIns = parseSignIns(JSON.stringify(current.signIns));
        current = memory({
          signIns,
          protocols: { office: protocol },
          adopted: `s${sessions}`,
        });
        see(shown);
        generation = 1;
        current = observeNetwork(current, network({ generation }), now);
        return self;
      },
      connectByHand() {
        see(status());
        sessions++;
        current = connectedByHand(current, "office", `s${sessions}`, false);
        start("connected");
        current = { ...current, ending: `s${sessions}` };
        see(status());
        return self;
      },
    };
    return self;
  }
  const HOUR = 3_600_000;

  it("is told from one the proven server sent", () => {
    for (const protocol of [
      "OpenVPN",
      "SSTP",
      "AnyConnect",
      "GlobalProtect",
      "Fortinet",
    ] as const) {
      expect(reach(protocol, "proxyAuthenticationRejected")).toBe("stopHere");
      expect(reach(protocol, "authenticationRejected")).toBe("stop");
      expect(reach(protocol, "certificateRejected")).toBe("stopHere");
    }
    for (const protocol of ["IKEv2", "PPTP", "L2TP"] as const) {
      expect(reach(protocol, "authenticationRejected")).toBe("stopHere");
      expect(reach(protocol, "certificateRejected")).toBe("stopHere");
      expect(reach(protocol, "peerUnreachable")).toBe("retry");
    }
  });

  it.each([
    ["IKEv2", "authenticationRejected"],
    ["PPTP", "authenticationRejected"],
    ["L2TP", "authenticationRejected"],
    ["OpenVPN", "proxyAuthenticationRejected"],
    ["IKEv2", "certificateRejected"],
    ["SSTP", "certificateRejected"],
    ["AnyConnect", "certificateRejected"],
  ] as const)("stops %s after %s on that network only", (protocol, failure) => {
    const user = app(protocol, failure).run(2 * HOUR);
    expect(user.sessions()).toBe(1);
    expect(user.reason()).toBe("rejected");
    // A network that cannot be read is not another one.
    expect(user.unknownNetwork().run(HOUR).sessions()).toBe(1);
    expect(user.move().run(HOUR).sessions()).toBe(2);
    expect(user.reason()).toBe("rejected");
  });

  it.each(["OpenVPN", "SSTP", "AnyConnect"] as const)(
    "is none for %s, whose sign-in is sent once",
    (protocol) => {
      const user = app(protocol, "authenticationRejected").run(HOUR);
      expect(user.move().run(HOUR).restart().run(HOUR).sessions()).toBe(1);
    },
  );

  it.each([
    ["IKEv2", "authenticationRejected"],
    ["PPTP", "authenticationRejected"],
    ["L2TP", "authenticationRejected"],
    ["OpenVPN", "proxyAuthenticationRejected"],
  ] as const)(
    "lets %s send the password three times in all after %s, whatever the network and the app do",
    (protocol, failure) => {
      const flapping = app(protocol, failure);
      for (let moves = 0; moves < 1000; moves++) flapping.run(30_000).move();
      expect(flapping.sessions()).toBe(MAX_UNPROVEN_REFUSALS);
      expect(flapping.reason()).toBe("rejected");
      expect(flapping.rejected()).toEqual({
        revision: 1,
        failure,
      });

      const restarting = app(protocol, failure);
      for (let starts = 0; starts < 50; starts++)
        restarting.run(HOUR).restart();
      expect(restarting.sessions()).toBe(MAX_UNPROVEN_REFUSALS);
    },
  );

  it("counts one refused session once, also across a restart", () => {
    const user = app("IKEv2", "authenticationRejected").run(30_000);
    for (let starts = 0; starts < 5; starts++) user.restart();
    expect(user.sessions()).toBe(1);
    expect(user.reason()).not.toBe("rejected");
  });

  it("starts the count over once the profile connected", () => {
    const user = app("IKEv2", "authenticationRejected");
    user.run(HOUR).move().run(HOUR).connectByHand();
    expect(user.rejected()).toBeUndefined();
    const before = user.sessions();
    for (let networks = 0; networks < 6; networks++) user.move().run(HOUR);
    expect(user.sessions() - before).toBe(MAX_UNPROVEN_REFUSALS);
  });

  it("keeps the waits and the hourly limit for a refused certificate", () => {
    const user = app("SSTP", "certificateRejected");
    for (let moves = 0; moves < 120; moves++) user.run(30_000).move();
    expect(user.sessions()).toBeGreaterThan(MAX_UNPROVEN_REFUSALS);
    expect(user.sessions()).toBeLessThanOrEqual(HOURLY_ATTEMPTS);
    expect(user.rejected()?.hereOnly ?? true).toBe(true);
  });

  it("waits for the protocol of its profile", () => {
    const failed = session("failed", {
      failure: "authenticationRejected",
      history: never,
    });
    const early = observeStatus(
      memory({ ...auto, protocols: {} }),
      failed,
      NOW,
    );
    expect(early.signIns.rejected).toEqual({});
    const known = { ...early, protocols: { office: "IKEv2" as const } };
    expect(observeStatus(known, failed, NOW).signIns.rejected.office).toEqual({
      revision: 1,
      failure: "authenticationRejected",
      hereOnly: true,
    });
  });
});

describe("the rules a phone follows without a window", () => {
  it.each(scenarios.refusals)(
    "agree on $protocol after $failures",
    ({ protocol, failures, stops }) => {
      let current = memory({
        protocols: { office: protocol as Protocol },
      });
      failures.forEach((failure, index) => {
        const id = `s${index}`;
        const failed = status({
          session: { id, profileId: "office", profileRevision: 1 },
          phase: "failed",
          failure: failure as FailureCode,
        });
        current = { ...current, byHand: id };
        current = observeStatus(
          observeStatus(current, failed, NOW),
          failed,
          NOW,
        );
      });
      const rejection = current.signIns.rejected.office;
      const reached = !rejection
        ? "retry"
        : rejection.hereOnly
          ? "stopHere"
          : "stop";
      expect(reached).toBe(stops);
    },
  );

  type Phases = Array<[ConnectionPhase, number]>;
  const phasesOf = (phases: Array<Array<string | number>>) =>
    history(...(phases as Phases));

  it.each(scenarios.sessions)(
    "agree on what stays after $phases with $protection",
    ({ phases, protection, guarded, ...rest }) => {
      const failed = session(
        "failed",
        {
          protection,
          cleanupRequired: rest.cleanupRequired ?? false,
          history: {
            ...phasesOf(phases),
            truncated: rest.truncated ?? false,
          },
        },
        rest.lockdown,
      );
      const decision = decide({
        settings,
        problem: null,
        network: network(),
        status: failed,
        memory: memory({ session: { id: "s1", auto: true } }),
        busy: false,
        now: NOW,
      });
      expect(decision.reason === "guarded").toBe(guarded);
    },
  );

  it.each(scenarios.made)(
    "agree on whose session answers a Connect after $phases",
    ({ phases, made, retryCount }) => {
      const phase = (phases.at(-1)?.[0] ?? "preparing") as ConnectionPhase;
      const reply = session(phase, {
        retryCount: retryCount ?? 0,
        history: phasesOf(phases),
      });
      expect(madeSession(reply) !== null).toBe(made);
    },
  );

  type Step =
    | "connected"
    | "edit"
    | "move"
    | "restart"
    | {
        failed: {
          failure: FailureCode;
          earlier?: FailureCode;
          connectedMillis?: number;
          revision?: number;
        };
      }
    | { attempts: number }
    | { minutes: number }
    | { expect: "ready" | "held" | "rejected" | "rejectedHere" };

  it.each(scenarios.runs)("agree that $name", ({ protocol, steps }) => {
    const protocols = { office: protocol as Protocol };
    let now = 100 * 3_600_000;
    let revision = 1;
    let generation = 1;
    let current = memory({ protocols, generation });
    /** Sees an automatic session, and that it is gone, as the runner does. */
    const see = (
      id: string,
      phase: ConnectionPhase,
      patch: Partial<ConnectionSnapshot>,
    ) => {
      current = { ...current, session: { id, auto: true } };
      const shown = status({
        session: { id, profileId: "office", profileRevision: revision },
        phase,
        ...patch,
      });
      for (let seen = 0; seen < 2; seen++)
        current = observeStatus(current, shown, now);
      current = { ...current, session: null };
    };
    const outcome = () => {
      current = observeNetwork(current, network({ generation }), now);
      const { reason } = decide({
        settings,
        problem: null,
        network: network({ generation }),
        status: status(),
        memory: current,
        busy: false,
        now,
      });
      if (reason === "ready") return "ready";
      if (reason === "waiting" || reason === "gaveUp") return "held";
      expect(reason).toBe("rejected");
      return current.signIns.rejected.office.hereOnly
        ? "rejectedHere"
        : "rejected";
    };
    (steps as Step[]).forEach((step, index) => {
      const id = `s${index}`;
      if (step === "connected") see(id, "connected", {});
      else if (step === "edit") revision++;
      else if (step === "move") {
        generation++;
        current = observeNetwork(current, network({ generation }), now);
      } else if (step === "restart") {
        const signIns = parseSignIns(JSON.stringify(current.signIns));
        current = memory({ signIns, protocols, generation });
      } else if ("failed" in step) {
        const { failure, earlier, connectedMillis } = step.failed;
        const before = history(
          [connectedMillis ? "connected" : "authenticating", 0],
          ["failed", connectedMillis ?? 1],
        );
        see(id, "failed", {
          session: {
            id,
            profileId: "office",
            profileRevision: step.failed.revision ?? revision,
          },
          failure,
          history: {
            ...before,
            events: before.events.map((event, at) =>
              at === 0 ? { ...event, failure: earlier ?? null } : event,
            ),
          },
        });
      } else if ("attempts" in step) {
        for (let attempt = 0; attempt < step.attempts; attempt++)
          current = attemptStarted(current, "office", now);
      } else if ("minutes" in step) now += Math.round(step.minutes * 60_000);
      else expect([index, outcome()]).toEqual([index, step.expect]);
      const signIns = currentSignIns(
        current.signIns,
        [{ id: "office", revision }],
        now,
      );
      current = { ...current, signIns };
    });
  });
});
