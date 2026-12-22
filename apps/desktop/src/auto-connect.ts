import type {
  AutoConnectBlock,
  AutoConnectInput,
  AutoConnectNotice,
  AutoConnectSettings,
  AutoConnectTraffic,
  ConnectionHistory,
  FailureCode,
  DnsChoice,
  NetworkState,
  ProfileRecord,
  Protocol,
  RuntimeStatus,
  TrustBlock,
} from "./bindings/models";
import type { ConnectInput } from "./bridge";
import { standingGuard, unavailableReason, unavailableTag } from "./connection";
import { loadAllowLan } from "./lan-access";
import type { ConnectRouting } from "./routing-plan";
import { settingsList } from "./ProfileEditor";
import { carriesIpv6 } from "./profile";
import { loadTrafficChoice } from "./traffic-choice";

/** Waits before the second, third and fourth attempt; there is no fifth. */
export const RETRY_DELAYS = [30_000, 120_000, 300_000];
/** A session that was connected this long in all starts the attempts over when it fails. */
export const STABLE_MILLIS = 300_000;
/** Not being able to act for this long is told; a wake-up comes every 30 s. */
export const STUCK_MILLIS = 25_000;

/** What earlier wake-ups left. Kept until the app quits. */
export type Memory = {
  /** The user ended a session: wait for the next login or another network. */
  stopped: boolean;
  /** The session last seen, and whether auto-connect started it. */
  session: { id: string; auto: boolean } | null;
  /** The automatic session an earlier run of the app left. */
  adopted: string | null;
  /** A new session is being started automatically. */
  starting: boolean;
  /** The session auto-connect is ending; its end is not the user's. */
  ending: string | null;
  reachable: boolean;
  failures: number;
  retryAt: number;
  failedSession: string | null;
  generation: number | null;
  online: boolean | null;
  /** The failed session, and the give-up, the user was notified of. */
  notifiedSession: string | null;
  notifiedGiveUp: boolean;
  /** Since when auto-connect cannot act, and whether the user was notified. */
  stuckSince: number | null;
  notifiedStuck: boolean;
};

export const freshMemory = (adopted: string | null = null): Memory => ({
  stopped: false,
  session: null,
  adopted,
  starting: false,
  ending: null,
  reachable: false,
  failures: 0,
  retryAt: 0,
  failedSession: null,
  generation: null,
  online: null,
  notifiedSession: null,
  notifiedGiveUp: false,
  stuckSince: null,
  notifiedStuck: false,
});

/**
 * Whether the latest session was ever connected, and for how long in all.
 * Only `connected` proves it: the controller also reports `reconnecting`
 * while it retries a first connection that never came up. When the start of
 * the session fell out of the history nobody can tell, so the session counts
 * as one that was up, which keeps its guard, but not for any length of time,
 * which keeps the attempts counted.
 */
export function connectedTime(history: ConnectionHistory): {
  connected: boolean;
  millis: number;
} {
  const { events } = history;
  const before = events.map(({ phase }) => phase).lastIndexOf("disconnected");
  const own = events.slice(before + 1);
  let millis = 0;
  own.forEach(({ phase, elapsedMillis }, index) => {
    const next = own[index + 1];
    if (phase === "connected" && next)
      millis += Number(next.elapsedMillis) - Number(elapsedMillis);
  });
  return {
    connected:
      own.some(({ phase }) => phase === "connected") ||
      (before < 0 && history.truncated),
    millis,
  };
}

/** One more attempt did not work out. */
export function attemptFailed(memory: Memory, now: number): Memory {
  const failures = memory.failures + 1;
  const delay = RETRY_DELAYS[Math.min(failures, RETRY_DELAYS.length) - 1];
  return { ...memory, failures, retryAt: now + delay };
}

export function observeStatus(
  memory: Memory,
  status: RuntimeStatus | null,
  now: number,
): Memory {
  const connection = status?.controllerReachable ? status.connection : null;
  if (!connection) return { ...memory, reachable: false };
  let next: Memory = { ...memory, reachable: true };
  const current = connection.session?.id;
  if (next.session && next.session.id !== current) {
    // A session that went away with its controller was not ended by the user.
    if (memory.reachable && next.ending !== next.session.id)
      next.stopped = true;
    next.session = null;
    next.ending = null;
  }
  if (current && !next.session)
    next.session = {
      id: current,
      auto: next.starting || next.adopted === current,
    };
  if (
    next.session?.auto &&
    connection.phase === "failed" &&
    next.failedSession !== current
  ) {
    if (connectedTime(connection.history).millis >= STABLE_MILLIS)
      next.failures = 0;
    next = { ...attemptFailed(next, now), failedSession: current! };
  }
  return next;
}

export function observeNetwork(
  memory: Memory,
  network: NetworkState | null,
): Memory {
  if (!network) return memory;
  if (network.name === null) return { ...memory, online: false };
  const moved =
    memory.generation !== null && memory.generation !== network.generation;
  const again = moved || memory.online === false;
  return {
    ...memory,
    generation: network.generation,
    online: true,
    stopped: memory.stopped && !moved,
    failures: again ? 0 : memory.failures,
    retryAt: again ? 0 : memory.retryAt,
    stuckSince: moved ? null : memory.stuckSince,
    notifiedStuck: moved ? false : memory.notifiedStuck,
  };
}

export type Facts = {
  settings: AutoConnectSettings | null;
  /** Why the profile cannot connect on its own right now. */
  problem: string | null;
  /** Null when it could not be read: such a network is not trusted. */
  network: NetworkState | null;
  status: RuntimeStatus | null;
  memory: Memory;
  /** Another operation or an open dialog. */
  busy: boolean;
  now: number;
};

export type Decision = {
  action: "connect" | "disconnect" | "nothing";
  reason:
    | "off"
    | "busy"
    | "unreachable"
    | "manual"
    | "active"
    | "trusted"
    | "stopped"
    /** Traffic of a session that worked stays blocked until the user acts. */
    | "guarded"
    | "gaveUp"
    | "waiting"
    | "retry"
    | "problem"
    | "ready";
};

/** Whether this is a trusted network that keeps the VPN off. */
export const staysOff = (
  settings: AutoConnectSettings,
  network: NetworkState | null,
  status: RuntimeStatus | null,
) =>
  settings.stayOffTrusted &&
  network?.trusted === true &&
  // Always-on wins over trusted networks.
  status?.lockdown?.enabled !== true;

/** The whole rule: what auto-connect does about these facts. */
export function decide(facts: Facts): Decision {
  const decision = rule(facts);
  // Only acting waits; that nothing is left to do holds either way.
  return facts.busy && decision.action !== "nothing"
    ? { action: "nothing", reason: "busy" }
    : decision;
}

function rule(facts: Facts): Decision {
  const { settings, network, status, memory, now } = facts;
  const nothing = (reason: Decision["reason"]): Decision => ({
    action: "nothing",
    reason,
  });
  const connection = status?.connection;
  if (!settings) return nothing("off");
  if (!status?.controllerReachable || !status.controllerAvailable)
    return nothing("unreachable");
  if (!connection) return nothing("unreachable");
  const lockdown = status.lockdown?.enabled === true;
  const trusted = staysOff(settings, network, status);
  const limit = (): Decision | null => {
    if (memory.stopped) return nothing("stopped");
    if (memory.failures > RETRY_DELAYS.length) return nothing("gaveUp");
    return now < memory.retryAt ? nothing("waiting") : null;
  };

  if (connection.session) {
    const auto =
      memory.session?.id === connection.session.id && memory.session.auto;
    if (!auto) return nothing("manual");
    if (connection.phase === "disconnecting") return nothing("active");
    if (trusted) return { action: "disconnect", reason: "trusted" };
    if (
      connection.phase !== "failed" ||
      connection.session.profileId !== settings.profileId
    )
      return nothing("active");
    // Without lockdown, clearing a session that worked would let its traffic
    // out until the next one is up.
    const holds =
      connection.protection !== "off" &&
      !lockdown &&
      connectedTime(connection.history).connected;
    if (connection.cleanupRequired || holds) return nothing("guarded");
    if (facts.problem) return nothing("problem");
    return limit() ?? { action: "disconnect", reason: "retry" };
  }
  if (connection.phase !== "disconnected") return nothing("active");
  if (connection.cleanupRequired) return nothing("guarded");
  if (trusted) return nothing("trusted");
  if (facts.problem) return nothing("problem");
  return limit() ?? { action: "connect", reason: "ready" };
}

/**
 * Whether to notify the user that nothing more happens without them, once
 * for a failed session and once for a give-up. "failedBlocking" only when the
 * controller reports it.
 */
export function failureNotice(
  memory: Memory,
  { reason }: Decision,
  status: RuntimeStatus | null,
): { memory: Memory; notice: AutoConnectNotice | null } {
  const next: Memory = {
    ...memory,
    notifiedGiveUp:
      memory.notifiedGiveUp && memory.failures > RETRY_DELAYS.length,
  };
  const connection = status?.connection;
  const session = connection?.session?.id ?? null;
  const due =
    session !== null && next.notifiedSession === session
      ? false
      : reason === "gaveUp"
        ? !next.notifiedGiveUp
        : reason === "guarded" && session !== null;
  if (!due) return { memory: next, notice: null };
  next.notifiedSession = session;
  next.notifiedGiveUp ||= reason === "gaveUp";
  return {
    memory: next,
    notice:
      connection?.protection === "blocking" ||
      standingGuard(status)?.state === "blocking"
        ? "failedBlocking"
        : "failed",
  };
}

/**
 * Whether something keeps auto-connect from acting that only the user can
 * clear. What the user chose (a trusted network, a disconnect, a session of
 * their own), what has a notice already and a computer without a network do
 * not count.
 */
export function isStuck(
  { settings, network, status, memory }: Facts,
  { reason }: Decision,
): boolean {
  if (
    !settings ||
    memory.stopped ||
    memory.failures > RETRY_DELAYS.length ||
    memory.online === false ||
    memory.session?.auto === false ||
    staysOff(settings, network, status)
  )
    return false;
  return (
    reason === "busy" ||
    reason === "problem" ||
    reason === "unreachable" ||
    // What an earlier session left behind.
    (reason === "guarded" && !status?.connection?.session)
  );
}

/** Whether to notify now: once each time it has been stuck for a while. */
export function stuckNotice(
  memory: Memory,
  stuck: boolean,
  now: number,
): { memory: Memory; notice: AutoConnectNotice | null } {
  if (!stuck)
    return {
      memory: { ...memory, stuckSince: null, notifiedStuck: false },
      notice: null,
    };
  const stuckSince = memory.stuckSince ?? now;
  const due = !memory.notifiedStuck && now - stuckSince >= STUCK_MILLIS;
  return {
    memory: {
      ...memory,
      stuckSince,
      notifiedStuck: memory.notifiedStuck || due,
    },
    notice: due ? "stuck" : null,
  };
}

/** Why a profile cannot be picked, as a tag. */
export function candidateTag(
  block: AutoConnectBlock | null,
  protocol: Protocol,
  status: RuntimeStatus | null,
): string | null {
  switch (block) {
    case "sessionOnly":
      return "Session only";
    case "passwordNotSaved":
      return "Password not saved";
    case "unsupported":
      return "Unsupported";
    case "keychainLocked":
      return "Keychain locked";
    case "damaged":
      return "Import again";
    case "signInNeeded":
      return "Sign-in needed";
  }
  return status?.controllerReachable &&
    !status.supportedProtocols.includes(protocol)
    ? unavailableTag(unavailableReason(status, protocol))
    : null;
}

/** Why the current network cannot be trusted, as a tag. */
export const trustBlockTag: Record<TrustBlock, string> = {
  routerUnknown: "Router not recognised",
  sharedRouterAddress: "Shared router address",
  unsecuredWifi: "Unsecured Wi-Fi",
  unreadableWifi: "Not available on Wi-Fi",
  unknownLink: "Not Ethernet or Wi-Fi",
};

/** Why the marked profile cannot connect on its own, as a tag. */
export function autoConnectProblem(
  settings: AutoConnectSettings,
  profile: ProfileRecord | undefined,
  routing: ConnectRouting | null,
  status: RuntimeStatus | null,
  conflict: FailureCode | null,
): string | null {
  if (!profile) return "Profile missing";
  // A locked keychain may be open by the next attempt; attempts are bounded.
  const block = settings.block === "keychainLocked" ? null : settings.block;
  const tag = candidateTag(block, profile.summary.protocol, status);
  if (tag) return tag;
  if (settings.serverNames.length && !settings.lookupApproved)
    return "Lookup not allowed";
  if (settings.traffic === "map" && !routing?.destinations)
    return "Not on the routing map";
  if (conflict === "tailscaleExitNode") return "Tailscale exit node on";
  if (conflict === "otherVpnInternet") return "Other VPN carries Internet";
  if (conflict) return "Other DNS on";
  return null;
}

const MODES = {
  WireGuard: ["profile", "selected"],
  OpenVPN: ["full", "ipv4", "split"],
  IKEv2: ["full", "ipv4", "split"],
  L2TP: ["ipv4", "split"],
  PPTP: ["ipv4", "split"],
  SSTP: ["ipv4", "split"],
  AnyConnect: ["full", "ipv4", "split"],
  GlobalProtect: ["full", "ipv4", "split"],
  Fortinet: ["full", "ipv4", "split"],
} as const;

/** What the profile last connected with, for its first automatic choice. */
export function firstChoice(
  profile: ProfileRecord,
  mapped: boolean,
): AutoConnectInput {
  const modes = MODES[profile.summary.protocol];
  const last = loadTrafficChoice(profile.id, modes)?.mode ?? modes[0];
  const typed = typedDestinations(profile);
  let traffic: AutoConnectTraffic;
  if (mapped) traffic = "map";
  else if (last !== "selected" && last !== "split") traffic = last;
  else traffic = typed.length ? "selected" : modes[0];
  return {
    profileId: profile.id,
    traffic,
    destinations: traffic === "selected" ? typed : [],
    allowLan: loadAllowLan(profile.id),
  };
}

/** The destinations typed when this profile last connected. */
export function typedDestinations(profile: ProfileRecord): string[] {
  const modes = MODES[profile.summary.protocol];
  return settingsList(loadTrafficChoice(profile.id, modes)?.destinations ?? "");
}

export function trafficOptions(
  profile: ProfileRecord,
  mapped: boolean,
  current?: AutoConnectSettings,
): Array<{ value: AutoConnectTraffic; label: string }> {
  const protocol = profile.summary.protocol;
  const ipv6 = protocol !== "WireGuard" && carriesIpv6(protocol);
  const options: Array<{
    value: AutoConnectTraffic;
    label: string;
    shown: boolean;
  }> = [
    {
      value: "map",
      label: "Saved routing map",
      shown: mapped || current?.traffic === "map",
    },
    {
      value: "profile",
      label: "Profile destinations",
      shown: protocol === "WireGuard",
    },
    { value: "full", label: "All IPv4 and IPv6 traffic", shown: ipv6 },
    {
      value: "ipv4",
      label: ipv6 ? "All IPv4 traffic" : "All traffic (IPv6 blocked)",
      shown: protocol !== "WireGuard",
    },
    {
      value: "selected",
      label: "Selected destinations",
      shown:
        current?.traffic === "selected" ||
        typedDestinations(profile).length > 0,
    },
  ];
  return options
    .filter((option) => option.shown)
    .map(({ value, label }) => ({ value, label }));
}

/** What the Connect dialog would send for the stored choices. */
export function autoConnectInput(
  settings: AutoConnectSettings,
  profile: ProfileRecord,
  requiresPassword: boolean,
  routing: ConnectRouting | null,
  dns: DnsChoice,
  otherVpns: string[],
): ConnectInput {
  const mapped = settings.traffic === "map";
  const common = {
    expectedRevision: profile.revision,
    allowBootstrapDns: settings.lookupApproved,
    allowLan: settings.allowLan,
    otherVpns,
    domains: mapped ? (routing?.domains ?? null) : null,
    appRules: mapped ? (routing?.appRules ?? null) : null,
  };
  const choice = { ...dns, ...(mapped ? routing?.lookups : null) };
  const destinations = {
    map: routing?.destinations ?? [],
    profile: null,
    full: ["0.0.0.0/0", "::/0"],
    ipv4: ["0.0.0.0/0"],
    selected: settings.destinations,
  }[settings.traffic];
  const protocol = profile.summary.protocol;
  if (protocol === "WireGuard")
    return { ...common, destinations, dns: { ...choice, servers: [] } };
  const login = {
    ...common,
    destinations: destinations ?? [],
    dns: { ...choice, servers: [...dns.servers] },
    // Blank with "remember" on: the backend fills in the saved login.
    username: "",
    password: "",
    rememberCredentials: requiresPassword,
  };
  return protocol === "OpenVPN"
    ? {
        ...login,
        remote: profile.summary.randomServer ? null : 0,
        response: "",
        proxyUsername: "",
        proxyPassword: "",
      }
    : { ...login, code: "" };
}
