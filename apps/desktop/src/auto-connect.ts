import type {
  AutoConnectBlock,
  AutoConnectInput,
  AutoConnectNotice,
  AutoConnectSettings,
  AutoConnectTraffic,
  ConnectionHistory,
  ConnectionSnapshot,
  ConnectionTransition,
  FailureCode,
  DnsChoice,
  NetworkState,
  ProfileRecord,
  Protocol,
  RuntimeStatus,
  SessionIdentity,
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

/**
 * Attempts on one network, and the wait before the next, start over on
 * another network at most this often: whoever can disturb the network decides
 * how often it changes.
 */
export const ROUND_MILLIS = 900_000;
/** Attempts for one profile within an hour, whatever the network does. */
export const HOURLY_ATTEMPTS = 12;
const HOUR_MILLIS = 3_600_000;

/**
 * Sign-ins anyone on the network path could have refused, in a row, before
 * they stop for good: each sent the saved password once.
 */
export const MAX_UNPROVEN_REFUSALS = 3;

/**
 * What a failure means for the next attempt. "stop": the sign-in was refused,
 * or the user has to take part. The same sign-in would fail again and can lock
 * the account. "stopHere": nothing more on this network, but another one may
 * lead to the real server.
 */
export type Reach = "stop" | "stopHere" | "retry";
const FAILURES: Record<FailureCode, Reach> = {
  authenticationRejected: "stop",
  authenticationExpired: "stop",
  signInDisabled: "stop",
  signInUnsupported: "stop",
  signInPageRefused: "stop",
  signInTimedOut: "stop",
  signInRejected: "stop",
  certificateRejected: "stopHere",
  proxyAuthenticationRejected: "stopHere",
  transport: "retry",
  endpointResolutionFailed: "retry",
  peerUnreachable: "retry",
  proxyUnreachable: "retry",
  proxyRefused: "retry",
  serverSettingsChanged: "retry",
  unsupportedConfiguration: "retry",
  engineFailed: "retry",
  policyVerificationFailed: "retry",
  dnsMissing: "retry",
  tailscaleExitNode: "retry",
  tailscaleDns: "retry",
  otherDns: "retry",
  otherVpnInternet: "retry",
  otherVpnChanged: "retry",
  otherVpnTooWide: "retry",
  appsMissing: "retry",
  protectionLost: "retry",
  cleanupIncomplete: "retry",
  controllerStopped: "retry",
};

/** Anyone on the network path can refuse a sign-in in the server's name. */
const UNPROVEN_REFUSAL: ReadonlySet<Protocol> = new Set([
  "IKEv2",
  "PPTP",
  "L2TP",
]);

export const reach = (protocol: Protocol, failure: FailureCode): Reach =>
  failure === "authenticationRejected" && UNPROVEN_REFUSAL.has(protocol)
    ? "stopHere"
    : FAILURES[failure];

/** A refusal: nothing connects this revision of a profile by itself. */
export type Rejection = {
  revision: number;
  failure: FailureCode;
  /** Only until another network or the next start of the app. */
  hereOnly?: true;
};

/** What a profile was refused since it last connected. */
export type Refusals = {
  revision: number;
  /** The last refused session, which counts once. */
  session: string;
  /** Refused sign-ins, at the server or its proxy, that proved nothing. */
  unproven: number;
};

/** Kept across restarts of the app, by profile. Holds no secret. */
export type SignIns = {
  rejected: Record<string, Rejection>;
  refusals: Record<string, Refusals>;
  /** When auto-connect asked for a session within the last hour. */
  attempts: Record<string, number[]>;
};

/** What earlier wake-ups left. Kept until the app quits. */
export type Memory = {
  signIns: SignIns;
  /** By profile; a refusal waits until its profile's is known. */
  protocols: Record<string, Protocol>;
  /** The user ended a session: wait for the next login or another network. */
  stopped: boolean;
  /** The session last seen, and whether auto-connect started it. */
  session: { id: string; auto: boolean } | null;
  /** The automatic session an earlier run of the app left. */
  adopted: string | null;
  /** The session the user started in this app. */
  byHand: string | null;
  /** The session auto-connect is ending; its end is not the user's. */
  ending: string | null;
  reachable: boolean;
  failures: number;
  retryAt: number;
  /** When the first of the failures was. */
  roundStart: number;
  /** The network changed since; the attempts start over once they may. */
  renewalDue: boolean;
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

const noSignIns = (): SignIns => ({ rejected: {}, refusals: {}, attempts: {} });

export const freshMemory = (
  adopted: string | null = null,
  signIns: SignIns = noSignIns(),
): Memory => ({
  signIns,
  protocols: {},
  stopped: false,
  session: null,
  adopted,
  byHand: null,
  ending: null,
  reachable: false,
  failures: 0,
  retryAt: 0,
  roundStart: 0,
  renewalDue: false,
  failedSession: null,
  generation: null,
  online: null,
  notifiedSession: null,
  notifiedGiveUp: false,
  stuckSince: null,
  notifiedStuck: false,
});

/**
 * The stored sign-ins; anything damaged in them is left out, and so is a stop
 * on one network, which cannot be told from others after a restart.
 */
export function parseSignIns(text: string | null): SignIns {
  const signIns = noSignIns();
  let stored: unknown;
  try {
    stored = JSON.parse(text ?? "null");
  } catch {
    return signIns;
  }
  const entries = (key: keyof SignIns): Array<[string, unknown]> => {
    const value = (stored as Partial<Record<string, unknown>> | null)?.[key];
    return value && typeof value === "object" ? Object.entries(value) : [];
  };
  for (const [id, value] of entries("rejected")) {
    const { revision, failure, hereOnly } = (value ?? {}) as Partial<Rejection>;
    if (
      !hereOnly &&
      typeof revision === "number" &&
      typeof failure === "string" &&
      Object.hasOwn(FAILURES, failure)
    )
      signIns.rejected[id] = { revision, failure };
  }
  for (const [id, value] of entries("refusals")) {
    const { revision, session, unproven } = (value ?? {}) as Partial<Refusals>;
    if (
      typeof revision === "number" &&
      typeof session === "string" &&
      typeof unproven === "number"
    )
      signIns.refusals[id] = { revision, session, unproven };
  }
  for (const [id, value] of entries("attempts"))
    if (Array.isArray(value))
      signIns.attempts[id] = value.filter((at) => typeof at === "number");
  return signIns;
}

/**
 * Drops what no longer counts: sign-ins of profiles that are gone or were
 * edited since, and attempts older than an hour. One from the future, before
 * the clock was set back, counts from now on.
 */
export function currentSignIns(
  { rejected, refusals, attempts }: SignIns,
  profiles: Array<Pick<ProfileRecord, "id" | "revision">>,
  now: number,
): SignIns {
  const revisions = new Map(profiles.map(({ id, revision }) => [id, revision]));
  const unedited = <T extends { revision: number }>(all: Record<string, T>) =>
    Object.fromEntries(
      Object.entries(all).filter(
        ([id, { revision }]) => revisions.get(id) === revision,
      ),
    );
  return {
    rejected: unedited(rejected),
    refusals: unedited(refusals),
    attempts: Object.fromEntries(
      Object.entries(attempts)
        .filter(([id]) => revisions.has(id))
        .map(([id, times]) => [
          id,
          times
            .map((at) => Math.min(at, now))
            .filter((at) => now - at < HOUR_MILLIS),
        ]),
    ),
  };
}

/** Auto-connect is about to ask for a session. */
export function attemptStarted(
  memory: Memory,
  profileId: string,
  now: number,
): Memory {
  const { attempts } = memory.signIns;
  const times = [...(attempts[profileId] ?? []), now];
  return {
    ...memory,
    signIns: {
      ...memory.signIns,
      attempts: { ...attempts, [profileId]: times },
    },
  };
}

/** Takes in that `session` was refused, once however often it is seen. */
function withRefusal(
  memory: Memory,
  { id, profileId, profileRevision: revision }: SessionIdentity,
  failure: FailureCode,
): Memory {
  const { rejected, refusals } = memory.signIns;
  const protocol = memory.protocols[profileId];
  const earlier = refusals[profileId];
  if (!protocol || earlier?.session === id) return memory;
  const stop = reach(protocol, failure);
  let unproven = earlier?.revision === revision ? earlier.unproven : 0;
  // A certificate is refused before any password is sent.
  if (stop === "stopHere" && failure !== "certificateRejected") unproven++;
  const known = rejected[profileId];
  let rejection: Rejection = { revision, failure };
  if (stop === "stopHere" && unproven < MAX_UNPROVEN_REFUSALS)
    // A stop for good outlasts what a network does later.
    rejection =
      known?.revision === revision && !known.hereOnly
        ? known
        : { ...rejection, hereOnly: true };
  return {
    ...memory,
    signIns: {
      ...memory.signIns,
      rejected: { ...rejected, [profileId]: rejection },
      refusals: {
        ...refusals,
        [profileId]: { revision, session: id, unproven },
      },
    },
  };
}

/** The profile connected, or has another login. */
function withoutRefusals(memory: Memory, profileId: string): Memory {
  const { [profileId]: _, ...rejected } = memory.signIns.rejected;
  const { [profileId]: __, ...refusals } = memory.signIns.refusals;
  return { ...memory, signIns: { ...memory.signIns, rejected, refusals } };
}

/** On another network, what the last one refused may work. */
const lastingRejections = (signIns: SignIns): SignIns => ({
  ...signIns,
  rejected: Object.fromEntries(
    Object.entries(signIns.rejected).filter(([, { hereOnly }]) => !hereOnly),
  ),
});

/**
 * The session a Connect made, by the controller's answer to it. An answer can
 * also show a session that was there already, which has gone further.
 */
export function madeSession(reply: RuntimeStatus | null): string | null {
  const connection = reply?.connection;
  return connection?.phase === "preparing" &&
    connection.retryCount === 0 &&
    latestSession(connection.history).length <= 1
    ? (connection.session?.id ?? null)
    : null;
}

/** Auto-connect's own Connect made this session. */
export function claimSession(memory: Memory, id: string): Memory {
  return memory.session?.id === id
    ? { ...memory, session: { id, auto: true } }
    : memory;
}

/** The user connected `profileId` in this app and got the session `id`. */
export function connectedByHand(
  memory: Memory,
  profileId: string,
  id: string,
  loginSaved: boolean,
): Memory {
  const next = { ...memory, byHand: id };
  return loginSaved ? withoutRefusals(next, profileId) : next;
}

/** Nothing connects by itself until the network changes or time passes. */
const spent = (memory: Memory, profileId: string, now: number): boolean =>
  memory.failures > RETRY_DELAYS.length ||
  (memory.signIns.attempts[profileId] ?? []).filter(
    (at) => now - at < HOUR_MILLIS,
  ).length >= HOURLY_ATTEMPTS;

/** The events of the latest session, without its start if that was dropped. */
function latestSession({ events }: ConnectionHistory): ConnectionTransition[] {
  const phases = events.map(({ phase }) => phase);
  return events.slice(phases.lastIndexOf("disconnected") + 1);
}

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
  const own = latestSession(history);
  let millis = 0;
  own.forEach(({ phase, elapsedMillis }, index) => {
    const next = own[index + 1];
    if (phase === "connected" && next)
      millis += Number(next.elapsedMillis) - Number(elapsedMillis);
  });
  return {
    connected:
      own.some(({ phase }) => phase === "connected") ||
      (own.length === history.events.length && history.truncated),
    millis,
  };
}

/** One more attempt did not work out. */
export function attemptFailed(memory: Memory, now: number): Memory {
  const failures = memory.failures + 1;
  const delay = RETRY_DELAYS[Math.min(failures, RETRY_DELAYS.length) - 1];
  const round = memory.failures ? {} : { roundStart: now, renewalDue: false };
  return { ...memory, ...round, failures, retryAt: now + delay };
}

/** The refusal a failed session met, also when a later failure hides it. */
function refusal(connection: ConnectionSnapshot): FailureCode | null {
  return (
    [
      connection.failure,
      ...latestSession(connection.history).map(({ failure }) => failure),
    ].find((failure) => failure && FAILURES[failure] !== "retry") ?? null
  );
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
      auto: next.adopted === current,
    };
  const { session } = connection;
  // Another user's session proves nothing about the login saved here.
  if (session && (next.session?.auto || next.byHand === session.id)) {
    const failure = connection.phase === "failed" ? refusal(connection) : null;
    if (failure) next = withRefusal(next, session, failure);
    else if (connection.phase === "connected")
      next = withoutRefusals(next, session.profileId);
  }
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
  now: number,
): Memory {
  if (!network) return memory;
  if (network.name === null) return { ...memory, online: false };
  const moved =
    memory.generation !== null && memory.generation !== network.generation;
  const renewalDue =
    memory.failures > 0 &&
    (memory.renewalDue || moved || memory.online === false);
  const again = renewalDue && now - memory.roundStart >= ROUND_MILLIS;
  return {
    ...memory,
    signIns: moved ? lastingRejections(memory.signIns) : memory.signIns,
    generation: network.generation,
    online: true,
    stopped: memory.stopped && !moved,
    failures: again ? 0 : memory.failures,
    retryAt: again ? 0 : memory.retryAt,
    renewalDue: renewalDue && !again,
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
    /** Refused: the user goes on, or another network if it was refused here. */
    | "rejected"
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
    if (memory.signIns.rejected[settings.profileId]) return nothing("rejected");
    if (spent(memory, settings.profileId, now)) return nothing("gaveUp");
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
  // These come only after a give-up is over.
  const over = ["ready", "retry", "waiting", "active"].includes(reason);
  const next: Memory = {
    ...memory,
    notifiedGiveUp: memory.notifiedGiveUp && !over,
  };
  const gaveUp = reason === "gaveUp" || reason === "rejected";
  const connection = status?.connection;
  const session = connection?.session?.id ?? null;
  const due =
    session !== null && next.notifiedSession === session
      ? false
      : gaveUp
        ? !next.notifiedGiveUp
        : reason === "guarded" && session !== null;
  if (!due) return { memory: next, notice: null };
  next.notifiedSession = session;
  next.notifiedGiveUp ||= gaveUp;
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
  { settings, network, status, memory, now }: Facts,
  { reason }: Decision,
): boolean {
  if (
    !settings ||
    memory.stopped ||
    memory.signIns.rejected[settings.profileId] ||
    spent(memory, settings.profileId, now) ||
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

/** What auto-connect was refused, as a tag. */
export function rejectionTag(failure: FailureCode): string {
  switch (failure) {
    case "certificateRejected":
      return "Certificate rejected";
    case "authenticationExpired":
    case "signInTimedOut":
      return "Sign-in timed out";
    case "signInDisabled":
    case "signInUnsupported":
    case "signInPageRefused":
      return "Sign-in needed";
    default:
      return "Sign-in rejected";
  }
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
