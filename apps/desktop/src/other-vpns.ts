import {
  MAX_OTHER_VPNS,
  type FailureCode,
  type HostNetwork,
  type HostVpn,
  type KnownVpn,
  type OtherVpnProgram,
  type SessionOtherVpn,
} from "./bindings/models";

/** Other VPN software the user blocks while connected: programs, or interfaces of unknown ones. */
const KEY = "mastervpn.blockedVpns";

const PROGRAMS: Record<OtherVpnProgram, string | null> = {
  tailscale: "Tailscale",
  twingate: "Twingate",
  unknown: null,
};

const keyOf = ({ program, interface: name }: HostVpn) =>
  program === "unknown" ? `interface:${name}` : program;

/** The keys of blocked VPNs; null blocks all, as when the list is damaged. */
export type BlockedVpns = readonly string[] | null;

export function loadBlockedVpns(): BlockedVpns {
  let text: string | null;
  try {
    text = localStorage.getItem(KEY);
  } catch {
    // Without storage no choice was ever kept.
    return [];
  }
  try {
    const value: unknown = JSON.parse(text ?? "[]");
    return Array.isArray(value) &&
      value.every((key): key is string => typeof key === "string")
      ? value
      : null;
  } catch {
    return null;
  }
}

/**
 * Remembers one VPN's choice; returns every blocked one. After a damaged
 * list, `all` the VPNs on this computer start out blocked.
 */
export function storeReachable(
  vpn: HostVpn,
  reachable: boolean,
  all: readonly HostVpn[],
): string[] {
  const others = (loadBlockedVpns() ?? all.map(keyOf)).filter(
    (key) => key !== keyOf(vpn),
  );
  const blocked = reachable ? others : [...others, keyOf(vpn)];
  try {
    localStorage.setItem(KEY, JSON.stringify(blocked));
  } catch {
    // Storage is optional; the choice holds until the app quits.
  }
  return blocked;
}

/** An exit another program manages. It can be neither wired nor edited. */
export type OtherVpn = HostVpn & {
  /** Its exit and its row on the map. */
  id: string;
  name: string;
  managedBy: string;
  /** What the next connection asks for. */
  wanted: boolean;
  /** What holds while connected: the session's own state, else `wanted`. */
  reachable: boolean;
  /** Something about it is new since the session pinned it. */
  changed: boolean;
  /** The names a session leaves to its DNS; without one, see its resolver. */
  claimed?: Claimed;
};

/** Names another VPN's DNS answers: all of them counted, some listed. */
export type Claimed = { names: string[]; count: number };

/** What its resolver claims, without the reverse zones of its addresses. */
export function claimedNames(names: readonly string[]): Claimed {
  const forward = names.filter((name) => !name.endsWith(".arpa"));
  return { names: forward, count: forward.length };
}

export const otherExit = (name: string) => `other:${name}`;

/**
 * Other VPN software on this computer. `supported`: the controller can keep
 * it reachable. `session`: what the running session made of each.
 */
export function otherVpns(
  host: HostNetwork | null,
  blocked: BlockedVpns,
  supported: boolean,
  session?: readonly SessionOtherVpn[],
): OtherVpn[] {
  let room = supported ? MAX_OTHER_VPNS : 0;
  return (host?.vpns ?? []).map((vpn) => {
    const wanted =
      !vpn.tooWide &&
      blocked !== null &&
      !blocked.includes(keyOf(vpn)) &&
      room > 0;
    if (wanted) room -= 1;
    const live = session?.find((other) => other.interface === vpn.interface);
    const program = PROGRAMS[vpn.program];
    return {
      ...vpn,
      id: otherExit(vpn.interface),
      name: program ?? `Other VPN (${vpn.interface})`,
      managedBy: `Managed by ${program ?? "another program"}`,
      wanted,
      // One that started after the session is not reachable through it.
      reachable: session ? live?.reachable === true : wanted,
      changed: live?.changed === true,
      claimed: live && { names: live.names ?? [], count: live.nameCount },
    };
  });
}

/** The interfaces a connection asks to keep reachable. */
export const wantedVpns = (vpns: readonly OtherVpn[]) =>
  vpns.filter((vpn) => vpn.wanted).map((vpn) => vpn.interface);

const sameVpn = (a: KnownVpn, b: HostVpn) =>
  a.program === b.program && a.interface === b.interface;

/** macOS numbers tunnels as they come, so the name may be another VPN's now. */
const reused = ({ program, interface: name }: HostVpn) =>
  program === "unknown" && /^utun\d+$/.test(name);

/**
 * The interfaces an automatic connection keeps reachable: only VPNs the user
 * has seen and left so, since nobody is there to see a new one.
 */
export function wantedUnattended(
  host: HostNetwork | null,
  blocked: BlockedVpns,
  known: readonly KnownVpn[],
  supported: boolean,
): string[] {
  const vpns = (host?.vpns ?? []).filter(
    (vpn) =>
      !reused(vpn) &&
      known.some((other) => other.reachable && sameVpn(other, vpn)),
  );
  return wantedVpns(otherVpns(host && { ...host, vpns }, blocked, supported));
}

/** The interfaces a session, running or next, keeps reachable. */
export const reachableVpns = (vpns: readonly OtherVpn[]) =>
  vpns.filter((vpn) => vpn.reachable).map((vpn) => vpn.interface);

/**
 * What other software does that makes the controller refuse a connection
 * with this failure; null when nothing does. `supported` as in `otherVpns`.
 */
export function vpnConflict(
  host: HostNetwork | null,
  supported: boolean,
): FailureCode | null {
  // Linux, which has policy rules, tells by its rules and resolvers.
  if (!host?.rules.length) return (supported && host?.conflict) || null;
  if (host.vpns.some((vpn) => vpn.everything)) return "tailscaleExitNode";
  const all = host.resolvers.find(
    ({ owner, interface: name, domains }) =>
      owner !== "masterVpn" &&
      name !== null &&
      domains.some((domain) => domain.name === "."),
  );
  if (!all) return null;
  return all.owner === "tailscale" ? "tailscaleDns" : "otherDns";
}
