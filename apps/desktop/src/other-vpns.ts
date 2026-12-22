import {
  MAX_OTHER_VPNS,
  type FailureCode,
  type HostNetwork,
  type HostVpn,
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

export function loadBlockedVpns(): string[] {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(value)
      ? value.filter((key): key is string => typeof key === "string")
      : [];
  } catch {
    return [];
  }
}

/** Remembers one VPN's choice; returns every blocked one. */
export function storeReachable(vpn: HostVpn, reachable: boolean): string[] {
  const others = loadBlockedVpns().filter((key) => key !== keyOf(vpn));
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
};

export const otherExit = (name: string) => `other:${name}`;

/**
 * Other VPN software on this computer. `supported`: the controller can keep
 * it reachable. `session`: what the running session made of each.
 */
export function otherVpns(
  host: HostNetwork | null,
  blocked: readonly string[],
  supported: boolean,
  session?: readonly SessionOtherVpn[],
): OtherVpn[] {
  let room = supported ? MAX_OTHER_VPNS : 0;
  return (host?.vpns ?? []).map((vpn) => {
    const wanted = !blocked.includes(keyOf(vpn)) && room > 0;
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
    };
  });
}

/** The interfaces a connection asks to keep reachable. */
export const wantedVpns = (vpns: readonly OtherVpn[]) =>
  vpns.filter((vpn) => vpn.wanted).map((vpn) => vpn.interface);

/** The interfaces a session, running or next, keeps reachable. */
export const reachableVpns = (vpns: readonly OtherVpn[]) =>
  vpns.filter((vpn) => vpn.reachable).map((vpn) => vpn.interface);

/**
 * What other software does that makes the controller refuse a connection
 * with this failure; null when nothing does.
 */
export function vpnConflict(host: HostNetwork | null): FailureCode | null {
  // Only Linux, which has policy rules, tells a controller's refusals apart.
  if (!host?.rules.length) return null;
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
