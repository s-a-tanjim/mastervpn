import type { LockdownStatus } from "./bindings/models";

export type StartupSettings = {
  openAtLogin: boolean;
  /** Null when the controller does not build lockdown; absent while unknown. */
  lockdown?: LockdownStatus | null;
  /** The profile that connects automatically. */
  profile: {
    /** Something keeps it from connecting without the user. */
    blocked: boolean;
  } | null;
};

/** blocked: no traffic; open: traffic without a VPN; vpn: through the VPN. */
export type Traffic = "blocked" | "open" | "vpn";

/** A moment after a restart, and the traffic from then on. */
export type StartupStep = {
  when: string;
  traffic: Traffic;
  tag?: { text: string; kind: Traffic | "problem" };
  /** What follows waits for the user. */
  waits?: boolean;
};

/** What the settings together do after a restart, in the order it happens. */
export function startupSteps({
  openAtLogin,
  lockdown,
  profile,
}: StartupSettings): Record<"boot" | "signIn" | "connect", StartupStep> {
  const blocks = lockdown?.enabled === true && lockdown.enforced;
  const idle: Traffic = blocks ? "blocked" : "open";
  const connects = profile !== null && !profile.blocked;
  let tag: StartupStep["tag"];
  if (connects) tag = { text: "Connects", kind: "vpn" };
  else if (profile) tag = { text: "Cannot connect", kind: "problem" };
  else if (blocks) tag = { text: "Stays blocked", kind: "problem" };
  return {
    boot: {
      when: "From boot",
      traffic: idle,
      tag: { text: blocks ? "Blocked" : "No VPN", kind: idle },
    },
    signIn: { when: "At sign-in", traffic: idle, waits: !openAtLogin },
    connect: {
      when: openAtLogin ? "Then" : "When you open MasterVPN",
      traffic: connects ? "vpn" : idle,
      tag,
    },
  };
}
