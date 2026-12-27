import { describe, expect, it } from "vitest";
import type { LockdownStatus } from "./bindings/models";
import { startupSteps, type StartupSettings } from "./startup";

const on: LockdownStatus = {
  enabled: true,
  allowLan: true,
  pausedSeconds: null,
  enforced: true,
  settingLost: false,
};
const ready = { blocked: false };
/** The traffic after each step, and the tag at the end. */
const steps = (settings: Partial<StartupSettings>) => {
  const { boot, signIn, connect } = startupSteps({
    openAtLogin: true,
    lockdown: null,
    profile: ready,
    ...settings,
  });
  return [boot.traffic, signIn.traffic, connect.traffic, connect.tag?.text];
};

describe("what happens after a restart", () => {
  it("ends in the VPN only when the profile can connect", () => {
    expect(steps({})).toEqual(["open", "open", "vpn", "Connects"]);
    expect(steps({ lockdown: on })).toEqual([
      "blocked",
      "blocked",
      "vpn",
      "Connects",
    ]);
    expect(steps({ lockdown: on, profile: { blocked: true } })).toEqual([
      "blocked",
      "blocked",
      "blocked",
      "Cannot connect",
    ]);
  });

  it("stays blocked without a profile, but only where blocking is in place", () => {
    const profile = null;
    expect(steps({ profile, lockdown: on })).toEqual([
      "blocked",
      "blocked",
      "blocked",
      "Stays blocked",
    ]);
    for (const lockdown of [
      undefined,
      { ...on, enabled: false },
      { ...on, enforced: false },
    ])
      expect(steps({ profile, lockdown })).toEqual([
        "open",
        "open",
        "open",
        undefined,
      ]);
  });

  it("waits for the user when the app does not open at login", () => {
    const at = (openAtLogin: boolean) => {
      const { signIn, connect } = startupSteps({
        openAtLogin,
        lockdown: on,
        profile: ready,
      });
      return [signIn.waits, connect.when, connect.tag?.text];
    };
    expect(at(true)).toEqual([false, "Then", "Connects"]);
    expect(at(false)).toEqual([true, "When you open MasterVPN", "Connects"]);
  });
});
