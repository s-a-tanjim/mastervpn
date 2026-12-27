import { saveSettings } from "./saved-settings";

/** Per-profile "allow local network access" choice; a convenience, not policy. */
const KEY = "mastervpn.allowLan";

function load(): Record<string, boolean> {
  try {
    const value = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    return value && typeof value === "object" && !Array.isArray(value)
      ? value
      : {};
  } catch {
    return {};
  }
}

export function loadAllowLan(profileId: string): boolean {
  return load()[profileId] === true;
}

export function storeAllowLan(profileId: string, allow: boolean): void {
  try {
    const choices = load();
    if (allow) choices[profileId] = true;
    else delete choices[profileId];
    saveSettings({ [KEY]: JSON.stringify(choices) });
  } catch {
    // Storage is optional; the connection still uses the choice.
  }
}

export const LAN_ACCESS_TITLE = "Allow access to my local network";
export const LAN_ACCESS_DESCRIPTION =
  "Printers, file shares and similar stay reachable, by address only.";

const LOCKDOWN_KEY = "mastervpn.lockdownAllowLan";

/** Lockdown's local-network choice, kept while lockdown is off; on by default. */
export function loadLockdownAllowLan(): boolean {
  try {
    return localStorage.getItem(LOCKDOWN_KEY) !== "false";
  } catch {
    return true;
  }
}

export function storeLockdownAllowLan(allow: boolean): void {
  try {
    saveSettings({ [LOCKDOWN_KEY]: String(allow) });
  } catch {
    // Storage is optional; the controller keeps the choice while on.
  }
}
