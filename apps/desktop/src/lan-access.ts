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
    localStorage.setItem(KEY, JSON.stringify(choices));
  } catch {
    // Storage is optional; the connection still uses the choice.
  }
}

export const LAN_ACCESS_TITLE = "Allow access to my local network";
export const LAN_ACCESS_DESCRIPTION =
  "Printers, file shares and other local devices stay reachable outside the VPN. Names like printer.local do not resolve, and a network joined later needs a reconnect.";
