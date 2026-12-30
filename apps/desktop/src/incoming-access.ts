import type { ControllerFeature } from "./bindings/models";
import { saveSettings } from "./saved-settings";

/**
 * Whether the other end of a tunnel may connect to this computer: only with
 * the switch in Settings and the profile's own choice both on. Neither comes
 * from a profile's file.
 */
const ENABLED_KEY = "mastervpn.allowIncoming";
const PROFILES_KEY = "mastervpn.incomingProfiles";

function chosenProfiles(): string[] {
  try {
    const value = JSON.parse(localStorage.getItem(PROFILES_KEY) ?? "[]");
    return Array.isArray(value)
      ? value.filter((id) => typeof id === "string")
      : [];
  } catch {
    return [];
  }
}

/** The switch in Settings, for every profile. */
export function loadIncomingEnabled(): boolean {
  try {
    return localStorage.getItem(ENABLED_KEY) === "true";
  } catch {
    return false;
  }
}

/** Throws when it cannot be stored: a switch must not only look turned off. */
export function storeIncomingEnabled(enabled: boolean): void {
  saveSettings({ [ENABLED_KEY]: enabled ? "true" : null });
}

/** The profile's own choice, kept while the switch in Settings is off. */
export function loadProfileIncoming(profileId: string): boolean {
  return chosenProfiles().includes(profileId);
}

/** Throws when it cannot be stored. */
export function storeProfileIncoming(profileId: string, allow: boolean): void {
  const others = chosenProfiles().filter((id) => id !== profileId);
  const chosen = allow ? [...others, profileId] : others;
  saveSettings({
    [PROFILES_KEY]: chosen.length ? JSON.stringify(chosen) : null,
  });
}

/** What a connection with this profile asks the controller for. */
export function incomingAllowed(
  profileId: string,
  features: ControllerFeature[],
): boolean {
  return (
    features.includes("incomingConnections") &&
    loadIncomingEnabled() &&
    loadProfileIncoming(profileId)
  );
}
