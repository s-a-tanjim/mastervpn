import { saveSettings } from "./saved-settings";

/**
 * Per-profile "traffic to protect" choice, as last connected with; a
 * convenience, not policy. A saved routing map is never stored here: while
 * one is applied it is the default, whatever was chosen before it existed.
 */
const KEY = "mastervpn.trafficChoice";
/** More than the controller accepts as destinations; a bound, not a rule. */
const MAX_TEXT = 16_384;

export type TrafficChoice<Mode extends string> = {
  mode: Mode;
  /** What was typed for a mode that takes destinations, else empty. */
  destinations: string;
};

function load(): Record<string, unknown> {
  try {
    const value = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    return value && typeof value === "object" && !Array.isArray(value)
      ? value
      : {};
  } catch {
    return {};
  }
}

/** The stored choice, if it is one of the modes this dialog offers now. */
export function loadTrafficChoice<Mode extends string>(
  profileId: string,
  offered: readonly Mode[],
): TrafficChoice<Mode> | null {
  const entry = load()[profileId];
  if (!entry || typeof entry !== "object") return null;
  const { mode, destinations } = entry as Record<string, unknown>;
  const known = offered.find((other) => other === mode);
  if (!known) return null;
  return {
    mode: known,
    destinations:
      typeof destinations === "string" && destinations.length <= MAX_TEXT
        ? destinations
        : "",
  };
}

export function storeTrafficChoice(
  profileId: string,
  mode: string,
  destinations = "",
): void {
  try {
    const choices = load();
    choices[profileId] = {
      mode,
      destinations: destinations.length <= MAX_TEXT ? destinations : "",
    };
    saveSettings({ [KEY]: JSON.stringify(choices) });
  } catch {
    // Storage is optional; the next connection opens on the default.
  }
}
