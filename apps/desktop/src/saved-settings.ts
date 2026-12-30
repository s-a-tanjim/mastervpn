import { backend, isDesktop } from "./bridge";
import { looksLikePhone } from "./platform";

/**
 * What a connection is made from, and choices the user would miss. A phone's
 * webview writes `localStorage` to disk only after a moment, so a setting is
 * lost when the app is swiped away right after it; there the backend keeps a
 * copy, which it writes at once. Rust has the same list.
 */
export const COPIED_KEYS = [
  "mastervpn-routing-map",
  // The old maps: without them here, a map that was removed would return.
  "mastervpn-routing",
  "mastervpn-routing-dns",
  "mastervpn.trafficChoice",
  "mastervpn.allowLan",
  "mastervpn.lockdownAllowLan",
  "mastervpn.blockedVpns",
  "mastervpn-selected-profile",
  "mastervpn-theme",
] as const;

/** Of one session or one page, or used by a desktop only. */
type LocalKey =
  | "mastervpn.allowIncoming"
  | "mastervpn.incomingProfiles"
  | "mastervpn.autoSession"
  | "mastervpn.autoSignIns"
  | "mastervpn-routing-applied"
  | "mastervpn-log-level"
  | "mastervpn.routingLens"
  | "mastervpn.thisComputerOpen";
type SettingKey = (typeof COPIED_KEYS)[number] | LocalKey;

const REVISION_KEY = "mastervpn.savedRevision";
/** The window opens without the copy when the backend takes longer. */
const RESTORE_MILLIS = 1000;

const hasCopy = () => isDesktop() && looksLikePhone(navigator);
const isCopied = (key: string) =>
  (COPIED_KEYS as readonly string[]).includes(key);
const localRevision = () => Number(localStorage.getItem(REVISION_KEY)) || 0;

function write(key: string, value: string | null) {
  if (value === null) localStorage.removeItem(key);
  else localStorage.setItem(key, value);
}

/** Null removes a setting. Throws when the webview has no room or no storage. */
export function saveSettings(
  changes: Partial<Record<SettingKey, string | null>>,
): void {
  const changed = Object.entries(changes).filter(
    ([key, value]) => localStorage.getItem(key) !== value,
  );
  for (const [key, value] of changed) write(key, value);
  if (hasCopy() && changed.some(([key]) => isCopied(key))) {
    // After the values: a revision never stands for more than is there.
    write(REVISION_KEY, String(localRevision() + 1));
    void sendCopy();
  }
}

let sending = false;
let changedWhileSending = false;

/** One at a time, so that the last one sent is the last one stored. */
async function sendCopy(): Promise<void> {
  if (sending) {
    changedWhileSending = true;
    return;
  }
  sending = true;
  try {
    do {
      changedWhileSending = false;
      // All of them: a copy is then complete, whatever failed before it.
      const values = Object.fromEntries(
        COPIED_KEYS.flatMap((key) => {
          const value = localStorage.getItem(key);
          return value === null ? [] : [[key, value]];
        }),
      );
      await backend.saveSettings(localRevision(), values).catch(() => {
        // The webview still has them; the next change or start sends them.
      });
    } while (changedWhileSending);
  } catch {
    // Storage is gone; nothing is left to copy.
  } finally {
    sending = false;
  }
}

/** Before the first paint, which reads the settings. Never rejects. */
export async function restoreSavedSettings(): Promise<void> {
  if (!hasCopy()) return;
  try {
    const copy = await Promise.race([
      backend.savedSettings(),
      new Promise<undefined>((resolve) =>
        setTimeout(() => resolve(undefined), RESTORE_MILLIS),
      ),
    ]);
    if (copy === undefined) return;
    const copied = copy?.revision ?? 0;
    if (copy && copied > localRevision()) {
      for (const key of COPIED_KEYS) write(key, copy.values[key] ?? null);
      write(REVISION_KEY, String(copied));
    } else if (copied < localRevision()) {
      void sendCopy();
    }
  } catch {
    // The window opens with what the webview has.
  }
}
