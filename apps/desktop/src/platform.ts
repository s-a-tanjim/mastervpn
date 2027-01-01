import { createContext, useContext } from "react";

/** Whether a runtime status `platform` (Rust's `std::env::consts::OS`) is a phone's. */
export const isPhonePlatform = (platform: string) =>
  platform === "android" || platform === "ios";

/**
 * The same from the webview's user agent, for the first paint: the runtime
 * status arrives later. An iPad's webview says it is a Mac, one with touch.
 */
export function looksLikePhone({
  userAgent,
  maxTouchPoints,
}: Pick<Navigator, "userAgent" | "maxTouchPoints">): boolean {
  return (
    /Android|iPhone|iPad/.test(userAgent) ||
    (/Macintosh/.test(userAgent) && maxTouchPoints > 1)
  );
}

/**
 * True on a phone, which has its own shell and home page, and has no tray and
 * no dropping of files. Within a page, layout follows the width instead.
 */
export const PhoneContext = createContext(false);
export const usePhone = () => useContext(PhoneContext);
