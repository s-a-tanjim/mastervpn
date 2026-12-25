import { describe, expect, it } from "vitest";
import { isPhonePlatform, looksLikePhone } from "./platform";

describe("phone platforms", () => {
  it("are Android and iOS", () => {
    expect(["android", "ios"].every(isPhonePlatform)).toBe(true);
    expect(["linux", "windows", "macos", ""].some(isPhonePlatform)).toBe(false);
  });

  it("are guessed from the webview before the status arrives", () => {
    const guess = (userAgent: string, maxTouchPoints = 0) =>
      looksLikePhone({ userAgent, maxTouchPoints });
    expect(guess("Mozilla/5.0 (Linux; Android 15; Pixel 9)", 5)).toBe(true);
    expect(guess("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)", 5)).toBe(true);
    const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
    expect(guess(mac, 5)).toBe(true);
    expect(guess(mac)).toBe(false);
    expect(guess("Mozilla/5.0 (X11; Linux x86_64)", 10)).toBe(false);
    expect(guess("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 10)).toBe(false);
  });
});
