import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  afterEach,
  beforeEach,
  expect,
  test,
  vi,
  type MockInstance,
} from "vitest";
import type { backend, SavedSettings } from "./bridge";

const REVISION = "pyxis.savedRevision";
let stored: Map<string, string>;
let copy: MockInstance<typeof backend.saveSettings>;

/** The module anew, on a phone unless told otherwise. */
async function start(userAgent = "Android") {
  vi.resetModules();
  vi.stubGlobal("navigator", { userAgent, maxTouchPoints: 5 });
  const bridge = await import("./bridge");
  copy = vi.spyOn(bridge.backend, "saveSettings").mockResolvedValue();
  const read = vi
    .spyOn(bridge.backend, "savedSettings")
    .mockResolvedValue(null);
  return { read, ...(await import("./saved-settings")) };
}
const settled = () => new Promise((resolve) => setTimeout(resolve));
const saved = (revision: number, values: SavedSettings["values"]) => ({
  revision,
  values,
});

beforeEach(() => {
  stored = new Map();
  vi.stubGlobal("isTauri", true);
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => stored.set(key, value),
    removeItem: (key: string) => stored.delete(key),
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test("a desktop keeps no copy", async () => {
  const { read, saveSettings, restoreSavedSettings } = await start("Linux");
  saveSettings({ "pyxis-theme": "dark" });
  await restoreSavedSettings();
  expect(Object.fromEntries(stored)).toEqual({ "pyxis-theme": "dark" });
  expect(copy).not.toHaveBeenCalled();
  expect(read).not.toHaveBeenCalled();
});

test("each change sends every copied setting, without the local ones", async () => {
  const { saveSettings } = await start();
  saveSettings({ "pyxis-log-level": "debug" });
  expect(copy).not.toHaveBeenCalled();
  saveSettings({ "pyxis-theme": "dark", "pyxis.allowLan": "{}" });
  await settled();
  expect(copy).toHaveBeenLastCalledWith(1, {
    "pyxis-theme": "dark",
    "pyxis.allowLan": "{}",
  });
  saveSettings({ "pyxis-theme": "dark" });
  await settled();
  expect(copy).toHaveBeenCalledTimes(1);
  saveSettings({ "pyxis-theme": null });
  await settled();
  expect(copy).toHaveBeenLastCalledWith(2, { "pyxis.allowLan": "{}" });
});

test("changes during a transfer are sent after it, once", async () => {
  const { saveSettings } = await start();
  let finish = () => {};
  copy.mockReturnValueOnce(new Promise((resolve) => (finish = resolve)));
  for (const theme of ["dark", "light", "system"])
    saveSettings({ "pyxis-theme": theme });
  await settled();
  expect(copy).toHaveBeenCalledTimes(1);
  finish();
  await settled();
  expect(copy.mock.calls.slice(1)).toEqual([[3, { "pyxis-theme": "system" }]]);
});

test("a copy that fails leaves the setting, and the next start sends it", async () => {
  const before = await start();
  copy.mockRejectedValue("The disk is full.");
  before.saveSettings({ "pyxis-theme": "dark" });
  await settled();
  expect(stored.get("pyxis-theme")).toBe("dark");

  const after = await start();
  await after.restoreSavedSettings();
  await settled();
  expect(copy).toHaveBeenCalledWith(1, { "pyxis-theme": "dark" });
});

test("only a newer copy replaces the settings, removed ones included", async () => {
  for (const [revision, theme] of [
    [4, "light"],
    [3, "dark"],
    [2, "dark"],
  ] as const) {
    stored = new Map([
      ["pyxis-theme", "dark"],
      ["pyxis-routing", "old maps"],
      ["pyxis-log-level", "debug"],
      [REVISION, "3"],
    ]);
    const { read, restoreSavedSettings } = await start();
    read.mockResolvedValue(saved(revision, { "pyxis-theme": "light" }));
    await restoreSavedSettings();
    expect(stored.get("pyxis-theme")).toBe(theme);
    expect(stored.has("pyxis-routing")).toBe(theme === "dark");
    expect(stored.get("pyxis-log-level")).toBe("debug");
    expect(stored.get(REVISION)).toBe(String(Math.max(revision, 3)));
  }
});

test("the window opens without a copy that fails or comes late", async () => {
  const { read, restoreSavedSettings } = await start();
  read.mockRejectedValueOnce("Profile storage is unavailable.");
  await restoreSavedSettings();

  vi.useFakeTimers();
  let answer = (_: SavedSettings) => {};
  read.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
  const restored = restoreSavedSettings();
  await vi.advanceTimersByTimeAsync(1000);
  await restored;
  answer(saved(9, { "pyxis-theme": "light" }));
  await vi.runAllTimersAsync();
  expect(stored.size).toBe(0);
});

test("nothing else writes to localStorage", () => {
  const files = readdirSync(__dirname, { recursive: true, encoding: "utf8" });
  const writers = files.filter(
    (file) =>
      /\.tsx?$/.test(file) &&
      !/\.test\.tsx?$/.test(file) &&
      /localStorage\.(setItem|removeItem|clear)/.test(
        readFileSync(join(__dirname, file), "utf8"),
      ),
  );
  expect(writers).toEqual(["saved-settings.ts"]);
});
