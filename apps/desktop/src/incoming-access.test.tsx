import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { IncomingConnections } from "./IncomingConnections";
import {
  incomingAllowed,
  loadIncomingEnabled,
  loadProfileIncoming,
  storeIncomingEnabled,
  storeProfileIncoming,
} from "./incoming-access";
import type { ControllerFeature } from "./bindings/models";
import { roleTags } from "./test-markup";
import { Settings } from "./views/Settings";

const FEATURES: ControllerFeature[] = ["incomingConnections"];

beforeEach(() => {
  const items = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => items.set(key, value),
    removeItem: (key: string) => items.delete(key),
  });
});

describe("incoming connections", () => {
  it("need the switch in Settings, the profile's choice and the feature", () => {
    expect(incomingAllowed("a", FEATURES)).toBe(false);
    storeProfileIncoming("a", true);
    expect(incomingAllowed("a", FEATURES)).toBe(false);
    storeIncomingEnabled(true);
    expect(incomingAllowed("a", FEATURES)).toBe(true);
    expect(incomingAllowed("b", FEATURES)).toBe(false);
    expect(incomingAllowed("a", [])).toBe(false);
    storeProfileIncoming("a", false);
    expect(incomingAllowed("a", FEATURES)).toBe(false);
  });

  it("keep the profile's choice while the switch in Settings is off", () => {
    storeProfileIncoming("a", true);
    storeProfileIncoming("b", true);
    storeIncomingEnabled(true);
    storeIncomingEnabled(false);
    expect(incomingAllowed("a", FEATURES)).toBe(false);
    expect(loadProfileIncoming("a")).toBe(true);
    storeProfileIncoming("a", false);
    expect(loadProfileIncoming("b")).toBe(true);
  });

  it("are off when the storage is damaged", () => {
    for (const value of ["not json", '{"a":true}', "null", "[1]", '"a"']) {
      localStorage.setItem("mastervpn.incomingProfiles", value);
      expect(loadProfileIncoming("a"), value).toBe(false);
    }
    for (const value of ["1", "TRUE", "null"]) {
      localStorage.setItem("mastervpn.allowIncoming", value);
      expect(loadIncomingEnabled(), value).toBe(false);
    }
  });

  it("say so when a choice could not be stored", () => {
    vi.stubGlobal("localStorage", {
      // The switch is on, and turning it off fails.
      getItem: (key: string) =>
        key === "mastervpn.allowIncoming" ? "true" : null,
      setItem: () => {
        throw new Error("full");
      },
      removeItem: () => {
        throw new Error("full");
      },
    });
    expect(() => storeIncomingEnabled(false)).toThrow();
    expect(() => storeProfileIncoming("a", true)).toThrow();
  });
});

describe("the profile's checkbox", () => {
  const render = () =>
    renderToStaticMarkup(
      <IncomingConnections profileId="a" disabled={false} />,
    );

  it("is disabled with its tick kept while Settings has it off", () => {
    storeProfileIncoming("a", true);
    const [off] = roleTags(render(), "checkbox");
    expect(off).toContain('aria-checked="true"');
    expect(off).toContain('disabled=""');
    expect(render()).toContain("Off in Settings");
    storeIncomingEnabled(true);
    const [on] = roleTags(render(), "checkbox");
    expect(on).toContain('aria-checked="true"');
    expect(on).not.toContain('disabled=""');
    expect(render()).not.toContain("Off in Settings");
  });
});

describe("the switch in Settings", () => {
  const render = (incoming?: { enabled: boolean; stale: boolean }) =>
    renderToStaticMarkup(
      <Settings
        theme="system"
        setTheme={() => {}}
        incoming={incoming}
        onIncoming={() => {}}
      />,
    );

  it("is absent where the controller does not build it", () => {
    expect(render()).not.toContain("Allow incoming connections");
    const html = render({ enabled: false, stale: false });
    expect(html).toContain("Allow incoming connections");
    expect(html).not.toContain("Per profile");
    expect(html).not.toContain("Reconnect to apply");
  });

  it("shows that a session was made with another choice", () => {
    const html = render({ enabled: false, stale: true });
    expect(html).toContain("Reconnect to apply");
  });
});
