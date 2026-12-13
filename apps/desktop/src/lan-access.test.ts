import { beforeEach, describe, expect, it, vi } from "vitest";
import { loadAllowLan, storeAllowLan } from "./lan-access";

describe("local network access choice", () => {
  beforeEach(() => {
    const items = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => items.set(key, value),
    });
  });

  it("is off by default and remembered per profile", () => {
    expect(loadAllowLan("a")).toBe(false);
    storeAllowLan("a", true);
    expect(loadAllowLan("a")).toBe(true);
    expect(loadAllowLan("b")).toBe(false);
    storeAllowLan("a", false);
    expect(loadAllowLan("a")).toBe(false);
  });

  it("treats damaged storage as off", () => {
    for (const value of ["not json", "[true]", '{"a":"yes"}', "null"]) {
      localStorage.setItem("mastervpn.allowLan", value);
      expect(loadAllowLan("a"), value).toBe(false);
    }
  });
});
