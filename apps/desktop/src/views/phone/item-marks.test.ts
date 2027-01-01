import { describe, expect, it } from "vitest";
import type { AreaItem } from "../../routing-areas";
import { marksOf, wayOf } from "./item-marks";

const item = (more: Partial<AreaItem> = {}): AreaItem => ({
  id: "mail",
  kind: "names",
  name: "Mail",
  detail: "mail.example.com",
  wire: {
    exit: "tunnel",
    path: "vpn",
    follows: false,
    conflict: false,
    lit: false,
  },
  look: { path: "vpn", via: "Tunnel", tags: [], dimmed: false, lit: false },
  draft: false,
  session: null,
  rewirable: true,
  issues: [],
  ...more,
});

describe("marksOf", () => {
  it("has nothing to say of an item as it was saved", () => {
    expect(marksOf(item())).toEqual([]);
    expect(marksOf(item({ session: "used" }), "Office")).toEqual([]);
  });

  it("says each thing once, a problem before all else", () => {
    const { look, wire } = item();
    const marked = item({
      issues: [
        { target: "mail", message: "A note.", blocking: false },
        { target: "mail", message: "A problem.", blocking: true },
      ],
      look: { ...look, tags: ["Lookup outside tunnel"] },
      session: "unused",
      draft: true,
      was: "Direct",
      wire: { ...wire!, follows: true },
    });
    expect(marksOf(marked, "Office")).toEqual([
      { kind: "problem", text: "A problem." },
      { kind: "note", text: "A note." },
      { kind: "note", text: "Lookup outside tunnel" },
      { kind: "unused", text: "Not used by Office" },
      { kind: "unsaved", text: "Unsaved, was Direct" },
      { kind: "follows", text: "Follows traffic" },
    ]);
    expect(
      marksOf(item({ session: { instead: "direct" }, draft: true }), "Office"),
    ).toEqual([
      { kind: "unused", text: "Direct with Office" },
      { kind: "unsaved", text: "Unsaved" },
    ]);
  });
});

describe("wayOf", () => {
  it("says where an item goes in the lens in use", () => {
    const { look, wire } = item();
    expect(wayOf(item(), "traffic")).toBe("goes through Tunnel");
    expect(wayOf(item({ wire: { ...wire!, path: "direct" } }), "traffic")).toBe(
      "goes Direct",
    );
    expect(wayOf(item({ wire: null }), "traffic")).toBe("is not wired");
    expect(wayOf(item({ look: { ...look, via: "Tunnel DNS" } }), "dns")).toBe(
      "is looked up by Tunnel DNS",
    );
    expect(wayOf(item({ wire: { ...wire!, path: "blocked" } }), "dns")).toBe(
      "is blocked",
    );
  });
});
