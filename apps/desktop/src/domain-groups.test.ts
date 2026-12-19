import { describe, expect, it } from "vitest";
import catalog from "./domain-groups.json";
import {
  BRAND_TOP_LEVEL,
  BUILTIN,
  MAX_PATTERNS,
  builtinGroups,
  readEntry,
} from "./routing-plan";

const groups = builtinGroups();
const covered = (name: string, names: Set<string>) =>
  name
    .split(".")
    .slice(1)
    .some((_, index, labels) => names.has(labels.slice(index).join(".")));

describe("built-in groups", () => {
  it("records the pinned source", () => {
    expect(catalog.source).toEqual({
      repository: "https://github.com/v2fly/domain-list-community",
      commit: expect.stringMatching(/^[0-9a-f]{40}$/),
      license: "MIT",
    });
  });

  it("holds only names, in the form the map reads them", () => {
    const unread = groups.flatMap((group) =>
      group.entries.filter((entry) => {
        const read = readEntry(entry);
        return read.kind !== "name" || read.value !== entry || read.from;
      }),
    );
    expect(unread).toEqual([]);
  });

  it("has unique ids and names and no empty group", () => {
    expect(groups.length).toBeGreaterThan(0);
    expect(new Set(groups.map((group) => group.id)).size).toBe(groups.length);
    expect(new Set(groups.map((group) => group.name)).size).toBe(groups.length);
    for (const group of groups) {
      expect(group.id.startsWith(BUILTIN), group.id).toBe(true);
      expect(group.entries.length, group.id).toBeGreaterThan(0);
      expect(group.category, group.id).not.toBe("");
    }
  });

  it("lists each name once, never under another name of its group", () => {
    for (const group of groups) {
      const names = new Set(group.entries);
      expect(names.size, group.id).toBe(group.entries.length);
      expect(
        group.entries.filter((name) => covered(name, names)),
        group.id,
      ).toEqual([]);
    }
  });

  it("fits within the pattern limit as a whole", () => {
    const total = groups.reduce((sum, group) => sum + group.entries.length, 0);
    expect(total).toBeLessThanOrEqual(MAX_PATTERNS);
  });

  it("names every brand top-level domain whole, and no other", () => {
    const bare = new Set(
      groups.flatMap((group) =>
        group.entries.filter((name) => !name.includes(".")),
      ),
    );
    expect([...bare].sort()).toEqual([...BRAND_TOP_LEVEL]);
    expect(
      groups.find((group) => group.id === "builtin:microsoft")?.entries,
    ).toEqual(expect.arrayContaining(["microsoft", "office", "azure"]));
  });

  it("keeps a list offered as its own group out of its parent", () => {
    const entries = (id: string) =>
      groups.find((group) => group.id === id)?.entries ?? [];
    expect(entries("builtin:youtube")).toContain("youtube.com");
    expect(entries("builtin:google")).not.toContain("youtube.com");
    expect(entries("builtin:github")).toContain("github.com");
    expect(entries("builtin:microsoft")).not.toContain("github.com");
    expect(entries("builtin:microsoft")).not.toContain("linkedin.com");
    expect(entries("builtin:amazon")).toContain("amazon.com");
    expect(entries("builtin:amazon")).not.toContain("amazonaws.com");
  });

  it("shares names only between a group and the one it is within", () => {
    const byId = new Map(groups.map((group) => [group.id, group]));
    for (const child of groups) {
      if (!child.within) continue;
      const parent = byId.get(child.within);
      expect(parent, child.id).toBeDefined();
      expect(parent?.within, child.id).toBeUndefined();
      const names = new Set(parent?.entries);
      expect(
        child.entries.filter(
          (name) => !names.has(name) && !covered(name, names),
        ),
        child.id,
      ).toEqual([]);
    }
    const owners = new Map<string, string[]>();
    for (const group of groups)
      for (const name of group.entries)
        owners.set(name, [...(owners.get(name) ?? []), group.id]);
    const related = (one: string, other: string) =>
      byId.get(one)?.within === other || byId.get(other)?.within === one;
    const shared = [...owners].filter(
      ([, ids]) =>
        ids.length > 2 || (ids.length === 2 && !related(ids[0], ids[1])),
    );
    expect(shared).toEqual([]);
  });
});
