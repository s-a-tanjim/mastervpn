import { describe, expect, it } from "vitest";
import type { Area, AreaItem } from "../../routing-areas";
import { areaWires } from "./area-wires";

const item = (
  exit: string,
  more: Partial<AreaItem["wire"]> = {},
): AreaItem => ({
  id: `to-${exit}`,
  kind: "networks",
  name: exit,
  detail: "",
  wire: {
    exit,
    path: "vpn",
    follows: false,
    conflict: false,
    lit: false,
    ...more,
  },
  look: { path: "vpn", via: null, tags: [], dimmed: false, lit: false },
  draft: false,
  session: null,
  rewirable: true,
  issues: [],
});
const area = (exit: string, items: AreaItem[]): Area => ({
  exit: {
    id: exit,
    name: exit,
    kind: "tunnel",
    path: "vpn",
    lit: false,
    refusals: [],
    issues: [],
  },
  items,
  idle: false,
});
const PORTS = {
  "phone:tunnel": { x: 16, y: 36 },
  "phone:lab": { x: 8, y: 36 },
  "exit:tunnel": { x: 36, y: 70 },
  "exit:lab": { x: 36, y: 180 },
};

describe("areaWires", () => {
  it("peels one wire per exit off the trunk, however much goes there", () => {
    const wires = areaWires(PORTS, [
      area("tunnel", [item("tunnel"), item("tunnel", { lit: true })]),
      area("lab", [item("lab")]),
    ]);
    expect(wires.map(({ id, d, lit }) => [id, d, lit])).toEqual([
      ["tunnel", "M16 36V61Q16 70 25 70H36", true],
      ["lab", "M8 36V171Q8 180 17 180H36", false],
    ]);
  });

  it("draws none to an exit that nothing goes to, nor to the unwired", () => {
    expect(
      areaWires(PORTS, [
        area("tunnel", []),
        { exit: null, items: [item("tunnel")], idle: false },
      ]),
    ).toEqual([]);
  });
});
