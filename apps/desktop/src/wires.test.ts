import { describe, expect, it } from "vitest";
import { layWires, type Run } from "./wires";

const run = (id: string, y: number, target: string, to: number): Run => ({
  id,
  target,
  from: { x: 0, y },
  to: { x: 134, y: to },
});
/** Where a path runs vertically. */
const lane = (path: string | undefined) =>
  Number(path?.match(/L([\d.]+) [\d.]+V/)?.[1]);

describe("wires", () => {
  it("shares a lane per target and keeps the others apart", () => {
    const runs = [
      run("work", 266, "home", 460),
      run("media", 367, "blocked", 590),
      run("vpn", 590, "tunnel", 266),
      run("network", 659, "lan", 332),
      run("app", 759, "blocked", 590),
      run("else", 827, "office", 398),
    ];
    const paths = layWires(runs);
    expect(lane(paths.get("media"))).toBe(lane(paths.get("app")));
    const lanes = [...new Set(runs.map(({ id }) => lane(paths.get(id))))].sort(
      (a, b) => a - b,
    );
    expect(lanes).toHaveLength(5);
    lanes.slice(1).forEach((x, index) => {
      expect(x - lanes[index]).toBeGreaterThanOrEqual(8);
    });
    // The same wires always look the same.
    expect(layWires(runs)).toEqual(paths);
  });

  it("nests wires that go the same way instead of crossing them", () => {
    const down = layWires([run("a", 0, "x", 300), run("b", 50, "y", 400)]);
    expect(lane(down.get("b"))).toBeLessThan(lane(down.get("a")));
    const up = layWires([run("a", 300, "x", 0), run("b", 400, "y", 50)]);
    expect(lane(up.get("a"))).toBeLessThan(lane(up.get("b")));
  });

  it("turns off before a wire that ends level with its row", () => {
    const paths = layWires([run("a", 0, "x", 300), run("b", 200, "y", 0)]);
    expect(lane(paths.get("a"))).toBeLessThan(lane(paths.get("b")));
  });

  it("steps aside where two rows swap their levels", () => {
    const paths = layWires([run("a", 0, "x", 60), run("b", 60, "y", 0)]);
    // One of the two would run along the other's last stretch.
    const stepped = [...paths.values()].filter((path) => /^M0 \d+L/.test(path));
    expect(stepped).toHaveLength(1);
  });

  it("draws a level wire straight, and nothing without wires", () => {
    expect(layWires([run("a", 10, "x", 10)]).get("a")).toBe("M0 10L134 10");
    expect(layWires([]).size).toBe(0);
  });
});
