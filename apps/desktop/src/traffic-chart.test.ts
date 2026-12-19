import { describe, expect, it } from "vitest";
import { rateScale, timeScale } from "./views/Traffic";

const point = (seconds: number) => ({
  seconds,
  tunnelDown: 1,
  directDown: null,
  tunnelUp: 1,
  directUp: null,
});

describe("traffic chart scales", () => {
  it("labels at most three round lines above zero, in one unit", () => {
    const idle = rateScale(0);
    expect(idle.ticks).toEqual([0, 1]);
    expect(idle.ticks.map(idle.label)).toEqual(["0", "1 B/s"]);
    const slow = rateScale(8.1 * 1024);
    expect(slow.ticks.map(slow.label)).toEqual(["0", "5 KiB/s", "10 KiB/s"]);
    expect(slow.max).toBe(10 * 1024);
    const fast = rateScale(3.3 * 1024 ** 2);
    expect(fast.ticks.map(fast.label)).toEqual(["0", "2 MiB/s", "4 MiB/s"]);
    const edge = rateScale(600);
    expect(edge.ticks.map(edge.label)).toEqual([
      "0",
      "200 B/s",
      "400 B/s",
      "600 B/s",
    ]);
    expect(rateScale(1024 ** 4 * 900).ticks.length).toBeLessThanOrEqual(4);
  });

  it("spans a minute at first and grows by whole minutes to five", () => {
    const fresh = timeScale([point(-8), point(0)]);
    expect(fresh.span).toBe(60);
    expect(fresh.ticks.map(fresh.label)).toEqual([
      "1 min ago",
      "45 s",
      "30 s",
      "15 s",
      "Now",
    ]);
    const later = timeScale([point(-61), point(0)]);
    expect(later.span).toBe(120);
    expect(later.ticks.map(later.label)).toEqual([
      "2 min ago",
      "90 s",
      "1 min",
      "30 s",
      "Now",
    ]);
    const full = timeScale([point(-300), point(0)]);
    expect(full.ticks.map(full.label)).toEqual([
      "5 min ago",
      "4 min",
      "3 min",
      "2 min",
      "1 min",
      "Now",
    ]);
    expect(timeScale([point(-900)]).span).toBe(300);
    expect(timeScale([]).span).toBe(60);
  });
});
