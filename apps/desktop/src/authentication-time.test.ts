import { afterEach, describe, expect, it, vi } from "vitest";
import {
  advancePromptTimer,
  whileVisible,
  type PromptTimer,
} from "./authentication-time";

const timer = (): PromptTimer => ({
  remaining: 120_000,
  sampled: { monotonic: 100, wall: 1_000_000 },
});

describe("authentication display lifetime", () => {
  it("counts request latency and elapsed awake time only once", () => {
    const reply = advancePromptTimer(timer(), {
      monotonic: 1100,
      wall: 1_001_000,
    });
    expect(reply.remaining).toBe(119_000);
    expect(
      advancePromptTimer(reply, { monotonic: 2100, wall: 1_002_000 }).remaining,
    ).toBe(118_000);
  });
  it("expires after suspend even when the performance clock barely advanced", () => {
    const resumed = advancePromptTimer(timer(), {
      monotonic: 101,
      wall: 1_121_000,
    });
    expect(resumed.remaining).toBe(0);
  });
  it("does not restore budget after backward wall-clock changes or reversed corrections", () => {
    const backward = advancePromptTimer(timer(), {
      monotonic: 1100,
      wall: 900_000,
    });
    expect(backward.remaining).toBe(119_000);
    const forward = advancePromptTimer(backward, {
      monotonic: 2100,
      wall: 1_000_000,
    });
    expect(forward.remaining).toBe(19_000);
    const corrected = advancePromptTimer(forward, {
      monotonic: 3100,
      wall: 900_000,
    });
    expect(corrected.remaining).toBe(18_000);
    const expired = advancePromptTimer(corrected, {
      monotonic: 21_100,
      wall: 918_000,
    });
    expect(expired.remaining).toBe(0);
    expect(
      advancePromptTimer(expired, { monotonic: 21_100, wall: 0 }).remaining,
    ).toBe(0);
  });
  it("refuses an invalid or restarted performance clock instead of granting more time", () => {
    for (const monotonic of [NaN, Infinity, 0]) {
      expect(
        advancePromptTimer(timer(), { monotonic, wall: 1_000_000 }).remaining,
      ).toBe(0);
    }
    expect(
      advancePromptTimer(timer(), { monotonic: 101, wall: NaN }).remaining,
    ).toBe(0);
  });
});

describe("the countdown's timer", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });
  it("stops while the window is hidden and counts at once when it is shown", () => {
    vi.useFakeTimers();
    const document = Object.assign(new EventTarget(), { hidden: false });
    vi.stubGlobal("document", document);
    const show = (visible: boolean) => {
      document.hidden = !visible;
      document.dispatchEvent(new Event("visibilitychange"));
    };
    const tick = vi.fn();
    const stop = whileVisible(250, tick);
    vi.advanceTimersByTime(1000);
    expect(tick).toHaveBeenCalledTimes(4);
    show(false);
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(60_000);
    expect(tick).toHaveBeenCalledTimes(4);
    show(true);
    expect(tick).toHaveBeenCalledTimes(5);
    vi.advanceTimersByTime(250);
    expect(tick).toHaveBeenCalledTimes(6);
    stop();
    show(true);
    expect(vi.getTimerCount()).toBe(0);
    expect(tick).toHaveBeenCalledTimes(6);
  });
});
