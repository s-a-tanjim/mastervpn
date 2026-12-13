import { afterEach, describe, expect, it, vi } from "vitest";
import type { DirectStatistics } from "./bindings/models";
import { DIRECT_POLL_MILLIS, DirectMonitor } from "./direct-statistics";

const reading = (
  download: string | null,
  upload: string | null = "0",
): DirectStatistics => ({
  interface: "eth0",
  downloadBytesPerSecond: download,
  uploadBytesPerSecond: upload,
});

afterEach(() => {
  vi.useRealTimers();
});

describe("the shared reading of the Direct interface", () => {
  it("keeps measured samples for five minutes and the latest reading", () => {
    const monitor = new DirectMonitor(async () => null);
    monitor.record(reading(null, null), 0); // A first reading has no rate.
    expect(monitor.getSnapshot().samples).toHaveLength(0);
    expect(monitor.getSnapshot().statistics?.interface).toBe("eth0");
    monitor.record(reading("2048", "512"), 1000);
    monitor.record(reading("not a number"), 2000);
    const before = monitor.getSnapshot();
    expect(before.samples).toEqual([
      { at: 1000, download: 2048n, upload: 512n },
      { at: 2000, download: null, upload: 0n },
    ]);
    monitor.record(null, 301_500);
    expect(monitor.getSnapshot().statistics).toBeNull();
    expect(monitor.getSnapshot().samples).toEqual([
      { at: 2000, download: null, upload: 0n },
    ]);
    expect(before.samples).toHaveLength(2); // Snapshots stay as they were.
    for (let index = 0; index < 400; index++)
      monitor.record(reading("1"), 301_500 + index);
    expect(monitor.getSnapshot().samples).toHaveLength(301);
  });

  it("reads once a second for any number of subscribers, and stops with the last", async () => {
    vi.useFakeTimers();
    const read = vi.fn(async () => reading("1024"));
    const monitor = new DirectMonitor(read);
    const seen = vi.fn();
    const first = monitor.subscribe(seen);
    const second = monitor.subscribe(() => {});
    expect(read).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    expect(read).toHaveBeenCalledTimes(1);
    expect(seen).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(DIRECT_POLL_MILLIS * 3);
    expect(read).toHaveBeenCalledTimes(4);
    first();
    await vi.advanceTimersByTimeAsync(DIRECT_POLL_MILLIS);
    expect(read).toHaveBeenCalledTimes(5);
    expect(seen).toHaveBeenCalledTimes(4);
    second();
    // The reading goes stale without a reader; its samples stay for the chart.
    expect(monitor.getSnapshot().statistics).toBeNull();
    expect(monitor.getSnapshot().samples).toHaveLength(5);
    await vi.advanceTimersByTimeAsync(DIRECT_POLL_MILLIS * 3);
    expect(read).toHaveBeenCalledTimes(5);
    // A subscriber that leaves at once reads nothing.
    monitor.subscribe(() => {})();
    await vi.advanceTimersByTimeAsync(DIRECT_POLL_MILLIS);
    expect(read).toHaveBeenCalledTimes(5);
  });

  it("treats a failed read as no reading and keeps polling", async () => {
    vi.useFakeTimers();
    const read = vi
      .fn<() => Promise<DirectStatistics | null>>()
      .mockRejectedValueOnce(new Error("no interface"))
      .mockResolvedValue(reading("1024"));
    const monitor = new DirectMonitor(read);
    const stop = monitor.subscribe(() => {});
    const seen = vi.fn();
    const unsee = monitor.subscribe(seen);
    await vi.advanceTimersByTimeAsync(0);
    expect(monitor.getSnapshot()).toEqual({ statistics: null, samples: [] });
    expect(seen).not.toHaveBeenCalled(); // Nothing changed.
    await vi.advanceTimersByTimeAsync(DIRECT_POLL_MILLIS);
    expect(monitor.getSnapshot().statistics?.downloadBytesPerSecond).toBe(
      "1024",
    );
    stop();
    unsee();
  });
});
