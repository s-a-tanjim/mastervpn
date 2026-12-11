import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ConnectionSnapshot, TrafficStatistics } from "./bindings/models";
import {
  TrafficRecorder,
  chartPaths,
  formatBytes,
  formatDuration,
  formatLatency,
  formatRate,
  handshakeTime,
} from "./traffic";
import { Traffic } from "./views/Traffic";

const statistics: TrafficStatistics = {
  sequence: "1",
  elapsedMillis: "1000",
  connectedMillis: "1000",
  receivedBytes: "9007199254740993",
  sentBytes: "0",
  downloadBytesPerSecond: "1024",
  uploadBytesPerSecond: "0",
  current: true,
  totalsComplete: true,
  handshake: {
    handshakenPeers: 1,
    peerCount: 1,
    latestUnixSeconds: "1700000000",
  },
};
function snapshot(
  overrides: Partial<TrafficStatistics> = {},
): ConnectionSnapshot {
  return {
    session: { id: "session", profileId: "profile", profileRevision: 1 },
    phase: "connected",
    protection: "enforcing",
    sequence: "4",
    cleanupRequired: true,
    routing: null,
    history: { events: [], truncated: false },
    retryCount: 0,
    failure: null,
    statistics: { ...statistics, ...overrides },
  };
}

describe("measured traffic presentation", () => {
  it("formats large decimal counters without floating point conversion and distinguishes zero from unknown", () => {
    expect(formatBytes("9007199254740993")).toBe("8.0 PiB");
    expect(formatBytes("18446744073709551615")).toBe("16.0 EiB");
    expect(formatBytes("1536")).toBe("1.5 KiB");
    expect(formatRate("0")).toBe("0 B/s");
    for (const bad of [null, "-1", "NaN", "1.2", "1".repeat(21)])
      expect(formatRate(bad)).toBe("—");
    expect(formatDuration("3723000")).toBe("1h 2m");
    expect(formatDuration("0")).toBe("0s");
    expect(formatDuration(null)).toBe("—");
    expect(formatLatency(null)).toBe("No reply");
    expect(formatLatency(0)).toBe("<1 ms");
    expect(formatLatency(999)).toBe("<1 ms");
    expect(formatLatency(4240)).toBe("4.2 ms");
    expect(formatLatency(42_600)).toBe("43 ms");
    expect(formatLatency(1_250_000)).toBe("1.3 s");
    expect(formatLatency(-1)).toBe("—");
    expect(handshakeTime("1700000000")).toBe("2023-11-14T22:13:20.000Z");
    expect(handshakeTime("18446744073709551615")).toBe("Unavailable");
  });

  it("deduplicates observations, retains only five minutes, and caps unusually frequent samples", () => {
    const recorder = new TrafficRecorder();
    let history = recorder.record(snapshot(), 0);
    for (let index = 0; index < 10; index++)
      history = recorder.record(snapshot(), index);
    expect(history.points).toHaveLength(1);
    for (let index = 1; index <= 1000; index++) {
      history = recorder.record(
        snapshot({ sequence: `${index + 1}`, elapsedMillis: `${index}` }),
        index,
      );
    }
    expect(history.points).toHaveLength(301);
    expect(history.points[0].at).toBe(700);
    const previous = history;
    history = recorder.record(
      snapshot({ sequence: "1002", elapsedMillis: "400000" }),
      400000,
    );
    expect(history.points).toHaveLength(1);
    expect(previous.points).toHaveLength(301); // External-store snapshots remain immutable.
    history = recorder.record(
      snapshot({ sequence: "1002", elapsedMillis: "400000" }),
      700001,
    );
    expect(history.points).toHaveLength(0); // Repeated/stalled status still expires old samples.
  });

  it("clears charts on restart, session changes, and unknown status", () => {
    const recorder = new TrafficRecorder();
    recorder.record(snapshot({ sequence: "80" }), 0);
    recorder.record(snapshot({ sequence: "81", elapsedMillis: "2000" }), 1000);
    expect(recorder.record(snapshot(), 2000).points).toHaveLength(1);
    expect(
      recorder.record(
        {
          ...snapshot(),
          session: { id: "new", profileId: "profile", profileRevision: 1 },
        },
        3000,
      ).points,
    ).toHaveLength(1);
    expect(recorder.record(null, 4000).points).toHaveLength(0);
    expect(
      recorder.record({ ...snapshot(), statistics: null }, 5000).points,
    ).toHaveLength(0);
  });

  it("leaves gaps for unavailable samples and missed polling intervals", () => {
    const recorder = new TrafficRecorder();
    recorder.record(snapshot(), 0);
    recorder.record(snapshot({ sequence: "2", elapsedMillis: "2000" }), 1000);
    recorder.record(
      snapshot({ sequence: "3", elapsedMillis: "3000", current: false }),
      2000,
    );
    recorder.record(snapshot({ sequence: "4", elapsedMillis: "4000" }), 3000);
    const history = recorder.record(
      snapshot({ sequence: "5", elapsedMillis: "12000" }),
      11000,
    );
    expect(history.points[2].download).toBeNull();
    const paths = chartPaths(history);
    expect(paths.download.match(/M/g)).toHaveLength(3);
    expect(paths.upload.match(/M/g)).toHaveLength(3);
    expect(paths.download).not.toMatch(/NaN|Infinity/);
    expect(chartPaths({ points: [], now: 0 }).peak).toBe(0n);
  });

  it("renders actual zero and historical totals, and nothing when unmeasured", () => {
    const history = { points: [], now: 0 };
    const unknown = renderToStaticMarkup(
      <Traffic statistics={null} history={history} />,
    );
    expect(unknown).toBe("");
    const live = renderToStaticMarkup(
      <Traffic statistics={statistics} history={history} />,
    );
    expect(live).toContain("1.0 KiB/s");
    expect(live).toContain("0 B/s");
    expect(live).toContain("8.0 PiB received");
    expect(live).toContain("Last handshake");
    expect(live).toContain("1 of 1 peer");
    expect(live).not.toContain("Measurements are paused");
    // Latency appears only for sessions the controller can probe.
    expect(live).not.toContain("Latency");
    const probed = (roundTripMicros: number | null) =>
      renderToStaticMarkup(
        <Traffic
          statistics={{ ...statistics, latency: { roundTripMicros } }}
          history={history}
        />,
      );
    expect(probed(18_400)).toContain("18 ms");
    expect(probed(null)).toContain("No reply");
    const paused = renderToStaticMarkup(
      <Traffic
        statistics={{ ...statistics, current: false, totalsComplete: false }}
        history={history}
      />,
    );
    expect(paused).not.toContain("1.0 KiB/s");
    expect(paused).toContain("8.0 PiB received");
    expect(paused).toContain("Measurements are paused or unavailable");
    expect(paused).toContain("may omit traffic");
  });
});
