import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type {
  ConnectionSnapshot,
  DirectStatistics,
  TrafficStatistics,
} from "./bindings/models";
import type { DirectTraffic } from "./direct-statistics";
import {
  TrafficRecorder,
  chartPaths,
  formatBytes,
  formatDuration,
  formatLatency,
  formatRate,
  handshakeTime,
  outsideTunnel,
  splitHistory,
  tunnelShare,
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
    expect(live).toContain("8.0 PiB");
    expect(live).toContain("Last handshake");
    expect(live).not.toContain("of 1 peer");
    expect(live).not.toContain("Paused");
    expect(live).not.toContain("Incomplete");
    // Latency appears only for sessions the controller can probe.
    expect(live).not.toContain("latency");
    // Without a reading of the interface there is no Direct side or share.
    expect(live).not.toContain("Direct");
    expect(live).not.toContain("%");
    const probed = (roundTripMicros: number | null) =>
      renderToStaticMarkup(
        <Traffic
          statistics={{ ...statistics, latency: { roundTripMicros } }}
          history={history}
        />,
      );
    expect(probed(18_400)).toContain("VPN DNS latency");
    expect(probed(18_400)).toContain("18 ms");
    expect(probed(null)).toContain("No reply");
    const paused = renderToStaticMarkup(
      <Traffic
        statistics={{ ...statistics, current: false, totalsComplete: false }}
        history={history}
      />,
    );
    expect(paused).not.toContain("1.0 KiB/s");
    expect(paused).not.toContain("B/s");
    expect(paused).toContain("8.0 PiB");
    expect(paused).toContain("Paused");
    expect(paused).toContain("Incomplete");
  });

  it("takes the tunnel out of the interface's rate, never below zero", () => {
    expect(outsideTunnel(5000n, 1000n)).toBe(4000n);
    // The two are sampled at different instants, so the tunnel can lead.
    expect(outsideTunnel(900n, 1000n)).toBe(0n);
    expect(outsideTunnel(null, 1000n)).toBeNull();
    expect(outsideTunnel(5000n, null)).toBeNull();
    expect(tunnelShare([1000n, 0n], [2500n, 500n])).toBe(25);
    expect(tunnelShare([1n, 0n], [2n, 0n])).toBe(33.3);
    expect(tunnelShare([0n, 0n], [0n, 0n])).toBeNull();
    expect(tunnelShare([1000n, null], [2500n, 500n])).toBeNull();
    expect(tunnelShare([1000n, 0n], [null, 500n])).toBeNull();
  });

  it("pairs each tunnel point with the nearest close reading of the interface", () => {
    const recorder = new TrafficRecorder();
    recorder.record(snapshot(), 0);
    recorder.record(snapshot({ sequence: "2", elapsedMillis: "2000" }), 1000);
    recorder.record(
      snapshot({ sequence: "3", elapsedMillis: "3000", current: false }),
      2000,
    );
    const history = recorder.record(
      snapshot({ sequence: "4", elapsedMillis: "9000" }),
      8000,
    );
    const split = splitHistory(history, [
      { at: 400, download: 3024n, upload: 10n },
      { at: 1300, download: 5024n, upload: 0n },
      { at: 2100, download: 7000n, upload: 70n },
      { at: 5000, download: 9000n, upload: 90n },
    ]);
    expect(split.map((point) => point.directDownload)).toEqual([
      2000n,
      4000n,
      null, // The tunnel was not measured then.
      null, // No reading within reach.
    ]);
    expect(split.map((point) => point.directUpload)).toEqual([
      10n,
      0n,
      null,
      null,
    ]);
    expect(split[3].breakBefore).toBe(true);
    expect(splitHistory(history, [])[0].directDownload).toBeNull();
  });

  it("shows Direct beside the tunnel once the interface has a rate", () => {
    const history = { points: [], now: 0 };
    const reading: DirectStatistics = {
      interface: "eth0",
      downloadBytesPerSecond: "4096",
      uploadBytesPerSecond: "0",
      latency: { roundTripMicros: 3200 },
    };
    const render = (
      direct: DirectTraffic,
      overrides: Partial<TrafficStatistics> = {},
    ) =>
      renderToStaticMarkup(
        <Traffic
          statistics={{
            ...statistics,
            latency: { roundTripMicros: 42_000 },
            ...overrides,
          }}
          history={history}
          direct={direct}
        />,
      );
    const both = render({ statistics: reading, samples: [] });
    expect(both).toContain("Direct");
    expect(both).toContain("eth0");
    expect(both).toContain("Estimated");
    // 4096 on the interface, 1024 of it the tunnel's.
    expect(both).toContain("3.0 KiB/s");
    expect(both).toContain("25%");
    expect(both).toContain("75%");
    expect(both).toContain("VPN DNS latency");
    expect(both).toContain("42 ms");
    expect(both).toContain("Gateway latency");
    expect(both).toContain("3.2 ms");
    // A first reading has no rate yet, and a paused tunnel leaves nothing to subtract.
    for (const hidden of [
      render({
        statistics: {
          ...reading,
          downloadBytesPerSecond: null,
          uploadBytesPerSecond: null,
        },
        samples: [],
      }),
      render({ statistics: reading, samples: [] }, { current: false }),
      render({ statistics: null, samples: [] }),
    ]) {
      expect(hidden).not.toContain("Direct");
      expect(hidden).not.toContain("Gateway latency");
      expect(hidden).not.toContain("%");
    }
    const silent = render({
      statistics: { ...reading, latency: undefined },
      samples: [],
    });
    expect(silent).toContain("Direct");
    expect(silent).not.toContain("Gateway latency");
  });

  it("uses the controller's Direct figures when it sends them", () => {
    const history = { points: [], now: 0 };
    const reading: DirectStatistics = {
      interface: "eth0",
      downloadBytesPerSecond: "999999",
      uploadBytesPerSecond: "999999",
      latency: { roundTripMicros: 3200 },
    };
    const counted = {
      receivedBytes: "5368709120",
      sentBytes: "1048576",
      downloadBytesPerSecond: "3072",
      uploadBytesPerSecond: "0",
      totalsComplete: true,
    };
    const render = (
      overrides: Partial<TrafficStatistics>,
      network: DirectStatistics | null = reading,
    ) =>
      renderToStaticMarkup(
        <Traffic
          statistics={{ ...statistics, direct: counted, ...overrides }}
          history={history}
          direct={{ statistics: network, samples: [] }}
        />,
      );
    const exact = render({});
    expect(exact).toContain("Direct");
    expect(exact).toContain("eth0");
    expect(exact).not.toContain("Estimated");
    // 3072 counted outside, 1024 in the tunnel, not the interface's 999999.
    expect(exact).toContain("3.0 KiB/s");
    expect(exact).not.toContain("976.6 KiB/s");
    expect(exact).toContain("25%");
    expect(exact).toContain("75%");
    // Direct has totals like the tunnel's.
    expect(exact).toContain("5.0 GiB");
    expect(exact).toContain("1.0 MiB");
    expect(exact).not.toContain("Incomplete");
    expect(exact).toContain("Gateway latency");
    // Without an interface reading Direct still shows, unnamed.
    const unnamed = render({}, null);
    expect(unnamed).toContain("Direct");
    expect(unnamed).toContain("5.0 GiB");
    expect(unnamed).not.toContain("eth0");
    expect(unnamed).toContain("75%");
    // A sample whose read failed falls back to the estimate for its rate.
    const missed = render({
      direct: {
        ...counted,
        downloadBytesPerSecond: null,
        uploadBytesPerSecond: null,
        totalsComplete: false,
      },
    });
    expect(missed).toContain("Estimated");
    expect(missed).toContain("975.6 KiB/s");
    expect(missed).toContain("5.0 GiB");
    expect(missed).toContain("Incomplete");
    // Paused: the totals stay, the rates go.
    const paused = render({ current: false });
    expect(paused).toContain("5.0 GiB");
    expect(paused).not.toContain("B/s");
    expect(paused).not.toContain("Estimated");
  });

  it("keeps the share bar's place when the share is unknown or idle", () => {
    const history = { points: [], now: 0 };
    const render = (overrides: Partial<TrafficStatistics>) =>
      renderToStaticMarkup(
        <Traffic
          statistics={{ ...statistics, ...overrides }}
          history={history}
        />,
      );
    const counted = {
      receivedBytes: "0",
      sentBytes: "0",
      downloadBytesPerSecond: "0",
      uploadBytesPerSecond: "0",
      totalsComplete: true,
    };
    for (const markup of [
      render({}),
      render({
        direct: counted,
        downloadBytesPerSecond: "0",
        uploadBytesPerSecond: "0",
      }),
      render({ current: false }),
    ]) {
      expect(markup).toContain('data-testid="share-track"');
      expect(markup).not.toContain("of the traffic now");
    }
    const busy = render({
      direct: { ...counted, uploadBytesPerSecond: "1024" },
    });
    expect(busy).not.toContain('data-testid="share-track"');
    expect(busy).toContain("Tunnel 50% and Direct 50% of the traffic now");
  });

  it("records the controller's Direct rates and estimates only where it sent none", () => {
    const counted = (download: string | null) => ({
      receivedBytes: "0",
      sentBytes: "0",
      downloadBytesPerSecond: download,
      uploadBytesPerSecond: download === null ? null : "0",
      totalsComplete: true,
    });
    const recorder = new TrafficRecorder();
    recorder.record(snapshot({ direct: counted("700") }), 0);
    recorder.record(
      snapshot({ sequence: "2", elapsedMillis: "2000", direct: counted(null) }),
      1000,
    );
    const history = recorder.record(
      snapshot({
        sequence: "3",
        elapsedMillis: "3000",
        current: false,
        direct: counted("5"),
      }),
      2000,
    );
    expect(history.points.map((point) => point.directDownload)).toEqual([
      700n,
      null, // The read failed.
      null, // Paused figures are not current.
    ]);
    const split = splitHistory(history, [
      { at: 0, download: 99_999n, upload: 0n },
      { at: 1000, download: 5024n, upload: 0n },
    ]);
    expect(split.map((point) => point.directDownload)).toEqual([
      700n, // Counted, so the interface's reading is not used.
      4000n, // Estimated: 5024 on the interface less 1024 in the tunnel.
      null,
    ]);
  });
});
