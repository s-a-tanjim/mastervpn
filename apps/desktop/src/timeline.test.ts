import { describe, expect, it } from "vitest";
import type {
  ConnectionPhase,
  ConnectionTransition,
  FailureCode,
  ProtectionState,
} from "./bindings/models";
import { clockTime, formatSpan, runStart, timelineRuns } from "./timeline";

const STARTED = new Date(2026, 11, 19, 14, 2, 0).getTime();

function history(
  ...rows: Array<
    [
      at: number,
      phase: ConnectionPhase,
      protection: ProtectionState,
      cleanup: boolean,
      retry?: number,
      failure?: FailureCode,
    ]
  >
): ConnectionTransition[] {
  return rows.map(
    ([at, phase, protection, cleanup, retry, failure], index) => ({
      sequence: String(index + 1),
      elapsedMillis: String(at),
      // The controller started at 14:02:00 on 19 December 2026, local time.
      unixMillis: String(STARTED + at),
      phase,
      protection,
      cleanupRequired: cleanup,
      retryCount: retry ?? 0,
      failure: failure ?? null,
    }),
  );
}

describe("controller timeline", () => {
  it("groups states into runs and times each state and the idle time between", () => {
    const runs = timelineRuns(
      history(
        [0, "disconnected", "off", false],
        [60_000, "preparing", "off", true],
        [60_200, "authenticating", "blocking", true],
        [61_800, "connected", "enforcing", true],
        [80_000, "disconnecting", "degraded", true],
        [80_200, "disconnected", "off", false],
        [200_200, "preparing", "off", true],
      ),
    );
    expect(runs.map((run) => [run.outcome, run.steps.length])).toEqual([
      ["idle", 1],
      ["connected", 5],
      ["current", 1],
    ]);
    expect(runs.map((run) => run.key)).toEqual(["1", "2", "7"]);
    expect(runs.map((run) => run.idleMillis)).toEqual([
      60_000n,
      120_000n,
      null,
    ]);
    expect(runs[1].millis).toBe(18_200n);
    expect(runs[1].steps.map((step) => step.millis)).toEqual([
      200n,
      1600n,
      18_200n,
      200n,
      null,
    ]);
    // The newest state is still current, so it has no length yet.
    expect(runs[2].steps[0].millis).toBeNull();
  });

  it("tags a state with only what changed since the one before", () => {
    const [idle, run] = timelineRuns(
      history(
        [0, "disconnected", "off", false],
        [10, "preparing", "off", true],
        [20, "authenticating", "blocking", true],
        [30, "reconnecting", "degraded", true, 1, "peerUnreachable"],
        [40, "reconnecting", "blocking", false, 1, "peerUnreachable"],
        [50, "preparing", "blocking", true, 1],
      ),
    );
    // The first state recorded has nothing before it, so it shows in full.
    expect(idle.steps[0]).toMatchObject({
      protectionChanged: true,
      retry: null,
      cleanup: null,
    });
    expect(
      run.steps.map((step) => [
        step.protectionChanged,
        step.retry,
        step.cleanup,
        step.failure,
      ]),
    ).toEqual([
      [false, null, "required", null],
      [true, null, null, null],
      [true, 1, null, "peerUnreachable"],
      [true, null, "done", null],
      [false, null, "required", null],
    ]);
    expect(run).toMatchObject({
      outcome: "current",
      retries: 1,
      failure: null,
    });
  });

  it("names how a finished run ended", () => {
    const failed = timelineRuns(
      history(
        [1000, "preparing", "off", true],
        [1200, "authenticating", "blocking", true],
        [31_200, "reconnecting", "degraded", true, 1, "transport"],
        [61_200, "failed", "degraded", true, 1, "peerUnreachable"],
        [61_300, "disconnecting", "degraded", true, 1, "peerUnreachable"],
        [61_400, "disconnected", "off", false],
      ),
    );
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({
      outcome: "failed",
      millis: 60_200n,
      retries: 1,
      failure: "peerUnreachable",
      idleMillis: null,
    });
    const stopped = timelineRuns(
      history(
        [0, "preparing", "off", true],
        [100, "disconnecting", "off", true],
        [200, "disconnected", "off", false],
        [300, "disconnected", "off", true],
      ),
    );
    expect(stopped).toHaveLength(1);
    expect(stopped[0]).toMatchObject({ outcome: "stopped", failure: null });
    // A failure the session recovered from is not how the run ended.
    const recovered = timelineRuns(
      history(
        [0, "connected", "enforcing", true],
        [5000, "reconnecting", "blocking", true, 1, "transport"],
        [6000, "connected", "enforcing", true, 1],
        [9000, "disconnected", "off", false],
      ),
    );
    expect(recovered[0]).toMatchObject({
      outcome: "connected",
      millis: 8000n,
      failure: null,
    });
    expect(timelineRuns([])).toEqual([]);
  });

  it("formats a length at the precision its size needs", () => {
    expect(
      [0n, 149n, 1589n, 9960n, 30_000n, 64_639n, 39_600_000n, 90_000_000n].map(
        formatSpan,
      ),
    ).toEqual([
      "0.0s",
      "0.1s",
      "1.6s",
      "10.0s",
      "30s",
      "1m 4s",
      "11h 0m",
      "1d 1h",
    ]);
  });

  it("shows the system clock's time for a state and a run, and measures nothing from it", () => {
    const events = history(
      [0, "disconnected", "off", false],
      [61_000, "preparing", "off", true],
      [62_500, "connected", "enforcing", true],
    );
    // A clock set back an hour mid-run changes what is shown, not durations.
    events[2].unixMillis = String(STARTED + 62_500 - 3_600_000);
    const runs = timelineRuns(events);
    expect(runs[1].startedAt).toBe(STARTED + 61_000);
    expect(runs[1].steps.map((step) => step.at && clockTime(step.at))).toEqual([
      "14:03:01",
      "13:03:02",
    ]);
    expect(runs[1].steps[0].millis).toBe(1_500n);

    const noon = new Date(2026, 11, 19, 12, 0, 0).getTime();
    expect(runStart(STARTED, noon)).toBe("14:02");
    expect(runStart(STARTED, noon + 86_400_000)).toBe("Yesterday 14:02");
    expect(runStart(STARTED, noon + 3 * 86_400_000)).toMatch(/19.*14:02$/);

    for (const unixMillis of [null, "", "soon", "-5", "18446744073709551615"]) {
      const [run] = timelineRuns([{ ...events[0], unixMillis }]);
      expect(run.startedAt).toBeNull();
      expect(run.steps[0].at).toBeNull();
    }
  });
});
