import type {
  ConnectionPhase,
  ConnectionTransition,
  FailureCode,
} from "./bindings/models";
import { dayLabel, dayStart } from "./controller-log";

/** One recorded state, with what changed since the state before it. */
export type TimelineStep = {
  event: ConnectionTransition;
  /** When the state began by the system clock, in Unix milliseconds. */
  at: number | null;
  /** How long the state lasted. Null for the newest, and for idle time. */
  millis: bigint | null;
  protectionChanged: boolean;
  /** The retry this state began, when the count rose. */
  retry: number | null;
  cleanup: "required" | "done" | null;
  /** A failure that this state set, as opposed to one it inherited. */
  failure: FailureCode | null;
};

export type RunOutcome =
  "current" | "connected" | "failed" | "stopped" | "idle";

/** The states from leaving Disconnected until the return to it. */
export type TimelineRun = {
  key: string;
  /** Oldest first. */
  steps: TimelineStep[];
  /** When the first state began by the system clock. */
  startedAt: number | null;
  outcome: RunOutcome;
  /** Time connected, to a failure, or neither, by outcome. */
  millis: bigint | null;
  retries: number;
  /** The failure the run ended on, or holds now. */
  failure: FailureCode | null;
  /** Time spent disconnected before the next run began. */
  idleMillis: bigint | null;
};

function elapsed(event: ConnectionTransition): bigint | null {
  return /^\d{1,20}$/.test(event.elapsedMillis)
    ? BigInt(event.elapsedMillis)
    : null;
}

/** The largest time a Date holds. */
const MAX_DATE = 8.64e15;

/** For display only: the system clock can be stepped, so nothing is measured from it. */
function clock(event: ConnectionTransition): number | null {
  if (!event.unixMillis || !/^\d{1,16}$/.test(event.unixMillis)) return null;
  const millis = Number(event.unixMillis);
  return millis <= MAX_DATE ? millis : null;
}

function between(
  from: ConnectionTransition | undefined,
  to: ConnectionTransition | undefined,
): bigint | null {
  const start = from && elapsed(from);
  const end = to && elapsed(to);
  return start != null && end != null && end >= start ? end - start : null;
}

function summarize(
  events: ConnectionTransition[],
  next: ConnectionTransition | undefined,
): Pick<TimelineRun, "outcome" | "millis" | "failure" | "idleMillis"> {
  const last = events[events.length - 1];
  const phases = new Set<ConnectionPhase>(events.map((event) => event.phase));
  const ended = last.phase === "disconnected";
  const lastFailure =
    [...events].reverse().find((event) => event.failure)?.failure ?? null;
  const end = events.find((event) => event.phase === "disconnected");
  const idleMillis = ended ? between(end, next) : null;
  if (!ended)
    return {
      outcome: "current",
      millis: null,
      failure: last.failure,
      idleMillis,
    };
  if (phases.size === 1)
    return { outcome: "idle", millis: null, failure: null, idleMillis };
  if (phases.has("failed"))
    return {
      outcome: "failed",
      millis: between(
        events[0],
        events.find((event) => event.phase === "failed"),
      ),
      failure: lastFailure,
      idleMillis,
    };
  if (phases.has("connected")) {
    let connected = 0n;
    events.forEach((event, index) => {
      if (event.phase === "connected")
        connected += between(event, events[index + 1]) ?? 0n;
    });
    return {
      outcome: "connected",
      millis: connected,
      failure: null,
      idleMillis,
    };
  }
  return { outcome: "stopped", millis: null, failure: lastFailure, idleMillis };
}

/** Groups the controller's transitions into runs, oldest first. */
export function timelineRuns(events: ConnectionTransition[]): TimelineRun[] {
  const groups: ConnectionTransition[][] = [];
  events.forEach((event, index) => {
    const previous = events[index - 1];
    if (
      !previous ||
      (previous.phase === "disconnected" && event.phase !== "disconnected")
    )
      groups.push([]);
    groups[groups.length - 1].push(event);
  });
  let index = 0;
  return groups.map((group) => {
    const steps = group.map((event): TimelineStep => {
      const previous = events[index - 1];
      const next = events[index + 1];
      index += 1;
      return {
        event,
        at: clock(event),
        millis: event.phase === "disconnected" ? null : between(event, next),
        protectionChanged: previous?.protection !== event.protection,
        retry:
          event.retryCount > 0 && previous?.retryCount !== event.retryCount
            ? event.retryCount
            : null,
        cleanup:
          event.cleanupRequired === (previous?.cleanupRequired ?? false)
            ? null
            : event.cleanupRequired
              ? "required"
              : "done",
        failure:
          event.failure && previous?.failure !== event.failure
            ? event.failure
            : null,
      };
    });
    return {
      key: group[0].sequence,
      steps,
      startedAt: steps[0].at,
      retries: Math.max(...group.map((event) => event.retryCount)),
      ...summarize(group, events[index]),
    };
  });
}

/** A length of time, to the precision a reader can use at that size. */
export function formatSpan(millis: bigint): string {
  if (millis < 10_000n) {
    const tenths = (millis + 50n) / 100n;
    return `${tenths / 10n}.${tenths % 10n}s`;
  }
  const seconds = millis / 1000n;
  if (seconds < 60n) return `${seconds}s`;
  if (seconds < 3600n) return `${seconds / 60n}m ${seconds % 60n}s`;
  if (seconds < 86_400n) return `${seconds / 3600n}h ${(seconds / 60n) % 60n}m`;
  return `${seconds / 86_400n}d ${(seconds / 3600n) % 24n}h`;
}

const pad = (value: number) => String(value).padStart(2, "0");

/** Local time of day to the second, as the controller log writes it. */
export function clockTime(millis: number): string {
  const date = new Date(millis);
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** When a run began: the time to the minute, with the day unless it is today. */
export function runStart(millis: number, now = Date.now()): string {
  const date = new Date(millis);
  const time = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
  const day = dayStart(millis);
  const today = dayStart(now);
  return day === today ? time : `${dayLabel(day, today)} ${time}`;
}
