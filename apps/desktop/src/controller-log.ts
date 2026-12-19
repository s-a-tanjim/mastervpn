import type { LogBatch, LogLevel, LogRecord } from "./bindings/models";

/** Lines kept in the window; older ones scroll away. */
export const MAX_LINES = 2000;

export const LEVELS: readonly LogLevel[] = ["error", "warn", "info", "debug"];

export const LEVEL_LABEL: Record<LogLevel, string> = {
  error: "Error",
  warn: "Warning",
  info: "Info",
  debug: "Debug",
};

export type LogLine =
  | { kind: "record"; key: string; record: LogRecord }
  | { kind: "marker"; key: string; text: string };

/** A line as shown: the log's own, or the day the records under it share. */
export type LogRow = LogLine | { kind: "day"; key: string; text: string };

export type LogState = {
  lines: LogLine[];
  /** The last sequence read; null before the first read. */
  cursor: string | null;
  /** Counts markers so their keys stay unique. */
  markers: number;
};

export const EMPTY_LOG: LogState = { lines: [], cursor: null, markers: 0 };

function sequence(value: string): bigint | null {
  return /^\d{1,20}$/.test(value) ? BigInt(value) : null;
}

/** Adds a batch read from `state.cursor`, noting gaps and restarts. */
export function mergeBatch(state: LogState, batch: LogBatch): LogState {
  const lines = [...state.lines];
  let markers = state.markers;
  const marker = (text: string) =>
    lines.push({ kind: "marker", key: `marker-${++markers}`, text });
  const previous = state.cursor === null ? null : sequence(state.cursor);
  const next = sequence(batch.next);
  // A controller that restarted counts from 1 again.
  const restarted = previous !== null && next !== null && next < previous;
  if (restarted) marker("The controller restarted.");
  else if (batch.missed && previous !== null)
    marker("Some records were dropped before they could be read.");
  const generation = markers;
  for (const record of batch.records)
    lines.push({
      kind: "record",
      key: `${generation}-${record.sequence}`,
      record,
    });
  return {
    lines: lines.slice(-MAX_LINES),
    cursor: batch.next,
    markers,
  };
}

/**
 * Records at `level` or more severe whose source or message contains
 * `query`. Markers show unless a query narrows the log.
 */
export function visibleLines(
  lines: LogLine[],
  level: LogLevel,
  query = "",
): LogLine[] {
  const most = LEVELS.indexOf(level);
  const text = query.trim().toLowerCase();
  return lines.filter((line) =>
    line.kind === "marker"
      ? !text
      : LEVELS.indexOf(line.record.level) <= most &&
        (!text ||
          `${line.record.source} ${line.record.message}`
            .toLowerCase()
            .includes(text)),
  );
}

/** Local midnight of the day `millis` falls in. */
export function dayStart(millis: number): number {
  const date = new Date(millis);
  return new Date(
    date.getFullYear(),
    date.getMonth(),
    date.getDate(),
  ).getTime();
}

/** "Today", "Yesterday", or the date, with its year when not this one. */
export function dayLabel(day: number, today: number): string {
  if (day === today) return "Today";
  if (day === dayStart(today - 1)) return "Yesterday";
  return new Intl.DateTimeFormat(undefined, {
    weekday: "short",
    day: "numeric",
    month: "short",
    year:
      new Date(day).getFullYear() === new Date(today).getFullYear()
        ? undefined
        : "numeric",
  }).format(day);
}

/**
 * Names the day wherever it changes, since a record shows only its time.
 * A log that starts today needs no first heading.
 */
export function withDays(lines: LogLine[], now = Date.now()): LogRow[] {
  const today = dayStart(now);
  const rows: LogRow[] = [];
  let current = today;
  for (const line of lines) {
    const millis =
      line.kind === "record" ? Number(line.record.unixMillis) : NaN;
    if (Number.isFinite(millis)) {
      const day = dayStart(millis);
      if (day !== current) {
        current = day;
        rows.push({
          kind: "day",
          key: `day-${line.key}`,
          text: dayLabel(day, today),
        });
      }
    }
    rows.push(line);
  }
  return rows;
}

export function logTime(unixMillis: string): string {
  const millis = Number(unixMillis);
  if (!Number.isFinite(millis)) return "";
  const date = new Date(millis);
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}.${pad(date.getMilliseconds(), 3)}`;
}

/** Plain text of the shown lines, for the clipboard. */
export function logText(lines: LogLine[]): string {
  return lines
    .map((line) =>
      line.kind === "marker"
        ? `-- ${line.text}`
        : `${new Date(Number(line.record.unixMillis)).toISOString()} ${line.record.level.toUpperCase()} ${line.record.source}: ${line.record.message}`,
    )
    .join("\n");
}
