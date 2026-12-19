import { describe, expect, it } from "vitest";
import type { LogBatch, LogLevel, LogRecord } from "./bindings/models";
import {
  EMPTY_LOG,
  MAX_LINES,
  logText,
  mergeBatch,
  visibleLines,
  withDays,
  type LogLine,
} from "./controller-log";

function record(sequence: number, level: LogLevel = "info"): LogRecord {
  return {
    sequence: String(sequence),
    unixMillis: "1700000000000",
    level,
    source: "session",
    message: `record ${sequence}`,
  };
}

function batch(records: LogRecord[], next: number, missed = false): LogBatch {
  return { records, next: String(next), missed, more: false };
}

const text = (lines: LogLine[]) =>
  lines.map((line) =>
    line.kind === "marker" ? line.text : line.record.message,
  );

describe("controller log", () => {
  it("appends batches and moves the cursor", () => {
    let log = mergeBatch(EMPTY_LOG, batch([record(1), record(2)], 2));
    log = mergeBatch(log, batch([record(3)], 3));
    log = mergeBatch(log, batch([], 3));
    expect(text(log.lines)).toEqual(["record 1", "record 2", "record 3"]);
    expect(log.cursor).toBe("3");
  });

  it("notes dropped records only after the first read", () => {
    let log = mergeBatch(EMPTY_LOG, batch([record(40)], 40, true));
    expect(text(log.lines)).toEqual(["record 40"]);
    log = mergeBatch(log, batch([record(90)], 90, true));
    expect(text(log.lines)).toEqual([
      "record 40",
      "Some records were dropped before they could be read.",
      "record 90",
    ]);
  });

  it("notes a restarted controller and keeps keys unique", () => {
    let log = mergeBatch(EMPTY_LOG, batch([record(1), record(2)], 2));
    log = mergeBatch(log, batch([record(1)], 1));
    expect(text(log.lines)).toEqual([
      "record 1",
      "record 2",
      "The controller restarted.",
      "record 1",
    ]);
    const keys = log.lines.map((line) => line.key);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it("keeps the newest lines", () => {
    const records = Array.from({ length: MAX_LINES + 5 }, (_, n) =>
      record(n + 1),
    );
    const log = mergeBatch(EMPTY_LOG, batch(records, records.length));
    expect(log.lines).toHaveLength(MAX_LINES);
    expect(text(log.lines)[0]).toBe("record 6");
  });

  it("filters by the lowest level shown, keeping markers", () => {
    let log = mergeBatch(
      EMPTY_LOG,
      batch([record(1, "debug"), record(2, "info"), record(3, "warn")], 3),
    );
    log = mergeBatch(log, batch([record(9, "error")], 9, true));
    expect(text(visibleLines(log.lines, "warn"))).toEqual([
      "record 3",
      "Some records were dropped before they could be read.",
      "record 9",
    ]);
    expect(visibleLines(log.lines, "debug")).toHaveLength(5);
    expect(text(visibleLines(log.lines, "error"))).toEqual([
      "Some records were dropped before they could be read.",
      "record 9",
    ]);
  });

  it("narrows to records whose source or message has the text", () => {
    let log = mergeBatch(EMPTY_LOG, batch([record(1), record(2, "debug")], 2));
    log = mergeBatch(log, batch([record(12, "error")], 12, true));
    expect(text(visibleLines(log.lines, "debug", " RECORD 1 "))).toEqual([
      "record 1",
      "record 12",
    ]);
    expect(text(visibleLines(log.lines, "info", "record 2"))).toEqual([]);
    expect(visibleLines(log.lines, "debug", "session")).toHaveLength(3);
  });

  it("names the day where it changes, except a first day of today", () => {
    const at = (sequence: number, date: Date): LogRecord => ({
      ...record(sequence),
      unixMillis: String(date.getTime()),
    });
    const now = new Date(2026, 11, 19, 10, 0, 0);
    const lines = mergeBatch(
      EMPTY_LOG,
      batch(
        [
          at(1, new Date(2026, 11, 16, 23, 59, 59)),
          at(2, new Date(2026, 11, 18, 0, 0, 0)),
          at(3, new Date(2026, 11, 18, 22, 0, 0)),
          at(4, new Date(2026, 11, 19, 9, 0, 0)),
        ],
        4,
      ),
    ).lines;
    const rows = withDays(lines, now.getTime());
    expect(rows.map((row) => row.kind)).toEqual([
      "day",
      "record",
      "day",
      "record",
      "record",
      "day",
      "record",
    ]);
    const days = rows.flatMap((row) => (row.kind === "day" ? [row.text] : []));
    expect(days[0]).toMatch(/16/);
    expect(days.slice(1)).toEqual(["Yesterday", "Today"]);
    expect(new Set(rows.map((row) => row.key)).size).toBe(rows.length);
    expect(withDays(lines.slice(3), now.getTime())).toEqual(lines.slice(3));
  });

  it("copies lines as plain text", () => {
    const log = mergeBatch(EMPTY_LOG, batch([record(1, "warn")], 1));
    expect(logText(log.lines)).toBe(
      "2023-11-14T22:13:20.000Z WARN session: record 1",
    );
  });
});
