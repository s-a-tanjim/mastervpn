import { describe, expect, it } from "vitest";
import type { LogBatch, LogLevel, LogRecord } from "./bindings/models";
import {
  EMPTY_LOG,
  MAX_LINES,
  logText,
  mergeBatch,
  visibleLines,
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

  it("copies lines as plain text", () => {
    const log = mergeBatch(EMPTY_LOG, batch([record(1, "warn")], 1));
    expect(logText(log.lines)).toBe(
      "2023-11-14T22:13:20.000Z WARN session: record 1",
    );
  });
});
