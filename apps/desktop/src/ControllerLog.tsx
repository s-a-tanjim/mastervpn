import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { ArrowDown, Check, Copy, Pause, Play } from "lucide-react";
import type { LogLevel } from "./bindings/models";
import { backend, errorMessage } from "./bridge";
import {
  EMPTY_LOG,
  LEVEL_LABEL,
  LEVELS,
  logText,
  logTime,
  mergeBatch,
  visibleLines,
  withDays,
  type LogLine,
  type LogState,
} from "./controller-log";
import { writeClipboard } from "./CopyDiagnostics";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { saveSettings } from "./saved-settings";

const POLL_MILLIS = 1000;
const LEVEL_KEY = "pyxis-log-level";

function savedLevel(): LogLevel {
  try {
    const value = localStorage.getItem(LEVEL_KEY);
    if (LEVELS.includes(value as LogLevel)) return value as LogLevel;
  } catch {
    /* Storage is optional. */
  }
  return "info";
}

function nearEnd(element: HTMLElement): boolean {
  return element.scrollHeight - element.scrollTop - element.clientHeight < 8;
}

/**
 * The controller's log as it is written, read about once a second while the
 * window shows and the reader is not paused.
 */
export function ControllerLog() {
  const id = useId();
  const [log, setLog] = useState<LogState>(EMPTY_LOG);
  const [level, setLevel] = useState<LogLevel>(savedLevel);
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const cursor = useRef<string | null>(null);
  const list = useRef<HTMLDivElement>(null);
  // Follow new lines only while the reader is at the bottom.
  const atBottom = useRef(true);
  const [following, setFollowing] = useState(true);

  useEffect(() => {
    if (paused || error) return;
    let current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = async () => {
      if (document.visibilityState !== "hidden") {
        try {
          let more = true;
          while (more && current) {
            const batch = await backend.controllerLogs(cursor.current);
            if (!current) return;
            cursor.current = batch.next;
            setLog((state) => mergeBatch(state, batch));
            more = batch.more;
          }
        } catch (err) {
          if (current) setError(errorMessage(err));
          return;
        }
      }
      if (current) timer = setTimeout(() => void read(), POLL_MILLIS);
    };
    void read();
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [paused, error, attempt]);

  const shown = visibleLines(log.lines, level, query);
  const rows = withDays(shown);
  // A section per day, so its heading stays in view only above its own lines.
  const days: Array<{ key: string; text: string; lines: LogLine[] }> = [];
  for (const row of rows) {
    if (row.kind === "day") days.push({ ...row, lines: [] });
    else if (days.length === 0)
      days.push({ key: "first", text: "", lines: [row] });
    else days[days.length - 1].lines.push(row);
  }

  useLayoutEffect(() => {
    const element = list.current;
    // A list that comes back after showing nothing starts at its end.
    if (!element) atBottom.current = true;
    else if (atBottom.current) element.scrollTop = element.scrollHeight;
    // Fewer lines can leave nothing below the reader without a scroll.
    else atBottom.current = nearEnd(element);
    setFollowing(atBottom.current);
  }, [rows.length, level, query]);

  async function copy() {
    try {
      await writeClipboard(Promise.resolve(logText(shown)));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <Card className="gap-3" role="region" aria-label="Controller log">
      <CardHeader>
        <CardTitle>
          <h3>Controller log</h3>
        </CardTitle>
        <CardAction className="flex flex-wrap items-center justify-end gap-2 max-sm:col-span-full max-sm:col-start-1 max-sm:row-start-2 max-sm:justify-start max-sm:justify-self-stretch">
          <Input
            type="search"
            aria-label="Filter records"
            placeholder="Filter"
            className="h-8 w-44 max-sm:w-24 max-sm:flex-1 phone:basis-full"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
          <label htmlFor={id} className="sr-only">
            Lowest level shown
          </label>
          <NativeSelect
            id={id}
            size="sm"
            value={level}
            onChange={(event) => {
              const next = event.target.value as LogLevel;
              setLevel(next);
              try {
                saveSettings({ [LEVEL_KEY]: next });
              } catch {
                /* Storage is optional. */
              }
            }}
          >
            {LEVELS.map((value) => (
              <NativeSelectOption key={value} value={value}>
                {value === "error"
                  ? "Errors"
                  : value === "debug"
                    ? "Everything"
                    : `${LEVEL_LABEL[value]} and above`}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Button
            variant="outline"
            size="sm"
            aria-pressed={paused}
            disabled={!!error}
            onClick={() => setPaused((value) => !value)}
          >
            {paused ? <Play /> : <Pause />}
            {paused ? "Resume" : "Pause"}
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={shown.length === 0}
            onClick={() => void copy()}
          >
            {copied ? <Check /> : <Copy />}
            {copied ? "Copied" : "Copy"}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-2">
        {error && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 text-sm text-destructive"
          >
            <span>{error}</span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setError("");
                setAttempt((n) => n + 1);
              }}
            >
              Retry
            </Button>
          </div>
        )}
        {shown.length > 0 ? (
          <div className="relative">
            <div
              ref={list}
              className="controller-log"
              onScroll={(event) => {
                atBottom.current = nearEnd(event.currentTarget);
                setFollowing(atBottom.current);
              }}
            >
              {days.map((day) => (
                <section key={day.key}>
                  {day.text && (
                    <h4 className="controller-log-day">{day.text}</h4>
                  )}
                  <ol aria-live="off">
                    {day.lines.map((line) =>
                      line.kind === "marker" ? (
                        <li key={line.key} className="controller-log-marker">
                          {line.text}
                        </li>
                      ) : (
                        <li key={line.key} data-level={line.record.level}>
                          <time
                            dateTime={new Date(
                              Number(line.record.unixMillis),
                            ).toISOString()}
                          >
                            {logTime(line.record.unixMillis)}
                          </time>
                          <span className="controller-log-level">
                            {LEVEL_LABEL[line.record.level]}
                          </span>
                          <span className="controller-log-source">
                            {line.record.source}
                          </span>
                          <span className="controller-log-message">
                            {line.record.message}
                          </span>
                        </li>
                      ),
                    )}
                  </ol>
                </section>
              ))}
            </div>
            {!following && (
              <Button
                variant="secondary"
                size="sm"
                className="absolute right-4 bottom-3 border shadow-sm"
                onClick={() => {
                  const element = list.current;
                  if (element) element.scrollTop = element.scrollHeight;
                }}
              >
                <ArrowDown />
                Latest
              </Button>
            )}
          </div>
        ) : (
          !error && (
            <p className="rounded-lg border border-dashed px-4 py-6 text-center text-xs text-muted-foreground">
              {log.cursor === null
                ? "Reading the log…"
                : query.trim()
                  ? "No records match."
                  : "No records at this level."}
            </p>
          )
        )}
      </CardContent>
    </Card>
  );
}
