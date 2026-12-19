import { Fragment } from "react";
import { ChevronRight } from "lucide-react";
import type { ConnectionSnapshot } from "./bindings/models";
import { connectionLabel, failureLabel, protectionLabel } from "./connection";
import {
  clockTime,
  formatSpan,
  runStart,
  timelineRuns,
  type TimelineRun,
  type TimelineStep,
} from "./timeline";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

function runTitle(run: TimelineRun): string {
  switch (run.outcome) {
    case "current":
      return connectionLabel(run.steps[run.steps.length - 1].event);
    case "connected":
      return `Connected for ${formatSpan(run.millis ?? 0n)}`;
    case "failed":
      return run.millis === null
        ? "Failed"
        : `Failed after ${formatSpan(run.millis)}`;
    case "stopped":
      return "Did not connect";
    case "idle":
      return "Disconnected";
  }
}

/** A failure colours the state that set it, not the ones that carry it on. */
function tone(step: TimelineStep): string {
  return step.failure ? "failed" : step.event.phase;
}

/** Quieter than a run's own tags, so a column of states stays readable. */
const stepTag = "px-1.5 py-0 text-[11px] font-normal";

function Step({ step, run }: { step: TimelineStep; run: TimelineRun }) {
  const { event } = step;
  return (
    <li
      className="relative grid grid-cols-[auto_minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-0.5"
      data-sequence={event.sequence}
    >
      <span
        className="status-dot absolute top-1.5 -left-[24.5px] bg-card"
        data-phase={tone(step)}
        aria-hidden="true"
      />
      {step.at === null ? (
        <span />
      ) : (
        <time
          className="network-value tabular text-[11px] text-muted-foreground"
          dateTime={new Date(step.at).toISOString()}
        >
          {clockTime(step.at)}
        </time>
      )}
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-sm">{connectionLabel(event)}</span>
        {step.retry !== null && (
          <Badge variant="outline" className={stepTag}>
            Retry {step.retry}
          </Badge>
        )}
        {step.protectionChanged && (
          <Badge variant="outline" className={stepTag}>
            {protectionLabel(event)}
          </Badge>
        )}
        {step.cleanup && (
          <Badge variant="outline" className={stepTag}>
            {step.cleanup === "required" ? "Cleanup required" : "Cleaned up"}
          </Badge>
        )}
      </div>
      <span className="network-value tabular text-[11px] text-muted-foreground">
        {step.millis !== null && formatSpan(step.millis)}
      </span>
      {step.failure && step.failure !== run.failure && (
        <p className="col-span-2 col-start-2 text-xs text-destructive">
          {failureLabel(step.failure)}
        </p>
      )}
    </li>
  );
}

/**
 * The controller's state changes, grouped by connection attempt. A state
 * shows when it began, what changed with it, and how long it lasted.
 */
export function ControllerTimeline({
  connection,
}: {
  connection?: ConnectionSnapshot | null;
}) {
  const runs = timelineRuns(connection?.history.events ?? []).reverse();
  return (
    <Card
      className="flex-1 gap-3"
      role="region"
      aria-label="Controller timeline"
    >
      <CardHeader>
        <CardTitle>
          <h3>Controller timeline</h3>
        </CardTitle>
      </CardHeader>
      {/* Beside the readiness card the list fills the height that card sets,
          and scrolls; stacked under it, it is capped instead. */}
      <CardContent className="lg:relative lg:min-h-72 lg:flex-1">
        {runs.length ? (
          <div className="-mr-3 grid max-h-[30rem] content-start gap-2 overflow-y-auto pr-3 lg:absolute lg:inset-y-0 lg:right-3 lg:left-6 lg:mr-0 lg:max-h-none">
            {runs.map((run, index) => (
              <Fragment key={run.key}>
                {index > 0 && run.idleMillis !== null && (
                  <p className="flex items-center gap-2 text-[11px] text-muted-foreground before:h-px before:flex-1 before:bg-border after:h-px after:flex-1 after:bg-border">
                    Idle {formatSpan(run.idleMillis)}
                  </p>
                )}
                <details className="group" open={index === 0}>
                  <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-2 gap-y-0.5 rounded-md py-1 outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
                    <ChevronRight
                      className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
                      aria-hidden="true"
                    />
                    <span className="text-sm font-medium">{runTitle(run)}</span>
                    {run.retries > 0 && (
                      <Badge variant="outline">
                        {run.retries === 1
                          ? "1 retry"
                          : `${run.retries} retries`}
                      </Badge>
                    )}
                    {run.startedAt !== null && (
                      <time
                        className="tabular text-xs text-muted-foreground"
                        dateTime={new Date(run.startedAt).toISOString()}
                      >
                        {runStart(run.startedAt)}
                      </time>
                    )}
                    <span className="timeline-ticks ml-auto" aria-hidden="true">
                      {run.steps.map((step) => (
                        <span
                          key={step.event.sequence}
                          data-phase={tone(step)}
                        />
                      ))}
                    </span>
                    {run.failure && (
                      <span className="basis-full pl-5.5 text-xs text-destructive">
                        {failureLabel(run.failure)}
                      </span>
                    )}
                  </summary>
                  <ol className="relative mt-2 mb-1 ml-1.5 grid gap-2.5 border-l pl-5">
                    {[...run.steps].reverse().map((step) => (
                      <Step key={step.event.sequence} step={step} run={run} />
                    ))}
                  </ol>
                </details>
              </Fragment>
            ))}
            {connection?.history.truncated && (
              <p className="text-xs text-muted-foreground">
                Earlier transitions were omitted to keep this history bounded.
              </p>
            )}
          </div>
        ) : (
          <p className="rounded-lg border border-dashed px-4 py-6 text-center text-xs text-muted-foreground">
            {connection
              ? "No state changes have been recorded by this controller."
              : "The controller timeline is unavailable."}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
