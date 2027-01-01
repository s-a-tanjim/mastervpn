import type { ReactNode } from "react";
import type { TrafficStatistics } from "../../bindings/models";
import { useDirectTraffic } from "../../direct-statistics";
import {
  formatBytes,
  formatDuration,
  formatLatency,
  formatRate,
  type TrafficHistory,
} from "../../traffic";
import { RateChart, trafficSeries } from "../Traffic";

/** A session's speed through the tunnel, and its last minutes as a chart. */
export function SessionTraffic({
  statistics,
  history,
}: {
  statistics: TrafficStatistics;
  history: TrafficHistory;
}) {
  const { data, peak, time, hasRates, hasDirect } = trafficSeries(
    history,
    useDirectTraffic(),
  );
  const { current, totalsComplete, latency } = statistics;
  const total = (bytes: string) =>
    `${formatBytes(bytes)} ${totalsComplete ? "in all" : "· incomplete"}`;
  return (
    <section
      aria-label="Traffic"
      className="flex max-h-[32rem] flex-1 flex-col gap-4"
    >
      <dl className="grid grid-cols-2 gap-x-4">
        <Figure
          label="Download"
          rate={current ? statistics.downloadBytesPerSecond : null}
          total={total(statistics.receivedBytes)}
        />
        <Figure
          label="Upload"
          rate={current ? statistics.uploadBytesPerSecond : null}
          total={total(statistics.sentBytes)}
        />
      </dl>
      {hasRates ? (
        <RateChart
          alone
          direction="Download"
          data={data}
          time={time}
          peak={peak.download}
          hasDirect={hasDirect}
        />
      ) : (
        <div className="flex-1" />
      )}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        {hasRates && <Series className="bg-chart-2">Tunnel</Series>}
        {hasDirect && (
          <Series className="bg-chart-1">
            {statistics.direct ? "Direct" : "Direct (estimated)"}
          </Series>
        )}
        <span className="ml-auto flex gap-1 tabular">
          {!current && <span>Paused ·</span>}
          <span>{formatDuration(statistics.connectedMillis)}</span>
          {latency && latency.roundTripMicros !== null && (
            <span>
              · <span className="sr-only">VPN DNS latency </span>
              {formatLatency(latency.roundTripMicros)}
            </span>
          )}
        </span>
      </div>
    </section>
  );
}

function Figure({
  label,
  rate,
  total,
}: {
  label: string;
  rate: string | null;
  total: string;
}) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-2xl leading-7 font-semibold tracking-tight whitespace-nowrap tabular">
        {formatRate(rate)}
      </dd>
      <dd className="text-xs text-muted-foreground tabular">{total}</dd>
    </div>
  );
}

function Series({
  className,
  children,
}: {
  className: string;
  children: ReactNode;
}) {
  return (
    <span className="flex items-center gap-1.5">
      <span
        aria-hidden="true"
        className={`size-2 rounded-[2px] ${className}`}
      />
      {children}
    </span>
  );
}
