import type { ReactNode } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import type { TrafficStatistics } from "../bindings/models";
import {
  formatBytes,
  formatLatency,
  formatRate,
  handshakeTime,
  HISTORY_MILLIS,
  type TrafficHistory,
} from "../traffic";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";

const chartConfig = {
  download: { label: "Download", color: "var(--chart-2)" },
  upload: { label: "Upload", color: "var(--chart-1)" },
} satisfies ChartConfig;

type ChartPoint = {
  seconds: number;
  download: number | null;
  upload: number | null;
};

/** Seconds before now; a null point breaks the line across missing samples. */
function chartData(history: TrafficHistory): ChartPoint[] {
  const data: ChartPoint[] = [];
  for (const point of history.points) {
    const seconds = -(history.now - point.at) / 1000;
    if (point.breakBefore && data.length > 0)
      data.push({ seconds: seconds - 0.001, download: null, upload: null });
    data.push({
      seconds,
      download: point.download === null ? null : Number(point.download),
      upload: point.upload === null ? null : Number(point.upload),
    });
  }
  return data;
}

const WINDOW = HISTORY_MILLIS / 1000;
const TICKS = [-300, -240, -180, -120, -60, 0];
function tickLabel(seconds: number) {
  if (seconds === 0) return "Now";
  const minutes = Math.round(-seconds / 60);
  return minutes * 60 === WINDOW ? `${minutes} min ago` : `${minutes} min`;
}
/** Anchor the outermost labels inside the plot so neither is clipped. */
function EdgeTick({
  x,
  y,
  payload,
}: {
  x?: number | string;
  y?: number | string;
  payload?: { value: number };
}) {
  const value = payload?.value ?? 0;
  return (
    <text
      x={x}
      y={y}
      dy={12}
      textAnchor={value === -WINDOW ? "start" : value === 0 ? "end" : "middle"}
      className="fill-muted-foreground text-xs"
    >
      {tickLabel(value)}
    </text>
  );
}
function sampleLabel(payload: unknown) {
  const point = (payload as Array<{ payload?: ChartPoint }> | undefined)?.[0]
    ?.payload;
  const ago = -(point?.seconds ?? 0);
  return ago < 1 ? "Now" : `${Math.round(ago)} s ago`;
}

/** One card for a session's measurements; absent when nothing is measured. */
export function Traffic({
  statistics,
  history,
}: {
  statistics: TrafficStatistics | null;
  history: TrafficHistory;
}) {
  if (!statistics) return null;
  const current = statistics.current;
  const handshake = statistics.handshake;
  const hasRates = history.points.some(
    (point) => point.download !== null || point.upload !== null,
  );
  return (
    <Card aria-label="Traffic history" role="region">
      <h2 className="sr-only">Traffic</h2>
      <CardContent className="grid gap-5">
        <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-3">
          <dl className="flex flex-wrap gap-x-10 gap-y-3">
            <Metric
              label="Download"
              swatch="var(--chart-2)"
              value={formatRate(
                current ? statistics.downloadBytesPerSecond : null,
              )}
              detail={`${formatBytes(statistics.receivedBytes)} total`}
            />
            <Metric
              label="Upload"
              swatch="var(--chart-1)"
              value={formatRate(
                current ? statistics.uploadBytesPerSecond : null,
              )}
              detail={`${formatBytes(statistics.sentBytes)} total`}
            />
          </dl>
          {(statistics.latency || handshake) && (
            <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
              {statistics.latency && (
                <Fact
                  label="Latency"
                  title="Round trip to the tunnel's DNS server"
                >
                  {formatLatency(statistics.latency.roundTripMicros)}
                </Fact>
              )}
              {handshake && (
                <Fact label="Last handshake">
                  <HandshakeTime seconds={handshake.latestUnixSeconds} />
                  {handshake.peerCount > 1 &&
                    ` · ${handshake.handshakenPeers} of ${handshake.peerCount} peers`}
                </Fact>
              )}
            </dl>
          )}
        </div>
        {hasRates ? (
          <ChartContainer
            config={chartConfig}
            className="aspect-auto h-40 w-full"
            role="img"
            aria-label="Download and upload rates collected in this window over the last five minutes. Gaps indicate unavailable measurements."
          >
            <AreaChart data={chartData(history)} margin={{ left: 0, right: 0 }}>
              <defs>
                {(["download", "upload"] as const).map((key) => (
                  <linearGradient
                    key={key}
                    id={`fill-${key}`}
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="5%"
                      stopColor={`var(--color-${key})`}
                      stopOpacity={0.6}
                    />
                    <stop
                      offset="95%"
                      stopColor={`var(--color-${key})`}
                      stopOpacity={0.05}
                    />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid vertical={false} strokeDasharray="3 3" />
              <XAxis
                dataKey="seconds"
                type="number"
                domain={[-WINDOW, 0]}
                ticks={TICKS}
                interval={0}
                tick={EdgeTick}
                tickLine={false}
                axisLine={false}
                tickMargin={8}
              />
              <YAxis hide domain={[0, "auto"]} />
              <ChartTooltip
                cursor={false}
                content={
                  <ChartTooltipContent
                    indicator="dot"
                    labelFormatter={(_, payload) => sampleLabel(payload)}
                    formatter={(value, name) => (
                      <div className="flex w-full items-center justify-between gap-4">
                        <span className="text-muted-foreground">
                          {chartConfig[name as keyof typeof chartConfig]
                            ?.label ?? name}
                        </span>
                        <span className="font-mono font-medium tabular-nums">
                          {formatRate(BigInt(Math.round(Number(value))))}
                        </span>
                      </div>
                    )}
                  />
                }
              />
              {(["download", "upload"] as const).map((key) => (
                <Area
                  key={key}
                  dataKey={key}
                  type="monotone"
                  fill={`url(#fill-${key})`}
                  stroke={`var(--color-${key})`}
                  strokeWidth={2}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </AreaChart>
          </ChartContainer>
        ) : (
          <p className="rounded-lg border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
            {current
              ? "Collecting samples for the chart…"
              : "No recent rate samples."}
          </p>
        )}
      </CardContent>
      {(!current || !statistics.totalsComplete) && (
        <CardFooter className="flex-col items-start gap-1 text-xs leading-relaxed text-muted-foreground">
          {!current && (
            <p>
              Measurements are paused or unavailable. Totals show the last
              observation.
            </p>
          )}
          {!statistics.totalsComplete && (
            <p>
              Totals may omit traffic during an interruption or counter reset.
            </p>
          )}
        </CardFooter>
      )}
    </Card>
  );
}

function Metric({
  label,
  value,
  detail,
  swatch,
}: {
  label: string;
  value: ReactNode;
  detail?: string;
  swatch?: string;
}) {
  return (
    <div className="grid min-w-28 content-start gap-1">
      <dt className="flex items-center gap-1.5 text-sm text-muted-foreground">
        {swatch && (
          <span
            aria-hidden="true"
            className="size-2 rounded-[2px]"
            style={{ background: swatch }}
          />
        )}
        {label}
      </dt>
      <dd className="text-2xl leading-tight font-semibold tabular-nums">
        {value}
      </dd>
      {detail && (
        <dd className="text-xs text-muted-foreground tabular-nums">{detail}</dd>
      )}
    </div>
  );
}

function Fact({
  label,
  title,
  children,
}: {
  label: string;
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex items-baseline gap-1.5" title={title}>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="font-medium tabular-nums">{children}</dd>
    </div>
  );
}

function HandshakeTime({ seconds }: { seconds: string | null }) {
  const iso = seconds === null ? "Unavailable" : handshakeTime(seconds);
  if (iso === "Unavailable") return "None yet";
  const date = new Date(iso);
  return (
    <time dateTime={iso} title={date.toLocaleString()}>
      {date.toLocaleTimeString()}
    </time>
  );
}
