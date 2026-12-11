import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import type { TrafficStatistics } from "../bindings/models";
import {
  formatBytes,
  formatDuration,
  formatRate,
  handshakeTime,
  HISTORY_MILLIS,
  type TrafficHistory,
} from "../traffic";
import { StatCard } from "@/components/app/stat-card";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";

/** Stat cards and chart together; Overview places them separately. */
export function Traffic({
  statistics,
  history,
}: {
  statistics: TrafficStatistics | null;
  history: TrafficHistory;
}) {
  return (
    <>
      <TrafficCards statistics={statistics} />
      <TrafficChart statistics={statistics} history={history} />
    </>
  );
}

export function TrafficCards({
  statistics,
}: {
  statistics: TrafficStatistics | null;
}) {
  const current = statistics?.current;
  return (
    <>
      <StatCard
        label="Download"
        value={formatRate(current ? statistics.downloadBytesPerSecond : null)}
        badge={
          statistics && `${formatBytes(statistics.receivedBytes)} received`
        }
        footer={
          statistics ? (
            <span>
              Upload{" "}
              {formatRate(current ? statistics.uploadBytesPerSecond : null)},{" "}
              {formatBytes(statistics.sentBytes)} sent
            </span>
          ) : (
            "Not measured"
          )
        }
      />
      <StatCard
        label="Connected time"
        value={formatDuration(statistics?.connectedMillis ?? null)}
        footer={statistics ? "Excludes reconnection time" : "Not measured"}
      />
    </>
  );
}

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

export function TrafficChart({
  statistics,
  history,
}: {
  statistics: TrafficStatistics | null;
  history: TrafficHistory;
}) {
  if (!statistics) return null;
  const current = statistics.current;
  const hasRates = history.points.some(
    (point) => point.download !== null || point.upload !== null,
  );
  return (
    <Card aria-label="Traffic history" role="region">
      <CardHeader>
        <CardTitle>
          <h2>Transfer activity</h2>
        </CardTitle>
        <CardDescription>
          Download and upload rates for this session
        </CardDescription>
        <CardAction>
          <Badge variant="outline">Last 5 minutes</Badge>
        </CardAction>
      </CardHeader>
      <CardContent>
        {hasRates ? (
          <ChartContainer
            config={chartConfig}
            className="aspect-auto h-56 w-full"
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
              <ChartLegend
                verticalAlign="top"
                align="left"
                content={
                  <ChartLegendContent className="justify-start pt-0 pb-4" />
                }
              />
            </AreaChart>
          </ChartContainer>
        ) : (
          <p className="rounded-lg border border-dashed px-4 py-10 text-center text-sm text-muted-foreground">
            {current
              ? "Collecting samples for the chart…"
              : "No recent rate samples."}
          </p>
        )}
      </CardContent>
      <CardFooter className="flex-col items-start gap-1 text-xs leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
        <p>
          {current
            ? "Measured by the VPN engine. Chart history is kept only in this window."
            : "Measurements are paused or unavailable. Totals show the last observation."}
        </p>
        {!statistics.totalsComplete && (
          <p>
            Observed totals may omit traffic during an interruption or counter
            reset.
          </p>
        )}
        {statistics.handshake && (
          <p>
            Peers with a recorded handshake:{" "}
            {statistics.handshake.handshakenPeers} of{" "}
            {statistics.handshake.peerCount}.
            {statistics.handshake.latestUnixSeconds && (
              <>
                {" "}
                Latest:{" "}
                <time>
                  {handshakeTime(statistics.handshake.latestUnixSeconds)}
                </time>
                .
              </>
            )}{" "}
            A past handshake does not establish current reachability.
          </p>
        )}
      </CardFooter>
    </Card>
  );
}
