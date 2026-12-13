import type { ReactNode } from "react";
import { ArrowDown, ArrowUp, Globe, ShieldCheck } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  XAxis,
  YAxis,
} from "recharts";
import type { TrafficStatistics } from "../bindings/models";
import type { DirectTraffic } from "../direct-statistics";
import {
  decimal,
  formatBytes,
  formatLatency,
  formatRate,
  handshakeTime,
  HISTORY_MILLIS,
  measuredDirect,
  outsideTunnel,
  splitHistory,
  tunnelShare,
  type SplitPoint,
  type TrafficHistory,
} from "../traffic";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  type ChartConfig,
} from "@/components/ui/chart";

const TUNNEL = "var(--chart-2)";
const DIRECT = "var(--chart-1)";
const chartConfig = {
  tunnel: { label: "Tunnel", color: TUNNEL },
  direct: { label: "Direct", color: DIRECT },
} satisfies ChartConfig;

/** Download counts up from the baseline and upload down, on one scale. */
type ChartPoint = {
  seconds: number;
  tunnelDown: number | null;
  directDown: number | null;
  tunnelUp: number | null;
  directUp: number | null;
};
const GAP = {
  tunnelDown: null,
  directDown: null,
  tunnelUp: null,
  directUp: null,
};
const up = (value: bigint | null) => (value === null ? null : -Number(value));
const down = (value: bigint | null) => (value === null ? null : Number(value));

/** Seconds before now; a null point breaks the line across missing samples. */
function chartData(points: readonly SplitPoint[], now: number): ChartPoint[] {
  const data: ChartPoint[] = [];
  for (const point of points) {
    const seconds = -(now - point.at) / 1000;
    if (point.breakBefore && data.length > 0)
      data.push({ seconds: seconds - 0.001, ...GAP });
    data.push({
      seconds,
      tunnelDown: down(point.download),
      directDown: down(point.directDownload),
      tunnelUp: up(point.upload),
      directUp: up(point.directUpload),
    });
  }
  return data;
}

/** The tallest stack each way, in bytes per second. */
function peaks(data: readonly ChartPoint[]) {
  let download = 0;
  let upload = 0;
  for (const point of data) {
    download = Math.max(
      download,
      (point.tunnelDown ?? 0) + (point.directDown ?? 0),
    );
    upload = Math.max(upload, -(point.tunnelUp ?? 0) - (point.directUp ?? 0));
  }
  return { download, upload };
}

/** The smaller direction keeps this much of the larger one's room. */
const MIN_SIDE = 0.25;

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

const rate = (value: number) => formatRate(BigInt(Math.round(Math.abs(value))));

/** One sample: each path's download and upload, and nothing for a gap. */
function SampleTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: ReadonlyArray<{ payload?: ChartPoint }>;
}) {
  const point = payload?.[0]?.payload;
  if (!active || !point) return null;
  const rows = (
    [
      ["tunnel", point.tunnelDown, point.tunnelUp],
      ["direct", point.directDown, point.directUp],
    ] as const
  ).filter(([, download, upload]) => download !== null || upload !== null);
  if (rows.length === 0) return null;
  const ago = -point.seconds;
  return (
    <div className="grid gap-1.5 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
      <div className="font-medium">
        {ago < 1 ? "Now" : `${Math.round(ago)} s ago`}
      </div>
      <div className="grid grid-cols-[auto_auto_auto] items-center gap-x-4 gap-y-1.5">
        <span />
        <ArrowDown
          aria-label="Download"
          className="size-3 justify-self-end text-muted-foreground"
        />
        <ArrowUp
          aria-label="Upload"
          className="size-3 justify-self-end text-muted-foreground"
        />
        {rows.map(([key, download, upload]) => (
          <div key={key} className="contents">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <span
                aria-hidden="true"
                className="size-2.5 rounded-[2px]"
                style={{ background: chartConfig[key].color }}
              />
              {chartConfig[key].label}
            </span>
            {[download, upload].map((value, index) => (
              <span
                key={index}
                className="justify-self-end font-mono font-medium tabular-nums"
              >
                {value === null ? "" : rate(value)}
              </span>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

/** The tunnel's share and the rest, as labels that add up. */
function shares(share: number): { tunnel: string; direct: string } {
  const rounded = Math.round(share);
  if (share > 0 && rounded === 0) return { tunnel: "<1%", direct: ">99%" };
  if (share < 100 && rounded === 100) return { tunnel: ">99%", direct: "<1%" };
  return { tunnel: `${rounded}%`, direct: `${100 - rounded}%` };
}

/**
 * WebKit does not resolve var() in SVG presentation attributes, so the
 * areas and the baseline take their colours from CSS properties instead.
 */
const AREA_COLORS = {
  tunnel:
    "[&_.recharts-area-area]:fill-(--color-tunnel) [&_.recharts-area-curve]:stroke-(--color-tunnel)",
  direct:
    "[&_.recharts-area-area]:fill-(--color-direct) [&_.recharts-area-curve]:stroke-(--color-direct)",
};
/** The hovered point's dot; it is drawn outside the area's own layer. */
const DOT_COLORS = {
  tunnel: "fill-(--color-tunnel)",
  direct: "fill-(--color-direct)",
};

/**
 * One card for a session's measurements; absent when nothing is measured.
 * The controller counts traffic outside the tunnel in the same sample as the
 * tunnel's. Without its figures (an older controller, or a failed read),
 * Direct is estimated: `direct` is the physical interface, which also carries
 * the tunnel, less the tunnel's own rate. The interface also names Direct
 * and gives its gateway latency.
 */
export function Traffic({
  statistics,
  history,
  direct,
}: {
  statistics: TrafficStatistics | null;
  history: TrafficHistory;
  direct?: DirectTraffic;
}) {
  if (!statistics) return null;
  const current = statistics.current;
  const handshake = statistics.handshake;
  const tunnel = {
    download: current ? decimal(statistics.downloadBytesPerSecond) : null,
    upload: current ? decimal(statistics.uploadBytesPerSecond) : null,
  };
  const network = direct?.statistics ?? null;
  const counted = statistics.direct;
  const measured = {
    download: current ? decimal(counted?.downloadBytesPerSecond ?? null) : null,
    upload: current ? decimal(counted?.uploadBytesPerSecond ?? null) : null,
  };
  const estimated = !measuredDirect({
    directDownload: measured.download,
    directUpload: measured.upload,
  });
  const outside = estimated
    ? {
        download: outsideTunnel(
          decimal(network?.downloadBytesPerSecond ?? null),
          tunnel.download,
        ),
        upload: outsideTunnel(
          decimal(network?.uploadBytesPerSecond ?? null),
          tunnel.upload,
        ),
      }
    : measured;
  const hasOutside = outside.download !== null || outside.upload !== null;
  const showDirect = counted !== undefined || (network !== null && hasOutside);
  const share = tunnelShare(
    [tunnel.download, tunnel.upload],
    [outside.download, outside.upload],
  );
  const labels = share === null ? null : shares(share);
  const data = chartData(
    splitHistory(history, direct?.samples ?? []),
    history.now,
  );
  const hasRates = data.some(
    (point) => point.tunnelDown !== null || point.tunnelUp !== null,
  );
  const hasDirect = data.some(
    (point) => point.directDown !== null || point.directUp !== null,
  );
  const peak = peaks(data);
  return (
    <Card aria-label="Traffic" role="region">
      <h2 className="sr-only">Traffic</h2>
      <CardContent className="grid gap-5">
        <div
          className={`grid gap-x-10 gap-y-5 ${showDirect ? "sm:grid-cols-2" : ""}`}
        >
          <Path
            name="Tunnel"
            icon={<ShieldCheck />}
            color={TUNNEL}
            share={labels?.tunnel}
            download={tunnel.download}
            upload={tunnel.upload}
            tags={
              !current && (
                <Badge
                  variant="secondary"
                  title="Totals show the last observation"
                >
                  Paused
                </Badge>
              )
            }
          >
            <Fact label="Total">
              <Amount direction="Download">
                {formatBytes(statistics.receivedBytes)}
              </Amount>
              <Amount direction="Upload">
                {formatBytes(statistics.sentBytes)}
              </Amount>
              {!statistics.totalsComplete && (
                <Badge
                  variant="outline"
                  className="font-normal"
                  title="An interruption or counter reset hid some traffic"
                >
                  Incomplete
                </Badge>
              )}
            </Fact>
            {statistics.latency && (
              <Fact
                label="VPN DNS latency"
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
          </Path>
          {showDirect && (
            <Path
              name="Direct"
              icon={<Globe />}
              color={DIRECT}
              share={labels?.direct}
              download={outside.download}
              upload={outside.upload}
              tags={
                <>
                  {network && (
                    <Badge variant="outline" className="font-mono font-normal">
                      {network.interface}
                    </Badge>
                  )}
                  {estimated && hasOutside && network && (
                    <Badge
                      variant="outline"
                      className="font-normal"
                      title={`Traffic on ${network.interface} less the tunnel's`}
                    >
                      Estimated
                    </Badge>
                  )}
                </>
              }
            >
              {counted && (
                <Fact label="Total">
                  <Amount direction="Download">
                    {formatBytes(counted.receivedBytes)}
                  </Amount>
                  <Amount direction="Upload">
                    {formatBytes(counted.sentBytes)}
                  </Amount>
                  {!counted.totalsComplete && (
                    <Badge
                      variant="outline"
                      className="font-normal"
                      title="An interruption or counter reset hid some traffic"
                    >
                      Incomplete
                    </Badge>
                  )}
                </Fact>
              )}
              {network?.latency && (
                <Fact
                  label="Gateway latency"
                  title="Round trip to this network's gateway"
                >
                  {formatLatency(network.latency.roundTripMicros)}
                </Fact>
              )}
            </Path>
          )}
        </div>
        {/* Always there, so the chart below never moves; idle or unknown
            traffic leaves a plain track. */}
        {share !== null && labels ? (
          <div
            role="img"
            aria-label={`Tunnel ${labels.tunnel} and Direct ${labels.direct} of the traffic now`}
            className="flex h-1.5 gap-0.5"
          >
            <span
              className="min-w-0 rounded-full transition-[width] duration-500"
              style={{ width: `${share}%`, background: TUNNEL }}
            />
            <span
              className="min-w-0 flex-1 rounded-full opacity-40"
              style={{ background: DIRECT }}
            />
          </div>
        ) : (
          <div
            aria-hidden="true"
            data-testid="share-track"
            className="h-1.5 rounded-full bg-muted"
          />
        )}
        {hasRates && (
          <div className="relative">
            <ChartContainer
              config={chartConfig}
              className="aspect-auto h-44 w-full [&_.recharts-tooltip-wrapper]:z-10"
              role="img"
              aria-label={`Download above the line and upload below it over the last five minutes${hasDirect ? ", Direct stacked on Tunnel" : ""}. Gaps are unavailable measurements.`}
            >
              <AreaChart data={data} margin={{ left: 0, right: 0 }}>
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
                <YAxis
                  hide
                  domain={[
                    -Math.max(peak.upload, peak.download * MIN_SIDE, 1),
                    Math.max(peak.download, peak.upload * MIN_SIDE, 1),
                  ]}
                />
                <ChartTooltip cursor={false} content={<SampleTooltip />} />
                {(
                  [
                    ["tunnelDown", "tunnel", "down"],
                    ["directDown", "direct", "down"],
                    ["tunnelUp", "tunnel", "up"],
                    ["directUp", "direct", "up"],
                  ] as const
                ).map(([key, path, stack]) => (
                  <Area
                    key={key}
                    dataKey={key}
                    stackId={stack}
                    type="monotone"
                    className={AREA_COLORS[path]}
                    activeDot={{ className: DOT_COLORS[path] }}
                    fillOpacity={path === "tunnel" ? 0.6 : 0.18}
                    strokeWidth={1.5}
                    connectNulls={false}
                    isAnimationActive={false}
                  />
                ))}
                <ReferenceLine y={0} className="[&_line]:stroke-border" />
              </AreaChart>
            </ChartContainer>
            <Scale side="top" direction="Download" peak={peak.download} />
            <Scale side="bottom" direction="Upload" peak={peak.upload} />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/** One way out: its name and tags, its speed now, then its facts. */
function Path({
  name,
  icon,
  color,
  share,
  tags,
  download,
  upload,
  children,
}: {
  name: string;
  icon: ReactNode;
  color: string;
  share?: string;
  tags?: ReactNode;
  download: bigint | null;
  upload: bigint | null;
  children?: ReactNode;
}) {
  return (
    <section aria-label={name} className="grid content-start gap-2">
      <div className="flex min-h-6 flex-wrap items-center gap-x-2 gap-y-1">
        <h3 className="flex items-center gap-1.5 text-sm font-medium [&>svg]:size-4 [&>svg]:text-muted-foreground">
          <span
            aria-hidden="true"
            className="size-2 rounded-[2px]"
            style={{ background: color }}
          />
          {icon}
          {name}
        </h3>
        {share && (
          <span
            className="text-sm text-muted-foreground tabular-nums"
            title="Share of the traffic now"
          >
            {share}
          </span>
        )}
        {tags}
      </div>
      {(download !== null || upload !== null) && (
        <p className="flex flex-wrap gap-x-6 gap-y-1 text-2xl leading-tight font-semibold tabular-nums">
          <Amount direction="Download">{formatRate(download)}</Amount>
          <Amount direction="Upload">{formatRate(upload)}</Amount>
        </p>
      )}
      <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm empty:hidden">
        {children}
      </dl>
    </section>
  );
}

/** A figure with the arrow of its direction. */
function Amount({
  direction,
  children,
}: {
  direction: "Download" | "Upload";
  children: ReactNode;
}) {
  const Arrow = direction === "Download" ? ArrowDown : ArrowUp;
  return (
    <span className="inline-flex items-center gap-1">
      <Arrow
        aria-label={direction}
        className="size-[0.7em] shrink-0 text-muted-foreground"
      />
      {children}
    </span>
  );
}

/** Names a side of the chart and gives its scale. */
function Scale({
  side,
  direction,
  peak,
}: {
  side: "top" | "bottom";
  direction: "Download" | "Upload";
  peak: number;
}) {
  return (
    <span
      className={`pointer-events-none absolute left-0 flex items-center gap-1.5 rounded-sm bg-card/80 pr-1 text-xs text-muted-foreground tabular-nums ${side === "top" ? "top-0" : "bottom-8"}`}
    >
      <Amount direction={direction}>Peak {rate(peak)}</Amount>
    </span>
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
    <div className="flex items-center gap-1.5" title={title}>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="flex items-center gap-2 font-medium tabular-nums">
        {children}
      </dd>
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
