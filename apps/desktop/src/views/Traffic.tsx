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

/** One sample's rates in bytes per second; null where nothing was measured. */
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
const number = (value: bigint | null) =>
  value === null ? null : Number(value);

/** Seconds before now; a null point breaks the line across missing samples. */
function chartData(points: readonly SplitPoint[], now: number): ChartPoint[] {
  const data: ChartPoint[] = [];
  for (const point of points) {
    const seconds = -(now - point.at) / 1000;
    if (point.breakBefore && data.length > 0)
      data.push({ seconds: seconds - 0.001, ...GAP });
    data.push({
      seconds,
      tunnelDown: number(point.download),
      directDown: number(point.directDownload),
      tunnelUp: number(point.upload),
      directUp: number(point.directUpload),
    });
  }
  return data;
}

/** The highest rate of either path each way, in bytes per second. */
function peaks(data: readonly ChartPoint[]) {
  let download = 0;
  let upload = 0;
  for (const point of data) {
    download = Math.max(download, point.tunnelDown ?? 0, point.directDown ?? 0);
    upload = Math.max(upload, point.tunnelUp ?? 0, point.directUp ?? 0);
  }
  return { download, upload };
}

/** What the rate charts draw of a session's recent traffic. */
export function trafficSeries(history: TrafficHistory, direct?: DirectTraffic) {
  const data = chartData(
    splitHistory(history, direct?.samples ?? []),
    history.now,
  );
  return {
    data,
    peak: peaks(data),
    time: timeScale(data),
    hasRates: data.some(
      (point) => point.tunnelDown !== null || point.tunnelUp !== null,
    ),
    hasDirect: data.some(
      (point) => point.directDown !== null || point.directUp !== null,
    ),
  };
}

const UNITS = ["B", "KiB", "MiB", "GiB"];
const STEPS = [1, 2, 5, 10, 20, 50, 100, 200, 500];

/**
 * A round scale from zero past `peak`: at most three lines above the
 * baseline, in one unit, so every label reads as a whole number.
 */
export function rateScale(peak: number) {
  let step = 1;
  let unit = 0;
  search: for (; unit < UNITS.length; unit++)
    for (const size of STEPS) {
      step = size * 1024 ** unit;
      if (peak <= step * 3) break search;
    }
  unit = Math.min(unit, UNITS.length - 1);
  // Past the largest step the scale still has three lines, not thousands.
  while (peak > step * 3) step *= 10;
  const lines = Math.max(1, Math.ceil(peak / step));
  const ticks = Array.from({ length: lines + 1 }, (_, line) => line * step);
  const label = (value: number) =>
    value === 0 ? "0" : `${Math.round(value / 1024 ** unit)} ${UNITS[unit]}/s`;
  return { max: lines * step, ticks, label };
}

const WINDOW = HISTORY_MILLIS / 1000;

/**
 * The time the chart spans: a minute at first, then whole minutes as the
 * history grows, so a new session is not a sliver at the edge of five.
 */
export function timeScale(data: readonly ChartPoint[]) {
  const oldest = data.length > 0 ? -data[0].seconds : 0;
  const span = Math.min(WINDOW, Math.max(60, Math.ceil(oldest / 60) * 60));
  const step = span <= 60 ? 15 : span <= 120 ? 30 : 60;
  const ticks: number[] = [];
  for (let at = -span; at <= 0; at += step) ticks.push(at);
  const label = (seconds: number) => {
    if (seconds === 0) return "Now";
    const ago = -seconds;
    const text = ago % 60 === 0 ? `${ago / 60} min` : `${ago} s`;
    return ago === span ? `${text} ago` : text;
  };
  return { span, ticks, label };
}

/** Anchor the outermost labels inside the plot so neither is clipped. */
function TimeTick({
  x,
  y,
  payload,
  scale,
}: {
  x?: number | string;
  y?: number | string;
  payload?: { value: number };
  scale: ReturnType<typeof timeScale>;
}) {
  const value = payload?.value ?? 0;
  return (
    <text
      x={x}
      y={y}
      dy={12}
      textAnchor={
        value === -scale.span ? "start" : value === 0 ? "end" : "middle"
      }
      className="fill-muted-foreground text-xs"
    >
      {scale.label(value)}
    </text>
  );
}

function RateTick({
  x,
  y,
  payload,
  label,
}: {
  x?: number | string;
  y?: number | string;
  payload?: { value: number };
  label: (value: number) => string;
}) {
  return (
    <text
      x={x}
      y={y}
      dy={4}
      textAnchor="start"
      className="fill-muted-foreground text-xs tabular-nums"
    >
      {label(payload?.value ?? 0)}
    </text>
  );
}

const rate = (value: number) => formatRate(BigInt(Math.round(value)));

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
  tunnel: "fill-(--color-tunnel) stroke-card!",
  direct: "fill-(--color-direct) stroke-card!",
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
  const { data, peak, time, hasRates, hasDirect } = trafficSeries(
    history,
    direct,
  );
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
              className="min-w-0 flex-1 rounded-full"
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
        {/* Each direction has its own scale: uploads are usually a fraction
            of downloads and would lie flat on a shared one. */}
        {hasRates && (
          <div className="grid gap-3">
            <RateChart
              direction="Download"
              data={data}
              time={time}
              peak={peak.download}
              hasDirect={hasDirect}
            />
            <RateChart
              direction="Upload"
              data={data}
              time={time}
              peak={peak.upload}
              hasDirect={hasDirect}
            />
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

/**
 * One direction over time, a line per path. The two charts share a time
 * axis, drawn under the lower one, and hovering either marks both.
 */
export function RateChart({
  direction,
  data,
  time,
  peak,
  hasDirect,
  alone = false,
}: {
  direction: "Download" | "Upload";
  data: ChartPoint[];
  time: ReturnType<typeof timeScale>;
  peak: number;
  hasDirect: boolean;
  /** The only chart, as tall as there is room, with its scale over the plot. */
  alone?: boolean;
}) {
  const download = direction === "Download";
  const rates = rateScale(peak);
  const span = time.span < WINDOW ? `${time.span / 60} min` : "five minutes";
  return (
    <div className={alone ? "relative min-h-40 flex-1" : "relative"}>
      <ChartContainer
        config={chartConfig}
        className={`aspect-auto w-full [&_.recharts-cartesian-grid_line]:stroke-border [&_.recharts-curve.recharts-tooltip-cursor]:stroke-muted-foreground/60 [&_.recharts-tooltip-wrapper]:z-10 ${alone ? "absolute inset-0" : download ? "h-34" : "h-30"}`}
        role="img"
        aria-label={`${direction} rate over the last ${span}${hasDirect ? ", Tunnel and Direct" : ""}. Gaps are unavailable measurements.`}
      >
        <AreaChart
          data={data}
          syncId="traffic"
          margin={{
            left: 0,
            right: 0,
            top: alone ? 8 : 22,
            bottom: download && !alone ? 8 : 0,
          }}
        >
          <CartesianGrid vertical={false} />
          <XAxis
            dataKey="seconds"
            type="number"
            domain={[-time.span, 0]}
            ticks={alone ? [-time.span, 0] : time.ticks}
            interval={0}
            tick={<TimeTick scale={time} />}
            tickLine={false}
            axisLine={false}
            tickMargin={8}
            hide={download && !alone}
          />
          <YAxis
            orientation="right"
            width={76}
            domain={[0, rates.max]}
            ticks={rates.ticks}
            interval={0}
            tick={<RateTick label={rates.label} />}
            tickLine={false}
            axisLine={false}
            tickMargin={8}
            hide={alone}
          />
          {/* One tooltip gives both directions; the other chart only marks
              the same moment. */}
          <ChartTooltip content={download ? <SampleTooltip /> : () => null} />
          {/* Direct first, so Tunnel's line is never under it. */}
          {(["direct", "tunnel"] as const).map((path) => (
            <Area
              key={path}
              dataKey={`${path}${download ? "Down" : "Up"}`}
              type="linear"
              className={AREA_COLORS[path]}
              activeDot={{
                r: 4,
                strokeWidth: 2,
                className: DOT_COLORS[path],
              }}
              fillOpacity={0.12}
              strokeWidth={2}
              strokeLinejoin="round"
              strokeLinecap="round"
              connectNulls={false}
              isAnimationActive={false}
            />
          ))}
          <ReferenceLine
            y={0}
            className="[&_line]:stroke-muted-foreground/60"
          />
        </AreaChart>
      </ChartContainer>
      <span
        className={`pointer-events-none absolute top-0 text-xs text-muted-foreground ${alone ? "right-0 bg-background pl-2" : "left-0"}`}
      >
        <Amount direction={direction}>{direction}</Amount>
      </span>
      {alone && (
        <span className="pointer-events-none absolute top-0 left-0 bg-background pr-2 text-xs text-muted-foreground tabular-nums">
          {rates.label(rates.max)}
        </span>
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
