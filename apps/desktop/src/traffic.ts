import type { ConnectionSnapshot } from "./bindings/models";

export const HISTORY_MILLIS = 300_000;
const MAX_POINTS = 301;

export type TrafficPoint = {
  at: number;
  download: bigint | null;
  upload: bigint | null;
  breakBefore: boolean;
};
export type TrafficHistory = { points: readonly TrafficPoint[]; now: number };

function decimal(value: string | null): bigint | null {
  return value !== null && /^\d{1,20}$/.test(value) ? BigInt(value) : null;
}

/** No persistence; only accepted snapshots from this window enter the chart. */
export class TrafficRecorder {
  private session: string | null = null;
  private sequence: bigint | null = null;
  private elapsed: bigint | null = null;
  private points: TrafficPoint[] = [];

  record(
    connection: ConnectionSnapshot | null,
    now = performance.now(),
  ): TrafficHistory {
    const session = connection?.session?.id ?? null;
    const stats = connection?.statistics;
    const sequence = decimal(stats?.sequence ?? null);
    const elapsed = decimal(stats?.elapsedMillis ?? null);
    if (
      session !== this.session ||
      !stats ||
      sequence === null ||
      elapsed === null ||
      (this.sequence !== null && sequence < this.sequence) ||
      (this.elapsed !== null && elapsed < this.elapsed)
    ) {
      this.points = [];
      this.sequence = null;
      this.elapsed = null;
    }
    this.session = session;
    this.points = this.points.filter(
      (point) => now - point.at <= HISTORY_MILLIS,
    );
    if (
      session &&
      stats &&
      sequence !== null &&
      elapsed !== null &&
      sequence !== this.sequence
    ) {
      const previous = this.points.at(-1);
      this.points.push({
        at: now,
        download: stats.current ? decimal(stats.downloadBytesPerSecond) : null,
        upload: stats.current ? decimal(stats.uploadBytesPerSecond) : null,
        breakBefore: !previous || now - previous.at > 5000,
      });
      this.points = this.points.slice(-MAX_POINTS);
      this.sequence = sequence;
      this.elapsed = elapsed;
    }
    return { points: this.points, now };
  }
}

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

export function formatBytes(value: string | bigint | null): string {
  const bytes = typeof value === "bigint" ? value : decimal(value);
  if (bytes === null || bytes < 0n) return "—";
  let scale = 1n;
  let unit = 0;
  while (bytes >= scale * 1024n && unit < UNITS.length - 1) {
    scale *= 1024n;
    unit++;
  }
  if (!unit) return `${bytes} B`;
  const tenths = (bytes * 10n + scale / 2n) / scale;
  return `${tenths / 10n}.${tenths % 10n} ${UNITS[unit]}`;
}

export function formatRate(value: string | bigint | null): string {
  const formatted = formatBytes(value);
  return formatted === "—" ? formatted : `${formatted}/s`;
}

export function formatDuration(value: string | null): string {
  const millis = decimal(value);
  if (millis === null) return "—";
  const seconds = millis / 1000n;
  if (seconds < 60n) return `${seconds}s`;
  if (seconds < 3600n) return `${seconds / 60n}m ${seconds % 60n}s`;
  return `${seconds / 3600n}h ${(seconds / 60n) % 60n}m`;
}

/** A probe's round trip; `null` is a probe that got no reply. */
export function formatLatency(micros: number | null): string {
  if (micros === null) return "No reply";
  if (!Number.isFinite(micros) || micros < 0) return "—";
  if (micros < 1000) return "<1 ms";
  const millis = micros / 1000;
  if (millis < 10) return `${millis.toFixed(1)} ms`;
  if (millis < 1000) return `${Math.round(millis)} ms`;
  return `${(millis / 1000).toFixed(1)} s`;
}

export function handshakeTime(value: string | null): string {
  const seconds = decimal(value);
  // JavaScript Date's documented range, without rounding a potentially large u64.
  if (seconds === null || seconds > 8_640_000_000_000n) return "Unavailable";
  return new Date(Number(seconds) * 1000).toISOString();
}

export function chartPaths(history: TrafficHistory) {
  const peak = history.points.reduce(
    (max, point) =>
      [point.download, point.upload].reduce<bigint>(
        (n, value) => (value !== null && value > n ? value : n),
        max,
      ),
    0n,
  );
  const path = (direction: "download" | "upload") => {
    let penDown = false;
    return history.points
      .map((point) => {
        const value = point[direction];
        if (value === null) {
          penDown = false;
          return "";
        }
        const x = 600 * (1 - (history.now - point.at) / HISTORY_MILLIS);
        const y = 110 - Number((value * 10000n) / (peak || 1n)) / 100;
        const coordinate = `${x.toFixed(2)},${y.toFixed(2)}`;
        const segment =
          penDown && !point.breakBefore
            ? `L${coordinate}`
            : `M${coordinate}l0,0`;
        penDown = true;
        return segment;
      })
      .join(" ");
  };
  return { download: path("download"), upload: path("upload"), peak };
}
