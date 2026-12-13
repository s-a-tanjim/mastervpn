import { useSyncExternalStore } from "react";
import type { DirectStatistics } from "./bindings/models";
import { backend } from "./bridge";
import { decimal, HISTORY_MILLIS } from "./traffic";

export const DIRECT_POLL_MILLIS = 1000;
const MAX_SAMPLES = 301;

/** The physical interface's rates at one reading; it also carries the tunnel. */
export type DirectSample = {
  at: number;
  download: bigint | null;
  upload: bigint | null;
};
export type DirectTraffic = {
  /** The latest reading; null until one arrives, and when there is none. */
  statistics: DirectStatistics | null;
  /** Measured readings of the last five minutes, oldest first. */
  samples: readonly DirectSample[];
};

const EMPTY: DirectTraffic = { statistics: null, samples: [] };

/**
 * One poller for every view. The backend measures each rate since the previous
 * call, so two pollers would shorten each other's window. It reads once a
 * second while anything subscribes and the window shows.
 */
export class DirectMonitor {
  private state = EMPTY;
  private listeners = new Set<() => void>();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private run = 0;

  constructor(
    private readonly read: () => Promise<DirectStatistics | null>,
    private readonly now: () => number = () => performance.now(),
  ) {}

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    if (this.listeners.size === 1) this.start();
    return () => {
      this.listeners.delete(listener);
      if (this.listeners.size === 0) this.stop();
    };
  };

  getSnapshot = () => this.state;

  /** Keeps a reading and its sample; old samples expire here. */
  record(statistics: DirectStatistics | null, now = this.now()) {
    const samples = this.state.samples.filter(
      (sample) => now - sample.at <= HISTORY_MILLIS,
    );
    // Where nothing is ever read, nothing changes and nobody is told.
    if (
      !statistics &&
      !this.state.statistics &&
      samples.length === this.state.samples.length
    )
      return;
    const download = decimal(statistics?.downloadBytesPerSecond ?? null);
    const upload = decimal(statistics?.uploadBytesPerSecond ?? null);
    if (download !== null || upload !== null)
      samples.push({ at: now, download, upload });
    this.state = { statistics, samples: samples.slice(-MAX_SAMPLES) };
    this.listeners.forEach((listener) => listener());
  }

  private start() {
    const run = ++this.run;
    const poll = () => {
      if (run !== this.run) return;
      if (
        typeof document !== "undefined" &&
        document.visibilityState === "hidden"
      ) {
        this.timer = setTimeout(poll, DIRECT_POLL_MILLIS);
        return;
      }
      this.read()
        .catch(() => null)
        .then((statistics) => {
          if (run !== this.run) return;
          this.record(statistics);
          this.timer = setTimeout(poll, DIRECT_POLL_MILLIS);
        });
    };
    // Deferred, so a subscriber that leaves at once reads nothing.
    this.timer = setTimeout(poll, 0);
  }

  /** The last reading goes stale; its samples stay for the chart. */
  private stop() {
    this.run++;
    clearTimeout(this.timer);
    this.timer = undefined;
    if (this.state.statistics)
      this.state = { statistics: null, samples: this.state.samples };
  }
}

export const directMonitor = new DirectMonitor(() =>
  backend.directStatistics(),
);

const unsubscribed = () => () => {};
const empty = () => EMPTY;

/** The Direct interface's latest reading and recent samples, while enabled. */
export function useDirectTraffic(enabled = true): DirectTraffic {
  return useSyncExternalStore(
    enabled ? directMonitor.subscribe : unsubscribed,
    enabled ? directMonitor.getSnapshot : empty,
    empty,
  );
}

/** The Direct interface's latest reading, once a second while the window shows. */
export function useDirectStatistics(): DirectStatistics | null {
  return useDirectTraffic().statistics;
}
