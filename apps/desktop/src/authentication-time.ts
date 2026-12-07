export type ClockReading = { monotonic: number; wall: number };
export type PromptTimer = { remaining: number; sampled: ClockReading };

export function authenticationTime(): ClockReading {
  return { monotonic: performance.now(), wall: Date.now() };
}

/** A display budget only; the controller's suspend-inclusive clock authorizes replies. */
export function advancePromptTimer(
  timer: PromptTimer,
  now: ClockReading,
): PromptTimer {
  const monotonic = now.monotonic - timer.sampled.monotonic;
  const wall = now.wall - timer.sampled.wall;
  const elapsed =
    !Number.isFinite(monotonic) || !Number.isFinite(wall) || monotonic < 0
      ? Infinity
      : Math.max(monotonic, wall, 0);
  // Wall time accounts for sleep when performance.now pauses. Backward wall
  // changes grant no credit, and a forward jump can only expire the display early.
  return { remaining: Math.max(0, timer.remaining - elapsed), sampled: now };
}
