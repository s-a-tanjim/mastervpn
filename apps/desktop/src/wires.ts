/** The wires of the routing board, from the rows' ports to the exits'. */

export type Point = { x: number; y: number };
/** One wire; those with the same target share a lane and merge at its port. */
export type Run = { id: string; target: string; from: Point; to: Point };
type Net = { target: string; y: number; runs: Run[] };

/** Between two lanes, where the columns leave room for it. */
const GAP = 14;
/** Room for the ports and bends beside the outer lanes. */
const MARGIN_OUT = 20;
const MARGIN_IN = 16;
/** Ports closer than this in height count as level. */
const LEVEL = 8;
/** How far a wire steps aside from another one's last stretch. */
const JOG = 10;

/** A circuit trace: out along the row, down a lane, into the target. */
export function trace(from: Point, to: Point, lane: number, jog = 0): string {
  if (jog !== 0) {
    const next = { x: from.x + JOG, y: from.y + jog };
    return `M${from.x} ${from.y}L${trace(next, to, lane).slice(1)}`;
  }
  const rise = to.y - from.y;
  if (Math.abs(rise) < 1 || lane <= from.x || lane >= to.x)
    return `M${from.x} ${from.y}L${to.x} ${to.y}`;
  return bend(from, to, lane);
}

/**
 * The same trace from its target back, so that the dashes of wires that merge
 * there fall on each other.
 */
export function traceBack(from: Point, to: Point, lane: number): string {
  return Math.abs(to.y - from.y) < 1
    ? `M${to.x} ${to.y}L${from.x} ${from.y}`
    : bend(to, from, lane);
}

/** Level to the lane, along it and level again, with cut corners. */
function bend(from: Point, to: Point, lane: number): string {
  const rise = to.y - from.y;
  const cut = Math.min(
    9,
    Math.abs(rise) / 2,
    Math.abs(lane - from.x),
    Math.abs(to.x - lane),
  );
  const turn = Math.sign(rise) * cut;
  const side = Math.sign(to.x - from.x) * cut;
  return `M${from.x} ${from.y}H${lane - side}L${lane} ${from.y + turn}V${to.y - turn}L${lane + side} ${to.y}H${to.x}`;
}

const level = (a: number, b: number) => Math.abs(a - b) < LEVEL;

/** Whether a net's vertical stretch passes this height. */
function passes({ y, runs }: Net, height: number): boolean {
  const ends = [y, ...runs.map(({ from }) => from.y)];
  return Math.min(...ends) < height && height < Math.max(...ends);
}

/**
 * Crossings when `left` takes a lane left of `right`. A row of `right` that is
 * level with the target of `left` would run along its wire: far worse.
 */
function cost(left: Net, right: Net): number {
  let sum = passes(right, left.y) ? 1 : 0;
  for (const { from } of right.runs)
    sum += level(from.y, left.y) ? 100 : passes(left, from.y) ? 1 : 0;
  return sum;
}

/** Puts a net where it crosses the others least; the leftmost such place. */
function place(lanes: Net[], net: Net): Net[] {
  let best = { at: 0, sum: Infinity };
  for (let at = 0; at <= lanes.length; at++) {
    let sum = 0;
    lanes.forEach((other, index) => {
      sum += index < at ? cost(other, net) : cost(net, other);
    });
    if (sum < best.sum) best = { at, sum };
  }
  return [...lanes.slice(0, best.at), net, ...lanes.slice(best.at)];
}

/** The path of each run, by its id. */
export function layWires(runs: Run[]): Map<string, string> {
  const paths = new Map<string, string>();
  if (runs.length === 0) return paths;
  const nets = new Map<string, Net>();
  for (const run of runs) {
    const net = nets.get(run.target);
    if (net) net.runs.push(run);
    else nets.set(run.target, { target: run.target, y: run.to.y, runs: [run] });
  }
  // From the top target down, then once more now that all have a lane.
  const sorted = [...nets.values()].sort((a, b) => a.y - b.y);
  let lanes: Net[] = [];
  for (const net of sorted) lanes = place(lanes, net);
  for (const net of sorted)
    lanes = place(
      lanes.filter((other) => other !== net),
      net,
    );

  const start = Math.max(...runs.map(({ from }) => from.x)) + MARGIN_OUT;
  const end = Math.min(...runs.map(({ to }) => to.x)) - MARGIN_IN;
  const gap = Math.min(GAP, (end - start) / Math.max(1, lanes.length - 1));
  const first = (start + end - gap * (lanes.length - 1)) / 2;
  lanes.forEach((net, index) => {
    for (const { id, from, to } of net.runs) {
      const along = lanes
        .slice(0, index)
        .find((other) => level(other.y, from.y));
      const jog = along ? (from.y < along.y ? -JOG : JOG) : 0;
      paths.set(id, trace(from, to, first + gap * index, jog));
    }
  });
  return paths;
}
