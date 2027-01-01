import type { Area } from "../../routing-areas";
import type { Point } from "../../wires";
import type { DrawnWire } from "../WirePaths";

const CORNER = 9;

/** Down a lane of the trunk, then right into an area. */
const peel = (from: Point, to: Point) =>
  `M${from.x} ${from.y}V${to.y - CORNER}Q${from.x} ${to.y} ${from.x + CORNER} ${to.y}H${to.x}`;

/** One wire from the phone to each exit that something goes to. */
export const wiredAreas = (areas: Area[]) =>
  areas.flatMap(({ exit, items, idle }) =>
    exit && items.length > 0 ? [{ exit, items, idle }] : [],
  );

/** The wires between the measured ports. */
export const areaWires = (
  ports: Record<string, Point>,
  areas: Area[],
): DrawnWire[] =>
  wiredAreas(areas).flatMap(({ exit, items, idle }) => {
    const from = ports[`phone:${exit.id}`];
    const to = ports[`exit:${exit.id}`];
    if (!from || !to) return [];
    return [
      {
        id: exit.id,
        exit: exit.id,
        path: exit.path,
        d: peel(from, to),
        // Each item says for itself whether its lookup follows the traffic.
        follows: false,
        conflict: items.some(({ wire }) => wire?.conflict),
        lit: items.some(({ wire }) => wire?.lit),
        idle,
      },
    ];
  });
