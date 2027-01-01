import type { RowWire } from "../use-routing-board";

/** A row's wire with the path it takes. */
export type DrawnWire = RowWire & {
  id: string;
  d: string;
  /** The session sends nothing through it. */
  idle?: boolean;
};

const keyOf = ({ id, exit }: DrawnWire) => `${id}:${exit}`;

/** The wires of a board, inside its `routing-wires` drawing. */
export function WirePaths({ wires }: { wires: DrawnWire[] }) {
  return (
    <>
      {/* Hollow direct wires draw their casings first, then their
                  cores, so wires sharing a lane merge instead of braiding. */}
      {wires.map(
        (wire) =>
          wire.path === "direct" && (
            <path
              key={keyOf(wire)}
              className="routing-wire"
              data-exit={wire.exit}
              data-path={wire.path}
              data-conflict={wire.conflict ? "" : undefined}
              data-lit={wire.lit ? "" : undefined}
              data-idle={wire.idle ? "" : undefined}
              data-follows={wire.follows ? "" : undefined}
              d={wire.d}
              pathLength={wire.follows ? undefined : 1}
            />
          ),
      )}
      {wires.map((wire) => (
        <path
          key={`${keyOf(wire)}:core`}
          className={
            wire.path === "direct" ? "routing-wire-core" : "routing-wire"
          }
          data-exit={wire.exit}
          data-path={wire.path}
          data-conflict={
            wire.conflict && wire.path !== "direct" ? "" : undefined
          }
          data-lit={wire.lit ? "" : undefined}
          data-idle={wire.idle ? "" : undefined}
          data-follows={wire.follows ? "" : undefined}
          d={wire.d}
          pathLength={wire.path === "blocked" || wire.follows ? undefined : 1}
        />
      ))}
    </>
  );
}
