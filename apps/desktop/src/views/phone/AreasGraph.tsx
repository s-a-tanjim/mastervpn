import { useEffect, useRef } from "react";
import { Smartphone } from "lucide-react";
import { APP_DNS_ROW } from "../../dns-lens";
import type { Area } from "../../routing-areas";
import type { MapIssue } from "../../routing-plan";
import type { RoutingBoard } from "../../use-routing-board";
import { WirePaths } from "../WirePaths";
import { usePorts } from "../use-ports";
import { AreaChip } from "./AreaChip";
import { areaWires, wiredAreas } from "./area-wires";
import { ExitArea, type Offer } from "./ExitArea";
import { hasFacts } from "./ExitSheet";
import { marksOf, wayOf } from "./item-marks";
import { useShownPick, type ItemPick } from "./use-pick";

/** Between the lanes of the trunk, and how wide it gets at most. */
const LANE = 8;
const WIDEST_TRUNK = 48;

/** The map as one area per exit, each with a wire from this phone. */
export function AreasGraph({
  board,
  areas,
  pick,
  onOpenItem,
  onOpenExit,
  onFix,
}: {
  board: RoutingBoard;
  areas: Area[];
  pick: ItemPick;
  onOpenItem: (id: string) => void;
  onOpenExit: (id: string) => void;
  onFix: (issue: MapIssue) => void;
}) {
  const graph = useRef<HTMLDivElement>(null);
  const geometry = usePorts(graph);
  const { lens } = board;
  const wired = wiredAreas(areas);
  const lane = Math.min(LANE, WIDEST_TRUNK / Math.max(wired.length, 1));
  const asked = areas.some(({ exit }) => exit?.lit);
  const appIds = (board.map.apps ?? []).map(({ id }) => id);
  const picked = pick.item?.id ?? null;
  useShownPick(graph, picked);

  const answeredBy = board.answer?.row;
  useEffect(() => {
    if (answeredBy)
      graph.current
        ?.querySelector("[data-item][data-lit]")
        ?.scrollIntoView({ block: "nearest" });
  }, [answeredBy]);

  const offerOf = (exit: string | null): Offer => {
    if (!pick.item) return "none";
    if ((pick.item.wire?.exit ?? null) === exit) return "current";
    return pick.offers(exit) ? "offered" : "refused";
  };
  const tapOf = ({ exit }: Area) => {
    const id = exit?.id ?? null;
    if (pick.item) return () => pick.offers(id) && pick.moveTo(id);
    return exit && hasFacts(board, exit)
      ? () => onOpenExit(exit.id)
      : undefined;
  };

  return (
    <div
      ref={graph}
      className="routing-areas relative grid grid-cols-1 gap-3"
      role="group"
      aria-label="Destinations"
      data-lens={lens}
      data-asked={asked ? "" : undefined}
    >
      {geometry && (
        <svg
          className="routing-wires"
          width={geometry.width}
          height={geometry.height}
          aria-hidden="true"
        >
          <WirePaths wires={areaWires(geometry.ports, areas)} />
        </svg>
      )}
      <p className="relative flex h-9 items-center gap-2 justify-self-start rounded-md border bg-card px-3 text-sm font-medium shadow-xs">
        <Smartphone
          aria-hidden="true"
          className="size-4 text-muted-foreground"
        />
        This phone
        {wired.map(({ exit }, index) => (
          <span
            key={exit.id}
            className="absolute -bottom-px size-0"
            data-port={`phone:${exit.id}`}
            aria-hidden="true"
            // The first area's wire turns off first, so it is the innermost.
            style={{ left: LANE + (wired.length - 1 - index) * lane }}
          />
        ))}
      </p>
      <div
        className="grid grid-cols-1 gap-3"
        style={{ paddingLeft: 20 + wired.length * lane }}
      >
        {areas.map((area) => (
          <ExitArea
            key={area.exit?.id ?? "unwired"}
            area={area}
            offer={offerOf(area.exit?.id ?? null)}
            onTap={tapOf(area)}
            onFix={onFix}
          >
            {area.items.map((item) => (
              <li key={item.id} className="flex max-w-full min-w-0">
                <AreaChip
                  item={item}
                  way={wayOf(item, lens)}
                  marks={marksOf(item, board.connected?.name)}
                  appIds={appIds}
                  picked={picked === item.id}
                  onTap={
                    item.id === APP_DNS_ROW
                      ? undefined
                      : () =>
                          item.rewirable
                            ? pick.toggle(item.id)
                            : onOpenItem(item.id)
                  }
                />
              </li>
            ))}
          </ExitArea>
        ))}
      </div>
    </div>
  );
}
