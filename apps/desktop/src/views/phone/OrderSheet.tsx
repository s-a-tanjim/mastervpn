import { ArrowDown, ArrowUp } from "lucide-react";
import { moveRule } from "../../routing-plan";
import type { RoutingBoard } from "../../use-routing-board";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { OverlapOrder } from "../OverlapOrder";
import { BottomSheet } from "./BottomSheet";

/** The destinations in map order, which decides between equal groups. */
export function OrderSheet({
  open,
  board,
  onClose,
}: {
  open: boolean;
  board: RoutingBoard;
  onClose: () => void;
}) {
  const { map, lens, canSetApart } = board;
  return (
    <BottomSheet
      open={open}
      title="Order"
      onClose={onClose}
      className="phone-order-sheet"
    >
      <div className="grid grid-cols-1 gap-4 px-4 pb-4">
        <ol className="divide-y rounded-lg border">
          {map.rules.map(({ id, exit }, index) => {
            const name = board.rowName(id);
            return (
              <li key={id} className="flex items-center gap-1 pr-1 pl-3">
                <span className="tabular w-5 shrink-0 text-xs text-muted-foreground">
                  {index + 1}
                </span>
                <span className="min-w-0 flex-1 truncate text-sm font-medium">
                  {name}
                </span>
                <Badge variant="outline" className="max-w-28 min-w-0 shrink">
                  <span className="truncate">
                    {board.live(exit) ? board.labelOf(exit) : "Not wired"}
                  </span>
                </Badge>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-11"
                  aria-label={`Move ${name} up`}
                  disabled={index === 0}
                  onClick={() => board.change(moveRule(map, id, -1))}
                >
                  <ArrowUp />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-11"
                  aria-label={`Move ${name} down`}
                  disabled={index === map.rules.length - 1}
                  onClick={() => board.change(moveRule(map, id, 1))}
                >
                  <ArrowDown />
                </Button>
              </li>
            );
          })}
        </ol>
        <OverlapOrder
          lens={lens}
          otherVpns={false}
          apps={canSetApart && map.apps !== undefined}
        />
      </div>
    </BottomSheet>
  );
}
