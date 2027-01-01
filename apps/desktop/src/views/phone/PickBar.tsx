import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { ItemIcon, MARK_ICONS } from "./AreaChip";
import type { Mark } from "./item-marks";
import { PhoneDock } from "./PhoneDock";
import type { ItemPick } from "./use-pick";

/** What is picked, and what else can be done with it than moving it. */
export function PickBar({
  pick,
  marks,
  onEdit,
}: {
  pick: ItemPick;
  marks: Mark[];
  onEdit: (id: string) => void;
}) {
  const { item } = pick;
  if (!item) return null;
  const entries = item.kind === "networks" || item.kind === "names";
  return (
    <PhoneDock>
      <div
        role="group"
        aria-label={`Move ${item.name}`}
        className="grid min-w-0 flex-1 gap-2"
      >
        <div className="flex items-center gap-2">
          <ItemIcon item={item} appIds={[]} />
          <p className="grid min-w-0 flex-1">
            <span className="truncate text-sm leading-5 font-medium">
              {item.name}
            </span>
            <span
              className={cn(
                "truncate text-xs text-muted-foreground",
                entries && "network-value",
              )}
            >
              {item.detail}
            </span>
          </p>
          <Button
            variant="outline"
            className="h-11"
            onClick={() => {
              pick.end();
              onEdit(item.id);
            }}
          >
            Edit
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="-mr-2 size-11"
            aria-label="Close"
            onClick={pick.end}
          >
            <X />
          </Button>
        </div>
        {marks.length > 0 && (
          <ul className="grid max-h-28 gap-1 overflow-y-auto text-xs text-muted-foreground">
            {marks.map(({ kind, text }) => {
              const Icon = MARK_ICONS[kind];
              return (
                <li
                  key={text}
                  className={cn(
                    "flex gap-2",
                    kind === "problem" && "text-destructive",
                  )}
                >
                  <Icon
                    aria-hidden="true"
                    className="mx-px mt-px size-3.5 shrink-0"
                  />
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    {text}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        {pick.followTraffic && (
          <Button
            variant="outline"
            className="h-11"
            onClick={pick.followTraffic}
          >
            <MARK_ICONS.follows />
            Follow traffic
          </Button>
        )}
      </div>
    </PhoneDock>
  );
}
