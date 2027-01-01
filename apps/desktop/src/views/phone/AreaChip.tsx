import {
  Ban,
  CircleAlert,
  CircleDashed,
  CircleEllipsis,
  CirclePause,
  Info,
  Link,
  Network,
  Pencil,
  Radio,
  type LucideIcon,
} from "lucide-react";
import type { AreaItem } from "../../routing-areas";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { AppIcons } from "./AppIcons";
import type { Mark } from "./item-marks";

const ICONS: Record<Exclude<AreaItem["kind"], "apps">, LucideIcon> = {
  rest: CircleEllipsis,
  names: Link,
  networks: Network,
  session: Radio,
  appDns: Ban,
};

export const MARK_ICONS: Record<Mark["kind"], LucideIcon> = {
  problem: CircleAlert,
  note: Info,
  unused: CirclePause,
  unsaved: Pencil,
  follows: CircleDashed,
};

export function ItemIcon({
  item,
  appIds,
}: {
  item: AreaItem;
  /** The apps of the apps' item. */
  appIds: string[];
}) {
  if (item.kind === "apps") return <AppIcons ids={appIds} />;
  const Icon = ICONS[item.kind];
  return (
    <Icon
      aria-hidden="true"
      className="size-4 shrink-0 text-muted-foreground"
    />
  );
}

/** What goes to an exit, in the exit's area. */
export function AreaChip({
  item,
  way,
  marks,
  appIds,
  picked,
  onTap,
}: {
  item: AreaItem;
  /** Where it goes, in words. */
  way: string;
  marks: Mark[];
  appIds: string[];
  picked: boolean;
  /** Absent for one with nothing to change. */
  onTap?: () => void;
}) {
  const kinds = [...new Set(marks.map(({ kind }) => kind))];
  const Face = onTap ? "button" : "span";
  return (
    <Button
      asChild
      variant="outline"
      className={cn(
        "tap-target routing-chip relative max-w-full shrink justify-start gap-1.5 px-2.5 text-[13px] has-[>svg]:px-2.5",
        (picked || item.look.lit) &&
          "border-ring ring-[3px] ring-ring/50 dark:border-ring",
        kinds.includes("unused") && "text-muted-foreground",
        kinds.includes("unsaved") &&
          "border-dashed border-foreground/50 dark:border-foreground/50",
        kinds.includes("problem") &&
          "border-destructive dark:border-destructive",
      )}
    >
      <Face
        {...(onTap && { type: "button" as const, onClick: onTap })}
        data-item={item.id}
        data-lit={item.look.lit ? "" : undefined}
        aria-pressed={picked || undefined}
      >
        <ItemIcon item={item} appIds={appIds} />
        <span className="truncate">{item.name}</span>
        {kinds.map((kind) => {
          const Icon = MARK_ICONS[kind];
          return (
            <Icon
              key={kind}
              aria-hidden="true"
              className={cn(
                "size-3.5",
                kind === "problem"
                  ? "text-destructive"
                  : "text-muted-foreground",
              )}
            />
          );
        })}
        <span className="sr-only">
          {[way, ...marks.map(({ text }) => text.replace(/\.$/, ""))].join(
            ". ",
          )}
        </span>
      </Face>
    </Button>
  );
}
