import { ChevronRight, type LucideIcon } from "lucide-react";
import {
  Item,
  ItemActions,
  ItemContent,
  ItemTitle,
} from "@/components/ui/item";
import { cn } from "@/lib/utils";

/** One line that opens a page. */
export function LinkRow({
  icon: Icon,
  title,
  className,
  onOpen,
}: {
  icon: LucideIcon;
  title: string;
  className?: string;
  onOpen: () => void;
}) {
  return (
    <Item asChild size="sm" className={cn("w-full text-left", className)}>
      <button type="button" onClick={onOpen}>
        <Icon className="size-4 text-muted-foreground" aria-hidden="true" />
        <ItemContent>
          <ItemTitle>{title}</ItemTitle>
        </ItemContent>
        <ItemActions>
          <ChevronRight
            className="size-4 text-muted-foreground"
            aria-hidden="true"
          />
        </ItemActions>
      </button>
    </Item>
  );
}
