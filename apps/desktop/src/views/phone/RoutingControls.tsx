import { useId, type ComponentProps, type ReactNode } from "react";
import { ChevronRight, CircleAlert, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Item,
  ItemActions,
  ItemContent,
  ItemTitle,
} from "@/components/ui/item";
import { Switch } from "@/components/ui/switch";
import { APP_DNS_TITLE } from "../RoutingNodes";

/** Adds something to the map. */
export function AddButton(props: ComponentProps<typeof Button>) {
  const { children, ...button } = props;
  return (
    <Button
      variant="outline"
      className="min-h-11 flex-1 border-dashed shadow-none"
      {...button}
    >
      <Plus />
      {children}
    </Button>
  );
}

/** A line that opens a sheet, or acts at once. */
export function PageRow({
  opens = true,
  marked = false,
  onClick,
  children,
}: {
  opens?: boolean;
  /** Something in it has a problem. */
  marked?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <div role="listitem">
      <Item asChild size="sm" className="min-h-11 w-full py-2 text-left">
        <button type="button" onClick={onClick}>
          <ItemContent>
            <ItemTitle>
              {marked && <CircleAlert className="size-4 text-destructive" />}
              {children}
              {marked && <span className="sr-only">, has a problem</span>}
            </ItemTitle>
          </ItemContent>
          {opens && (
            <ItemActions>
              <ChevronRight
                aria-hidden="true"
                className="size-4 text-muted-foreground"
              />
            </ItemActions>
          )}
        </button>
      </Item>
    </div>
  );
}

export function AppDnsSwitch({
  blocked,
  onBlocked,
}: {
  blocked: boolean;
  onBlocked: (blocked: boolean) => void;
}) {
  const id = useId();
  return (
    <Item variant="outline" size="sm" className="py-2">
      <ItemContent className="gap-0">
        <ItemTitle>
          <label htmlFor={id}>{APP_DNS_TITLE}</label>
        </ItemTitle>
        <p id={`${id}-names`} className="text-xs text-muted-foreground">
          DNS-over-HTTPS services
        </p>
      </ItemContent>
      <Switch
        id={id}
        className="tap-target"
        aria-describedby={`${id}-names`}
        checked={blocked}
        onCheckedChange={onBlocked}
      />
    </Item>
  );
}
