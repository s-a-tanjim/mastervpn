import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import type { StartupStep, Traffic } from "../startup";

const line: Record<Traffic, string> = {
  blocked: "text-warning",
  open: "text-ring",
  vpn: "text-success",
};

const tags = {
  blocked: "border-warning-border bg-warning-soft text-warning-foreground",
  open: "",
  vpn: "bg-success-soft text-success-foreground",
  problem: "",
};

/** Settings in the order they act after a restart. */
export function StartupRail({
  labelledBy,
  children,
}: {
  labelledBy: string;
  children: ReactNode;
}) {
  return <ol aria-labelledby={labelledBy}>{children}</ol>;
}

/**
 * One moment and the setting that acts then. The line runs from its dot to the
 * next one, coloured by the traffic in between.
 */
export function RailStep({
  step: { when, traffic, tag, waits },
  children,
}: {
  step: StartupStep;
  children: ReactNode;
}) {
  return (
    <li
      data-traffic={traffic}
      className="group relative grid pb-3 pl-6 last:pb-0 sm:grid-cols-[10.5rem_minmax(0,1fr)] sm:pl-0"
    >
      <span
        aria-hidden
        className={cn(
          "absolute top-4 -bottom-4 left-[5px] border-l-3 border-current group-last:bottom-0 sm:left-[calc(10.5rem+5px)]",
          line[traffic],
          waits && "border-dashed",
        )}
      />
      <span
        aria-hidden
        className={cn(
          "absolute top-[9.5px] left-0 size-[13px] rounded-full border-3 border-current bg-card sm:left-[10.5rem]",
          line[traffic],
        )}
      />
      <div className="flex min-h-8 flex-wrap content-start items-center gap-x-2 gap-y-1 py-[5px] pr-3">
        <span className="text-xs leading-[22px] text-muted-foreground">
          {when}
        </span>
        {tag && (
          <Badge
            variant={tag.kind === "problem" ? "destructive" : "secondary"}
            className={tags[tag.kind]}
          >
            {tag.text}
          </Badge>
        )}
      </div>
      <div className="grid content-start gap-3 sm:pl-7 [&>*:first-child]:min-h-8">
        {children}
      </div>
    </li>
  );
}
