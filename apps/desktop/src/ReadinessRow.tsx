import {
  AlertTriangle,
  Ban,
  Check,
  ChevronRight,
  MoreHorizontal,
} from "lucide-react";
import type { ReactNode } from "react";
import type { CheckState } from "./bindings/models";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const tone: Record<CheckState, { icon: string; dot: string }> = {
  detected: { icon: "text-success", dot: "bg-success" },
  missing: { icon: "text-warning", dot: "bg-warning" },
  unverified: { icon: "text-muted-foreground", dot: "bg-muted-foreground" },
  denied: { icon: "text-destructive", dot: "bg-destructive" },
  blocked: { icon: "text-destructive", dot: "bg-destructive" },
};

/**
 * One check. With `fold`, a check that passed keeps its detail behind its
 * title, so a long list shows in full only what needs reading.
 */
export function ReadinessRow({
  title,
  detail,
  state,
  fold = false,
}: {
  title: string;
  /** Text, or richer content such as packages to install. */
  detail: ReactNode;
  state: CheckState;
  fold?: boolean;
}) {
  const label = {
    detected: "Detected",
    missing: "Missing",
    unverified: "Unverified",
    denied: "Access denied",
    blocked: "Blocked",
  }[state];
  const Icon =
    state === "detected"
      ? Check
      : state === "missing"
        ? AlertTriangle
        : state === "denied" || state === "blocked"
          ? Ban
          : MoreHorizontal;
  const badge = (
    <Badge variant="outline">
      <span
        aria-hidden="true"
        className={cn("size-1.5 rounded-full", tone[state].dot)}
      />
      {label}
    </Badge>
  );
  if (fold && state === "detected")
    return (
      <details className="group px-2" data-state={state}>
        <summary className="flex cursor-pointer list-none items-center gap-3 rounded-md py-1.5 outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
          <Icon
            className={cn("size-4 shrink-0", tone[state].icon)}
            aria-hidden="true"
          />
          <span className="flex min-w-0 flex-1 items-center gap-1.5">
            <h3 className="truncate text-sm font-medium">{title}</h3>
            <ChevronRight
              className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
              aria-hidden="true"
            />
          </span>
          {badge}
        </summary>
        <p className="pr-2 pb-2 pl-7 text-xs leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
          {detail}
        </p>
      </details>
    );
  return (
    <div
      className={cn("flex items-start gap-3 px-2", fold ? "py-1.5" : "py-2.5")}
      data-state={state}
    >
      <Icon
        className={cn("mt-0.5 size-4 shrink-0", tone[state].icon)}
        aria-hidden="true"
      />
      <div className="grid min-w-0 flex-1 gap-0.5">
        <h3 className="text-sm font-medium">{title}</h3>
        {typeof detail === "string" ? (
          <p className="text-xs leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
            {detail}
          </p>
        ) : (
          <div className="pt-1">{detail}</div>
        )}
      </div>
      {badge}
    </div>
  );
}
