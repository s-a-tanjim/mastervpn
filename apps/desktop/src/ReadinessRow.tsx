import { AlertTriangle, Ban, Check, MoreHorizontal } from "lucide-react";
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

export function ReadinessRow({
  title,
  detail,
  state,
}: {
  title: string;
  detail: string;
  state: CheckState;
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
  return (
    <div className="flex items-start gap-3 px-2 py-2.5" data-state={state}>
      <Icon
        className={cn("mt-0.5 size-4 shrink-0", tone[state].icon)}
        aria-hidden="true"
      />
      <div className="grid min-w-0 flex-1 gap-0.5">
        <h3 className="text-sm font-medium">{title}</h3>
        <p className="text-xs leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
          {detail}
        </p>
      </div>
      <Badge variant="outline">
        <span
          aria-hidden="true"
          className={cn("size-1.5 rounded-full", tone[state].dot)}
        />
        {label}
      </Badge>
    </div>
  );
}
