import type { ReactNode } from "react";
import {
  Ban,
  Check,
  Globe,
  Server,
  Shield,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import type { Area, AreaExit } from "../../routing-areas";
import type { MapIssue } from "../../routing-plan";
import { StatusDot } from "@/components/app/status-dot";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { Issues } from "../RoutingIssues";

const EXIT_ICONS: Record<AreaExit["kind"], LucideIcon> = {
  tunnel: ShieldCheck,
  profile: Shield,
  direct: Globe,
  network: Globe,
  server: Server,
  blocked: Ban,
};

/** What an area is to the item that is picked. */
export type Offer = "none" | "offered" | "current" | "refused";

const OFFER_LOOK: Record<Offer, string> = {
  none: "",
  offered: "border-dashed border-foreground/50 bg-background",
  current: "border-ring ring-[3px] ring-ring/50",
  refused: "opacity-50",
};

/** The problems of an area's items, each with the name of its item. */
const itemProblems = ({ items }: Area): MapIssue[] =>
  items.flatMap(({ name, issues }) =>
    issues
      .filter((issue) => issue.blocking)
      .map((issue) => ({ ...issue, message: `${name}: ${issue.message}` })),
  );

/** An exit or a resolver with what goes there, or what is not wired. */
export function ExitArea({
  area,
  offer,
  onTap,
  onFix,
  children,
}: {
  area: Area;
  offer: Offer;
  /** Absent for one with nothing to show. */
  onTap?: () => void;
  onFix: (issue: MapIssue) => void;
  /** The chips of its items. */
  children: ReactNode;
}) {
  const { exit, items, idle } = area;
  const name = exit?.name ?? "Not wired";
  const Icon = exit && EXIT_ICONS[exit.kind];
  const Head = onTap ? "button" : "div";
  const problems = itemProblems(area);
  const exitIssues = exit?.issues ?? [];
  const refusals = exit?.refusals ?? [];
  const blocked = exitIssues.some((issue) => issue.blocking);
  const unconnected =
    idle && (exit?.kind === "tunnel" || exit?.kind === "profile");
  const detail =
    offer === "offered"
      ? "Move here"
      : unconnected
        ? "Not connected"
        : exit?.detail;
  return (
    <div
      role="group"
      aria-label={name}
      data-area={exit?.id ?? "unwired"}
      data-offer={offer}
      className={cn(
        "relative min-w-0 rounded-xl border",
        exit ? "bg-muted/50" : "border-dashed",
        exit?.phase === "connected" && "border-foreground",
        blocked && "border-destructive",
        exit?.lit && "border-ring ring-[3px] ring-ring/50",
        OFFER_LOOK[offer],
      )}
    >
      {exit && (
        <span
          className="absolute top-5.5 -left-px size-0"
          data-port={`exit:${exit.id}`}
          aria-hidden="true"
        />
      )}
      <Head
        {...(onTap && { type: "button" as const, onClick: onTap })}
        data-exit={exit?.id}
        data-lit={exit?.lit ? "" : undefined}
        aria-current={offer === "current" || undefined}
        aria-disabled={offer === "refused" || undefined}
        className={cn(
          "flex min-h-11 w-full min-w-0 items-center gap-2 rounded-xl px-3 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50",
          // All of an area takes what is moved there, but for its chips.
          offer === "offered" &&
            "after:absolute after:inset-0 after:content-['']",
        )}
      >
        {Icon && (
          <Icon
            aria-hidden="true"
            className={cn(
              "size-4 shrink-0",
              (exit.path !== "vpn" || idle) && "text-muted-foreground",
            )}
          />
        )}
        <span
          className={cn(
            "min-w-0 truncate text-sm font-medium",
            (!exit || idle) && "text-muted-foreground",
          )}
        >
          {name}
        </span>
        <span className="min-w-12 flex-1 truncate text-xs text-muted-foreground">
          {detail}
        </span>
        {offer === "current" && <Check aria-hidden="true" className="size-4" />}
        {exit?.phase && <StatusDot phase={exit.phase} />}
        {exit?.phase === "connected" && (
          <span className="sr-only">connected</span>
        )}
      </Head>
      {items.length > 0 && (
        <ul className="flex flex-wrap gap-2 px-2.5 pt-1 pb-2.5">{children}</ul>
      )}
      {refusals.length + exitIssues.length + problems.length > 0 && (
        <div className="relative grid justify-items-start gap-1.5 px-3 pb-3">
          {refusals.map((refusal) => (
            <Badge
              key={refusal}
              variant="outline"
              className="max-w-full rounded-md bg-background whitespace-normal"
            >
              {refusal}
            </Badge>
          ))}
          <Issues issues={[...exitIssues, ...problems]} onFix={onFix} inline />
        </div>
      )}
    </div>
  );
}
