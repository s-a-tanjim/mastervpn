import type { ReactNode } from "react";
import { ChevronRight, Globe, ShieldCheck } from "lucide-react";
import type { SummaryLine } from "../../routing-areas";
import { AppIcons } from "./AppIcons";
import { WireSample } from "./WireSample";

/** What takes an exit: the first of it by name, and how many others. */
function takers({ everythingElse, apps, rules }: SummaryLine) {
  const appNames =
    apps.length > 2
      ? `${apps.length} apps`
      : apps.map(({ name }) => name).join(", ");
  const [first, ...rest] = [
    ...(everythingElse ? ["Everything else"] : []),
    ...(appNames ? [appNames] : []),
    ...rules,
  ];
  return { first, others: rest.length };
}

/** The routing map in short: one line for each exit in use. */
export function RouteSummary({
  lines,
  state,
  onOpen,
}: {
  lines: SummaryLine[];
  /** The badges of the routing page. */
  state: ReactNode;
  onOpen: () => void;
}) {
  return (
    <section
      aria-label="Routing"
      // What shows through a hollow wire, and around the apps' icons.
      className="border-t [--card:var(--background)] [--well:var(--background)]"
    >
      <button
        type="button"
        className="grid min-h-11 w-full grid-cols-1 gap-3 rounded-sm pt-4 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
        onClick={onOpen}
      >
        <span className="flex items-center gap-2">
          <span className="font-semibold">Routing</span>
          <span className="ml-auto flex flex-wrap justify-end gap-1.5">
            {state}
          </span>
          <ChevronRight
            aria-hidden="true"
            className="size-4 shrink-0 text-muted-foreground"
          />
        </span>
        {lines.map((line) => (
          <SummaryRow key={line.exit} line={line} />
        ))}
      </button>
    </section>
  );
}

function SummaryRow({ line }: { line: SummaryLine }) {
  const { first, others } = takers(line);
  const Icon = line.path === "direct" ? Globe : ShieldCheck;
  return (
    <span className="flex items-center gap-2.5 text-sm">
      <span className="flex min-w-0 flex-1 items-center gap-2 [&_svg]:size-4">
        {line.apps.length > 0 && !line.everythingElse && (
          <AppIcons ids={line.apps.map(({ id }) => id)} />
        )}
        <span className="truncate">{first}</span>
        {others > 0 && <span className="shrink-0">+{others}</span>}
      </span>
      <WireSample path={line.path} className="w-10" />
      <span className="flex w-26 shrink-0 items-center gap-1.5">
        <Icon
          aria-hidden="true"
          className="size-4 shrink-0 text-muted-foreground"
        />
        <span className="truncate font-medium">{line.name}</span>
      </span>
    </span>
  );
}
