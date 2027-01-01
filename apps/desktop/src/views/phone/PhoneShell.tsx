import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  ArrowLeft,
  House,
  Network,
  Settings2,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import type {
  ProfileRecord,
  RuntimeStatus,
  SessionIdentity,
} from "../../bindings/models";
import type { Page } from "../Sidebar";
import { DockContext } from "./PhoneDock";
import { StatusStrip } from "@/components/app/status-strip";
import { Button } from "@/components/ui/button";

const tabs: { id: Page; label: string; icon: LucideIcon }[] = [
  { id: "overview", label: "Home", icon: House },
  { id: "routing", label: "Routing", icon: Waypoints },
  { id: "profiles", label: "Connections", icon: Network },
  { id: "settings", label: "Settings", icon: Settings2 },
];

/** Tabs at the bottom, and over every page but Home its name and the status. */
export function PhoneShell({
  page,
  status,
  session,
  activeProfile,
  action,
  onNavigate,
  onBack,
  children,
}: {
  page: Page;
  status: RuntimeStatus | null;
  /** The session last reported, also while the status cannot be read. */
  session: SessionIdentity | null;
  activeProfile?: ProfileRecord;
  /** The page's own button in the header. */
  action?: ReactNode;
  onNavigate: (page: Page) => void;
  onBack: () => void;
  children: ReactNode;
}) {
  const [dock, setDock] = useState<HTMLElement | null>(null);
  const main = useRef<HTMLElement>(null);
  // The pages share one scroller; each starts at its top.
  useLayoutEffect(() => {
    main.current?.scrollTo(0, 0);
  }, [page]);
  const tab = tabs.find(({ id }) => id === page);
  const title = tab?.label ?? "Diagnostics";
  return (
    <main className="flex h-svh flex-col overflow-hidden pt-(--inset-top) pr-(--inset-right) pl-(--inset-left)">
      {page === "overview" ? (
        <h1 className="sr-only">{title}</h1>
      ) : (
        <>
          <header className="flex h-14 shrink-0 items-center gap-2 border-b px-4">
            {!tab && (
              <Button
                variant="ghost"
                size="icon"
                aria-label="Back"
                className="-ml-3"
                onClick={onBack}
              >
                <ArrowLeft />
              </Button>
            )}
            <h1 className="min-w-0 flex-1 truncate text-base font-semibold">
              {title}
            </h1>
            {action}
          </header>
          <StatusStrip
            status={status}
            session={session}
            activeProfile={activeProfile}
            onOpen={() => onNavigate("overview")}
          />
        </>
      )}
      <main ref={main} className="@container/main flex-1 overflow-y-auto">
        <div className="mx-auto flex min-h-full w-full max-w-xl flex-col gap-4 p-4">
          <DockContext value={dock}>{children}</DockContext>
        </div>
      </main>
      <div ref={setDock} className="shrink-0" />
      <nav
        aria-label="Main navigation"
        className="grid shrink-0 grid-cols-4 border-t pb-(--inset-bottom)"
      >
        {tabs.map(({ id, label, icon: Icon }) => (
          <Button
            key={id}
            variant="ghost"
            aria-current={page === id ? "page" : undefined}
            className="group h-14 flex-col gap-1 rounded-none px-1 text-xs font-normal text-muted-foreground hover:bg-transparent aria-[current]:font-medium aria-[current]:text-foreground dark:hover:bg-transparent"
            onClick={() => onNavigate(id)}
          >
            <span className="rounded-md px-3 py-1 group-aria-[current]:bg-accent">
              <Icon />
            </span>
            {label}
          </Button>
        ))}
      </nav>
    </main>
  );
}
