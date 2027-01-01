import type { ReactNode } from "react";
import { Sidebar, navigation, type Page } from "./Sidebar";
import { Separator } from "@/components/ui/separator";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
} from "@/components/ui/breadcrumb";
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";

/** The sidebar, and the page under a header with its name. */
export function DesktopShell({
  page,
  version,
  action,
  onNavigate,
  onQuit,
  children,
}: {
  page: Page;
  version?: string;
  /** The page's own button in the header. */
  action?: ReactNode;
  onNavigate: (page: Page) => void;
  onQuit: () => void;
  children: ReactNode;
}) {
  const label = navigation.find((item) => item.id === page)?.label;
  return (
    <SidebarProvider className="h-svh overflow-hidden">
      <Sidebar
        page={page}
        version={version}
        onNavigate={onNavigate}
        onQuit={onQuit}
      />

      <SidebarInset className="min-w-0 overflow-hidden">
        <header className="flex h-[calc(3.5rem+var(--inset-top))] shrink-0 items-center gap-2 border-b px-4 pt-(--inset-top) lg:px-6">
          <SidebarTrigger className="-ml-1" />
          <Separator
            orientation="vertical"
            className="mx-2 data-[orientation=vertical]:h-4"
          />
          <h1 className="sr-only">{label}</h1>
          <Breadcrumb className="min-w-0 flex-1">
            <BreadcrumbList>
              <BreadcrumbItem>
                <BreadcrumbPage>{label}</BreadcrumbPage>
              </BreadcrumbItem>
            </BreadcrumbList>
          </Breadcrumb>
          {action}
        </header>

        <main className="@container/main flex-1 overflow-y-auto pb-(--inset-bottom)">
          <div className="mx-auto flex w-full max-w-6xl flex-col gap-4 p-4 lg:p-6">
            {children}
          </div>
        </main>
      </SidebarInset>
    </SidebarProvider>
  );
}
