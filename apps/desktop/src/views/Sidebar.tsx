import {
  Activity,
  Github,
  LayoutDashboard,
  LogOut,
  Network,
  Settings2,
  Waypoints,
} from "lucide-react";
import logo from "../../app-icon.svg";
import { isDesktop } from "../bridge";
import { usePhone } from "../platform";
import { ProjectLink } from "../ProjectLink";
import { Badge } from "@/components/ui/badge";
import {
  Sidebar as SidebarRoot,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar";

export type Page =
  "overview" | "profiles" | "routing" | "diagnostics" | "settings";
export const navigation = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "profiles", label: "Connections", icon: Network },
  { id: "routing", label: "Routing", icon: Waypoints },
  { id: "diagnostics", label: "Diagnostics", icon: Activity },
  { id: "settings", label: "Settings", icon: Settings2 },
] as const;

export function Sidebar({
  page,
  version,
  onNavigate,
  onQuit,
}: {
  page: Page;
  version?: string;
  onNavigate: (page: Page) => void;
  onQuit?: () => void;
}) {
  const { setOpenMobile } = useSidebar();
  const phone = usePhone();
  const go = (page: Page) => {
    // On a narrow window the sidebar is a sheet over the page.
    setOpenMobile(false);
    onNavigate(page);
  };
  return (
    <SidebarRoot collapsible="icon" variant="inset">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild size="lg">
              <a
                href="#overview"
                onClick={(e) => {
                  e.preventDefault();
                  go("overview");
                }}
                aria-label="MasterVPN overview"
              >
                <img src={logo} alt="" className="size-8 shrink-0" />
                <span className="grid flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-medium">MasterVPN</span>
                  {!phone && (
                    <span className="truncate text-xs text-muted-foreground">
                      Desktop client
                    </span>
                  )}
                </span>
              </a>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupContent>
            <nav aria-label="Main navigation">
              <SidebarMenu>
                {navigation.map(({ id, label, icon: Icon }) => (
                  <SidebarMenuItem key={id}>
                    <SidebarMenuButton
                      isActive={page === id}
                      tooltip={label}
                      onClick={() => go(id)}
                      aria-current={page === id ? "page" : undefined}
                      aria-label={label}
                    >
                      <Icon />
                      <span>{label}</span>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </nav>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter>
        {/* An action, not a destination: kept apart from the navigation. */}
        {isDesktop() && !phone && onQuit && (
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                tooltip="Quit MasterVPN…"
                className="text-muted-foreground"
                onClick={() => {
                  // A mobile sheet would trap focus away from the dialog.
                  setOpenMobile(false);
                  onQuit();
                }}
              >
                <LogOut />
                <span>Quit MasterVPN…</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        )}
        <div className="flex items-center justify-between gap-2 pr-1 pl-2 text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">
          <span className="flex items-center gap-2">
            <span className="network-value">v{version ?? "0.2.1"}</span>
            {import.meta.env.DEV && (
              <Badge variant="secondary" className="text-[10px]">
                Development
              </Badge>
            )}
          </span>
          <ProjectLink
            page="repository"
            label="MasterVPN on GitHub"
            variant="ghost"
            size="icon-xs"
            className="text-muted-foreground"
          >
            <Github />
          </ProjectLink>
        </div>
      </SidebarFooter>
      <SidebarRail />
    </SidebarRoot>
  );
}
