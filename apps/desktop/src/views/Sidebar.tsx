import {
  Activity,
  LayoutDashboard,
  Network,
  Settings2,
  Waypoints,
} from "lucide-react";
import logo from "../../app-icon.svg";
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
}: {
  page: Page;
  version?: string;
  onNavigate: (page: Page) => void;
}) {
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
                  onNavigate("overview");
                }}
                aria-label="MasterVPN overview"
              >
                <img src={logo} alt="" className="size-8 shrink-0" />
                <span className="grid flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-medium">MasterVPN</span>
                  <span className="truncate text-xs text-muted-foreground">
                    Desktop client
                  </span>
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
                      onClick={() => onNavigate(id)}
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

      <SidebarFooter className="group-data-[collapsible=icon]:hidden">
        <div className="flex items-center justify-between px-1 text-xs text-muted-foreground">
          <span className="network-value">v{version ?? "0.1.1"}</span>
          {import.meta.env.DEV && (
            <Badge variant="secondary" className="text-[10px]">
              Development
            </Badge>
          )}
        </div>
      </SidebarFooter>
      <SidebarRail />
    </SidebarRoot>
  );
}
