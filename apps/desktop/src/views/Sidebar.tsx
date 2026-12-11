import {
  Activity,
  LayoutDashboard,
  Network,
  Settings2,
  Waypoints,
  Plus,
  ShieldCheck,
} from "lucide-react";
import type { ProfileRecord, RuntimeStatus } from "../bindings/models";
import { Badge } from "@/components/ui/badge";
import {
  Sidebar as SidebarRoot,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupAction,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from "@/components/ui/sidebar";
import { StatusDot } from "@/components/app/status-dot";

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
  profiles,
  selected,
  status,
  onNavigate,
  onSelect,
  onImport,
}: {
  page: Page;
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  status: RuntimeStatus | null;
  onNavigate: (page: Page) => void;
  onSelect: (id: string) => void;
  onImport: () => void;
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
                <span className="flex aspect-square size-8 shrink-0 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
                  <ShieldCheck className="size-4" />
                </span>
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
                    {id === "profiles" && profiles.length > 0 && (
                      <SidebarMenuBadge className="tabular-nums">
                        {profiles.length}
                      </SidebarMenuBadge>
                    )}
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </nav>
          </SidebarGroupContent>
        </SidebarGroup>

        <SidebarGroup className="group-data-[collapsible=icon]:hidden">
          <SidebarGroupLabel>Your connections</SidebarGroupLabel>
          <SidebarGroupAction
            aria-label="Add connection"
            title="Add connection"
            onClick={() => onImport()}
          >
            <Plus />
          </SidebarGroupAction>
          <SidebarGroupContent>
            {profiles.length ? (
              <SidebarMenu>
                {profiles.map((profile) => {
                  const phase =
                    status?.connection?.session?.profileId === profile.id
                      ? status.connection.phase
                      : undefined;
                  return (
                    <SidebarMenuItem key={profile.id}>
                      <SidebarMenuButton
                        isActive={selected?.id === profile.id}
                        tooltip={profile.name}
                        title={profile.name}
                        onClick={() => {
                          onSelect(profile.id);
                          onNavigate("overview");
                        }}
                      >
                        <StatusDot phase={phase} />
                        <span className="min-w-0 flex-1 truncate">
                          {profile.name}
                        </span>
                        <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                          {phase === "connected"
                            ? "Active"
                            : profile.summary.protocol === "WireGuard"
                              ? "WG"
                              : "OVPN"}
                        </span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  );
                })}
              </SidebarMenu>
            ) : (
              <p className="px-2 py-1 text-xs leading-relaxed text-muted-foreground">
                Imported profiles appear here for quick switching.
              </p>
            )}
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter className="group-data-[collapsible=icon]:hidden">
        <div className="flex items-center justify-between px-1 text-xs text-muted-foreground">
          <span className="network-value">v{status?.version ?? "0.1.0"}</span>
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
