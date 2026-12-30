import { Monitor, Moon, Sun } from "lucide-react";
import { useId } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import type { LockdownStatus } from "../bindings/models";
import type { AlwaysOnVpn } from "../bridge";
import { AutoConnect, type AutoConnectView } from "./AutoConnect";
import { RailStep, StartupRail } from "./StartupRail";
import { startupSteps } from "../startup";
export type Theme = "light" | "dark" | "system";

const themes = [
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
  { id: "system", label: "System", icon: Monitor },
] as const;

export function Settings({
  theme,
  setTheme,
  lockdown,
  lockdownPending = false,
  onLockdown,
  onLockdownLan,
  closeToTray,
  trayName = "tray",
  onCloseToTray,
  incoming,
  onIncoming,
  openAtLogin,
  onOpenAtLogin,
  autoConnect,
  alwaysOn,
  onVpnSettings,
}: {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  /** Null when the controller does not build lockdown; absent while unknown. */
  lockdown?: LockdownStatus | null;
  lockdownPending?: boolean;
  onLockdown?: (enabled: boolean) => void;
  onLockdownLan?: (allowLan: boolean) => void;
  /** Absent when no tray icon could bring a hidden window back. */
  closeToTray?: boolean;
  trayName?: string;
  onCloseToTray?: (value: boolean) => void;
  /** Absent where the controller does not build it. */
  incoming?: {
    enabled: boolean;
    /** The current session was made with another choice. */
    stale: boolean;
  };
  onIncoming?: (enabled: boolean) => void;
  /** Absent outside the desktop app. */
  openAtLogin?: boolean;
  onOpenAtLogin?: (value: boolean) => void;
  autoConnect?: AutoConnectView;
  /** Null where the system has no such setting to read; absent until asked. */
  alwaysOn?: AlwaysOnVpn | null;
  onVpnSettings?: () => void;
}) {
  const trayId = useId();
  const incomingId = useId();
  const lockdownId = useId();
  const lanId = useId();
  const loginId = useId();
  const startupId = useId();
  const login = openAtLogin !== undefined && onOpenAtLogin && (
    <div className="flex items-center justify-between gap-4">
      <Label htmlFor={loginId}>Open at login</Label>
      <Switch
        id={loginId}
        checked={openAtLogin}
        onCheckedChange={onOpenAtLogin}
      />
    </div>
  );
  const connect = autoConnect && <AutoConnect view={autoConnect} />;
  const block =
    lockdown === null ? (
      <PlannedRow title="Block traffic without VPN" />
    ) : (
      lockdown &&
      onLockdown &&
      onLockdownLan && (
        <>
          <div className="flex items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor={lockdownId}>Block traffic without VPN</Label>
              {lockdown.enabled && !lockdown.enforced && (
                <Badge variant="destructive">Not in place</Badge>
              )}
            </div>
            <Switch
              id={lockdownId}
              checked={lockdown.enabled}
              disabled={lockdownPending}
              onCheckedChange={onLockdown}
            />
          </div>
          {lockdown.settingLost && (
            <p className="text-muted-foreground text-sm">
              The saved setting was replaced or removed. Turn this off to clear
              it.
            </p>
          )}
          {lockdown.enabled && (
            <div className="flex items-center justify-between gap-4 pl-4">
              <Label htmlFor={lanId} className="font-normal">
                Allow local network
              </Label>
              <Switch
                id={lanId}
                checked={lockdown.allowLan}
                disabled={lockdownPending}
                onCheckedChange={onLockdownLan}
              />
            </div>
          )}
        </>
      )
    );
  const steps = startupSteps({
    openAtLogin: openAtLogin === true,
    lockdown,
    profile: autoConnect?.settings
      ? { blocked: autoConnect.problem !== null }
      : null,
  });
  return (
    <div className="grid gap-4">
      <Card>
        <CardContent className="grid gap-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <p className="text-sm font-medium">Theme</p>
            <div
              role="group"
              aria-label="Theme"
              className="inline-flex shrink-0 items-center gap-0.5 rounded-lg bg-muted p-[3px]"
            >
              {themes.map(({ id, label, icon: Icon }) => (
                <Button
                  key={id}
                  variant="ghost"
                  size="sm"
                  aria-pressed={theme === id}
                  onClick={() => setTheme(id)}
                  className={cn(
                    "h-7 px-2.5 text-muted-foreground hover:bg-transparent",
                    theme === id &&
                      "bg-background text-foreground shadow-sm hover:bg-background dark:bg-input/30",
                  )}
                >
                  <Icon />
                  {label}
                </Button>
              ))}
            </div>
          </div>
          {closeToTray !== undefined && onCloseToTray && (
            <>
              <Separator />
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor={trayId}>Close to {trayName}</Label>
                <Switch
                  id={trayId}
                  checked={closeToTray}
                  onCheckedChange={onCloseToTray}
                />
              </div>
            </>
          )}
          {incoming && onIncoming && (
            <>
              <Separator />
              <div className="flex items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Label htmlFor={incomingId}>Allow incoming connections</Label>
                  {incoming.enabled && (
                    <Badge variant="secondary">Per profile</Badge>
                  )}
                  {incoming.stale && (
                    <Badge variant="secondary">Reconnect to apply</Badge>
                  )}
                </div>
                <Switch
                  id={incomingId}
                  checked={incoming.enabled}
                  onCheckedChange={onIncoming}
                />
              </div>
            </>
          )}
          {alwaysOn && onVpnSettings && (
            <>
              <Separator />
              <div className="flex items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  Always-on VPN
                  {alwaysOn !== "unknown" && (
                    <Badge variant="secondary">
                      {alwaysOn === "off" ? "Off" : "On"}
                    </Badge>
                  )}
                  {alwaysOn === "blocking" && (
                    <Badge variant="secondary">Blocks without VPN</Badge>
                  )}
                </div>
                <Button variant="outline" size="sm" onClick={onVpnSettings}>
                  Open settings
                </Button>
              </div>
            </>
          )}
        </CardContent>
      </Card>
      {(login || connect || block) && (
        <Card>
          {login && (
            <CardHeader>
              <CardTitle>
                <h2 id={startupId} className="text-base">
                  After a restart
                </h2>
              </CardTitle>
            </CardHeader>
          )}
          <CardContent className="grid gap-4">
            {login ? (
              <StartupRail labelledBy={startupId}>
                {block && <RailStep step={steps.boot}>{block}</RailStep>}
                <RailStep step={steps.signIn}>{login}</RailStep>
                {connect && <RailStep step={steps.connect}>{connect}</RailStep>}
              </StartupRail>
            ) : (
              // A phone's system decides when to connect.
              <>
                {connect}
                {connect && block && <Separator />}
                {block}
              </>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/** Not yet supported: named with a tag, without a control that cannot be used. */
function PlannedRow({ title }: { title: string }) {
  return (
    <div className="flex items-center justify-between gap-4 text-sm font-medium text-muted-foreground">
      {title}
      <Badge variant="secondary">Soon</Badge>
    </div>
  );
}
