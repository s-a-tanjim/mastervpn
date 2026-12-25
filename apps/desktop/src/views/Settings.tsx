import { Monitor, Moon, Sun } from "lucide-react";
import { useId, useRef } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import type { LockdownStatus } from "../bindings/models";
import type { AlwaysOnVpn } from "../bridge";
import { AutoConnect, type AutoConnectView } from "./AutoConnect";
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
  /** Absent outside the desktop app. */
  openAtLogin?: boolean;
  onOpenAtLogin?: (value: boolean) => void;
  autoConnect?: AutoConnectView;
  /** Null where the system has no such setting to read; absent until asked. */
  alwaysOn?: AlwaysOnVpn | null;
  onVpnSettings?: () => void;
}) {
  const trayId = useId();
  const lockdownId = useId();
  const lanId = useId();
  const loginId = useId();
  const picker = useRef<HTMLSelectElement>(null);
  return (
    // One list of rows: each names its own setting, so no section titles.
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
        {openAtLogin !== undefined && onOpenAtLogin && (
          <>
            <Separator />
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor={loginId}>Open at login</Label>
              <Switch
                id={loginId}
                checked={openAtLogin}
                onCheckedChange={onOpenAtLogin}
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
        {autoConnect && (
          <>
            <Separator />
            <AutoConnect view={autoConnect} pickerRef={picker} />
          </>
        )}
        {lockdown === null && (
          <>
            <Separator />
            <PlannedRow title="Block traffic without VPN" />
          </>
        )}
        {lockdown && onLockdown && onLockdownLan && (
          <>
            <Separator />
            <div className="flex items-center justify-between gap-4">
              <div className="flex items-center gap-2">
                <Label htmlFor={lockdownId}>Block traffic without VPN</Label>
                {lockdown.enabled && !lockdown.enforced && (
                  <Badge variant="destructive">Not in place</Badge>
                )}
                {lockdown.enabled &&
                  autoConnect &&
                  (autoConnect.settings ? (
                    <Badge variant="secondary">Always-on</Badge>
                  ) : (
                    <Badge asChild variant="outline" className="tap-target">
                      <button
                        type="button"
                        onClick={() => picker.current?.focus()}
                      >
                        Make always-on
                      </button>
                    </Badge>
                  ))}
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
                The saved setting was replaced or removed. Turn this off to
                clear it.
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
        )}
      </CardContent>
    </Card>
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
