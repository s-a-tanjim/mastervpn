import { LogOut, Monitor, Moon, Sun } from "lucide-react";
import { useId } from "react";
import { isDesktop } from "../bridge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
export type Theme = "light" | "dark" | "system";

const themes = [
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
  { id: "system", label: "System", icon: Monitor },
] as const;

export function Settings({
  theme,
  setTheme,
  blockAppDns,
  onBlockAppDns,
  closeToTray,
  trayName = "tray",
  onCloseToTray,
  onQuit,
}: {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  /** Sent with every connection; only names on the routing map need it.
   * Absent when the controller does not build it. */
  blockAppDns?: boolean;
  onBlockAppDns: (value: boolean) => void;
  /** Absent when no tray icon could bring a hidden window back. */
  closeToTray?: boolean;
  trayName?: string;
  onCloseToTray?: (value: boolean) => void;
  onQuit?: () => void;
}) {
  const blockId = useId();
  const trayId = useId();
  return (
    <div className="grid gap-4">
      {/* One list of rows: each names its own setting, so no section titles. */}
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
          {blockAppDns !== undefined && (
            <>
              <Separator />
              <div className="flex items-center justify-between gap-4">
                <div className="grid gap-1">
                  <Label htmlFor={blockId}>Block app DNS</Label>
                  <p
                    id={`${blockId}-hint`}
                    className="text-xs text-muted-foreground"
                  >
                    Keeps browsers on system DNS, so domain rules apply.
                  </p>
                </div>
                <Switch
                  id={blockId}
                  aria-describedby={`${blockId}-hint`}
                  checked={blockAppDns}
                  onCheckedChange={onBlockAppDns}
                />
              </div>
            </>
          )}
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
          <Separator />
          <PlannedRow title="Auto-connect" />
          <Separator />
          <PlannedRow title="Kill switch" />
        </CardContent>
      </Card>

      {isDesktop() && onQuit && (
        <Button
          variant="outline"
          size="sm"
          className="justify-self-start"
          onClick={onQuit}
        >
          <LogOut />
          Quit MasterVPN…
        </Button>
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
