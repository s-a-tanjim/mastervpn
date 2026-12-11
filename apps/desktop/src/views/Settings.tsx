import { LogOut, Monitor, Moon, Sun } from "lucide-react";
import { useId } from "react";
import { isDesktop } from "../bridge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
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
  onQuit,
}: {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  onQuit?: () => void;
}) {
  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>Appearance</h2>
          </CardTitle>
          <CardDescription>
            Choose a theme, or follow your system preference.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="grid min-w-0 gap-1">
              <p className="text-sm font-medium">Theme</p>
              <p className="text-sm text-muted-foreground">
                System follows your desktop's light or dark setting.
              </p>
            </div>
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
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            <h2>Connection preferences</h2>
          </CardTitle>
          <CardDescription>
            Auto-connect and kill switch controls will become available with
            verified VPN-engine support. Split tunneling is set per profile on
            the Routing page.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          <SwitchRow title="Auto-connect" />
          <Separator />
          <SwitchRow title="Kill switch when disconnected" />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            <h2>Credentials belong on your device</h2>
          </CardTitle>
          <CardDescription>
            Choose system-keychain or session-only storage when you import a
            profile. Session-only profiles are removed when you quit MasterVPN.
          </CardDescription>
        </CardHeader>
      </Card>

      {isDesktop() && onQuit && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Quit the desktop</h2>
            </CardTitle>
            <CardDescription>
              The controller manages VPN sessions independently. Review the
              connection state before closing MasterVPN.
            </CardDescription>
            <CardAction>
              <Button variant="outline" size="sm" onClick={onQuit}>
                <LogOut />
                Quit MasterVPN…
              </Button>
            </CardAction>
          </CardHeader>
        </Card>
      )}
    </div>
  );
}

/** Not yet supported: shown off and disabled rather than hidden. */
function SwitchRow({ title }: { title: string }) {
  const id = useId();
  return (
    <div className="flex items-center justify-between gap-4">
      <div className="grid min-w-0 gap-1">
        <Label htmlFor={id} className="text-muted-foreground">
          {title}
        </Label>
        <p className="text-sm text-muted-foreground">
          Coming in a later build.
        </p>
      </div>
      <Switch id={id} checked={false} disabled />
    </div>
  );
}
