import { LogOut, Monitor, Moon, Sun } from "lucide-react";
import { useId } from "react";
import { isDesktop } from "../bridge";
import { Badge } from "@/components/ui/badge";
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
  blockAppDns,
  onBlockAppDns,
  onQuit,
}: {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  /** Sent with every connection; only names on the routing map need it. */
  blockAppDns: boolean;
  onBlockAppDns: (value: boolean) => void;
  onQuit?: () => void;
}) {
  const blockId = useId();
  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>Appearance</h2>
          </CardTitle>
        </CardHeader>
        <CardContent>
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
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            <h2>Connection preferences</h2>
          </CardTitle>
          <CardDescription>
            Split tunneling is set on the Routing page.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          <div className="flex items-center justify-between gap-4">
            <Label htmlFor={blockId}>Block app DNS</Label>
            <Switch
              id={blockId}
              checked={blockAppDns}
              onCheckedChange={onBlockAppDns}
            />
          </div>
          <Separator />
          <SwitchRow title="Auto-connect" />
          <Separator />
          <SwitchRow title="Kill switch when disconnected" />
        </CardContent>
      </Card>

      {isDesktop() && onQuit && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Quit</h2>
            </CardTitle>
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
      <Label htmlFor={id} className="text-muted-foreground">
        {title}
        <Badge variant="secondary">Soon</Badge>
      </Label>
      <Switch id={id} checked={false} disabled />
    </div>
  );
}
