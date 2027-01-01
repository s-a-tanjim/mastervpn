import { Activity, Github } from "lucide-react";
import appIcon from "../../../app-icon.svg";
import { ProjectLink } from "../../ProjectLink";
import { AppVersion } from "@/components/app/app-version";
import { LinkRow } from "@/components/app/link-row";
import { Card } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";

/** The end of a phone's Settings: what the desktop has in its sidebar. */
export function AboutApp({
  version,
  onDiagnostics,
}: {
  version?: string;
  onDiagnostics: () => void;
}) {
  return (
    <Card className="gap-0 overflow-hidden py-0">
      <LinkRow
        icon={Activity}
        title="Diagnostics"
        className="rounded-none px-6"
        onOpen={onDiagnostics}
      />
      <Separator />
      <div className="flex items-center gap-2.5 py-2 pr-3 pl-6 text-sm font-medium">
        <img src={appIcon} alt="" className="size-8 shrink-0" />
        Pyxis
        <span className="flex-1 font-normal text-muted-foreground">
          <AppVersion version={version} />
        </span>
        <ProjectLink
          page="repository"
          label="Pyxis on GitHub"
          variant="ghost"
          size="icon-sm"
          className="text-muted-foreground"
        >
          <Github />
        </ProjectLink>
      </div>
    </Card>
  );
}
