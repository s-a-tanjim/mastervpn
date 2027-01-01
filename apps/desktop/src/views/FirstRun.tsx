import { FilePlus2 } from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import { ReadinessRow } from "../ReadinessRow";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";

export type ProfileLoadState = "loading" | "ready" | "failed";

export function FirstRun({
  status,
  pending,
  onImport,
  onDiagnostics,
}: {
  status: RuntimeStatus | null;
  pending: boolean;
  onImport: () => void;
  onDiagnostics: () => void;
}) {
  const desktop = isDesktop();
  return (
    <section className="grid gap-4" aria-label="Getting started">
      <Empty className="border bg-card">
        <EmptyHeader className="max-w-md">
          <EmptyMedia variant="icon">
            <FilePlus2 />
          </EmptyMedia>
          <EmptyTitle>
            <h2>Add your first connection</h2>
          </EmptyTitle>
          <EmptyDescription>
            Import a WireGuard .conf or OpenVPN .ovpn file from your VPN
            provider or workplace.
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button
            size="lg"
            onClick={onImport}
            disabled={!desktop || pending}
            aria-describedby={!desktop ? "first-run-preview" : undefined}
          >
            <FilePlus2 aria-hidden="true" />
            Add a connection
          </Button>
          {!desktop && (
            <p id="first-run-preview" className="text-xs text-muted-foreground">
              This is a browser preview. Open the desktop app to import
              profiles.
            </p>
          )}
        </EmptyContent>
      </Empty>
      <SetupProblems status={status} onDiagnostics={onDiagnostics} />
    </section>
  );
}

/** What keeps a first connection from starting; Diagnostics has the rest. */
export function SetupProblems({
  status,
  onDiagnostics,
}: {
  status: RuntimeStatus | null;
  onDiagnostics: () => void;
}) {
  const controller = status?.checks.find((check) => check.id === "controller");
  const startupBlock = status?.checks.find(
    (check) => check.id === "controller-startup" && check.state === "blocked",
  );
  const controllerIssue = isDesktop() && controller?.state !== "detected";
  if (!controllerIssue && !startupBlock) return null;
  return (
    <Card className="gap-1 px-4 py-3" role="status" aria-label="Setup">
      {controllerIssue && (
        <ReadinessRow
          title="VPN controller"
          state={controller?.state ?? "unverified"}
          detail={
            controller?.detail ?? "Controller access has not been verified."
          }
        />
      )}
      {startupBlock && (
        <ReadinessRow
          title={startupBlock.label}
          detail={startupBlock.detail}
          state={startupBlock.state}
        />
      )}
      <div className="px-2 pb-1">
        <Button variant="outline" size="sm" onClick={onDiagnostics}>
          View setup checks
        </Button>
      </div>
    </Card>
  );
}
