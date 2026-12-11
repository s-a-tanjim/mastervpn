import { ChevronRight, FilePlus2 } from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import { connectionLabel, protectionLabel } from "../connection";
import { ReadinessRow } from "../ReadinessRow";
import { ProtectionDot, StatusDot } from "@/components/app/status-dot";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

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
  const controller = status?.checks.find((check) => check.id === "controller");
  const startupBlock = status?.checks.find(
    (check) => check.id === "controller-startup" && check.state === "blocked",
  );
  const checks =
    status?.checks.filter(
      (check) =>
        check.id !== "controller" &&
        check.id !== "desktop-tray" &&
        check !== startupBlock,
    ) ?? [];
  const protection = status?.connection?.protection;
  return (
    <section
      className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]"
      aria-label="Getting started"
    >
      <Card className="gap-6 px-6">
        <div className="grid gap-2">
          <h2 className="text-xl font-semibold tracking-tight">
            Add your first connection
          </h2>
          <p className="max-w-prose text-sm leading-relaxed text-muted-foreground">
            MasterVPN connects to your VPN provider or workplace. Bring a
            configuration file; no MasterVPN account is required.
          </p>
        </div>
        <ol className="grid gap-4">
          {[
            {
              title: "Get a configuration file",
              body: "Ask your provider or network administrator for a WireGuard .conf or OpenVPN .ovpn file and any separate certificates it needs.",
            },
            {
              title: "Review and save your profile",
              body: "Check the server and routing settings before saving. Keep configuration secrets in your system keychain, or use session-only storage to remove the profile when you quit.",
            },
            {
              title: "Connect when controls are available",
              body: "Importing does not connect or change your network. Check connection and traffic protection separately after you connect.",
            },
          ].map((step, index) => (
            <li key={step.title} className="flex gap-3.5">
              <span
                className="grid size-6 shrink-0 place-items-center rounded-full border text-xs font-medium tabular-nums text-muted-foreground"
                aria-hidden="true"
              >
                {index + 1}
              </span>
              <div className="grid gap-0.5 pt-0.5">
                <h3 className="text-sm font-semibold">{step.title}</h3>
                <p className="text-sm leading-relaxed text-muted-foreground">
                  {step.body}
                </p>
              </div>
            </li>
          ))}
        </ol>
        <div className="flex flex-wrap gap-2">
          <Button
            size="lg"
            onClick={onImport}
            disabled={!desktop || pending}
            aria-describedby={!desktop ? "first-run-preview" : undefined}
          >
            <FilePlus2 aria-hidden="true" />
            Add a connection
          </Button>
          <Button size="lg" variant="outline" onClick={onDiagnostics}>
            View setup checks
          </Button>
        </div>
        {!desktop && (
          <p
            id="first-run-preview"
            className="rounded-md border bg-muted px-3 py-2 text-xs text-muted-foreground"
          >
            This is a browser preview. Open the desktop app to import profiles
            and check system access.
          </p>
        )}
      </Card>

      <div className="grid gap-4">
        <Card
          className="gap-0 py-0"
          role="status"
          aria-label="Current connection status"
          data-phase={status?.connection?.phase ?? "unknown"}
          data-protection={protection ?? "unknown"}
        >
          <div className="grid grid-cols-2 divide-x">
            <div className="grid gap-1.5 px-5 py-4">
              <span className="text-sm text-muted-foreground">Connection</span>
              <strong className="flex items-center gap-2 text-sm font-semibold">
                <StatusDot phase={status?.connection?.phase ?? "unknown"} />
                {connectionLabel(status?.connection)}
              </strong>
            </div>
            <div className="grid gap-1.5 px-5 py-4">
              <span className="text-sm text-muted-foreground">Protection</span>
              <strong className="flex items-center gap-2 text-sm font-semibold">
                <ProtectionDot protection={protection} />
                {protectionLabel(status?.connection)}
              </strong>
            </div>
          </div>
        </Card>

        <Card className="gap-4">
          <CardHeader>
            <CardTitle>
              <h3>Before you connect</h3>
            </CardTitle>
            <CardDescription>
              {!desktop
                ? "Installation and permissions cannot be checked in this preview."
                : !status || !status.controllerReachable
                  ? "Controller status is unavailable. An earlier session may still be active. Open setup checks to inspect access and retry."
                  : !status.controllerAvailable
                    ? "You can prepare profiles, but connection controls are unavailable in this build or controller."
                    : "Connection controls are available. MasterVPN verifies traffic protection after it connects and shows it beside the connection status."}
            </CardDescription>
          </CardHeader>
          {desktop && (
            <CardContent className="grid gap-1">
              <ReadinessRow
                title="VPN controller"
                state={controller?.state ?? "unverified"}
                detail={
                  controller?.detail ??
                  "Controller access has not been verified. Open setup checks to refresh its status."
                }
              />
              {startupBlock && (
                <ReadinessRow
                  title={startupBlock.label}
                  detail={startupBlock.detail}
                  state={startupBlock.state}
                />
              )}
              <details className="group mt-2 rounded-lg border">
                <summary className="flex cursor-pointer list-none items-center gap-2 px-3.5 py-2.5 text-sm font-medium select-none [&::-webkit-details-marker]:hidden">
                  <ChevronRight className="size-4 text-muted-foreground transition-transform group-open:rotate-90" />
                  Installation and permission checks
                </summary>
                <div className="grid gap-1 border-t px-2 py-2">
                  {checks.length ? (
                    checks.map((check) => (
                      <ReadinessRow
                        key={check.id}
                        title={check.label}
                        detail={check.detail}
                        state={check.state}
                      />
                    ))
                  ) : (
                    <p className="px-2 py-1 text-xs text-muted-foreground">
                      System access has not been verified. View setup checks to
                      refresh the available information.
                    </p>
                  )}
                  <p className="px-2 py-1 text-xs leading-relaxed text-muted-foreground">
                    Detected prerequisites do not confirm networking permissions
                    or working traffic protection. These checks do not install
                    software or request privileges.
                  </p>
                </div>
              </details>
            </CardContent>
          )}
        </Card>
      </div>
    </section>
  );
}
