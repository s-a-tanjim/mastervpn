import { Bug, RefreshCw } from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import {
  connectionLabel,
  failureLabel,
  protectionLabel,
  protectionState,
} from "../connection";
import { formatDuration } from "../traffic";
import { ControllerLog } from "../ControllerLog";
import { CopyDiagnostics } from "../CopyDiagnostics";
import { ProjectLink } from "../ProjectLink";
import { ReadinessRow } from "../ReadinessRow";
import { ResolverLookups } from "@/components/app/resolvers";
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
import { cn } from "@/lib/utils";

export function Diagnostics({
  status,
  busy,
  onRefresh,
}: {
  status: RuntimeStatus | null;
  busy: boolean;
  onRefresh: () => void;
}) {
  const dns = status?.connection?.session
    ? status.connection.routing?.dns
    : undefined;
  return (
    <div className="grid items-start gap-4">
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Card className="gap-4">
          <CardHeader>
            <CardTitle>
              <h2 className="text-base">App readiness</h2>
            </CardTitle>
            <CardAction className="flex gap-2">
              <CopyDiagnostics />
              <ProjectLink page="newIssue" label="Report issue" size="icon-sm">
                <Bug />
              </ProjectLink>
              <Button
                variant="outline"
                size="sm"
                onClick={onRefresh}
                disabled={busy}
              >
                <RefreshCw className={cn(busy && "animate-spin")} />
                Refresh
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-0.5 px-4">
            <ReadinessRow
              title="Desktop environment"
              detail={
                isDesktop()
                  ? `Running on ${status?.platform ?? "your computer"}`
                  : "Browser preview. Launch the desktop app for native features."
              }
              state={isDesktop() ? "detected" : "unverified"}
            />
            <ReadinessRow
              title="Profile import"
              detail="WireGuard configuration checks and private-key redaction."
              state={isDesktop() ? "detected" : "unverified"}
            />
            {status?.checks.map((item) => (
              <ReadinessRow
                key={item.id}
                title={item.label}
                detail={item.detail}
                state={item.state}
              />
            ))}
            <ReadinessRow
              title="Traffic protection"
              detail={protectionState(status?.connection)}
              state={
                status?.connection?.protection === "enforcing" ||
                status?.connection?.protection === "blocking"
                  ? "detected"
                  : "unverified"
              }
            />
          </CardContent>
        </Card>

        <div className="grid gap-4">
          {dns && (dns.tunnel.length > 0 || dns.direct.length > 0) && (
            <Card className="gap-4" role="region" aria-label="DNS lookups">
              <CardHeader>
                <CardTitle>
                  <h3>DNS lookups</h3>
                </CardTitle>
              </CardHeader>
              <CardContent className="grid gap-3">
                {(
                  [
                    ["Tunnel", dns.tunnel],
                    ["Direct", dns.direct],
                  ] as const
                ).map(
                  ([label, resolvers]) =>
                    resolvers.length > 0 && (
                      <div key={label} className="grid gap-1">
                        <p className="text-xs font-medium">{label}</p>
                        <ResolverLookups resolvers={resolvers} />
                      </div>
                    ),
                )}
              </CardContent>
            </Card>
          )}
          <Card
            className="gap-4"
            role="region"
            aria-label="Controller timeline"
          >
            <CardHeader>
              <CardTitle>
                <h3>Controller timeline</h3>
              </CardTitle>
              <CardDescription>
                Times are relative to controller start.
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3">
              {status?.connection?.history.truncated && (
                <p className="rounded-md bg-muted px-3 py-2 text-xs text-muted-foreground">
                  Earlier transitions were omitted to keep this history bounded.
                </p>
              )}
              {status?.connection?.history.events.length ? (
                <ol className="relative grid gap-4 border-l pl-5">
                  {[...status.connection.history.events]
                    .reverse()
                    .map((event) => (
                      <li
                        key={event.sequence}
                        className="relative grid gap-0.5"
                        data-phase={event.phase}
                      >
                        <span
                          className="status-dot absolute top-1.5 -left-[24.5px] bg-card"
                          data-phase={event.phase}
                          aria-hidden="true"
                        />
                        <span className="network-value tabular text-[11px] text-muted-foreground">
                          +{formatDuration(event.elapsedMillis)}
                        </span>
                        <strong className="text-sm font-medium">
                          {connectionLabel(event)}
                        </strong>
                        <p className="flex flex-wrap gap-1.5 pt-0.5">
                          <Badge variant="outline">
                            {protectionLabel(event)}
                          </Badge>
                          {event.retryCount > 0 && (
                            <Badge variant="outline">
                              {event.retryCount === 1
                                ? "1 retry"
                                : `${event.retryCount} retries`}
                            </Badge>
                          )}
                          {event.cleanupRequired && (
                            <Badge variant="outline">Cleanup required</Badge>
                          )}
                        </p>
                        {event.failure && (
                          <p className="text-xs text-destructive">
                            {failureLabel(event.failure)}
                          </p>
                        )}
                      </li>
                    ))}
                </ol>
              ) : (
                <p className="rounded-lg border border-dashed px-4 py-6 text-center text-xs text-muted-foreground">
                  {status?.connection
                    ? "No state changes have been recorded by this controller."
                    : "The controller timeline is unavailable."}
                </p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
      {isDesktop() && <ControllerLog />}
    </div>
  );
}
