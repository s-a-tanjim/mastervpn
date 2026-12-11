import { Power, RefreshCw, Settings2 } from "lucide-react";
import type {
  DomainActivity,
  ProfileRecord,
  ProtectionState,
  RuntimeStatus,
  SessionRouting,
} from "../bindings/models";
import {
  connectionControl,
  connectionDescription,
  connectionFailure,
  connectionLabel,
  protectionLabel,
} from "../connection";
import { routingLabel } from "../profile";
import type { TrafficHistory } from "../traffic";
import { FirstRun, type ProfileLoadState } from "./FirstRun";
import { ProfileDetails } from "./ProfileDetails";
import { TrafficCards, TrafficChart } from "./Traffic";
import { StatCard } from "@/components/app/stat-card";
import { ProtectionDot, StatusDot } from "@/components/app/status-dot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { FormWarning, HelpText } from "@/components/app/form-field";

const protectionShort: Record<ProtectionState, string> = {
  off: "Off",
  enforcing: "Active",
  blocking: "Blocking",
  degraded: "Needs attention",
};

export function Overview({
  selected,
  activeProfile,
  status,
  pending,
  history = { points: [], now: 0 },
  profileLoadState,
  onRetryProfiles,
  onDiagnostics,
  onConnect,
  onDisconnect,
  onImport,
  onManage,
}: {
  selected?: ProfileRecord;
  activeProfile?: ProfileRecord;
  status: RuntimeStatus | null;
  pending: boolean;
  history?: TrafficHistory;
  profileLoadState: ProfileLoadState;
  onRetryProfiles: () => void;
  onDiagnostics: () => void;
  onConnect: () => void;
  onDisconnect: () => void;
  onImport: () => void;
  onManage: (id: string) => void;
}) {
  const connection = status?.connection;
  const active = Boolean(connection?.session);
  const needsAttention = Boolean(
    connection &&
    (active ||
      connection.phase !== "disconnected" ||
      connection.protection !== "off" ||
      connection.cleanupRequired),
  );
  if (!selected && !needsAttention && profileLoadState !== "ready")
    return (
      <Card
        className="items-start gap-4 px-6"
        role="region"
        aria-label="Saved profiles"
      >
        <p role="status" className="text-sm text-muted-foreground">
          {profileLoadState === "loading"
            ? "Loading saved profiles…"
            : "Saved profiles could not be loaded. Retry before adding your first connection."}
        </p>
        {profileLoadState === "failed" && (
          <Button
            variant="outline"
            size="sm"
            disabled={pending}
            onClick={onRetryProfiles}
          >
            <RefreshCw />
            Retry profile loading
          </Button>
        )}
      </Card>
    );
  if (!selected && !needsAttention)
    return (
      <FirstRun
        status={status}
        pending={pending}
        onImport={onImport}
        onDiagnostics={onDiagnostics}
      />
    );
  const displayed = active ? activeProfile : selected;
  const newerSettings = Boolean(
    active &&
    displayed &&
    displayed.revision !== connection?.session?.profileRevision,
  );
  const control = connectionControl(
    status,
    Boolean(selected),
    pending,
    selected?.summary.protocol,
  );
  const description =
    !selected && !active
      ? "Review controller state and traffic protection before adding a connection."
      : connectionDescription(
          status,
          Boolean(selected),
          selected?.summary.protocol,
        );
  const failure = connectionFailure(connection);
  const endpoint = displayed?.summary.endpoints[0];
  const routing = active
    ? connection?.routing
      ? `${sessionScope(connection.routing)}, ${routeCount(connection.routing.destinationCount, "protected ")}`
      : "Session routing is unverified"
    : displayed && connection
      ? routingLabel[displayed.summary.routing]
      : "Routing is unverified";
  const domains = active ? connection?.routing?.domains : undefined;
  return (
    <div className="flex flex-col gap-4">
      <section
        className="flex flex-col gap-4"
        aria-label="Connection status"
        data-phase={connection?.phase ?? "unknown"}
        data-protection={connection?.protection ?? "unknown"}
      >
        <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
          <div className="grid min-w-0 gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <h2 className="truncate text-2xl font-semibold tracking-tight">
                {displayed
                  ? displayed.name
                  : active
                    ? "VPN session"
                    : "Review connection status"}
              </h2>
              <Badge variant="outline">
                {displayed
                  ? displayed.summary.protocol
                  : active
                    ? "Controller session"
                    : "No profile selected"}
              </Badge>
            </div>
            <p className="max-w-prose text-sm text-muted-foreground">
              {description}
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {displayed && (
              <Button variant="outline" onClick={() => onManage(displayed.id)}>
                <Settings2 />
                Manage connection
              </Button>
            )}
            {selected || active ? (
              <Button
                variant={
                  control.disabled || control.action !== "connect"
                    ? "outline"
                    : "default"
                }
                disabled={control.disabled}
                aria-busy={pending}
                aria-describedby={
                  control.reason ? "connection-unavailable" : undefined
                }
                onClick={
                  control.action === "connect" ? onConnect : onDisconnect
                }
              >
                <Power />
                {control.label}
              </Button>
            ) : (
              <Button variant="outline" onClick={onDiagnostics}>
                View setup checks
              </Button>
            )}
          </div>
          {(selected || active) && control.reason && (
            <p
              id="connection-unavailable"
              className="basis-full text-sm text-muted-foreground"
            >
              {control.reason}
            </p>
          )}
        </div>
        <div className="grid grid-cols-1 gap-4 @xl/main:grid-cols-2 @4xl/main:grid-cols-4">
          <StatCard
            label="Tunnel"
            badge={displayed?.summary.protocol}
            value={
              <>
                <StatusDot
                  phase={connection?.phase ?? "unknown"}
                  className="size-2.5"
                />
                <span role="status" aria-live="polite">
                  {connectionLabel(connection)}
                </span>
              </>
            }
            footer={
              <span className="font-mono text-xs">
                {endpoint ?? "No server selected"}
              </span>
            }
          />
          <StatCard
            label="Traffic protection"
            badge={
              active && connection?.routing
                ? routeCount(connection.routing.destinationCount)
                : undefined
            }
            value={
              <>
                <ProtectionDot
                  protection={connection?.protection}
                  className="size-2.5"
                />
                <span>
                  {connection
                    ? protectionShort[connection.protection]
                    : "Unverified"}
                </span>
              </>
            }
            footer={
              <>
                <span>{protectionLabel(connection)}</span>
                <span>{routing}</span>
                {domains && <span>{domainActivity(domains)}</span>}
              </>
            }
          />
          <TrafficCards statistics={connection?.statistics ?? null} />
        </div>
      </section>
      {failure && <FormWarning role="alert">{failure}</FormWarning>}
      <TrafficChart
        statistics={connection?.statistics ?? null}
        history={history}
      />
      {newerSettings && (
        <FormWarning>
          The active session uses revision{" "}
          {connection?.session?.profileRevision}. The saved settings below are
          revision {displayed?.revision}; disconnect and reconnect to apply
          them.
        </FormWarning>
      )}
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>
              {active
                ? "Saved profile settings"
                : displayed || active
                  ? "Connection details"
                  : "Controller status"}
            </h2>
          </CardTitle>
          {active && displayed && (
            <CardDescription>
              These are saved profile settings. Session routing can differ; use
              the controller-reported scope above.
            </CardDescription>
          )}
        </CardHeader>
        <CardContent className="grid gap-3">
          {displayed ? (
            <ProfileDetails profile={displayed} />
          ) : active ? (
            <HelpText>
              The active profile is not stored in this app. You can still
              disconnect or restore networking using the controller session.
            </HelpText>
          ) : (
            <HelpText>
              The controller has not confirmed an idle connection. Open
              Diagnostics to inspect its current state.
            </HelpText>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function routeCount(count: number, kind = ""): string {
  return `${count} ${kind}${count === 1 ? "route" : "routes"}`;
}

function sessionScope(routing: SessionRouting): string {
  if (!routing.localNetworksExcluded) return routingLabel[routing.mode];
  return routing.mode === "exceptSelected"
    ? "All except selected destinations and local networks"
    : `${routingLabel[routing.mode]} except local networks`;
}

/** Live counts from the controller's DNS forwarder for this session. */
export function domainActivity(domains: DomainActivity): string {
  const withheld = domains.withheld > 0 ? `, ${domains.withheld} withheld` : "";
  return `Domain rules: ${domains.tunnelAddresses} ${domains.tunnelAddresses === 1 ? "address" : "addresses"} via tunnel, ${domains.directAddresses} direct${withheld}`;
}
