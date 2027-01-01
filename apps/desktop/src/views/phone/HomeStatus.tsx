import type { ReactNode } from "react";
import type {
  ConnectionPhase,
  RuntimeStatus,
  SessionIdentity,
} from "../../bindings/models";
import { connectionLabel, signInTime, unavailableTag } from "../../connection";
import type { connectionView } from "../connection-view";
import { ProtectionBadge } from "@/components/app/protection-badge";
import { StatusDot } from "@/components/app/status-dot";
import { ProxyTag } from "@/components/app/tags";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";

const WORKING: ConnectionPhase[] = [
  "preparing",
  "authenticating",
  "reconnecting",
  "disconnecting",
];

/** The state in large type, then whose it is and what is to be said of it. */
export function HomeStatus({
  status,
  session,
  view,
  chooser,
  onAppSettings,
}: {
  status: RuntimeStatus | null;
  /** The session last reported, also while the status cannot be read. */
  session: SessionIdentity | null;
  view: ReturnType<typeof connectionView>;
  /** Takes the place of the profile's name. */
  chooser?: ReactNode;
  /** Opens the system's page of this app. */
  onAppSettings: () => void;
}) {
  const connection = status?.connection;
  const { active, displayed, failure, note } = view;
  return (
    <section
      aria-label="Connection status"
      data-phase={connection?.phase ?? "unknown"}
      data-protection={connection?.protection ?? "unknown"}
      className="grid grid-cols-1 gap-2"
    >
      <h2 className="flex gap-3 text-3xl leading-9 font-semibold tracking-tight">
        <span className="flex h-9 items-center">
          {connection && WORKING.includes(connection.phase) ? (
            <Spinner className="size-5" />
          ) : (
            <StatusDot
              phase={connection?.phase ?? "unknown"}
              protection={connection?.protection}
            />
          )}
        </span>
        <span id="connection-status" role="status" aria-live="polite">
          {connectionLabel(connection, session)}
        </span>
      </h2>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
        {chooser ?? (
          <p className="text-base font-medium [overflow-wrap:anywhere]">
            {displayed
              ? displayed.name
              : active
                ? "VPN session"
                : "Review connection status"}
          </p>
        )}
        <StatusTags status={status} view={view} />
      </div>
      {failure && (
        <p role="alert" className="text-sm text-destructive">
          {failure}
        </p>
      )}
      {connection?.failure === "localNetworkDenied" && (
        <Button variant="outline" className="w-fit" onClick={onAppSettings}>
          Open settings
        </Button>
      )}
      {note && (
        <p id="connection-note" className="text-sm text-muted-foreground">
          {note}
        </p>
      )}
      {active && !displayed && (
        <p className="text-sm text-muted-foreground">
          The active profile is not stored in this app.
        </p>
      )}
    </section>
  );
}

function StatusTags({
  status,
  view: { displayed, blocked, newerSettings },
}: {
  status: RuntimeStatus | null;
  view: ReturnType<typeof connectionView>;
}) {
  const connection = status?.connection;
  const signIn = connection?.webSignIn;
  return (
    <>
      {displayed && (
        <Badge variant="outline">{displayed.summary.protocol}</Badge>
      )}
      {blocked && (
        <Badge variant="secondary" id="protocol-state">
          {unavailableTag(blocked.reason)}
        </Badge>
      )}
      <ProtectionBadge status={status} hiddenWhenIdle />
      {displayed?.storage === "session" && (
        <Badge variant="secondary">Session only</Badge>
      )}
      {displayed?.summary.proxy && !newerSettings && (
        <ProxyTag endpoint={displayed.summary.proxy.endpoint} />
      )}
      {signIn && (
        <>
          <Badge variant="secondary" className="max-w-full min-w-0 shrink">
            <span className="truncate font-mono text-[11px] leading-4 tracking-tight">
              {signIn.host}
            </span>
          </Badge>
          <Badge variant="outline" className="tabular">
            {signInTime(signIn.remainingSeconds)}
          </Badge>
        </>
      )}
      {connection?.phase === "connected" && !connection.routing && (
        <Badge variant="outline">Routing unverified</Badge>
      )}
    </>
  );
}
