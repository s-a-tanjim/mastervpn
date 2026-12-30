import { useEffect, useRef } from "react";
import { ExternalLink, Power, RefreshCw } from "lucide-react";
import type {
  DomainActivity,
  ProfileRecord,
  RuntimeStatus,
  SessionIdentity,
  SessionRouting,
  WebSignInStatus,
} from "../bindings/models";
import {
  connectionControl,
  connectionDescription,
  connectionFailure,
  connectionLabel,
  installPlan,
  pauseLeft,
  protectionLabel,
  signInTime,
  standingGuard,
  unavailableReason,
  unavailableRemedy,
  unavailableTag,
  usesSystemClient,
} from "../connection";
import { useDirectTraffic } from "../direct-statistics";
import { usePhone } from "../platform";
import { routingLabel } from "../profile";
import { formatDuration, type TrafficHistory } from "../traffic";
import { FirstRun, type ProfileLoadState } from "./FirstRun";
import { Traffic } from "./Traffic";
import { ProtectionDot, StatusDot } from "@/components/app/status-dot";
import { ProxyTag } from "@/components/app/tags";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { FormWarning } from "@/components/app/form-field";
import { InstallCommand } from "@/components/app/install-command";

export function Overview({
  profiles = [],
  selected,
  onSelect,
  activeProfile,
  status,
  session = null,
  pending,
  history = { points: [], now: 0 },
  profileLoadState,
  onRetryProfiles,
  onDiagnostics,
  onConnect,
  onDisconnect,
  onPauseLockdown,
  onSignIn,
  onImport,
}: {
  profiles?: ProfileRecord[];
  selected?: ProfileRecord;
  onSelect?: (id: string) => void;
  activeProfile?: ProfileRecord;
  status: RuntimeStatus | null;
  /** The session last reported, also while the status cannot be read. */
  session?: SessionIdentity | null;
  pending: boolean;
  history?: TrafficHistory;
  profileLoadState: ProfileLoadState;
  onRetryProfiles: () => void;
  onDiagnostics: () => void;
  onConnect: () => void;
  onDisconnect: () => void;
  /** Lets traffic through lockdown for `seconds`; 0 blocks again. */
  onPauseLockdown?: (seconds: number) => void;
  /** Opens the sign-in page the server waits for. */
  onSignIn?: (signIn: WebSignInStatus) => void;
  onImport: () => void;
}) {
  const connection = status?.connection;
  const active = Boolean(connection ? connection.session : session);
  const phone = usePhone();
  // Read only while the traffic card shows.
  const direct = useDirectTraffic(Boolean(connection?.statistics));
  const needsAttention = Boolean(
    active ||
    (connection &&
      (connection.phase !== "disconnected" ||
        connection.protection !== "off" ||
        connection.cleanupRequired)),
  );
  // A protocol the controller cannot run: its state is a tag beside the
  // protocol, and the line below says only what to do about it.
  const blocked =
    !active &&
    selected &&
    connection &&
    status?.controllerAvailable &&
    !status.supportedProtocols.includes(selected.summary.protocol)
      ? { reason: unavailableReason(status, selected.summary.protocol) }
      : undefined;
  const plan = installPlan(blocked?.reason);
  // The block goes once the packages are in. If it held focus, Connect,
  // now enabled, takes it instead of the page.
  const connectButton = useRef<HTMLButtonElement>(null);
  const focusInPlan = useRef(false);
  useEffect(() => {
    if (plan || !focusInPlan.current) return;
    focusInPlan.current = false;
    if (document.activeElement === document.body)
      connectButton.current?.focus();
  }, [plan]);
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
  const systemClient = usesSystemClient(displayed?.summary.protocol, phone);
  const newerSettings = Boolean(
    connection?.session &&
    displayed &&
    displayed.revision !== connection.session.profileRevision,
  );
  const control = connectionControl(
    status,
    Boolean(selected),
    pending,
    selected?.summary.protocol,
    session,
  );
  const controllable = Boolean(selected || active);
  // One line under the status: why the button is disabled, else what to do.
  // Without a controller report the status itself is the reason.
  const note = !connection
    ? ""
    : blocked?.reason
      ? (unavailableRemedy(blocked.reason) ?? "")
      : controllable
        ? control.reason || connectionDescription(status, systemClient)
        : "The controller has not confirmed an idle connection.";
  const failure = connectionFailure(connection, systemClient);
  // With no session, lockdown's standing guard is the protection to show.
  const standing = standingGuard(status);
  const domains = active ? connection?.routing?.domains : undefined;
  const signIn = connection?.webSignIn;
  return (
    <div className="flex flex-col gap-4">
      <section
        aria-label="Connection status"
        data-phase={connection?.phase ?? "unknown"}
        data-protection={connection?.protection ?? "unknown"}
      >
        <Card className="gap-4 px-6">
          <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-4">
            <div className="grid min-w-0 gap-2.5">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                {!active && selected && profiles.length > 1 && onSelect ? (
                  <h2 className="min-w-0">
                    <NativeSelect
                      aria-label="Profile"
                      value={selected.id}
                      disabled={pending}
                      onChange={(e) => onSelect(e.target.value)}
                      className="h-9 max-w-[28rem] truncate py-0 text-base leading-9 font-semibold"
                    >
                      {profiles.map((profile) => (
                        <NativeSelectOption key={profile.id} value={profile.id}>
                          {profile.name}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                  </h2>
                ) : (
                  <h2 className="truncate text-xl font-semibold tracking-tight">
                    {displayed
                      ? displayed.name
                      : active
                        ? "VPN session"
                        : "Review connection status"}
                  </h2>
                )}
                {displayed && (
                  <Badge variant="outline">{displayed.summary.protocol}</Badge>
                )}
                {blocked && (
                  <Badge variant="secondary" id="protocol-state">
                    {unavailableTag(blocked.reason)}
                  </Badge>
                )}
                {displayed?.storage === "session" && (
                  <Badge variant="secondary">Session only</Badge>
                )}
                {displayed?.summary.proxy && !newerSettings && (
                  <ProxyTag endpoint={displayed.summary.proxy.endpoint} />
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <span className="flex items-center gap-2 font-medium">
                  <StatusDot
                    phase={connection?.phase ?? "unknown"}
                    className="size-2.5"
                  />
                  <span id="connection-status" role="status" aria-live="polite">
                    {connectionLabel(connection, session)}
                  </span>
                  {active && connection?.statistics && (
                    <span className="font-normal text-muted-foreground tabular-nums">
                      · {formatDuration(connection.statistics.connectedMillis)}
                    </span>
                  )}
                </span>
                {signIn && (
                  <>
                    <Badge
                      variant="secondary"
                      className="max-w-full min-w-0 shrink"
                      title={signIn.host}
                    >
                      <span className="truncate font-mono text-[11px] leading-4 tracking-tight">
                        {signIn.host}
                      </span>
                    </Badge>
                    <Badge variant="outline" className="tabular-nums">
                      {signInTime(signIn.remainingSeconds)}
                    </Badge>
                  </>
                )}
                {connection && (
                  <Badge
                    variant="outline"
                    className="gap-1.5 font-normal text-muted-foreground"
                    data-lockdown={standing?.state}
                  >
                    <ProtectionDot
                      protection={
                        standing?.state === "blocking"
                          ? "blocking"
                          : standing?.state === "attention"
                            ? "degraded"
                            : connection.protection
                      }
                    />
                    <span>
                      {standing?.state === "blocking"
                        ? "Blocking"
                        : standing?.state === "paused"
                          ? `Blocking paused · ${pauseLeft(standing.pausedSeconds)}`
                          : standing?.state === "attention"
                            ? "Blocking not in place"
                            : protectionLabel(connection)}
                    </span>
                  </Badge>
                )}
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              {standing &&
                standing.state !== "attention" &&
                onPauseLockdown && (
                  <Button
                    variant="outline"
                    disabled={pending}
                    onClick={() =>
                      onPauseLockdown(standing.state === "paused" ? 0 : 300)
                    }
                  >
                    {standing.state === "paused" ? "Block now" : "Allow 5 min"}
                  </Button>
                )}
              {signIn && onSignIn && (
                <Button
                  disabled={pending}
                  aria-describedby={note ? "connection-note" : undefined}
                  onClick={() => onSignIn(signIn)}
                >
                  <ExternalLink />
                  Open sign-in
                </Button>
              )}
              {controllable ? (
                <Button
                  variant={
                    control.disabled || control.action !== "connect"
                      ? "outline"
                      : "default"
                  }
                  ref={connectButton}
                  disabled={control.disabled}
                  aria-busy={pending}
                  aria-describedby={
                    blocked
                      ? plan || note
                        ? "protocol-state connection-note"
                        : "protocol-state"
                      : !control.reason
                        ? undefined
                        : connection
                          ? "connection-note"
                          : "connection-status"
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
          </div>
          {connection?.session && (
            <p
              aria-label="Session routing"
              className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground"
            >
              {connection.routing ? (
                <>
                  <Badge variant="secondary">
                    {sessionScope(connection.routing)}
                  </Badge>
                  <Badge variant="outline">
                    {routeCount(connection.routing.destinationCount)}
                  </Badge>
                  {connection.routing.incomingAllowed && (
                    <Badge variant="outline">Incoming allowed</Badge>
                  )}
                </>
              ) : (
                <Badge variant="outline">Routing unverified</Badge>
              )}
              {domains && (
                <>
                  <span className="pl-2">Domain rules</span>
                  {domainActivity(domains).map((part) => (
                    <Badge key={part} variant="outline">
                      {part}
                    </Badge>
                  ))}
                </>
              )}
            </p>
          )}
          {plan ? (
            <div
              onFocus={() => (focusInPlan.current = true)}
              onBlur={(event) => {
                // Removal blurs with no target; keep the flag for the handoff.
                if (
                  event.relatedTarget &&
                  !event.currentTarget.contains(event.relatedTarget)
                )
                  focusInPlan.current = false;
              }}
            >
              <InstallCommand id="connection-note" plan={plan} />
            </div>
          ) : (
            note && (
              <p id="connection-note" className="text-sm text-muted-foreground">
                {note}
              </p>
            )
          )}
          {active && !displayed && (
            <p className="text-sm text-muted-foreground">
              The active profile is not stored in this app.
            </p>
          )}
        </Card>
      </section>
      {failure && <FormWarning role="alert">{failure}</FormWarning>}
      <Traffic
        statistics={connection?.statistics ?? null}
        history={history}
        direct={direct}
      />
      {newerSettings && (
        <FormWarning>
          Connected with older settings. Reconnect to apply the saved ones.
        </FormWarning>
      )}
    </div>
  );
}

function routeCount(count: number): string {
  return `${count} ${count === 1 ? "route" : "routes"}`;
}

function sessionScope(routing: SessionRouting): string {
  if (!routing.localNetworksExcluded) return routingLabel[routing.mode];
  return routing.mode === "exceptSelected"
    ? "All except selected destinations and local networks"
    : `${routingLabel[routing.mode]} except local networks`;
}

/**
 * Live counts of addresses from the controller's DNS forwarder for this
 * session, one tag each.
 */
export function domainActivity(domains: DomainActivity): string[] {
  return [
    `${domains.tunnelAddresses} via tunnel`,
    `${domains.directAddresses} direct`,
    ...(domains.withheld > 0 ? [`${domains.withheld} withheld`] : []),
  ];
}
