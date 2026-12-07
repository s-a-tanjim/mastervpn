import {
  ChevronRight,
  Globe2,
  Laptop,
  Power,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import type { ProfileRecord, RuntimeStatus } from "../bindings/models";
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
import { Traffic } from "./Traffic";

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
      <section
        className="details-panel profile-loading-panel"
        aria-label="Saved profiles"
      >
        <p role="status">
          {profileLoadState === "loading"
            ? "Loading saved profiles…"
            : "Saved profiles could not be loaded. Retry before adding your first connection."}
        </p>
        {profileLoadState === "failed" && (
          <button
            className="button secondary small"
            disabled={pending}
            onClick={onRetryProfiles}
          >
            <RefreshCw size={15} />
            Retry profile loading
          </button>
        )}
      </section>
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
  const ProtectionIcon =
    connection?.protection === "off"
      ? ShieldOff
      : connection?.protection === "degraded"
        ? ShieldAlert
        : connection
          ? ShieldCheck
          : Shield;
  const failure = connectionFailure(connection);
  const endpoint = displayed?.summary.endpoints[0];
  return (
    <div className="overview-stack">
      <section
        className="connection-panel"
        aria-label="Connection status"
        data-phase={connection?.phase ?? "unknown"}
        data-protection={connection?.protection ?? "unknown"}
      >
        <div className="connection-stage">
          <div className="connection-heading">
            <div className="connection-title">
              <h2>
                {displayed
                  ? displayed.name
                  : active
                    ? "VPN session"
                    : "Review connection status"}
              </h2>
              <span className="protocol-pill">
                {displayed
                  ? displayed.summary.protocol
                  : active
                    ? "Controller session"
                    : "No profile selected"}
              </span>
            </div>
            <div className="status-readout">
              <span className="status-beacon" aria-hidden="true" />
              <span className="status-label" role="status" aria-live="polite">
                {connectionLabel(connection)}
              </span>
            </div>
            <p className="connection-description">{description}</p>
          </div>
          <div className="connection-action">
            {selected || active ? (
              <button
                className={`button connect-button ${control.disabled ? "" : "primary"}`}
                disabled={control.disabled}
                aria-busy={pending}
                aria-describedby={
                  control.reason ? "connection-unavailable" : undefined
                }
                onClick={
                  control.action === "connect" ? onConnect : onDisconnect
                }
              >
                <Power size={17} />
                {control.label}
              </button>
            ) : (
              <button className="button secondary" onClick={onDiagnostics}>
                View setup checks
              </button>
            )}
            {(selected || active) && control.reason && (
              <span id="connection-unavailable" className="unavailable-note">
                {control.reason}
              </span>
            )}
          </div>
        </div>
        {/* The text above and below carries this diagram's meaning. */}
        <div className="route-viewport" aria-hidden="true">
          <div className="route">
            <div className="route-end route-host">
              <span className="route-node-icon">
                <Laptop size={16} />
              </span>
              <span className="route-node-copy">
                <strong>This computer</strong>
              </span>
            </div>
            <div className="route-lines">
              <div className="route-track">
                <span className="route-tunnel" />
              </div>
              <div className="route-guard-row">
                <span className="route-guard" />
              </div>
            </div>
            <div className="route-end route-server">
              <span className="route-node-icon">
                <Server size={16} />
              </span>
              <span className="route-node-copy">
                <span className="route-endpoint">
                  {endpoint ?? "VPN server"}
                </span>
              </span>
            </div>
          </div>
        </div>
        <div className="connection-bottom">
          <div className="connection-fact fact-protection">
            <span className="fact-icon" aria-hidden="true">
              <ProtectionIcon size={16} />
            </span>
            <span>{protectionLabel(connection)}</span>
          </div>
          <div className="connection-fact fact-routing">
            <span className="fact-icon" aria-hidden="true">
              <Globe2 size={16} />
            </span>
            <span>
              {active
                ? connection?.routing
                  ? `${routingLabel[connection.routing.mode]}, ${connection.routing.destinationCount} protected routes`
                  : "Session routing is unverified"
                : displayed && connection
                  ? routingLabel[displayed.summary.routing]
                  : "Routing is unverified"}
            </span>
          </div>
        </div>
      </section>
      {failure && (
        <div className="notice warning" role="alert">
          {failure}
        </div>
      )}
      <Traffic statistics={connection?.statistics ?? null} history={history} />
      {newerSettings && (
        <p className="notice warning">
          The active session uses revision{" "}
          {connection?.session?.profileRevision}. The saved settings below are
          revision {displayed?.revision}; disconnect and reconnect to apply
          them.
        </p>
      )}
      <section className="details-panel">
        <div className="section-heading">
          <h2>
            {active
              ? "Saved profile settings"
              : displayed || active
                ? "Connection details"
                : "Controller status"}
          </h2>
          {displayed && (
            <button
              className="text-button"
              onClick={() => onManage(displayed.id)}
            >
              Manage connection
              <ChevronRight size={15} />
            </button>
          )}
        </div>
        {active && displayed && (
          <p className="field-help">
            These are saved profile settings. Session routing can differ; use
            the controller-reported scope above.
          </p>
        )}
        {displayed ? (
          <ProfileDetails profile={displayed} />
        ) : active ? (
          <p className="modal-intro">
            The active profile is not stored in this app. You can still
            disconnect or restore networking using the controller session.
          </p>
        ) : (
          <p className="modal-intro">
            The controller has not confirmed an idle connection. Open
            Diagnostics to inspect its current state.
          </p>
        )}
      </section>
    </div>
  );
}
