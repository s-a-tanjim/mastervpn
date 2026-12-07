import { RefreshCw, LockKeyhole } from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import { connectionLabel, failureLabel, protectionLabel } from "../connection";
import { formatDuration } from "../traffic";
import { SupportExport } from "../SupportExport";
import { ReadinessRow } from "../ReadinessRow";

export function Diagnostics({
  status,
  busy,
  onRefresh,
}: {
  status: RuntimeStatus | null;
  busy: boolean;
  onRefresh: () => void;
}) {
  return (
    <div className="diagnostics-grid">
      <section className="details-panel diagnostics">
        <div className="section-heading">
          <h2>App readiness</h2>
          <button
            className="button secondary small"
            onClick={onRefresh}
            disabled={busy}
          >
            <RefreshCw size={15} className={busy ? "spin" : ""} />
            Refresh
          </button>
        </div>
        <div className="diagnostic-list">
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
            detail={protectionLabel(status?.connection)}
            state={
              status?.connection?.protection === "enforcing" ||
              status?.connection?.protection === "blocking"
                ? "detected"
                : "unverified"
            }
          />
        </div>
        <div className="diagnostic-note">
          <LockKeyhole size={16} />
          <p>
            Diagnostics stay on this device. MasterVPN does not send your
            configuration or connection history to a server.
          </p>
        </div>
      </section>

      <div className="diagnostics-aside">
        <section
          className="details-panel diagnostic-timeline"
          aria-label="Controller timeline"
        >
          <h3>Controller timeline</h3>
          <p>
            Up to 32 state changes since this controller started. Times are
            relative to its start; history clears on restart.
          </p>
          {status?.connection?.history.truncated && (
            <p className="timeline-truncated">
              Earlier transitions were omitted to keep this history bounded.
            </p>
          )}
          {status?.connection?.history.events.length ? (
            <ol>
              {[...status.connection.history.events].reverse().map((event) => (
                <li key={event.sequence}>
                  <span className="event-time">
                    +{formatDuration(event.elapsedMillis)}
                  </span>
                  <div className="event-body">
                    <strong>{connectionLabel(event)}</strong>
                    <p>{protectionLabel(event)}</p>
                    <p className="event-meta">
                      Retry attempts: {event.retryCount} · Cleanup required:{" "}
                      {event.cleanupRequired ? "Yes" : "No"}
                    </p>
                    {event.failure && (
                      <p className="event-failure">
                        {failureLabel(event.failure)}
                      </p>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          ) : (
            <p className="timeline-empty">
              {status?.connection
                ? "No state changes have been recorded by this controller."
                : "The controller timeline is unavailable."}
            </p>
          )}
        </section>
        <SupportExport />
      </div>
    </div>
  );
}
