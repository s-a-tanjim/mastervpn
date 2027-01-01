import type { RuntimeStatus } from "@/bindings/models";
import { pauseLeft, protectionLabel, standingGuard } from "@/connection";
import { ProtectionDot } from "@/components/app/status-dot";
import { Badge } from "@/components/ui/badge";

/**
 * The protection of traffic as the controller reports it, or nothing without
 * a report. With no session, lockdown's standing guard is the one to show.
 */
export function ProtectionBadge({
  status,
  hiddenWhenIdle = false,
}: {
  status: RuntimeStatus | null;
  /** Leaves out "Protection off" where "Disconnected" already says it. */
  hiddenWhenIdle?: boolean;
}) {
  const connection = status?.connection;
  if (!connection) return null;
  const standing = standingGuard(status);
  const idle =
    connection.phase === "disconnected" && connection.protection === "off";
  if (hiddenWhenIdle && idle && !standing) return null;
  return (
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
  );
}
