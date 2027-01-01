import type {
  ProfileRecord,
  RuntimeStatus,
  SessionIdentity,
} from "@/bindings/models";
import { connectionLabel } from "@/connection";
import { ProtectionBadge } from "@/components/app/protection-badge";
import { StatusDot } from "@/components/app/status-dot";

/** The connection on one line, over the pages that do not show it. */
export function StatusStrip({
  status,
  session,
  activeProfile,
  onOpen,
}: {
  status: RuntimeStatus | null;
  /** The session last reported, also while the status cannot be read. */
  session: SessionIdentity | null;
  activeProfile?: ProfileRecord;
  onOpen: () => void;
}) {
  const connection = status?.connection;
  return (
    <button
      type="button"
      onClick={onOpen}
      className="flex min-h-11 w-full shrink-0 items-center gap-2 border-b px-4 text-left text-sm outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset"
    >
      <StatusDot
        phase={connection?.phase ?? "unknown"}
        protection={connection?.protection}
      />
      <span className="shrink-0 font-medium">
        {connectionLabel(connection, session)}
      </span>
      <span className="min-w-0 flex-1 truncate text-muted-foreground">
        {activeProfile?.name}
      </span>
      <ProtectionBadge status={status} hiddenWhenIdle />
    </button>
  );
}
