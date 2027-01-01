import { ExternalLink, Power } from "lucide-react";
import type { RuntimeStatus } from "../../bindings/models";
import { standingGuard } from "../../connection";
import type { connectionView } from "../connection-view";
import type { OverviewProps } from "../Overview";
import { Button } from "@/components/ui/button";

/** Home's buttons, for the dock: Connect or what ends the session. */
export function HomeActions({
  status,
  view: { control, controllable, describedBy, note },
  pending,
  onConnect,
  onDisconnect,
  onDiagnostics,
  onPauseLockdown,
  onSignIn,
}: {
  status: RuntimeStatus | null;
  view: ReturnType<typeof connectionView>;
} & Pick<
  OverviewProps,
  | "pending"
  | "onConnect"
  | "onDisconnect"
  | "onDiagnostics"
  | "onPauseLockdown"
  | "onSignIn"
>) {
  const signIn = status?.connection?.webSignIn;
  const standing = standingGuard(status);
  return (
    <div className="flex flex-1 flex-wrap gap-2 *:h-12 *:flex-auto *:text-base">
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
      {standing && standing.state !== "attention" && onPauseLockdown && (
        <Button
          variant="outline"
          disabled={pending}
          onClick={() => onPauseLockdown(standing.state === "paused" ? 0 : 300)}
        >
          {standing.state === "paused" ? "Block now" : "Allow 5 min"}
        </Button>
      )}
      {controllable ? (
        <Button
          variant={
            control.disabled || control.action !== "connect"
              ? "outline"
              : "default"
          }
          disabled={control.disabled}
          aria-busy={pending}
          aria-describedby={describedBy}
          onClick={control.action === "connect" ? onConnect : onDisconnect}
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
  );
}
