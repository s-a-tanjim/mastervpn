import { Bug, RefreshCw } from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import { usePhone } from "../platform";
import {
  installPlan,
  protectionState,
  unavailableRemedy,
  unavailableTag,
} from "../connection";
import type { UnavailableReason } from "../bindings/models";
import { MissingPackages } from "@/components/app/install-command";
import { ControllerLog } from "../ControllerLog";
import { ControllerTimeline } from "../ControllerTimeline";
import { CopyDiagnostics } from "../CopyDiagnostics";
import { ProjectLink } from "../ProjectLink";
import { ReadinessRow } from "../ReadinessRow";
import { ResolverLookups } from "@/components/app/resolvers";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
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
  const phone = usePhone();
  const dns = status?.connection?.session
    ? status.connection.routing?.dns
    : undefined;
  return (
    <div className="grid items-start gap-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="gap-4">
          <CardHeader>
            <CardTitle>
              <h2 className="text-base">App readiness</h2>
            </CardTitle>
            <CardAction className="flex gap-2 max-sm:col-span-full max-sm:col-start-1 max-sm:row-start-2 max-sm:justify-self-start">
              <CopyDiagnostics />
              <ProjectLink page="newIssue" label="Report issue" size="icon-sm">
                <Bug />
              </ProjectLink>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="Refresh"
                title="Refresh"
                onClick={onRefresh}
                disabled={busy}
              >
                <RefreshCw className={cn(busy && "animate-spin")} />
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-0.5 px-4">
            <ReadinessRow
              fold
              title={phone ? "Phone" : "Desktop environment"}
              detail={
                isDesktop()
                  ? `Running on ${status?.platform ?? "this device"}`
                  : "Browser preview. Launch the desktop app for native features."
              }
              state={isDesktop() ? "detected" : "unverified"}
            />
            <ReadinessRow
              fold
              title="Profile import"
              detail="WireGuard configuration checks and private-key redaction."
              state={isDesktop() ? "detected" : "unverified"}
            />
            {status?.checks.map((item) => (
              <ReadinessRow
                fold
                key={item.id}
                title={item.label}
                detail={item.detail}
                state={item.state}
              />
            ))}
            {status?.controllerReachable &&
              status.supportedProtocols.map((protocol) => (
                <ReadinessRow
                  fold
                  key={`protocol-${protocol}`}
                  title={protocol}
                  detail="The controller can run it."
                  state="detected"
                />
              ))}
            {status?.controllerReachable &&
              status.unavailableProtocols.map(({ protocol, reason }) => (
                <ReadinessRow
                  fold
                  key={`protocol-${protocol}`}
                  title={protocol}
                  detail={protocolDetail(reason)}
                  state={
                    reason.kind === "missingPackages" ||
                    reason.kind === "notInBuild" ||
                    reason.kind === "needsSystemVersion" ||
                    reason.kind === "notOnThisDevice"
                      ? "missing"
                      : "denied"
                  }
                />
              ))}
            <ReadinessRow
              fold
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

        <div className="flex flex-col gap-4">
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
          <ControllerTimeline connection={status?.connection} />
        </div>
      </div>
      {isDesktop() && <ControllerLog />}
    </div>
  );
}

/** The title names the protocol and the badge its state; this says what to do. */
function protocolDetail(reason: UnavailableReason) {
  const plan = installPlan(reason);
  if (plan) return <MissingPackages plan={plan} />;
  switch (reason.kind) {
    case "untrustedHelper":
    case "unsuitableHelper":
    case "missingCapabilities":
      return unavailableRemedy(reason);
    case "engineNotLoaded":
      return "Engine did not load. Reinstall MasterVPN.";
    case "needsSystemVersion":
    case "notOnThisDevice":
      return `${unavailableTag(reason)}.`;
    default:
      return "Not in this build.";
  }
}
