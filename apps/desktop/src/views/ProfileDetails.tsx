import { ChevronRight, LockKeyhole, TriangleAlert } from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { routingLabel } from "../profile";
import { cn } from "@/lib/utils";

/**
 * Saved profile settings. `compact` keeps only what the profile itself
 * fixes, leaving values decided at connection time to the manage view.
 */
export function ProfileDetails({
  profile,
  compact = false,
}: {
  profile: ProfileRecord;
  compact?: boolean;
}) {
  const { summary } = profile;
  const openVpn = summary.protocol === "OpenVPN";
  return (
    <>
      <dl className="grid gap-x-6 gap-y-5 sm:grid-cols-2 @4xl/main:grid-cols-3">
        <Detail label="Server endpoint" mono>
          {summary.endpoints.join(", ")}
        </Detail>
        {!(compact && summary.routing === "serverAssigned") && (
          <Detail label="Routing">{routingLabel[summary.routing]}</Detail>
        )}
        {!(compact && summary.addresses.length === 0) && (
          <Detail label="Tunnel addresses" mono={summary.addresses.length > 0}>
            {summary.addresses.join(", ") || "Assigned on connection"}
          </Detail>
        )}
        {!(compact && summary.dnsServers.length === 0 && openVpn) && (
          <Detail label="DNS servers" mono={summary.dnsServers.length > 0}>
            {summary.dnsServers.join(", ") ||
              (openVpn ? "Proposed by the server" : "Not specified")}
          </Detail>
        )}
        {!compact && (
          <>
            <Detail label="Credentials">
              <span className="inline-flex items-center gap-1.5">
                <LockKeyhole className="size-3.5 text-muted-foreground" />
                {profile.storage === "keychain"
                  ? "System keychain"
                  : "Session only"}
              </span>
            </Detail>
            <Detail label="Saved revision" mono>
              {profile.revision}
            </Detail>
          </>
        )}
      </dl>
      {summary.warnings.length > 0 && (
        <details className="group rounded-lg border" open={!compact}>
          <summary className="flex cursor-pointer list-none items-center gap-2 px-3.5 py-2.5 text-sm font-medium select-none [&::-webkit-details-marker]:hidden">
            <TriangleAlert
              className="size-4 shrink-0 text-warning"
              aria-hidden="true"
            />
            {summary.warnings.length} profile{" "}
            {summary.warnings.length === 1 ? "note" : "notes"}
            <ChevronRight className="ml-auto size-4 text-muted-foreground transition-transform group-open:rotate-90" />
          </summary>
          <ul className="grid gap-2 border-t px-3.5 py-3 text-sm leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
            {summary.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}

export function Detail({
  label,
  mono = false,
  children,
}: {
  label: string;
  mono?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div className="grid content-start gap-1">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "text-sm font-medium [overflow-wrap:anywhere]",
          mono && "network-value",
        )}
      >
        {children}
      </dd>
    </div>
  );
}
