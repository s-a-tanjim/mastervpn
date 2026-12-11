import { LockKeyhole } from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { routingLabel } from "../profile";
import { FormWarning } from "@/components/app/form-field";
import { cn } from "@/lib/utils";

export function ProfileDetails({ profile }: { profile: ProfileRecord }) {
  return (
    <>
      <dl className="grid gap-x-6 gap-y-5 sm:grid-cols-2 @4xl/main:grid-cols-3">
        <Detail label="Server endpoint" mono>
          {profile.summary.endpoints.join(", ")}
        </Detail>
        <Detail label="Routing">{routingLabel[profile.summary.routing]}</Detail>
        <Detail
          label="Tunnel addresses"
          mono={profile.summary.addresses.length > 0}
        >
          {profile.summary.addresses.join(", ") || "Assigned on connection"}
        </Detail>
        <Detail
          label="DNS servers"
          mono={profile.summary.dnsServers.length > 0}
        >
          {profile.summary.dnsServers.join(", ") ||
            (profile.summary.protocol === "OpenVPN"
              ? "Proposed by the server"
              : "Not specified")}
        </Detail>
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
      </dl>
      {profile.summary.warnings.map((warning) => (
        <FormWarning key={warning}>{warning}</FormWarning>
      ))}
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
