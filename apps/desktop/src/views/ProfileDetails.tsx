import { TriangleAlert } from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { routingLabel } from "../profile";
import { Endpoint, Endpoints } from "@/components/app/endpoints";
import { cn } from "@/lib/utils";

/** What the saved profile fixes; values decided at connection time are left out. */
export function ProfileDetails({ profile }: { profile: ProfileRecord }) {
  const { summary } = profile;
  return (
    <>
      <dl className="flex flex-wrap gap-x-10 gap-y-4">
        <Detail label="Server">
          <Endpoints values={summary.endpoints} />
        </Detail>
        {summary.proxy && (
          <Detail label="Proxy">
            <Endpoint value={summary.proxy.endpoint} />
          </Detail>
        )}
        {summary.routing !== "serverAssigned" && (
          <Detail label="Routing">{routingLabel[summary.routing]}</Detail>
        )}
        {summary.addresses.length > 0 && (
          <Detail label="Tunnel addresses" mono>
            {summary.addresses.join(", ")}
          </Detail>
        )}
        {summary.dnsServers.length > 0 && (
          <Detail label="DNS servers" mono>
            {summary.dnsServers.join(", ")}
          </Detail>
        )}
      </dl>
      {summary.warnings.length > 0 && (
        <ul
          aria-label="Profile notes"
          className="grid gap-1.5 text-sm leading-relaxed text-muted-foreground [overflow-wrap:anywhere]"
        >
          {summary.warnings.map((warning, index) => (
            <li key={warning} className="flex gap-2">
              <TriangleAlert
                aria-hidden="true"
                className={cn(
                  "mt-0.5 size-4 shrink-0 text-warning",
                  index > 0 && "invisible",
                )}
              />
              {warning}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export function Detail({
  label,
  mono = false,
  className,
  children,
}: {
  label: string;
  mono?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn("grid min-w-0 grid-cols-1 content-start gap-1", className)}
    >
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
