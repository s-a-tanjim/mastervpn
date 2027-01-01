import type { ProfileRecord } from "../../bindings/models";
import { readEndpoint, serverAssignsDns } from "../../profile";
import { Endpoint } from "@/components/app/endpoints";
import { Badge } from "@/components/ui/badge";

/** Where a connection leads: its server and what it gives this phone. */
export function ConnectionFacts({
  profile: { summary },
}: {
  profile: ProfileRecord;
}) {
  const [server, ...otherServers] = summary.endpoints;
  return (
    <dl className="flex max-h-48 grow flex-col divide-y border-y text-sm *:min-h-12 *:flex-1">
      {server && (
        <Fact
          label="Server"
          value={readEndpoint(server).address}
          tag={readEndpoint(server).transport}
          more={otherServers.length}
        />
      )}
      <Fact
        label="Address"
        value={summary.addresses[0]}
        more={summary.addresses.length - 1}
      />
      {(summary.dnsServers.length > 0 ||
        serverAssignsDns(summary.protocol)) && (
        <Fact
          label="DNS"
          value={summary.dnsServers[0]}
          more={summary.dnsServers.length - 1}
        />
      )}
    </dl>
  );
}

function Fact({
  label,
  value,
  tag,
  more,
}: {
  label: string;
  /** Absent for what the server decides. */
  value?: string;
  tag?: string | null;
  /** How many others there are. */
  more: number;
}) {
  return (
    <div className="flex items-center gap-3">
      <dt className="w-16 shrink-0 text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 flex-1 items-center gap-2">
        {value ? <Endpoint value={value} oneLine /> : "Assigned on connection"}
        {tag && <Badge variant="outline">{tag}</Badge>}
        {more > 0 && (
          <span className="text-xs text-muted-foreground">+{more}</span>
        )}
      </dd>
    </div>
  );
}
