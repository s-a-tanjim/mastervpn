import {
  UNSUPPORTED,
  domainSentence,
  offersMap,
  type ConnectRouting,
} from "./routing-plan";
import { Badge } from "@/components/ui/badge";
import { Chips } from "@/components/app/chips";
import { FormWarning, HelpText } from "@/components/app/form-field";

const SHOWN = 8;

/** Shows what the saved routing map sends for this profile, or why it is not offered. */
export function RoutingMapReview({
  routing,
  active,
}: {
  routing: ConnectRouting | null;
  active: boolean;
}) {
  if (!routing) return null;
  const destinations = routing.destinations;
  if (routing.unsupported)
    return (
      active && (
        <Badge variant="outline">{UNSUPPORTED[routing.unsupported]}</Badge>
      )
    );
  if (!offersMap(routing))
    return (
      <FormWarning>
        Your routing map does not fit this profile, so it is not offered here.
        Open Routing to fix it.
      </FormWarning>
    );
  if (!active) return null;
  const domains = domainSentence(routing.domains);
  const apps = routing.apps?.length ?? 0;
  return (
    <div className="grid gap-2 rounded-lg border bg-muted/50 p-3">
      {destinations && destinations.length > 0 && (
        <Chips
          values={destinations.slice(0, SHOWN)}
          more={
            destinations.length > SHOWN &&
            `and ${destinations.length - SHOWN} more`
          }
        />
      )}
      {domains && <p className="text-sm">{domains}</p>}
      {apps > 0 && (
        <p className="text-sm">
          {routing.appRules === "direct"
            ? `Apps sent direct: ${apps}`
            : `Apps on the VPN: ${apps}`}
        </p>
      )}
      <HelpText className="text-xs">
        From your routing map. Everything else goes direct.
      </HelpText>
    </div>
  );
}
