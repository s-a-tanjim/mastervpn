import { domainSentence, type ConnectRouting } from "./routing-plan";
import { Chips } from "@/components/app/chips";
import { FormWarning, HelpText } from "@/components/app/form-field";

const SHOWN = 8;

/** Shows what a saved routing map sends, or why it is not offered. */
export function RoutingMapReview({
  routing,
  active,
}: {
  routing: ConnectRouting | null;
  active: boolean;
}) {
  if (!routing) return null;
  const destinations = routing.destinations;
  if (!destinations)
    return (
      <FormWarning>
        Your saved routing map no longer fits this profile, so it is not offered
        here. Open Routing to fix it.
      </FormWarning>
    );
  if (!active) return null;
  const domains = domainSentence(routing.domains);
  return (
    <div className="grid gap-2 rounded-lg border bg-muted/50 p-3">
      <Chips
        values={destinations.slice(0, SHOWN)}
        more={
          destinations.length > SHOWN &&
          `and ${destinations.length - SHOWN} more`
        }
      />
      {domains && <p className="text-sm">{domains}</p>}
      <HelpText className="text-xs">
        From this profile's saved routing map: these destinations use the tunnel
        and everything else goes direct. Change the map on the Routing page.
      </HelpText>
    </div>
  );
}
