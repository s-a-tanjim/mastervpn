import type { ProfileRecord } from "../../bindings/models";
import { summaryLines } from "../../routing-areas";
import { useRoutingPage, type RoutingProps } from "../../use-routing-page";
import { RoutingState } from "../Routing";
import { RouteSummary } from "./RouteSummary";

/** The routing page in short, for the profile that Home shows. */
export function HomeRouting({
  profile,
  onOpen,
  ...routing
}: RoutingProps & { profile?: ProfileRecord; onOpen: () => void }) {
  const page = useRoutingPage(routing);
  return (
    <RouteSummary
      lines={
        profile
          ? summaryLines(page.map, profile, page.check.uses[profile.id])
          : []
      }
      state={<RoutingState page={page} />}
      onOpen={onOpen}
    />
  );
}
