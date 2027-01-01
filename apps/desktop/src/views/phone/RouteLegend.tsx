import { CircleDashed } from "lucide-react";
import type { Lens } from "../LensBar";
import { WireSample } from "./WireSample";

/** What the wires and the dashed ring of a chip mean. */
export function RouteLegend({ lens }: { lens: Lens }) {
  return (
    <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground [&>span]:inline-flex [&>span]:items-center [&>span]:gap-1.5">
      <span>
        <WireSample path="vpn" />
        Tunnel
      </span>
      <span>
        <WireSample path="direct" />
        Direct
      </span>
      {lens === "dns" && (
        <span>
          <CircleDashed aria-hidden="true" className="size-3.5" />
          Follows traffic
        </span>
      )}
    </p>
  );
}
