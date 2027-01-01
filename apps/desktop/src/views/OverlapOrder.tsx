import { ChevronRight } from "lucide-react";
import type { Lens } from "./LensBar";

/** What decides when destinations overlap, first to last. */
export function OverlapOrder({
  lens,
  otherVpns,
  apps,
}: {
  lens: Lens;
  otherVpns: boolean;
  apps: boolean;
}) {
  const steps =
    lens === "dns"
      ? ["Longest name", "Everything else"]
      : [
          ...(otherVpns ? ["Other VPNs"] : []),
          ...(apps ? ["Apps"] : []),
          "Narrowest network",
          "Longest name",
          "Everything else",
        ];
  return (
    <p className="routing-order">
      When destinations overlap
      {steps.map((step, index) => (
        <span key={step} className="routing-order-step">
          {index > 0 && (
            <>
              <ChevronRight size={12} aria-hidden="true" />
              <span className="sr-only">, then</span>
            </>
          )}
          <span className="routing-tag">{step}</span>
        </span>
      ))}
    </p>
  );
}
