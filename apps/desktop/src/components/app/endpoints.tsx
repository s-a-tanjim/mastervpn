import { readEndpoint } from "@/profile";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

/**
 * An address on one line; one that does not fit shows whole in its tooltip.
 * A phone has none, so there the address wraps, unless `oneLine`.
 */
export function Endpoint({
  value,
  oneLine = false,
}: {
  value: string;
  oneLine?: boolean;
}) {
  return (
    <span
      className={cn(
        "network-value block min-w-0 truncate",
        !oneLine && "max-sm:[overflow-wrap:anywhere] max-sm:whitespace-normal",
      )}
      title={value}
    >
      {value}
    </span>
  );
}

/** Server endpoints: the address in the network face, its transport as a tag. */
export function Endpoints({
  values,
  className,
}: {
  values: string[];
  className?: string;
}) {
  return (
    <ul className={cn("flex flex-wrap gap-x-4 gap-y-1.5", className)}>
      {values.map((value, index) => {
        const { address, transport } = readEndpoint(value);
        return (
          <li
            key={`${value}:${index}`}
            className="flex max-w-full min-w-0 items-center gap-1.5"
          >
            <Endpoint value={address} />
            {transport && <Badge variant="outline">{transport}</Badge>}
          </li>
        );
      })}
    </ul>
  );
}
