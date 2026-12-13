import { readEndpoint } from "@/profile";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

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
            className="flex min-w-0 items-center gap-1.5"
          >
            <span className="network-value [overflow-wrap:anywhere]">
              {address}
            </span>
            {transport && <Badge variant="outline">{transport}</Badge>}
          </li>
        );
      })}
    </ul>
  );
}
