import type { ResolverActivity } from "../../bindings/models";
import { cn } from "@/lib/utils";

/** `10.8.0.1` or `192.168.1.1 (wlan0)`. */
export function resolverName(resolver: {
  address: string;
  interface?: string | null;
}): string {
  return resolver.interface
    ? `${resolver.address} (${resolver.interface})`
    : resolver.address;
}

/** Lookups per DNS server this session; nothing when there are none. */
export function ResolverLookups({
  resolvers,
  className,
}: {
  resolvers?: ResolverActivity[];
  className?: string;
}) {
  if (!resolvers?.length) return null;
  return (
    <ul
      className={cn(
        "routing-lookups grid gap-0.5 text-xs text-muted-foreground",
        className,
      )}
    >
      {resolvers.map((resolver) => (
        <li key={resolverName(resolver)}>
          <span className="network-value text-foreground">
            {resolverName(resolver)}
          </span>{" "}
          <span className="whitespace-nowrap">
            {resolver.answered} answered
            {resolver.failed > 0 && `, ${resolver.failed} failed`}
          </span>
        </li>
      ))}
    </ul>
  );
}
