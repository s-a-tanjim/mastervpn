import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** Network values (endpoints, CIDRs) shown as monospace chips. */
export function Chips({
  values,
  more,
  className,
}: {
  values: string[];
  more?: ReactNode;
  className?: string;
}) {
  return (
    <ul className={cn("flex flex-wrap gap-1.5", className)}>
      {values.map((value, index) => (
        <li
          key={`${value}:${index}`}
          className="network-value rounded-md border bg-muted px-2 py-0.5 text-foreground"
        >
          {value}
        </li>
      ))}
      {more && (
        <li className="px-1 py-0.5 text-xs text-muted-foreground">{more}</li>
      )}
    </ul>
  );
}
