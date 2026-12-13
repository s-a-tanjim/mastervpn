import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/**
 * Network values (endpoints, CIDRs) shown as monospace chips. Hostname
 * patterns use `kind="name"`: rounded, dashed and in the text face, so they
 * never read as networks.
 */
export function Chips({
  values,
  more,
  kind = "network",
  className,
}: {
  values: string[];
  more?: ReactNode;
  kind?: "network" | "name";
  className?: string;
}) {
  return (
    <ul className={cn("flex flex-wrap gap-1.5", className)}>
      {values.map((value, index) => (
        <li
          key={`${value}:${index}`}
          data-kind={kind}
          className={cn(
            "border px-2 py-0.5 text-foreground",
            kind === "name"
              ? "rounded-full border-dashed bg-card text-[13px] break-all"
              : "network-value rounded-md bg-muted",
          )}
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
