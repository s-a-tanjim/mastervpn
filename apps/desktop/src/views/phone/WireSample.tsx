import { cn } from "@/lib/utils";

/** A short level wire in an exit's style. */
export function WireSample({
  path,
  className,
}: {
  path: "vpn" | "direct";
  className?: string;
}) {
  const wire = { d: "M2 4H100", "data-path": path };
  return (
    <svg
      className={cn("routing-wire-sample h-2 w-7 shrink-0", className)}
      aria-hidden="true"
    >
      <path className="routing-wire" {...wire} />
      {path === "direct" && <path className="routing-wire-core" {...wire} />}
    </svg>
  );
}
