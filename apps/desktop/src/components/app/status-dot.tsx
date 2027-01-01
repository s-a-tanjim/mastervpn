import type { ProtectionState } from "@/bindings/models";
import { cn } from "@/lib/utils";

/** A small phase marker; colour is defined in visuals.css by data-phase. */
export function StatusDot({
  phase,
  protection,
  className,
}: {
  phase?: string;
  /** Where a phone's connection may be without it: see phone.css. */
  protection?: ProtectionState;
  className?: string;
}) {
  return (
    <span
      aria-hidden="true"
      className={cn("status-dot", className)}
      data-phase={phase}
      data-protection={protection}
    />
  );
}

const protectionTone: Record<ProtectionState, string> = {
  off: "border-input",
  enforcing: "border-success bg-success",
  blocking: "border-warning bg-warning",
  degraded: "border-warning bg-warning",
};

/** Traffic-protection marker: filled when enforcing or blocking, hollow off. */
export function ProtectionDot({
  protection,
  className,
}: {
  protection?: ProtectionState;
  className?: string;
}) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "inline-block size-2 shrink-0 rounded-full border-[1.5px]",
        protection ? protectionTone[protection] : "border-input",
        className,
      )}
    />
  );
}
