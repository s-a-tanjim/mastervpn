import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** A table of what is and what will be: a row per thing, `tr`s as children. */
export function Comparison({
  label,
  head: [subject, now, after],
  footer,
  className,
  children,
}: {
  label: string;
  head: [subject: string, now: string, after: string];
  footer?: ReactNode;
  /** Sizes the columns instead of giving the first one half. */
  className?: string;
  children: ReactNode;
}) {
  return (
    <section
      className={cn("routing-changes grid grid-cols-1 gap-2", className)}
      aria-label={label}
    >
      <div className="overflow-x-auto rounded-lg border">
        <table className="w-full text-left text-[13px]">
          <thead className="bg-muted/50 text-xs text-muted-foreground">
            <tr>
              <th
                className={cn("px-3 py-1.5 font-medium", !className && "w-1/2")}
              >
                {subject}
              </th>
              <th className="px-3 py-1.5 font-medium">{now}</th>
              <th className="px-3 py-1.5 font-medium">{after}</th>
            </tr>
          </thead>
          <tbody>{children}</tbody>
        </table>
      </div>
      {footer}
    </section>
  );
}
