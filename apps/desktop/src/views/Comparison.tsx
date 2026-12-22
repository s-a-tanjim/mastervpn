import type { ReactNode } from "react";

/** A table of what is and what will be: a row per thing, `tr`s as children. */
export function Comparison({
  label,
  head: [subject, now, after],
  footer,
  children,
}: {
  label: string;
  head: [subject: string, now: string, after: string];
  footer?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="routing-changes grid gap-2" aria-label={label}>
      <div className="overflow-x-auto rounded-lg border">
        <table className="w-full text-left text-[13px]">
          <thead className="bg-muted/50 text-xs text-muted-foreground">
            <tr>
              <th className="w-1/2 px-3 py-1.5 font-medium">{subject}</th>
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
