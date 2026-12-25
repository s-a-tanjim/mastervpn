import type { SettingsChange } from "./openvpn-settings";
import { Badge } from "@/components/ui/badge";
import { WarningTag } from "@/components/app/tags";

/** What an edit changes, one setting to a row. */
export function OpenVpnChanges({ changes }: { changes: SettingsChange[] }) {
  if (changes.length === 0)
    return <p className="text-sm text-muted-foreground">No changes.</p>;
  return (
    <dl
      aria-label="Changed settings"
      className="grid divide-y rounded-lg border text-sm"
    >
      {changes.map(({ name, before, after, tag, weaker }) => (
        <div
          key={name}
          className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-0.5 px-4 py-2 sm:grid-cols-[10.5rem_minmax(0,1fr)_auto]"
        >
          <dt className="text-muted-foreground">{name}</dt>
          <dd className="flex min-w-0 flex-wrap max-sm:col-span-full max-sm:row-start-2 items-baseline gap-x-2 font-medium">
            <span className="max-w-full text-muted-foreground [overflow-wrap:anywhere]">
              {before}
            </span>
            <span className="flex max-w-full min-w-0 items-baseline gap-2">
              <span aria-hidden="true" className="text-muted-foreground">
                →
              </span>
              <span className="sr-only">changed to</span>
              <span className="min-w-0 [overflow-wrap:anywhere]">{after}</span>
            </span>
          </dd>
          {tag && (
            <dd className="max-sm:col-start-2 max-sm:row-start-1">
              {weaker ? (
                <WarningTag>{tag}</WarningTag>
              ) : (
                <Badge variant="secondary">{tag}</Badge>
              )}
            </dd>
          )}
        </div>
      ))}
    </dl>
  );
}
