import { RadioGroup as RadioGroupPrimitive } from "radix-ui";
import type { ProfileRecord, RuntimeStatus } from "../../bindings/models";
import { unavailableTag } from "../../connection";
import { readEndpoint } from "../../profile";
import { protocolBlock } from "../connection-view";
import { Endpoint } from "@/components/app/endpoints";
import { Badge } from "@/components/ui/badge";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { RadioGroup } from "@/components/ui/radio-group";

/** More profiles than this are a list to open, not rows. */
export const MOST_ROWS = 4;

type Choice = {
  profiles: ProfileRecord[];
  /** The one that Connect starts. */
  selected: ProfileRecord;
  disabled: boolean;
  onSelect: (id: string) => void;
};

/** The selected profile's name, as a list of all of them. */
export function ProfileSelect({
  profiles,
  selected,
  disabled,
  onSelect,
}: Choice) {
  return (
    <div className="w-full *:data-[slot=native-select-wrapper]:w-full">
      <NativeSelect
        aria-label="Profile"
        value={selected.id}
        disabled={disabled}
        onChange={(event) => onSelect(event.target.value)}
        className="h-11 truncate font-medium"
      >
        {profiles.map((profile) => (
          <NativeSelectOption key={profile.id} value={profile.id}>
            {profile.name}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </div>
  );
}

/**
 * The profiles that Connect would not start; a tap selects one. The selected
 * one is the page's headline, so among these only a screen reader meets it.
 */
export function OtherProfiles({
  profiles,
  selected,
  status,
  disabled,
  onSelect,
}: Choice & { status: RuntimeStatus | null }) {
  return (
    <section className="flex grow flex-col gap-1">
      <h3 className="text-xs font-medium text-muted-foreground">
        Other connections
      </h3>
      <RadioGroup
        aria-label="Profile"
        value={selected.id}
        disabled={disabled}
        onValueChange={onSelect}
        className="relative flex grow flex-col gap-0 [&>:not(.sr-only)~:not(.sr-only)]:border-t"
      >
        {profiles.map((profile) => (
          <RadioGroupPrimitive.Item
            key={profile.id}
            value={profile.id}
            className={
              profile.id === selected.id
                ? "sr-only"
                : "flex max-h-18 min-h-14 w-full flex-1 items-center gap-3 py-1.5 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-50"
            }
          >
            <ProfileRow
              profile={profile}
              blocked={protocolBlock(status, profile)}
            />
          </RadioGroupPrimitive.Item>
        ))}
      </RadioGroup>
    </section>
  );
}

function ProfileRow({
  profile: { name, summary, storage },
  blocked,
}: {
  profile: ProfileRecord;
  blocked: ReturnType<typeof protocolBlock>;
}) {
  return (
    <>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="truncate text-sm font-medium">{name}</span>
        {summary.endpoints.length > 0 && (
          <span className="text-muted-foreground">
            <Endpoint
              value={readEndpoint(summary.endpoints[0]).address}
              oneLine
            />
          </span>
        )}
      </span>
      <span className="flex max-w-1/2 shrink-0 flex-wrap justify-end gap-1.5">
        {blocked && (
          <Badge variant="secondary">{unavailableTag(blocked.reason)}</Badge>
        )}
        {storage === "session" && (
          <Badge variant="secondary">Session only</Badge>
        )}
        <Badge variant="outline">{summary.protocol}</Badge>
      </span>
    </>
  );
}
