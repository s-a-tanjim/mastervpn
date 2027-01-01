import { useState, type ComponentProps, type ReactNode } from "react";
import {
  ChevronRight,
  Pencil,
  Settings2,
  Trash2,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import type {
  ConnectionPhase,
  ProfileRecord,
  ProtectionState,
} from "../../bindings/models";
import { readEndpoint } from "../../profile";
import { ConnectionTags } from "../ConnectionTags";
import { ProfileDetails } from "../ProfileDetails";
import { BottomSheet, useLast } from "./BottomSheet";
import { Endpoint } from "@/components/app/endpoints";
import { StatusDot } from "@/components/app/status-dot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

type ConnectionListProps = {
  profiles: ProfileRecord[];
  /** The profile holding the session, if any. */
  activeId?: string;
  phase?: ConnectionPhase;
  protection?: ProtectionState;
  /** The tag for a profile whose protocol the controller cannot run. */
  unavailableTagOf: (profile: ProfileRecord) => string | undefined;
  busy: boolean;
  onEdit: (profile: ProfileRecord) => void;
  onRename: (profile: ProfileRecord) => void;
  onDelete: (profile: ProfileRecord) => void;
};

/** The saved profiles, a row each; its details and actions are in a sheet. */
export function ConnectionList({
  profiles,
  activeId,
  phase,
  protection,
  unavailableTagOf,
  busy,
  onEdit,
  onRename,
  onDelete,
}: ConnectionListProps) {
  const [openId, setOpenId] = useState<string | null>(null);
  const open = profiles.find(({ id }) => id === openId) ?? null;
  const shown = useLast(open);
  const close = () => setOpenId(null);
  // The sheet would cover the dialog that each action opens.
  const act = (action: (profile: ProfileRecord) => void) => () => {
    close();
    if (shown) action(shown);
  };
  return (
    <>
      <ul className="divide-y">
        {profiles.map((profile) => (
          <li key={profile.id}>
            <ConnectionRow
              profile={profile}
              unavailable={unavailableTagOf(profile)}
              dot={
                profile.id === activeId && (
                  <StatusDot phase={phase} protection={protection} />
                )
              }
              onOpen={() => setOpenId(profile.id)}
            />
          </li>
        ))}
      </ul>
      <BottomSheet
        open={open !== null}
        title={shown?.name ?? ""}
        onClose={close}
      >
        {shown && (
          <>
            <div className="grid gap-4 px-4 pb-4">
              <div className="flex flex-wrap gap-1.5">
                <ConnectionTags
                  profile={shown}
                  unavailable={unavailableTagOf(shown)}
                />
              </div>
              <ProfileDetails profile={shown} />
            </div>
            <div className="grid divide-y border-t">
              <SheetAction
                icon={Settings2}
                label="Edit settings"
                disabled={busy}
                onClick={act(onEdit)}
              />
              <SheetAction
                icon={Pencil}
                label="Rename"
                onClick={act(onRename)}
              />
              <SheetAction
                icon={Trash2}
                label="Delete"
                className="text-destructive hover:text-destructive"
                onClick={act(onDelete)}
              />
            </div>
          </>
        )}
      </BottomSheet>
    </>
  );
}

function ConnectionRow({
  profile,
  unavailable,
  dot,
  onOpen,
}: {
  profile: ProfileRecord;
  unavailable?: string;
  /** The state of the session it holds. */
  dot: ReactNode;
  onOpen: () => void;
}) {
  const { endpoints, warnings } = profile.summary;
  return (
    <button
      type="button"
      className="grid w-full grid-cols-1 gap-1 px-4 py-3 text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset"
      onClick={onOpen}
    >
      <span className="flex min-w-0 items-center gap-2">
        {dot}
        <span className="min-w-0 flex-1 text-sm font-medium [overflow-wrap:anywhere]">
          {profile.name}
        </span>
        <ChevronRight
          aria-hidden="true"
          className="size-4 shrink-0 text-muted-foreground"
        />
      </span>
      {endpoints.length > 0 && (
        <span className="text-muted-foreground">
          <Endpoint value={readEndpoint(endpoints[0]).address} oneLine />
        </span>
      )}
      <span className="mt-0.5 flex flex-wrap items-center gap-1.5">
        <ConnectionTags profile={profile} unavailable={unavailable} />
        {endpoints.length > 1 && (
          <Badge variant="secondary">{endpoints.length} servers</Badge>
        )}
        {warnings.length > 0 && (
          <TriangleAlert
            role="img"
            aria-label="Has profile notes"
            className="size-4 text-warning"
          />
        )}
      </span>
    </button>
  );
}

function SheetAction({
  icon: Icon,
  label,
  className,
  ...button
}: {
  icon: LucideIcon;
  label: string;
} & Pick<ComponentProps<typeof Button>, "className" | "disabled" | "onClick">) {
  return (
    <Button
      {...button}
      variant="ghost"
      className={`h-12 justify-start gap-3 rounded-none font-normal has-[>svg]:px-4 ${className ?? ""}`}
    >
      <Icon />
      {label}
    </Button>
  );
}
