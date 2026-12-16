import { Fragment, useState } from "react";
import {
  ChevronRight,
  FolderOpen,
  Pencil,
  Plus,
  Search,
  Settings2,
  Trash2,
} from "lucide-react";
import type {
  ConnectionPhase,
  ProfileRecord,
  Protocol,
} from "../bindings/models";
import { protocolTags } from "../profile";
import { ProfileDetails } from "./ProfileDetails";
import { StatusDot } from "@/components/app/status-dot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { cn } from "@/lib/utils";

/** Search appears once the list is long enough to need it. */
const SEARCH_FROM = 8;

export function Connections({
  profiles,
  managed,
  activeId,
  phase,
  onManage,
  onImport,
  onRename,
  onDelete,
  onEdit,
  supported,
  busy = false,
}: {
  profiles: ProfileRecord[];
  /** The open row; actions apply to it. */
  managed?: ProfileRecord;
  /** The profile holding the session, if any. */
  activeId?: string;
  phase?: ConnectionPhase;
  onManage: (id: string | null) => void;
  onImport: () => void;
  onRename: () => void;
  onDelete: () => void;
  onEdit: () => void;
  /** Protocols the controller runs; absent while unknown. */
  supported?: Protocol[];
  busy?: boolean;
}) {
  const [query, setQuery] = useState("");
  // Closing the open row is local; reopening any row selects it for actions.
  const [closed, setClosed] = useState(false);
  if (profiles.length === 0)
    return (
      <section>
        <EmptyState onImport={onImport} />
      </section>
    );
  const filtered = profiles.filter((p) =>
    p.name.toLowerCase().includes(query.toLowerCase()),
  );
  const openId = closed ? undefined : managed?.id;
  return (
    <section className="grid gap-3">
      {profiles.length >= SEARCH_FROM && (
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="Search connections"
            placeholder="Search connections"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="pl-8"
          />
        </div>
      )}
      <Card className="gap-0 overflow-hidden py-0">
        {filtered.map((profile, index) => {
          const open = profile.id === openId;
          return (
            <Fragment key={profile.id}>
              {index > 0 && <Separator />}
              <div data-open={open || undefined}>
                <button
                  type="button"
                  aria-expanded={open}
                  className="flex w-full items-center gap-3 px-4 py-3 text-left outline-none hover:bg-accent/50 focus-visible:ring-[3px] focus-visible:ring-ring/50"
                  onClick={() => {
                    if (open) setClosed(true);
                    else {
                      setClosed(false);
                      onManage(profile.id);
                    }
                  }}
                >
                  <StatusDot
                    phase={profile.id === activeId ? phase : undefined}
                  />
                  <span className="min-w-0 flex-1 truncate font-medium">
                    {profile.name}
                  </span>
                  {profile.storage === "session" && (
                    <Badge variant="secondary">Session only</Badge>
                  )}
                  {protocolTags(profile.summary).map((tag) => (
                    <Badge key={tag} variant="secondary">
                      {tag}
                    </Badge>
                  ))}
                  {supported &&
                    !supported.includes(profile.summary.protocol) && (
                      <Badge variant="secondary">Unavailable</Badge>
                    )}
                  <Badge variant="outline">{profile.summary.protocol}</Badge>
                  <ChevronRight
                    aria-hidden="true"
                    className={cn(
                      "size-4 shrink-0 text-muted-foreground transition-transform",
                      open && "rotate-90",
                    )}
                  />
                </button>
                {open && (
                  <div className="grid gap-4 px-4 pt-1 pb-4">
                    <ProfileDetails profile={profile} />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={onEdit}
                        disabled={busy}
                      >
                        <Settings2 />
                        Edit settings
                      </Button>
                      <Button variant="outline" size="sm" onClick={onRename}>
                        <Pencil />
                        Rename
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="ml-auto text-destructive hover:bg-destructive-soft hover:text-destructive"
                        onClick={onDelete}
                      >
                        <Trash2 />
                        Delete
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </Fragment>
          );
        })}
        {filtered.length === 0 && (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">
            No connections match “{query}”.
          </p>
        )}
      </Card>
    </section>
  );
}

function EmptyState({ onImport }: { onImport: () => void }) {
  return (
    <Empty className="border bg-card">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <FolderOpen />
        </EmptyMedia>
        <EmptyTitle>
          <h2>No connections yet</h2>
        </EmptyTitle>
        <EmptyDescription>
          Import a WireGuard, OpenVPN or strongSwan profile, or add an IKEv2,
          L2TP or PPTP server.
        </EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button onClick={onImport}>
          <Plus />
          Import your first profile
        </Button>
      </EmptyContent>
    </Empty>
  );
}
