import { useId, useState } from "react";
import {
  FolderOpen,
  Pencil,
  Plus,
  Search,
  Settings2,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import type {
  ConnectionPhase,
  ProfileRecord,
  ProtectionState,
  Protocol,
  UnavailableProtocol,
} from "../bindings/models";
import { usePhone } from "../platform";
import { readEndpoint } from "../profile";
import { unavailableTag } from "../connection";
import { ConnectionTags } from "./ConnectionTags";
import { ConnectionList } from "./phone/ConnectionList";
import { Endpoint, Endpoints } from "@/components/app/endpoints";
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

/** Search appears once the list is long enough to need it. */
const SEARCH_FROM = 8;

/**
 * The saved profiles, one to a line: name, server, protocol and state, then
 * that profile's actions. What else a profile holds shows in its settings.
 */
export function Connections({
  profiles,
  activeId,
  phase,
  protection,
  onImport,
  onRename,
  onDelete,
  onEdit,
  supported,
  unavailable,
  busy = false,
}: {
  profiles: ProfileRecord[];
  /** The profile holding the session, if any. */
  activeId?: string;
  phase?: ConnectionPhase;
  protection?: ProtectionState;
  onImport: () => void;
  onRename: (profile: ProfileRecord) => void;
  onDelete: (profile: ProfileRecord) => void;
  onEdit: (profile: ProfileRecord) => void;
  /** Protocols the controller runs; absent while unknown. */
  supported?: Protocol[];
  /** Why the controller cannot run the others. */
  unavailable?: UnavailableProtocol[];
  busy?: boolean;
}) {
  const phone = usePhone();
  const [query, setQuery] = useState("");
  if (profiles.length === 0)
    return (
      <section>
        <EmptyState onImport={onImport} />
      </section>
    );
  const filtered = profiles.filter((p) =>
    p.name.toLowerCase().includes(query.toLowerCase()),
  );
  const unavailableTagOf = ({ summary: { protocol } }: ProfileRecord) =>
    supported && !supported.includes(protocol)
      ? unavailableTag(
          unavailable?.find((item) => item.protocol === protocol)?.reason,
        )
      : undefined;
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
        {phone ? (
          <ConnectionList
            profiles={filtered}
            activeId={activeId}
            phase={phase}
            protection={protection}
            unavailableTagOf={unavailableTagOf}
            busy={busy}
            onEdit={onEdit}
            onRename={onRename}
            onDelete={onDelete}
          />
        ) : (
          <ul className="divide-y @2xl/main:grid @2xl/main:grid-cols-[minmax(0,auto)_minmax(0,auto)_fit-content(50%)_max-content] @2xl/main:gap-x-4">
            {filtered.map((profile) => (
              <Row
                key={profile.id}
                profile={profile}
                phase={profile.id === activeId ? phase : undefined}
                active={profile.id === activeId}
                unavailable={unavailableTagOf(profile)}
                busy={busy}
                onEdit={onEdit}
                onRename={onRename}
                onDelete={onDelete}
              />
            ))}
          </ul>
        )}
        {filtered.length === 0 && (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">
            No connections match “{query}”.
          </p>
        )}
      </Card>
    </section>
  );
}

/**
 * In a wide window the cells share one line and line up down the list: the
 * tags take what they need, the name and server the rest. In a narrow one the
 * server and tags drop under the name.
 */
function Row({
  profile,
  phase,
  active,
  unavailable,
  busy,
  onEdit,
  onRename,
  onDelete,
}: {
  profile: ProfileRecord;
  phase?: ConnectionPhase;
  active: boolean;
  /** The tag for a protocol the controller cannot run. */
  unavailable?: string;
  busy: boolean;
  onEdit: (profile: ProfileRecord) => void;
  onRename: (profile: ProfileRecord) => void;
  onDelete: (profile: ProfileRecord) => void;
}) {
  const nameId = useId();
  const [notes, setNotes] = useState(false);
  const { summary } = profile;
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 py-2 pr-2 pl-4 @2xl/main:col-span-full @2xl/main:grid-cols-subgrid">
      <span className="flex min-w-0 items-center gap-2">
        {active && <StatusDot phase={phase} />}
        <span
          id={nameId}
          className="truncate text-sm font-medium"
          title={profile.name}
        >
          {profile.name}
        </span>
      </span>
      <Server endpoints={summary.endpoints} proxy={summary.proxy?.endpoint} />
      <span className="col-span-full flex flex-wrap items-center gap-1.5 @2xl/main:col-span-1 @2xl/main:col-start-3">
        <ConnectionTags profile={profile} unavailable={unavailable} />
        {summary.warnings.length > 0 && (
          <button
            type="button"
            aria-describedby={nameId}
            aria-expanded={notes}
            className="tap-target shrink-0 rounded-sm outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
            onClick={() => setNotes(!notes)}
          >
            <TriangleAlert
              role="img"
              aria-label="Has profile notes"
              className="size-4 text-warning"
            >
              <title>{summary.warnings.join("\n")}</title>
            </TriangleAlert>
          </button>
        )}
      </span>
      <span className="col-start-2 row-span-2 row-start-1 flex self-start @2xl/main:col-start-4 @2xl/main:row-span-1 @2xl/main:self-center">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Edit settings"
          aria-describedby={nameId}
          title="Edit settings"
          onClick={() => onEdit(profile)}
          disabled={busy}
        >
          <Settings2 />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Rename"
          aria-describedby={nameId}
          title="Rename"
          onClick={() => onRename(profile)}
        >
          <Pencil />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Delete"
          aria-describedby={nameId}
          title="Delete"
          className="text-muted-foreground hover:bg-destructive-soft hover:text-destructive"
          onClick={() => onDelete(profile)}
        >
          <Trash2 />
        </Button>
      </span>
      {notes && (
        <ul className="col-span-full grid gap-1 pr-2 text-xs text-muted-foreground">
          {summary.warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      )}
    </li>
  );
}

/** The first server on one line, over its proxy; a tag opens the others. */
function Server({ endpoints, proxy }: { endpoints: string[]; proxy?: string }) {
  const [open, setOpen] = useState(false);
  if (endpoints.length === 0)
    return <span className="hidden @2xl/main:block" />;
  const { address, transport } = readEndpoint(endpoints[0]);
  const toggle = endpoints.length > 1 && (
    <Badge asChild variant="secondary" className="tap-target shrink-0">
      <button
        type="button"
        aria-expanded={open}
        aria-label={
          open ? "Show fewer servers" : `Show all ${endpoints.length} servers`
        }
        onClick={() => setOpen(!open)}
      >
        {open ? "Show fewer" : `+${endpoints.length - 1}`}
      </button>
    </Badge>
  );
  return (
    <span className="col-start-1 grid min-w-0 text-muted-foreground @2xl/main:col-start-2">
      {open ? (
        <span className="grid justify-items-start gap-1.5">
          <Endpoints values={endpoints} />
          {toggle}
        </span>
      ) : (
        <span
          className="flex min-w-0 items-center gap-1.5"
          title={endpoints.join("\n")}
        >
          <Endpoint value={address} oneLine />
          {transport && (
            <Badge variant="outline" className="shrink-0">
              {transport}
            </Badge>
          )}
          {toggle}
        </span>
      )}
      {proxy && (
        <span className="truncate text-xs" title={proxy}>
          Proxy <span className="network-value ml-0.5">{proxy}</span>
        </span>
      )}
    </span>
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
          Import a WireGuard, OpenVPN or strongSwan profile, or add a server.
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
