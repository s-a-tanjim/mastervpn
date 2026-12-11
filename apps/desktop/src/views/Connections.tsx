import { useState } from "react";
import {
  ChevronRight,
  FolderOpen,
  LockKeyhole,
  Pencil,
  Plus,
  Search,
  Settings2,
  Trash2,
} from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { ProfileDetails } from "./ProfileDetails";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

export function Connections({
  profiles,
  selected,
  onSelect,
  onImport,
  onRename,
  onDelete,
  onEdit,
  busy = false,
}: {
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  onSelect: (id: string) => void;
  onImport: () => void;
  onRename: () => void;
  onDelete: () => void;
  onEdit: () => void;
  busy?: boolean;
}) {
  const [query, setQuery] = useState("");
  const filtered = profiles.filter((p) =>
    p.name.toLowerCase().includes(query.toLowerCase()),
  );
  if (profiles.length === 0)
    return (
      <section>
        <EmptyState onImport={onImport} />
      </section>
    );
  return (
    <section className="grid items-start gap-4 lg:grid-cols-[minmax(240px,0.8fr)_minmax(0,1.6fr)]">
      <Card className="gap-3 py-3">
        <div className="relative px-3">
          <Search className="pointer-events-none absolute top-1/2 left-5.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="Search connections"
            placeholder="Search connections"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="pr-10 pl-8"
          />
          <Badge
            variant="secondary"
            className="tabular absolute top-1/2 right-5 -translate-y-1/2"
          >
            {filtered.length}
          </Badge>
        </div>
        <div className="grid gap-0.5 px-1.5">
          {filtered.map((profile) => (
            <button
              key={profile.id}
              className={cn(
                "group flex w-full items-center gap-3 rounded-md px-2 py-2 text-left outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50",
                selected?.id === profile.id && "bg-accent",
              )}
              aria-current={selected?.id === profile.id ? "true" : undefined}
              onClick={() => onSelect(profile.id)}
            >
              <span className="grid min-w-0 flex-1">
                <strong className="truncate text-sm font-medium">
                  {profile.name}
                </strong>
                <small className="truncate text-xs text-muted-foreground">
                  {profile.summary.protocol} ·{" "}
                  {profile.storage === "session"
                    ? "Session only"
                    : "System keychain"}
                </small>
              </span>
              <ChevronRight className="size-4 shrink-0 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
            </button>
          ))}
          {filtered.length === 0 && (
            <p className="px-2 py-6 text-center text-xs text-muted-foreground">
              No connections match “{query}”.
            </p>
          )}
        </div>
      </Card>
      {selected && (
        <Card className="gap-5">
          <CardHeader>
            <CardTitle>
              <h2 className="text-lg">{selected.name}</h2>
            </CardTitle>
            <CardDescription className="flex items-center gap-1.5">
              <LockKeyhole className="size-3.5" />
              Stored{" "}
              {selected.storage === "session"
                ? "for this session only"
                : "in the system keychain"}
            </CardDescription>
            <CardAction>
              <Badge variant="secondary">{selected.summary.protocol}</Badge>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-3">
            <ProfileDetails profile={selected} />
          </CardContent>
          <CardFooter className="flex-wrap gap-2 border-t [.border-t]:pt-5">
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
              className="text-destructive hover:bg-destructive-soft hover:text-destructive sm:ml-auto"
              onClick={onDelete}
            >
              <Trash2 />
              Delete
            </Button>
          </CardFooter>
        </Card>
      )}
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
          Import a WireGuard .conf or OpenVPN .ovpn file from your VPN provider
          or workplace.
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
