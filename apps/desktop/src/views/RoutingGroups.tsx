import { useEffect, useId, useState, type ReactNode } from "react";
import {
  ChevronRight,
  CircleAlert,
  Copy,
  Plus,
  Search,
  Trash2,
} from "lucide-react";
import {
  MAX_GROUP_TEXT,
  MAX_GROUPS,
  MAX_NAME,
  builtinGroups,
  groupLabel,
  groupTarget,
  networkList,
  newGroup,
  readEntry,
  withGroup,
  withoutGroup,
  type BuiltinGroup,
  type CompiledRouting,
  type MapGroup,
  type MapIssue,
  type RoutingMap,
} from "../routing-plan";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { Chips } from "@/components/app/chips";
import { FormField } from "@/components/app/form-field";
import { Issues } from "./RoutingIssues";

const SHOWN_OVERRIDES = 14;

/** Built-ins by category, in catalog order. */
function byCategory(): Array<[string, BuiltinGroup[]]> {
  const categories = new Map<string, BuiltinGroup[]>();
  for (const group of builtinGroups())
    categories.set(group.category, [
      ...(categories.get(group.category) ?? []),
      group,
    ]);
  return [...categories];
}

const countText = (count: number) =>
  `${count} ${count === 1 ? "entry" : "entries"}`;

/** Whether a custom group has a problem that blocks saving. */
export function groupProblem(issues: MapIssue[]): boolean {
  return issues.some(
    (issue) => issue.blocking && issue.target.startsWith(groupTarget("")),
  );
}

export function GroupsSheet({
  open,
  onOpenChange,
  ...panel
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
} & Parameters<typeof GroupsPanel>[0]) {
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        className="routing-groups-sheet w-full gap-0 sm:max-w-md"
        aria-describedby={undefined}
      >
        <SheetHeader className="border-b">
          <SheetTitle>Groups</SheetTitle>
        </SheetHeader>
        <GroupsPanel {...panel} />
      </SheetContent>
    </Sheet>
  );
}

/** Built-in names shown before "Show all": a large group holds hundreds. */
const SHOWN_NAMES = 48;

/** What the search box holds, as text to find and as a hostname to cover. */
function readQuery(text: string): { text: string; host: string | null } {
  const trimmed = text.trim().toLowerCase();
  const read = trimmed ? readEntry(trimmed) : null;
  return {
    text: trimmed,
    host: read?.kind === "name" ? read.value.replace(/^\*\./, "") : null,
  };
}

/**
 * Whether an entry contains the searched text or covers the searched
 * hostname, so a full name such as mail.example.com finds example.com.
 */
function entryMatches(
  entry: string,
  query: ReturnType<typeof readQuery>,
): boolean {
  if (entry.includes(query.text)) return true;
  if (!query.host) return false;
  const bare = entry.startsWith("*.") ? entry.slice(2) : entry;
  return query.host === bare || query.host.endsWith(`.${bare}`);
}

/**
 * A search box, then custom groups to edit and the built-ins to look through,
 * one open at a time. Lays out as the body of a column: the list scrolls.
 */
export function GroupsPanel({
  map,
  issues,
  onChange,
}: {
  map: RoutingMap;
  issues: MapIssue[];
  onChange: (map: RoutingMap) => void;
}) {
  const groups = map.groups ?? [];
  const problems = (id: string) =>
    issues.filter(
      (issue) => issue.blocking && issue.target === groupTarget(id),
    );
  // A group that keeps the map from being saved opens with the sheet.
  const [open, setOpen] = useState<string | null>(
    () => groups.find((group) => problems(group.id).length > 0)?.id ?? null,
  );
  const [search, setSearch] = useState("");
  const [created, setCreated] = useState<string | null>(null);
  const searchId = useId();
  useEffect(() => {
    if (created)
      document
        .getElementById(rowId(created))
        ?.scrollIntoView?.({ block: "nearest" });
  }, [created]);

  const query = readQuery(search);
  const users = (id: string) =>
    map.rules
      .filter((rule) => rule.groups?.includes(id))
      .map((rule) => rule.name.trim() || "Unnamed destination");
  /** Matching entries when the search found the group by them, else null. */
  const found = (name: string, entries: readonly string[]) => {
    if (!query.text) return { shown: true, matched: null };
    const matched = entries.filter((entry) => entryMatches(entry, query));
    return name.toLowerCase().includes(query.text)
      ? { shown: true, matched: matched.length > 0 ? matched : null }
      : { shown: matched.length > 0, matched };
  };
  const toggle = (id: string) => setOpen(open === id ? null : id);
  const add = (group: MapGroup) => {
    onChange(withGroup(map, group));
    // A new group is at the top, whatever the search was showing.
    setSearch("");
    setOpen(group.id);
    setCreated(group.id);
  };
  const full = groups.length >= MAX_GROUPS;

  const custom = groups.flatMap((group) => {
    const entries = networkList(group.entries).map(
      (token) => readEntry(token).value,
    );
    const match = found(groupLabel(map, group.id)!, entries);
    return match.shown ? [{ group, entries, matched: match.matched }] : [];
  });
  const builtin = byCategory().flatMap(([category, list]) => {
    const shown = list.flatMap((group) => {
      const match = found(group.name, group.entries);
      return match.shown ? [{ group, matched: match.matched }] : [];
    });
    return shown.length > 0 ? [{ category, shown }] : [];
  });
  // A search that leaves one group shows what it found without a click.
  const rows = [
    ...custom.map(({ group }) => group.id),
    ...builtin.flatMap(({ shown }) => shown.map(({ group }) => group.id)),
  ];
  const only = query.text && rows.length === 1 ? rows[0] : null;
  const isOpen = (id: string) => open === id || only === id;
  const taken = (group: MapGroup) => {
    const name = group.name.trim().toLowerCase();
    return (
      name !== "" &&
      (groups.some(
        (other) =>
          other.id !== group.id && other.name.trim().toLowerCase() === name,
      ) ||
        builtinGroups().some((other) => other.name.toLowerCase() === name))
    );
  };

  return (
    <>
      <div className="routing-groups-search">
        <Search aria-hidden="true" />
        <Input
          id={searchId}
          type="search"
          className="pl-8"
          aria-label="Search groups"
          placeholder="Group or site, such as example.com"
          value={search}
          spellCheck={false}
          onChange={(event) => setSearch(event.target.value)}
        />
      </div>

      <div className="routing-groups-list">
        <section className="grid gap-2" aria-labelledby="custom-groups">
          <div className="flex items-center gap-2">
            <h3 id="custom-groups" className="text-sm font-semibold">
              Your groups
            </h3>
            <Button
              variant="outline"
              size="xs"
              className="ml-auto"
              disabled={full}
              onClick={() => add(newGroup(""))}
            >
              <Plus />
              New group
            </Button>
          </div>
          {full && (
            <p className="text-xs text-muted-foreground">
              A map holds up to {MAX_GROUPS} groups.
            </p>
          )}
          {custom.length > 0 && (
            <ul className="grid gap-1">
              {custom.map(({ group, entries, matched }) => (
                <GroupRow
                  key={group.id}
                  id={group.id}
                  name={groupLabel(map, group.id)!}
                  count={entries.length}
                  matched={matched?.length}
                  users={users(group.id)}
                  problem={problems(group.id).length > 0}
                  open={isOpen(group.id)}
                  onToggle={() => toggle(group.id)}
                >
                  <GroupEditor
                    group={group}
                    issues={problems(group.id)}
                    users={users(group.id)}
                    taken={taken(group)}
                    label={groupLabel(map, group.id)!}
                    onChange={(next) => onChange(withGroup(map, next))}
                    onDelete={() => onChange(withoutGroup(map, group.id))}
                  />
                </GroupRow>
              ))}
            </ul>
          )}
        </section>

        <section className="grid gap-2" aria-labelledby="builtin-groups">
          <h3 id="builtin-groups" className="text-sm font-semibold">
            Built-in
          </h3>
          {builtin.map(({ category, shown }) => (
            <div key={category} className="grid gap-1">
              <h4 className="text-xs font-medium text-muted-foreground">
                {category}
              </h4>
              <ul className="grid gap-1">
                {shown.map(({ group, matched }) => (
                  <GroupRow
                    key={group.id}
                    id={group.id}
                    name={group.name}
                    count={group.entries.length}
                    matched={matched?.length}
                    users={users(group.id)}
                    open={isOpen(group.id)}
                    onToggle={() => toggle(group.id)}
                  >
                    <BuiltinNames
                      group={group}
                      matched={matched}
                      canCopy={!full}
                      onCopy={() =>
                        add({
                          ...newGroup(`${group.name} copy`.slice(0, MAX_NAME)),
                          entries: group.entries.join("\n"),
                        })
                      }
                    />
                  </GroupRow>
                ))}
              </ul>
            </div>
          ))}
          {query.text && custom.length === 0 && builtin.length === 0 && (
            <p className="text-[13px] text-muted-foreground">
              No group has “{search.trim()}”.
            </p>
          )}
        </section>
      </div>
    </>
  );
}

const rowId = (group: string) => `routing-group-${group}`;

/** One group as a row that opens in place; custom and built-in look alike. */
function GroupRow({
  id,
  name,
  count,
  matched,
  users,
  problem,
  open,
  onToggle,
  children,
}: {
  id: string;
  name: string;
  count: number;
  /** Entries the search found, when it found the group by them. */
  matched?: number;
  users: string[];
  problem?: boolean;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  return (
    <li
      id={rowId(id)}
      className="routing-group-row"
      data-group={id}
      data-open={open ? "" : undefined}
      data-issue={problem ? "" : undefined}
    >
      <button
        className="routing-group-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <ChevronRight size={14} aria-hidden="true" />
        <span className="routing-group-text">
          <strong>{name}</strong>
          {users.length > 0 && <small>{`Used by ${users.join(", ")}`}</small>}
        </span>
        {problem && (
          <CircleAlert
            size={14}
            className="routing-group-alert"
            aria-label="Has a problem"
          />
        )}
        <small className="routing-group-count">
          {matched === undefined
            ? count === 0
              ? "Empty"
              : countText(count)
            : `${matched} of ${count}`}
        </small>
      </button>
      {open && <div className="routing-group-body">{children}</div>}
    </li>
  );
}

function GroupEditor({
  group,
  label,
  issues,
  users,
  taken,
  onChange,
  onDelete,
}: {
  group: MapGroup;
  label: string;
  issues: MapIssue[];
  users: string[];
  /** Another group, custom or built-in, has this name. */
  taken: boolean;
  onChange: (group: MapGroup) => void;
  onDelete: () => void;
}) {
  // Deleting a group in use also changes those destinations: ask once.
  const [confirming, setConfirming] = useState(false);
  return (
    <div className="grid gap-3">
      <FormField
        label="Name"
        description={taken ? "Another group has this name." : undefined}
      >
        {(id) => (
          <Input
            id={id}
            autoFocus={group.name === "" && group.entries === ""}
            value={group.name}
            maxLength={MAX_NAME}
            placeholder="Unnamed group"
            onChange={(event) =>
              onChange({ ...group, name: event.target.value })
            }
          />
        )}
      </FormField>
      <FormField
        label="Networks and names"
        description={
          issues.length > 0
            ? undefined
            : "CIDRs or hostnames, separated by commas or lines."
        }
      >
        {(id) => (
          <>
            <Textarea
              id={id}
              className="max-h-64 font-mono text-[13px]"
              value={group.entries}
              rows={4}
              maxLength={MAX_GROUP_TEXT}
              spellCheck={false}
              placeholder="example.com, 192.0.2.0/24"
              aria-invalid={issues.length > 0 || undefined}
              aria-describedby={issues.length > 0 ? `${id}-issues` : undefined}
              onChange={(event) =>
                onChange({ ...group, entries: event.target.value })
              }
            />
            {issues.length > 0 && (
              <div id={`${id}-issues`} className="grid gap-1.5">
                <Issues issues={issues} inline />
              </div>
            )}
          </>
        )}
      </FormField>
      {confirming ? (
        <div className="flex flex-wrap items-center gap-2">
          <p className="mr-auto text-xs text-muted-foreground">
            {`Removes it from ${users.join(", ")}.`}
          </p>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => setConfirming(false)}
          >
            Keep
          </Button>
          <Button variant="destructive" size="xs" onClick={onDelete}>
            Delete group
          </Button>
        </div>
      ) : (
        <Button
          variant="ghost"
          size="xs"
          className="justify-self-start text-destructive hover:bg-destructive-soft hover:text-destructive"
          aria-label={`Delete ${label}`}
          onClick={() => (users.length > 0 ? setConfirming(true) : onDelete())}
        >
          <Trash2 />
          Delete
        </Button>
      )}
    </div>
  );
}

function BuiltinNames({
  group,
  matched,
  canCopy,
  onCopy,
}: {
  group: BuiltinGroup;
  /** Only these entries are shown while a search found the group by them. */
  matched: string[] | null;
  canCopy: boolean;
  onCopy: () => void;
}) {
  const [all, setAll] = useState(false);
  const entries = matched ?? group.entries;
  const shown = all ? entries : entries.slice(0, SHOWN_NAMES);
  return (
    <div className="grid gap-2.5">
      <Chips
        kind="name"
        values={shown}
        more={
          entries.length > shown.length && (
            <button
              className="routing-group-more tap-target"
              onClick={() => setAll(true)}
            >
              Show all {entries.length}
            </button>
          )
        }
      />
      {/* A built-in cannot be edited; its copy can. */}
      {canCopy && group.entries.join("\n").length <= MAX_GROUP_TEXT && (
        <Button
          variant="outline"
          size="xs"
          className="justify-self-start"
          aria-label={`Copy ${group.name} to your groups`}
          onClick={onCopy}
        >
          <Copy />
          Copy to your groups
        </Button>
      )}
    </div>
  );
}

/** Where destinations on different exits share entries: which one applies, and why. */
export function Overlaps({
  map,
  compiled,
}: {
  map: RoutingMap;
  compiled: CompiledRouting;
}) {
  const overrides = compiled.overrides;
  if (overrides.length === 0) return null;
  const name = (id: string) =>
    map.rules.find((rule) => rule.id === id)?.name.trim() ||
    "Unnamed destination";
  const exit = (value: "tunnel" | "direct") =>
    value === "tunnel" ? "Tunnel" : "Direct";
  const shown = overrides.slice(0, SHOWN_OVERRIDES);
  return (
    <section
      className="routing-overlaps grid grid-cols-1 gap-2"
      aria-labelledby="routing-overlaps"
    >
      <h3
        id="routing-overlaps"
        className="text-xs font-medium text-muted-foreground"
      >
        Applied where destinations overlap
      </h3>
      <div className="overflow-x-auto rounded-lg border">
        <table className="w-full text-left text-[13px]">
          <thead className="bg-muted/50 text-xs text-muted-foreground">
            <tr>
              <th className="px-3 py-1.5 font-medium">Entry</th>
              <th className="px-3 py-1.5 font-medium">Applied</th>
              <th className="px-3 py-1.5 font-medium">Ignored</th>
              <th className="px-3 py-1.5 font-medium">Why</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(({ entry, applied, ignored }) => (
              <tr
                key={`${entry}\n${ignored.rule}\n${ignored.group}`}
                className="border-t"
              >
                <td className="px-3 py-1.5 break-all">{entry}</td>
                <td className="px-3 py-1.5">
                  {name(applied.rule)}, {exit(applied.exit)}
                </td>
                <td className="px-3 py-1.5">{name(ignored.rule)}</td>
                <td className="px-3 py-1.5 text-muted-foreground">
                  {applied.group ? "Higher on the map" : "Typed"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {overrides.length > shown.length && (
        <p className="text-xs text-muted-foreground">
          and {overrides.length - shown.length} more
        </p>
      )}
    </section>
  );
}
