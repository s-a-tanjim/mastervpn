import { useId, type PointerEvent as ReactPointerEvent } from "react";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { APP_DNS_ROW, type Automatic } from "../dns-lens";
import {
  DIRECT,
  FALLBACK,
  MAX_NAME,
  TUNNEL,
  groupLabel,
  networkList,
  readEntry,
  type ExitId,
  type MapIssue,
  type MapRule,
  type ResolverRef,
  type RoutingMap,
} from "../routing-plan";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Chips } from "@/components/app/chips";
import { FormField } from "@/components/app/form-field";
import { RuleEntries } from "./RoutingEntries";
import { Issues } from "./RoutingIssues";

/** One of the choices in a card's segmented control. */
export const CHOICE_CLASS =
  "min-w-0 shrink flex-auto px-2 data-[state=on]:bg-input";

export const APP_DNS_TITLE = "Block app DNS";

/**
 * How a wire is drawn: any VPN of ours is the tunnel, the ordinary way is
 * hollow, another program's VPN is neither.
 */
export type Path = "vpn" | "direct" | "other" | "blocked" | "none";
export type ExitOption = { exit: ExitId; label: string };
/** Who can answer a row's names, and who does; in the DNS lens only. */
export type LookupChoice = {
  value: ResolverRef | null;
  options: Array<{ resolver: ResolverRef; label: string }>;
  onChange: (resolver: ResolverRef | null) => void;
};

/** What the lens in use shows of a row; the rest of the row is the map's. */
export type RowLook = {
  path: Path;
  /** Where its wire goes; null leaves it to the tags. */
  via: string | null;
  tags: string[];
  dimmed: boolean;
  /** It decides what was asked in "Where does this go?". */
  lit: boolean;
};

const lookAttributes = ({ path, dimmed, lit }: RowLook) => ({
  "data-path": path,
  "data-dimmed": dimmed ? "" : undefined,
  "data-lit": lit ? "" : undefined,
});

/** Where a row's wire goes. */
const Via = ({ children }: { children: string | null }) =>
  children && (
    <span className="routing-via" title={children}>
      {children}
    </span>
  );

function RowTags({ tags }: { tags: string[] }) {
  if (tags.length === 0) return null;
  return (
    <span className="routing-row-tags">
      {tags.map((tag) => (
        <span key={tag} className="routing-tag">
          {tag}
        </span>
      ))}
    </span>
  );
}

/** Absent in a lens whose wires cannot be dragged. */
export type PortHandlers = {
  onPointerDown: (event: ReactPointerEvent<HTMLElement>) => void;
  onPointerMove: (event: ReactPointerEvent<HTMLElement>) => void;
  onPointerUp: () => void;
  onPointerCancel: () => void;
};

function ExitChoice({
  name,
  value,
  options,
  optional,
  onChange,
}: {
  name: string;
  value: ExitId | null;
  /** Every exit on the board when it shows profile exits; else Tunnel and Direct. */
  options: ExitOption[] | null;
  optional: boolean;
  onChange: (exit: ExitId | null) => void;
}) {
  if (options)
    return (
      <FormField label="Send through">
        {(id) => (
          <NativeSelect
            id={id}
            value={value ?? "none"}
            onChange={(event) =>
              onChange(
                event.target.value === "none" ? null : event.target.value,
              )
            }
          >
            {options.map(({ exit, label }) => (
              <NativeSelectOption key={exit} value={exit}>
                {label}
              </NativeSelectOption>
            ))}
            {optional && (
              <NativeSelectOption value="none">
                Not connected
              </NativeSelectOption>
            )}
          </NativeSelect>
        )}
      </FormField>
    );
  // "None" is what fits the narrow editor; the accessible name stays the state's.
  const choices: Array<{ exit: ExitId | null; label: string; name?: string }> =
    [
      { exit: TUNNEL, label: "Tunnel" },
      { exit: DIRECT, label: "Direct" },
      ...(optional
        ? [{ exit: null, label: "None", name: "Not connected" }]
        : []),
    ];
  const label = `${name}-label`;
  return (
    <div className="grid gap-2">
      <span id={label} className="text-sm font-medium">
        Send through
      </span>
      <ToggleGroup
        type="single"
        variant="outline"
        size="sm"
        aria-labelledby={label}
        className="w-full max-w-full"
        value={value ?? "none"}
        // A single toggle group reports "" when its pressed item is clicked
        // again; one exit is always chosen, so that is ignored.
        onValueChange={(next) => {
          if (next) onChange(next === "none" ? null : next);
        }}
      >
        {choices.map(({ exit, label, name }) => (
          <ToggleGroupItem
            key={label}
            value={exit ?? "none"}
            aria-label={name}
            className={CHOICE_CLASS}
          >
            {label}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
    </div>
  );
}

function LookupSelect({ value, options, onChange }: LookupChoice) {
  return (
    <FormField label="Look up with">
      {(id) => (
        <NativeSelect
          id={id}
          value={value ?? ""}
          onChange={(event) => onChange(event.target.value || null)}
        >
          <NativeSelectOption value="">Follows traffic</NativeSelectOption>
          {options.map(({ resolver, label }) => (
            <NativeSelectOption key={resolver} value={resolver}>
              {label}
            </NativeSelectOption>
          ))}
          {value && !options.some(({ resolver }) => resolver === value) && (
            <NativeSelectOption value={value}>Removed</NativeSelectOption>
          )}
        </NativeSelect>
      )}
    </FormField>
  );
}

export function RuleNode({
  rule,
  map,
  first,
  last,
  exit,
  look,
  options,
  lookup,
  open,
  held,
  issues,
  port,
  onToggle,
  onUpdate,
  onMap,
  onMove,
  onRemove,
  onFix,
}: {
  rule: MapRule;
  /** The whole map, for the groups the rule can attach. */
  map: RoutingMap;
  first: boolean;
  last: boolean;
  /** The rule's exit, or null when it is unwired or its exit is gone. */
  exit: ExitId | null;
  look: RowLook;
  options: ExitOption[] | null;
  /** Absent where the row's names cannot be wired to a resolver. */
  lookup?: LookupChoice;
  open: boolean;
  held: boolean;
  issues: MapIssue[];
  port?: PortHandlers;
  onToggle: () => void;
  onUpdate: (patch: Partial<MapRule>) => void;
  onMap: (map: RoutingMap) => void;
  onMove: (by: -1 | 1) => void;
  onRemove: () => void;
  onFix: (issue: MapIssue) => void;
}) {
  const entries = networkList(rule.networks).map(readEntry);
  // Group names lead the summary: they say more than their first entries.
  const shown = [
    ...(rule.groups ?? []).map((id) => groupLabel(map, id) ?? "Missing group"),
    ...entries.map((entry) => entry.value),
  ];
  // While the field is visible its problems sit under it; a closed card
  // still shows them at its foot. An open, empty field says what it takes
  // itself, so the note that nothing is added waits until the card closes.
  const about = issues.filter((issue) => issue.field === "networks");
  const fieldIssues = open && shown.length > 0 ? about : [];
  const cardIssues = issues.filter((issue) => !(open && about.includes(issue)));
  return (
    <li
      className="routing-node routing-rule"
      data-exit={exit ?? "none"}
      {...lookAttributes(look)}
      data-open={open ? "" : undefined}
      data-issue={issues.some((issue) => issue.blocking) ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${rule.id}`}
      />
      <button
        className="routing-node-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="routing-node-text">
          <strong>{rule.name.trim() || "Unnamed destination"}</strong>
          <small className="network-value">
            {shown.slice(0, 2).join(", ") || "Nothing added yet"}
            {shown.length > 2 && ` +${shown.length - 2}`}
          </small>
        </span>
        <Via>{look.via}</Via>
        <RowTags tags={look.tags} />
      </button>
      {open && (
        <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
          <FormField label="Name">
            {(id) => (
              <Input
                id={id}
                value={rule.name}
                maxLength={MAX_NAME}
                onChange={(event) => onUpdate({ name: event.target.value })}
              />
            )}
          </FormField>
          <FormField
            label="Networks, names and groups"
            description={
              fieldIssues.length > 0
                ? undefined
                : "A CIDR, a hostname (*.example.com for subdomains only) or a group’s name. Enter or a comma adds it."
            }
          >
            {(id) => (
              <>
                <RuleEntries
                  id={id}
                  map={map}
                  rule={rule}
                  invalid={fieldIssues.some((issue) => issue.blocking)}
                  describedBy={
                    fieldIssues.length > 0 ? `${id}-issues` : undefined
                  }
                  onChange={onMap}
                />
                {fieldIssues.length > 0 && (
                  <div id={`${id}-issues`} className="grid gap-1.5">
                    <Issues issues={fieldIssues} inline />
                  </div>
                )}
              </>
            )}
          </FormField>
          <ExitChoice
            name={`exit-${rule.id}`}
            value={exit}
            options={options}
            optional
            onChange={(next) => onUpdate({ exit: next })}
          />
          {lookup && <LookupSelect {...lookup} />}
          <div className="flex flex-wrap items-center gap-1">
            <Button
              variant="ghost"
              size="xs"
              className="text-destructive hover:bg-destructive-soft hover:text-destructive"
              onClick={onRemove}
            >
              <Trash2 />
              Remove destination
            </Button>
            <Button
              variant="ghost"
              size="icon-xs"
              className="ml-auto"
              aria-label="Move up"
              title="Move up"
              disabled={first}
              onClick={() => onMove(-1)}
            >
              <ArrowUp />
            </Button>
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label="Move down"
              title="Move down"
              disabled={last}
              onClick={() => onMove(1)}
            >
              <ArrowDown />
            </Button>
          </div>
        </div>
      )}
      <Issues issues={cardIssues} onFix={onFix} />
      <span
        className="routing-port routing-port-out"
        data-port={`out:${rule.id}`}
        data-held={held ? "" : undefined}
        data-fixed={port ? undefined : ""}
        aria-hidden="true"
        {...port}
      />
    </li>
  );
}

export function AutomaticNode({
  row,
  look,
  open,
  full,
  onToggle,
  onCopy,
}: {
  row: Automatic;
  look: RowLook;
  open: boolean;
  /** No room for another destination. */
  full: boolean;
  onToggle: () => void;
  onCopy: () => void;
}) {
  return (
    <li
      className="routing-node routing-rule routing-automatic"
      data-exit={row.exit}
      {...lookAttributes(look)}
      data-open={open ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${row.id}`}
      />
      <button
        className="routing-node-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="routing-node-text">
          <strong>{row.name}</strong>
          <small>
            {row.names.slice(0, 2).join(", ")}
            {row.names.length > 2 && ` +${row.names.length - 2}`}
          </small>
        </span>
        <Via>{look.via}</Via>
        <RowTags tags={look.tags} />
      </button>
      {open && (
        <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
          <Chips kind="name" values={row.names} />
          <Button
            variant="outline"
            size="sm"
            className="justify-self-start"
            disabled={full}
            onClick={onCopy}
          >
            <Plus />
            {row.action}
          </Button>
        </div>
      )}
      <span
        className="routing-port routing-port-out"
        data-port={`out:${row.id}`}
        aria-hidden="true"
      />
    </li>
  );
}

export function FallbackNode({
  exit,
  look,
  options,
  lookup,
  open,
  held,
  issues,
  port,
  onToggle,
  onWire,
  onFix,
}: {
  /** Null only when its exit is gone. */
  exit: ExitId | null;
  look: RowLook;
  options: ExitOption[] | null;
  /** Absent where the row's names cannot be wired to a resolver. */
  lookup?: LookupChoice;
  open: boolean;
  held: boolean;
  issues: MapIssue[];
  port?: PortHandlers;
  onToggle: () => void;
  onWire: (exit: ExitId) => void;
  onFix: (issue: MapIssue) => void;
}) {
  return (
    <li
      className="routing-node routing-rule routing-fallback"
      data-exit={exit ?? "none"}
      {...lookAttributes(look)}
      data-open={open ? "" : undefined}
      data-issue={issues.some((issue) => issue.blocking) ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${FALLBACK}`}
      />
      <button
        className="routing-node-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="routing-node-text">
          <strong>Everything else</strong>
          <small>Any other destination</small>
        </span>
        <Via>{look.via}</Via>
        <RowTags tags={look.tags} />
      </button>
      {open && (
        <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
          <ExitChoice
            name="exit-fallback"
            value={exit}
            options={options}
            optional={false}
            onChange={(next) => next && onWire(next)}
          />
          {lookup && <LookupSelect {...lookup} />}
        </div>
      )}
      <Issues issues={issues} onFix={onFix} />
      <span
        className="routing-port routing-port-out"
        data-port={`out:${FALLBACK}`}
        data-held={held ? "" : undefined}
        data-fixed={port ? undefined : ""}
        aria-hidden="true"
        {...port}
      />
    </li>
  );
}

/** The names Block app DNS refuses, with its switch. */
export function AppDnsNode({
  look,
  blocked,
  onBlocked,
}: {
  look: RowLook;
  blocked: boolean;
  onBlocked: (blocked: boolean) => void;
}) {
  const id = useId();
  return (
    <li
      className="routing-node routing-rule routing-automatic"
      {...lookAttributes(look)}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${APP_DNS_ROW}`}
      />
      <div className="routing-node-face">
        <span className="routing-node-text">
          <strong>
            <label htmlFor={id}>{APP_DNS_TITLE}</label>
          </strong>
          <small id={`${id}-names`}>DNS-over-HTTPS services</small>
        </span>
        <Switch
          id={id}
          aria-describedby={`${id}-names`}
          checked={blocked}
          onCheckedChange={onBlocked}
        />
      </div>
      <span
        className="routing-port routing-port-out"
        data-port={`out:${APP_DNS_ROW}`}
        aria-hidden="true"
      />
    </li>
  );
}
