import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Globe,
  Laptop,
  Plus,
  Shield,
  ShieldCheck,
  Trash2,
  Waypoints,
} from "lucide-react";
import type {
  ControllerFeature,
  DirectNetwork,
  LatencyStatistics,
  ProfileRecord,
  SessionDns,
  TrafficStatistics,
} from "../bindings/models";
import { backend } from "../bridge";
import { onDesktopChange } from "../desktop-changes";
import { useDirectStatistics } from "../direct-statistics";
import { useHostNetwork } from "../host-network";
import { HostRouting } from "../host-routes";
import { loadAllowLan } from "../lan-access";
import { formatLatency, formatRate } from "../traffic";
import {
  MAX_DNS_SERVERS,
  readServers,
  withServers,
  type DirectDns,
  type DnsSettings,
} from "../dns-settings";
import {
  DIRECT,
  FALLBACK,
  MAX_NAME,
  MAX_NETWORKS_TEXT,
  MAX_RULES,
  TUNNEL,
  applyFix,
  checkMap,
  connectRouting,
  defaultMap,
  groupLabel,
  hasNames,
  moveRule,
  networkList,
  newRule,
  readEntry,
  sameMap,
  sameRouting,
  type CompiledRouting,
  type ConnectRouting,
  type ExitId,
  type MapCheck,
  type MapIssue,
  type MapRule,
  type RoutingMap,
} from "../routing-plan";
import { readEndpoint, serverAssignsDns } from "../profile";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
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
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Chips } from "@/components/app/chips";
import { ResolverLookups, resolverName } from "@/components/app/resolvers";
import { cn } from "@/lib/utils";
import { FormError, FormField, FormWarning } from "@/components/app/form-field";
import { Issues } from "./RoutingIssues";
import { RuleEntries } from "./RoutingEntries";
import { GroupsSheet, Overlaps, groupProblem } from "./RoutingGroups";
import {
  HostRoutes,
  NowAndAfter,
  routesToShow,
  useHostRoutesOpen,
} from "./HostRouting";

/** Networks or names listed in the breakdown before the rest fold away. */
const SHOWN_CHIPS = 6;

/** What the routing page reads from the active session. */
type LiveSession = {
  dns?: SessionDns;
  reconnecting: boolean;
  statistics?: TrafficStatistics | null;
};
/** Beyond this many VPN exits, only the wired ones and the selected one show. */
const SHOWN_PROFILES = 6;

export function Routing({
  profiles,
  selected,
  saved,
  draft,
  connectedId,
  live,
  onSelect,
  onImport,
  onDraft,
  onSave,
  dns,
  onDns,
  features,
  session,
  onEditProfile,
}: {
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  /** The one map every profile shares, if one is saved. */
  saved?: RoutingMap;
  /** Unsaved edits, kept while moving between pages. */
  draft?: RoutingMap;
  /** The profile with a session right now, if any. */
  connectedId?: string;
  /** What that session was started with, when this app started it. */
  live?: ConnectRouting | null;
  onSelect: (id: string) => void;
  onImport: () => void;
  onDraft: (map: RoutingMap | null) => void;
  /** Null removes the saved map so connections use each profile's own routing. */
  onSave: (map: RoutingMap | null) => void;
  /** DNS choices; they apply at once, without saving the map. */
  dns: DnsSettings;
  onDns: (dns: DnsSettings) => void;
  /** What the controller builds; controls for the rest are hidden. */
  features: readonly ControllerFeature[];
  /** The session of the profile `connectedId` names. */
  session?: LiveSession;
  /** Opens a profile's settings, for problems only the profile can fix. */
  onEditProfile?: (id: string) => void;
}) {
  const [message, setMessage] = useState("");
  const [groupsOpen, setGroupsOpen] = useState(false);
  // checkMap compiles the map once per profile, so it runs only when its
  // inputs change, not on every render.
  const base = useMemo(() => saved ?? defaultMap(profiles), [saved, profiles]);
  const map = draft ?? base;
  const check = useMemo(() => checkMap(map, profiles), [map, profiles]);
  const host = useHostNetwork();
  const hostRouting = useMemo(() => host && new HostRouting(host), [host]);
  const connected = profiles.find((profile) => profile.id === connectedId);
  const offered = useMemo(
    () =>
      saved && connected
        ? connectRouting(saved, connected, features.includes("nameRules"))
        : null,
    [saved, connected, features],
  );
  if (!selected)
    return (
      <Empty className="border bg-card">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <Waypoints />
          </EmptyMedia>
          <EmptyTitle>
            <h2>No profile to route yet</h2>
          </EmptyTitle>
          <EmptyDescription>
            Import a profile, then wire its destinations to the tunnel or to
            your ordinary connection.
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button onClick={onImport}>
            <Plus />
            Import a profile
          </Button>
        </EmptyContent>
      </Empty>
    );

  const dirty = !sameMap(map, base);
  const issues = shownIssues(check.issues, profiles);
  const problems = issues.filter((issue) => issue.blocking).length;
  const groupMarked = groupProblem(check.issues);
  // A map applies when a connection starts, so a session from before it was
  // saved (or started with other routing) keeps what it started with.
  const inUse = Boolean(
    offered?.destinations && live && sameRouting(live, offered),
  );
  const unused = Boolean(offered?.destinations) && !inUse;
  const change = (next: RoutingMap) => {
    setMessage("");
    onDraft(next);
  };

  return (
    <section className="routing grid gap-4" aria-label="Routing map">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <h2 className="truncate text-base font-semibold">Routing map</h2>
        <p
          className="routing-state flex flex-wrap items-center gap-1.5 max-md:basis-full md:ml-auto"
          data-dirty={dirty || undefined}
        >
          {(dirty || saved) && problems > 0 ? (
            <Badge
              variant="outline"
              className="border-destructive/40 text-destructive"
            >
              <CircleAlert />
              {`${problems} ${problems === 1 ? "problem" : "problems"}`}
            </Badge>
          ) : dirty ? (
            <Badge
              variant="outline"
              className="border-warning-border bg-warning-soft text-warning-foreground"
            >
              Unsaved changes
            </Badge>
          ) : saved ? (
            <>
              <Badge variant="secondary">
                <Check />
                Saved
              </Badge>
              {inUse && (
                <Badge className="bg-success-soft text-success-foreground">
                  In use
                </Badge>
              )}
              {unused && <Badge variant="outline">Not in use yet</Badge>}
            </>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">
              No saved map
            </Badge>
          )}
        </p>
        {/* Short labels beside the title; each keeps its full accessible name. */}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            className="routing-groups-button"
            data-issue={groupMarked ? "" : undefined}
            onClick={() => setGroupsOpen(true)}
          >
            {groupMarked && <CircleAlert className="text-destructive" />}
            Groups
            {groupMarked && <span className="sr-only">, has a problem</span>}
          </Button>
          {saved && (
            <Button
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              aria-label="Remove saved map"
              onClick={() => {
                onSave(null);
                setMessage(
                  "Saved map removed. Each VPN uses its profile's own routing.",
                );
              }}
            >
              Remove
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={!dirty}
            aria-label="Discard changes"
            onClick={() => change(base)}
          >
            Discard
          </Button>
          <Button
            size="sm"
            disabled={!dirty || !check.valid}
            aria-label="Save routing"
            onClick={() => {
              onSave(map);
              setMessage("Routing map saved.");
            }}
          >
            Save
          </Button>
        </div>
      </div>
      <p className="sr-only" role="status">
        {message}
      </p>
      {unused && connected && (
        <FormWarning>
          {connected.name} is connected without this map. Disconnect and connect
          again to use it.
        </FormWarning>
      )}

      <RoutingGraph
        profiles={profiles}
        selected={selected}
        connected={connected}
        session={session}
        dns={dns}
        onDns={onDns}
        features={features}
        map={map}
        check={check}
        issues={issues}
        hostRouting={hostRouting}
        onChange={change}
        onEditProfile={onEditProfile}
      />

      <GroupsSheet
        open={groupsOpen}
        onOpenChange={setGroupsOpen}
        map={map}
        issues={check.issues}
        onChange={change}
      />

      <Outcome
        map={map}
        profiles={profiles}
        selected={selected}
        lookups={connected?.id === selected.id ? session?.dns : undefined}
        blockAppDns={dns.blockAppDns && features.includes("blockAppDns")}
        nameRules={features.includes("nameRules")}
        check={check}
        hostRouting={hostRouting}
        connected={connectedId !== undefined}
        onSelect={(id) => {
          setMessage("");
          onSelect(id);
        }}
      />
    </section>
  );
}

/**
 * Issues as shown on the board. With several profiles, a problem about how a
 * profile fits names it, and profiles with the same problem share one line.
 */
function shownIssues(
  issues: MapIssue[],
  profiles: ProfileRecord[],
): MapIssue[] {
  if (profiles.length < 2) return issues;
  const shown: MapIssue[] = [];
  const groups = new Map<string, { index: number; names: string[] }>();
  for (const issue of issues) {
    const name = profiles.find((profile) => profile.id === issue.profile)?.name;
    if (!issue.fit || !name) {
      shown.push(issue);
      continue;
    }
    const key = `${issue.target}\n${issue.message}`;
    const group = groups.get(key);
    if (group) {
      group.names.push(name);
      const first = shown[group.index];
      shown[group.index] = {
        ...first,
        message: `${group.names.join(", ")}: ${issue.message}`,
        blocking: first.blocking || issue.blocking,
      };
    } else {
      groups.set(key, { index: shown.length, names: [name] });
      shown.push({ ...issue, message: `${name}: ${issue.message}` });
    }
  }
  return shown;
}

function Outcome({
  map,
  profiles,
  selected,
  lookups,
  blockAppDns,
  nameRules,
  check,
  hostRouting,
  connected,
  onSelect,
}: {
  map: RoutingMap;
  profiles: ProfileRecord[];
  selected: ProfileRecord;
  /** The selected profile's session DNS, while it is connected. */
  lookups?: SessionDns;
  blockAppDns: boolean;
  /** Whether the controller builds name rules. */
  nameRules: boolean;
  check: MapCheck;
  hostRouting: HostRouting | null;
  /** Whether any session is running. */
  connected: boolean;
  onSelect: (id: string) => void;
}) {
  const several = profiles.length > 1;
  const use = check.uses[selected.id];
  const compiled = use?.kind === "map" ? use.compiled : null;
  const marked =
    check.issues.some((issue) => issue.blocking && !issue.fit) ||
    (!several && !compiled?.valid);
  const result = !marked && compiled?.valid ? compiled : null;
  const unsupported = !nameRules && !!result && hasNames(result.domains);
  const general = check.issues.filter((issue) => issue.target === "plan");
  // The breakdown says what a fitting map sends; a sentence only says why
  // there is none.
  const note = marked
    ? "Fix the marked parts of the map to see what it sends."
    : !compiled
      ? `${selected.name} is not on the map. It connects with the profile's own routing.`
      : !compiled.valid
        ? `The map does not fit ${selected.name}, so it connects with the profile's own routing.`
        : null;
  return (
    <Card
      className="routing-outcome gap-4"
      role="region"
      aria-label="When you connect"
    >
      <CardHeader>
        <CardTitle>
          <h2 className="text-base">When you connect</h2>
        </CardTitle>
        {several && (
          <CardAction>
            <NativeSelect
              aria-label="Profile"
              size="sm"
              className="max-w-56 font-medium"
              value={selected.id}
              onChange={(event) => onSelect(event.target.value)}
            >
              {profiles.map((profile) => (
                <NativeSelectOption key={profile.id} value={profile.id}>
                  {profile.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </CardAction>
        )}
        {note && <CardDescription>{note}</CardDescription>}
        {unsupported && (
          <Badge variant="outline" className="justify-self-start">
            Name rules unsupported
          </Badge>
        )}
      </CardHeader>
      <CardContent className="grid gap-4">
        {general.map((issue) => (
          <FormError key={issue.message}>{issue.message}</FormError>
        ))}
        {!marked && compiled && !compiled.valid && (
          <div className="routing-misfit overflow-hidden rounded-lg border">
            <Issues
              issues={compiled.issues.filter((issue) => issue.blocking)}
            />
          </div>
        )}
        {result && (
          <Breakdown key={selected.id} compiled={result} lookups={lookups} />
        )}
        {result && hostRouting && (
          <NowAndAfter
            key={`routes-${selected.id}`}
            routing={hostRouting}
            map={map}
            compiled={result}
            allowLan={loadAllowLan(selected.id)}
            connected={connected}
          />
        )}
        {result && <Overlaps map={map} compiled={result} />}
        {nameRules && (
          <DomainLimits
            wireguard={selected.summary.protocol === "WireGuard"}
            blockAppDns={blockAppDns}
          />
        )}
      </CardContent>
    </Card>
  );
}

/**
 * What each exit takes, as lists and tags. A family the tunnel takes whole
 * is one tag, and so is whatever goes direct without being listed.
 */
function Breakdown({
  compiled,
  lookups,
}: {
  compiled: CompiledRouting;
  lookups?: SessionDns;
}) {
  const { ipv4, ipv6 } = compiled.defaults;
  const all = compiled.full || (ipv4 === "tunnel" && ipv6 === "tunnel");
  const whole = all
    ? "All traffic"
    : ipv4 === "tunnel"
      ? "All IPv4"
      : ipv6 === "tunnel"
        ? "All IPv6"
        : null;
  const networks = all
    ? []
    : compiled.destinations.filter(
        (network) => (network.includes(":") ? ipv6 : ipv4) === "direct",
      );
  const carved = whole ? compiled.direct : [];
  const tunnelNames = compiled.domains?.tunnel ?? [];
  const directNames = compiled.domains?.direct ?? [];
  const blocked = compiled.ipv6Blocked && !all;
  const rest = all
    ? null
    : ipv4 === "direct"
      ? ipv6 === "direct" && !blocked
        ? "Everything else"
        : "Other IPv4"
      : blocked
        ? null
        : "Other IPv6";
  const direct =
    carved.length > 0 ||
    directNames.length > 0 ||
    rest !== null ||
    blocked ||
    Boolean(lookups?.direct.length);
  return (
    <div
      className={cn(
        "grid gap-px overflow-hidden rounded-lg border bg-border",
        direct && "md:grid-cols-2",
      )}
    >
      <div className="flex flex-col items-start gap-2.5 bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 self-stretch">
          {/* As tall as a tag, so both headings stay level when tags wrap. */}
          <h3 className="flex min-h-5.5 items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <ShieldCheck className="size-3.5 text-primary" />
            Through the tunnel
          </h3>
          <Badge variant="outline" className="font-normal">
            Blocked if the tunnel fails
          </Badge>
        </div>
        {whole && (
          <Badge variant="secondary" data-scope="tunnel">
            {whole}
          </Badge>
        )}
        <Listed
          className="routing-destinations"
          values={networks}
          noun="networks"
        />
        <Listed
          kind="name"
          className="routing-names"
          values={tunnelNames}
          noun="domains"
        />
        <Lookups resolvers={lookups?.tunnel} />
      </div>
      {direct && (
        <div className="flex flex-col items-start gap-2.5 bg-card p-4">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 self-stretch">
            <h3 className="flex min-h-5.5 items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <Globe className="size-3.5" />
              Direct
            </h3>
            {blocked && (
              <Badge variant="outline" className="font-normal">
                Other IPv6 blocked
              </Badge>
            )}
          </div>
          <Listed className="routing-direct" values={carved} noun="networks" />
          <Listed
            kind="name"
            className="routing-names"
            values={directNames}
            noun="domains"
          />
          {rest && (
            <Badge
              variant="secondary"
              data-scope="direct"
              title={
                rest === "Everything else"
                  ? "Including your local network"
                  : undefined
              }
            >
              {rest}
            </Badge>
          )}
          <Lookups resolvers={lookups?.direct} />
        </div>
      )}
    </div>
  );
}

/** A few chips; a tag opens the whole list, which scrolls in place. */
function Listed({
  values,
  noun,
  kind,
  className,
}: {
  values: string[];
  /** What the values are, in the plural, for the tag's accessible name. */
  noun: string;
  kind?: "network" | "name";
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  if (values.length === 0) return null;
  // Folding a single value away would save nothing.
  const folds = values.length > SHOWN_CHIPS + 1;
  const toggle = folds && (
    <button
      type="button"
      className="routing-more inline-flex cursor-pointer items-center gap-0.5 rounded-full border px-2 py-0.5 text-xs font-medium text-foreground outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50"
      aria-expanded={open}
      aria-label={
        open ? `Show fewer ${noun}` : `Show all ${values.length} ${noun}`
      }
      onClick={() => setOpen(!open)}
    >
      {open ? "Show fewer" : `+${values.length - SHOWN_CHIPS}`}
      <ChevronDown
        aria-hidden="true"
        className={cn(
          "size-3.5 text-muted-foreground transition-transform",
          open && "rotate-180",
        )}
      />
    </button>
  );
  if (!open)
    return (
      <Chips
        kind={kind}
        className={className}
        values={folds ? values.slice(0, SHOWN_CHIPS) : values}
        more={toggle}
      />
    );
  return (
    <>
      <div
        className="max-h-40 self-stretch overflow-y-auto rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
        tabIndex={0}
      >
        <Chips kind={kind} className={className} values={values} />
      </div>
      {toggle}
    </>
  );
}

/** A session's lookups per DNS server, at the foot of an exit's column. */
function Lookups({ resolvers }: { resolvers?: SessionDns["tunnel"] }) {
  if (!resolvers?.length) return null;
  return (
    <div className="mt-auto flex gap-3 self-stretch border-t pt-2.5">
      <h4 className="text-xs font-medium text-muted-foreground">DNS</h4>
      <ResolverLookups resolvers={resolvers} />
    </div>
  );
}

/** What hostname rules cannot do, stated wherever they can be added. */
function DomainLimits({
  wireguard,
  blockAppDns,
}: {
  wireguard: boolean;
  blockAppDns: boolean;
}) {
  return (
    <details className="routing-limits group text-xs text-muted-foreground">
      <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-full border px-2.5 py-1 font-medium text-foreground outline-none select-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
        Limits of domain rules
        <ChevronDown
          aria-hidden="true"
          className="size-3.5 text-muted-foreground transition-transform group-open:rotate-180"
        />
      </summary>
      <ul className="mt-2 grid list-disc gap-1 rounded-lg border bg-muted/50 py-3 pr-3.5 pl-8">
        <li>Only hostnames are matched. URL paths are ignored.</li>
        {blockAppDns ? (
          <li>
            Apps that do their own DNS bypass the rules. Block app DNS stops
            well-known DNS-over-HTTPS services, so browsers use system DNS.
          </li>
        ) : (
          <li>
            Apps that do their own DNS, for example browsers using
            DNS-over-HTTPS, bypass the rules. MasterVPN answers Firefox's canary
            domain so its default DNS-over-HTTPS turns off.
          </li>
        )}
        <li>
          Sites that share a CDN address with a ruled site follow that site's
          exit.
        </li>
        <li>
          Names resolved before you connect follow the new rules after their
          next lookup. MasterVPN flushes the system DNS cache and looks up exact
          names when you connect.
        </li>
        <li>
          Whoever answers DNS for a name you send direct decides which addresses
          leave outside the tunnel. Networks you wire by hand never move.
        </li>
        {wireguard && (
          <li>
            A tunnel-ruled address outside the peers' AllowedIPs is blocked,
            never sent direct.
          </li>
        )}
      </ul>
    </details>
  );
}

type Point = { x: number; y: number };
type Geometry = { width: number; height: number; ports: Record<string, Point> };
type Drag = { id: string; point: Point; over: ExitId | null; moved: boolean };
/** Added and left as it was: still the generated name, nothing entered or attached. */
function untouched(rule: MapRule): boolean {
  return (
    rule.networks.trim() === "" &&
    !rule.groups?.length &&
    /^Destination \d+$/.test(rule.name)
  );
}

/** How a wire is drawn: any VPN exit is the tunnel, Direct is hollow. */
type Path = "vpn" | "direct" | "none";
type ExitOption = { exit: ExitId; label: string };

const round = (value: number) => Math.round(value * 2) / 2;

/** A circuit trace: out along the row, down a shared lane, into the target. */
function trace(from: Point, to: Point, lane: number): string {
  const rise = to.y - from.y;
  if (Math.abs(rise) < 1 || lane <= from.x || lane >= to.x)
    return `M${from.x} ${from.y}L${to.x} ${to.y}`;
  const cut = Math.min(9, Math.abs(rise) / 2, lane - from.x, to.x - lane);
  const turn = Math.sign(rise) * cut;
  return `M${from.x} ${from.y}H${lane - cut}L${lane} ${from.y + turn}V${to.y - turn}L${lane + cut} ${to.y}H${to.x}`;
}

/** A read-only row the connected session adds to the map. */
type Automatic = {
  id: string;
  name: string;
  names: string[];
  exit: ExitId;
  /** Where a copy goes to override the row, and the action's label. */
  other: ExitId;
  action: string;
};

/** Names as one destination's text, within its length limit. */
function namesText(names: string[]): string {
  let text = "";
  for (const name of names) {
    const next = text ? `${text}\n${name}` : name;
    if (next.length > MAX_NETWORKS_TEXT) break;
    text = next;
  }
  return text;
}

function RoutingGraph({
  profiles,
  selected,
  connected,
  session,
  dns,
  onDns,
  features,
  map,
  check,
  issues,
  hostRouting,
  onChange,
  onEditProfile,
}: {
  profiles: ProfileRecord[];
  selected: ProfileRecord;
  /** The profile with a session right now, if any. */
  connected?: ProfileRecord;
  session?: LiveSession;
  dns: DnsSettings;
  onDns: (dns: DnsSettings) => void;
  features: readonly ControllerFeature[];
  map: RoutingMap;
  check: MapCheck;
  /** The map's issues as shown, see `shownIssues`. */
  issues: MapIssue[];
  /** This computer's own routing, once it is read. */
  hostRouting: HostRouting | null;
  onChange: (map: RoutingMap) => void;
  onEditProfile?: (id: string) => void;
}) {
  const board = useRef<HTMLDivElement>(null);
  const exits = useRef<Record<ExitId, HTMLElement | null>>({});
  const held = useRef<(Drag & { origin: Point }) | null>(null);
  const [geometry, setGeometry] = useState<Geometry | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [drag, setDrag] = useState<Drag | null>(null);
  const [everyProfile, setEveryProfile] = useState(false);
  const hostPanel = useId();
  const [hostOpen, toggleHost] = useHostRoutesOpen();
  const hostRoutes = useMemo(
    () => hostRouting && routesToShow(hostRouting),
    [hostRouting],
  );

  const measure = useCallback(() => {
    const element = board.current;
    if (!element) return;
    const origin = element.getBoundingClientRect();
    const ports: Record<string, Point> = {};
    element.querySelectorAll<HTMLElement>("[data-port]").forEach((port) => {
      if (port.offsetParent === null) return;
      const box = port.getBoundingClientRect();
      ports[port.dataset.port!] = {
        x: round(box.left + box.width / 2 - origin.left),
        y: round(box.top + box.height / 2 - origin.top),
      };
    });
    const next = {
      width: round(origin.width),
      height: round(origin.height),
      ports,
    };
    setGeometry((current) =>
      current && JSON.stringify(current) === JSON.stringify(next)
        ? current
        : next,
    );
  }, []);
  // Port positions follow the DOM layout, so wires are re-measured after each render.
  useLayoutEffect(measure);

  const latest = useRef({ map, onChange });
  latest.current = { map, onChange };
  /** Collapses a card; a destination left untouched since it was added goes away. */
  const close = useCallback((id: string): boolean => {
    setOpen((current) => (current === id ? null : current));
    const { map, onChange } = latest.current;
    const rule = map.rules.find((item) => item.id === id);
    if (!rule || !untouched(rule)) return false;
    onChange({ ...map, rules: map.rules.filter((item) => item.id !== id) });
    return true;
  }, []);
  // A click that starts outside the open card collapses it, after the click
  // has done its own work (opening another card, saving, …).
  const pressed = useRef<{ id: string; outside: boolean } | null>(null);
  useEffect(() => {
    if (open === null) return;
    const down = (event: PointerEvent) => {
      const target = event.target instanceof Element ? event.target : null;
      const inside = Boolean(
        target?.closest(
          "li.routing-rule[data-open], [data-routing-options], dialog[open], .routing-port",
        ),
      );
      pressed.current = { id: open, outside: !inside };
    };
    const click = () => {
      const press = pressed.current;
      pressed.current = null;
      // After React has rendered that click, so `latest` holds its result.
      if (press?.outside) setTimeout(() => close(press.id));
    };
    document.addEventListener("pointerdown", down, true);
    document.addEventListener("click", click);
    return () => {
      document.removeEventListener("pointerdown", down, true);
      document.removeEventListener("click", click);
    };
  }, [open, close]);
  const onEscape = (event: React.KeyboardEvent<HTMLElement>) => {
    if (event.key !== "Escape" || open === null) return;
    const card = (event.target as Element).closest("li.routing-rule");
    if (!card?.hasAttribute("data-open")) return;
    event.preventDefault();
    const removed = close(open);
    const face = card.querySelector<HTMLElement>(".routing-node-face");
    if (!removed) face?.focus();
    else
      requestAnimationFrame(() =>
        board.current
          ?.querySelector<HTMLElement>(".routing-add-button")
          ?.focus(),
      );
  };
  useEffect(() => {
    const element = board.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    void document.fonts?.ready.then(measure);
    return () => observer.disconnect();
  }, [measure]);

  // A profile gets its own exit once there is a choice to make, or once it is wired.
  const wired = new Set([map.fallback, ...map.rules.map((rule) => rule.exit)]);
  const profileExits =
    profiles.length > 1
      ? profiles
      : profiles.filter((profile) => wired.has(profile.id));
  const limited = !everyProfile && profileExits.length > SHOWN_PROFILES;
  const shownProfiles = limited
    ? profileExits.filter(
        (profile) => wired.has(profile.id) || profile.id === selected.id,
      )
    : profileExits;
  const profileNamed = (exit: ExitId | null) =>
    profiles.find((profile) => profile.id === exit);
  /** An exit that is gone reads as unwired. */
  const live = (exit: ExitId | null) =>
    exit === TUNNEL || exit === DIRECT || profileNamed(exit) ? exit : null;
  const pathOf = (exit: ExitId | null): Path =>
    live(exit) === null ? "none" : exit === DIRECT ? "direct" : "vpn";
  const labelOf = (exit: ExitId | null) =>
    exit === TUNNEL
      ? "Tunnel"
      : exit === DIRECT
        ? "Direct"
        : (profileNamed(exit)?.name ?? "Not connected");
  const options: ExitOption[] | null =
    shownProfiles.length > 0
      ? [TUNNEL, ...shownProfiles.map((profile) => profile.id), DIRECT].map(
          (exit) => ({ exit, label: labelOf(exit) }),
        )
      : null;
  const order = [TUNNEL, ...shownProfiles.map((profile) => profile.id), DIRECT];
  // Who takes Tunnel when connected; a profile it does not fit uses its own routing.
  const followers = profiles.filter((profile) => {
    const use = check.uses[profile.id];
    return use?.kind === "map" && use.via === "tunnel" && use.compiled.valid;
  });
  // One profile without wires of its own: Tunnel is simply that profile.
  const single = profiles.length === 1 && profileExits.length === 0;
  const takesTunnel = (profile?: ProfileRecord) => {
    const use = profile && check.uses[profile.id];
    return use?.kind === "map" && use.via === "tunnel";
  };
  // Whose DNS the Tunnel card shows: the connected VPN, else the selected one.
  const tunnelProfile = single
    ? selected
    : takesTunnel(connected)
      ? connected
      : takesTunnel(selected)
        ? selected
        : undefined;
  const liveDns = (profile: ProfileRecord) =>
    profile.id === connected?.id ? session?.dns : undefined;
  const dnsFact = (profile: ProfileRecord, label?: string) => (
    <DnsFact
      key={profile.id}
      profile={profile}
      label={label}
      live={liveDns(profile)}
      reconnecting={profile.id === connected?.id && !!session?.reconnecting}
      servers={
        features.includes("dnsServers") ? (dns.servers[profile.id] ?? []) : []
      }
      onServers={
        features.includes("dnsServers")
          ? (servers) => onDns(withServers(dns, profile.id, servers))
          : undefined
      }
    />
  );

  // The session's own names, shown while connected and never saved.
  const connectedUse = connected && check.uses[connected.id];
  const vpnExit =
    connected && connectedUse?.kind === "map" && connectedUse.via === "profile"
      ? connected.id
      : TUNNEL;
  const automatic: Automatic[] = [];
  if (session?.dns?.vpnNames.length)
    automatic.push({
      id: "automatic-vpn",
      name: "From the VPN",
      names: session.dns.vpnNames,
      exit: vpnExit,
      other: DIRECT,
      action: "Send direct",
    });
  if (session?.dns?.networkNames.length)
    automatic.push({
      id: "automatic-network",
      name: "From this network",
      names: session.dns.networkNames,
      exit: DIRECT,
      other: vpnExit,
      action: "Send through the tunnel",
    });

  const issuesFor = (target: string) =>
    issues
      .filter((issue) => issue.target === target)
      .map((issue) =>
        issue.fix?.kind === "editProfile" && !onEditProfile
          ? { ...issue, fix: undefined }
          : issue,
      );
  const exitOf = (id: string) =>
    id === FALLBACK
      ? map.fallback
      : (automatic.find((row) => row.id === id)?.exit ??
        map.rules.find((rule) => rule.id === id)?.exit ??
        null);
  const wire = (id: string, exit: ExitId | null) =>
    onChange(
      id === FALLBACK
        ? { ...map, fallback: exit ?? map.fallback }
        : {
            ...map,
            rules: map.rules.map((rule) =>
              rule.id === id ? { ...rule, exit } : rule,
            ),
          },
    );
  const update = (id: string, patch: Partial<MapRule>) =>
    onChange({
      ...map,
      rules: map.rules.map((rule) =>
        rule.id === id ? { ...rule, ...patch } : rule,
      ),
    });
  const fix = (issue: MapIssue) => {
    if (issue.fix?.kind === "editProfile")
      onEditProfile?.((profileNamed(issue.profile ?? null) ?? selected).id);
    else if (issue.fix) onChange(applyFix(map, issue.fix));
  };

  const boardPoint = (event: ReactPointerEvent): Point => {
    const origin = board.current!.getBoundingClientRect();
    return {
      x: round(event.clientX - origin.left),
      y: round(event.clientY - origin.top),
    };
  };
  const exitAt = (event: ReactPointerEvent): ExitId | null => {
    for (const exit of order) {
      const box = exits.current[exit]?.getBoundingClientRect();
      if (
        box &&
        event.clientX >= box.left - 12 &&
        event.clientX <= box.right + 12 &&
        event.clientY >= box.top - 12 &&
        event.clientY <= box.bottom + 12
      )
        return exit;
    }
    return null;
  };
  const port = (id: string) => ({
    onPointerDown: (event: ReactPointerEvent<HTMLElement>) => {
      if (event.button !== 0) return;
      event.preventDefault();
      event.currentTarget.setPointerCapture(event.pointerId);
      const point = boardPoint(event);
      held.current = { id, point, over: null, moved: false, origin: point };
    },
    onPointerMove: (event: ReactPointerEvent<HTMLElement>) => {
      const current = held.current;
      if (!current) return;
      const point = boardPoint(event);
      const moved =
        current.moved ||
        Math.hypot(point.x - current.origin.x, point.y - current.origin.y) > 5;
      held.current = { ...current, point, moved, over: exitAt(event) };
      if (moved) setDrag(held.current);
    },
    onPointerUp: () => {
      const current = held.current;
      held.current = null;
      setDrag(null);
      if (!current) return;
      // A dot dropped on an exit plugs in; dropped elsewhere it is unplugged.
      if (!current.moved) setOpen(id);
      else if (current.over) wire(id, current.over);
      else if (id !== FALLBACK) wire(id, null);
    },
    onPointerCancel: () => {
      held.current = null;
      setDrag(null);
    },
  });
  const exitNode = (exit: ExitId) => ({
    "data-exit": exit,
    "data-path": pathOf(exit),
    "data-over": drag?.over === exit ? "" : undefined,
    "data-issue": issuesFor(exit).some((issue) => issue.blocking)
      ? ""
      : undefined,
    ref: (element: HTMLElement | null) => {
      exits.current[exit] = element;
    },
  });

  const ports = geometry?.ports ?? {};
  const source = ports.source;
  // Each exit has its own lane. Lanes for higher exits run nearer the exits,
  // so a wire leaving a high row turns away before it could overlap the final
  // stretch into an exit above its own.
  const spacing = 0.3 / (order.length - 1);
  const lanes = order.map((_, index) => 0.66 - spacing * index);
  const lane = (from: Point, to: Point, exit: ExitId) => {
    let share = lanes[order.indexOf(exit)];
    // A row level with another exit's port would run along that exit's final
    // stretch, so it turns off just before that exit's lane instead.
    const level = order.findIndex(
      (other) =>
        other !== exit &&
        Math.abs((ports[`exit:${other}`]?.y ?? -99) - from.y) < 8,
    );
    if (level >= 0 && lanes[level] < share) share = lanes[level] - spacing / 2;
    return from.x + (to.x - from.x) * share;
  };
  const nodes = [
    ...map.rules.map((rule) => rule.id),
    ...automatic.map((row) => row.id),
    FALLBACK,
  ];
  const wires = nodes.flatMap((id) => {
    const exit = live(exitOf(id));
    const from = ports[`out:${id}`];
    const to = exit && ports[`exit:${exit}`];
    return !exit || !from || !to || drag?.id === id
      ? []
      : [
          {
            key: `${id}:${exit}`,
            exit,
            path: pathOf(exit),
            d: trace(from, to, lane(from, to, exit)),
          },
        ];
  });

  return (
    <div className="routing-canvas">
      <div className="routing-scroll">
        <div
          className="routing-board"
          ref={board}
          data-dragging={drag ? "" : undefined}
        >
          {geometry && (
            <svg
              className="routing-wires"
              width={geometry.width}
              height={geometry.height}
              aria-hidden="true"
            >
              {source &&
                nodes.map((id) => {
                  const to = ports[`in:${id}`];
                  return (
                    to && (
                      <path
                        key={id}
                        className="routing-feed"
                        d={trace(source, to, source.x + (to.x - source.x) / 2)}
                      />
                    )
                  );
                })}
              {/* Hollow direct wires draw their casings first, then their
                  cores, so wires sharing a lane merge instead of braiding. */}
              {wires.map(
                (wire) =>
                  wire.path === "direct" && (
                    <path
                      key={wire.key}
                      className="routing-wire"
                      data-exit={wire.exit}
                      data-path={wire.path}
                      d={wire.d}
                      pathLength={1}
                    />
                  ),
              )}
              {wires.map((wire) => (
                <path
                  key={`${wire.key}:core`}
                  className={
                    wire.path === "direct"
                      ? "routing-wire-core"
                      : "routing-wire"
                  }
                  data-exit={wire.exit}
                  data-path={wire.path}
                  d={wire.d}
                  pathLength={1}
                />
              ))}
              {drag && ports[`out:${drag.id}`] && (
                <path
                  className="routing-wire-held"
                  d={trace(
                    ports[`out:${drag.id}`],
                    drag.point,
                    (ports[`out:${drag.id}`].x + drag.point.x) / 2,
                  )}
                />
              )}
            </svg>
          )}

          <div className="routing-columns">
            <div className="routing-column routing-column-source">
              <p className="routing-column-title">From</p>
              <div className="routing-node routing-terminal">
                <div className="routing-node-face">
                  <Laptop size={16} />
                  <span className="routing-node-text">
                    <strong>This device</strong>
                    <small>Outgoing traffic</small>
                  </span>
                </div>
                <span
                  className="routing-port routing-port-out"
                  data-port="source"
                />
              </div>
            </div>

            <div className="routing-column routing-column-rules">
              <p className="routing-column-title">To</p>
              <ul
                className="routing-rules"
                aria-label="Destinations"
                onKeyDown={onEscape}
              >
                {map.rules.map((rule, index) => (
                  <RuleNode
                    key={rule.id}
                    rule={rule}
                    map={map}
                    first={index === 0}
                    last={index === map.rules.length - 1}
                    exit={live(rule.exit)}
                    path={pathOf(rule.exit)}
                    label={labelOf(live(rule.exit))}
                    options={options}
                    open={open === rule.id}
                    held={drag?.id === rule.id}
                    issues={issuesFor(rule.id)}
                    port={port(rule.id)}
                    onToggle={() =>
                      open === rule.id ? close(rule.id) : setOpen(rule.id)
                    }
                    onUpdate={(patch) => update(rule.id, patch)}
                    onMap={onChange}
                    onMove={(by) => onChange(moveRule(map, rule.id, by))}
                    onRemove={() => {
                      setOpen(null);
                      onChange({
                        ...map,
                        rules: map.rules.filter((item) => item.id !== rule.id),
                      });
                    }}
                  />
                ))}
                <li className="routing-add">
                  <button
                    className="routing-add-button"
                    disabled={map.rules.length >= MAX_RULES}
                    onClick={() => {
                      const rule = newRule(
                        `Destination ${map.rules.length + 1}`,
                      );
                      onChange({ ...map, rules: [...map.rules, rule] });
                      setOpen(rule.id);
                    }}
                  >
                    <Plus size={15} />
                    <span>
                      <strong>Add destination</strong>
                      {map.rules.length === 0 && (
                        <small>
                          Send chosen networks or sites a different way from
                          everything else.
                        </small>
                      )}
                    </span>
                  </button>
                </li>
                {automatic.map((row) => (
                  <AutomaticNode
                    key={row.id}
                    row={row}
                    path={pathOf(row.exit)}
                    label={labelOf(row.exit)}
                    open={open === row.id}
                    full={map.rules.length >= MAX_RULES}
                    onToggle={() => setOpen(open === row.id ? null : row.id)}
                    onCopy={() => {
                      const rule = newRule(
                        row.name,
                        namesText(row.names),
                        row.other,
                      );
                      onChange({ ...map, rules: [...map.rules, rule] });
                      setOpen(rule.id);
                    }}
                  />
                ))}
                <FallbackNode
                  exit={live(map.fallback)}
                  path={pathOf(map.fallback)}
                  label={labelOf(live(map.fallback))}
                  options={options}
                  open={open === FALLBACK}
                  held={drag?.id === FALLBACK}
                  issues={issuesFor(FALLBACK)}
                  port={port(FALLBACK)}
                  onToggle={() => setOpen(open === FALLBACK ? null : FALLBACK)}
                  onWire={(exit) => wire(FALLBACK, exit)}
                  onFix={fix}
                />
              </ul>
            </div>

            <div className="routing-column routing-column-exits">
              <p className="routing-column-title">Through</p>
              <div className="routing-node routing-exit" {...exitNode(TUNNEL)}>
                <span
                  className="routing-port routing-port-in"
                  data-port={`exit:${TUNNEL}`}
                />
                <div className="routing-node-face">
                  <ShieldCheck size={16} />
                  <span className="routing-node-text">
                    <strong>Tunnel</strong>
                    <small>
                      {single ? selected.name : "Whichever VPN is connected"}
                    </small>
                  </span>
                </div>
                {single ? (
                  <ProfileFacts profile={selected} dns={dnsFact(selected)} />
                ) : (
                  <>
                    {followers.length > 0 && (
                      <p className="routing-exit-line">
                        Used by
                        {followers.map((profile) => (
                          <span key={profile.id} className="routing-tag">
                            {profile.name}
                          </span>
                        ))}
                      </p>
                    )}
                    {tunnelProfile && (
                      <dl className="routing-facts">
                        {dnsFact(tunnelProfile, `${tunnelProfile.name} DNS`)}
                      </dl>
                    )}
                  </>
                )}
                {connected && session?.statistics?.current && (
                  <LiveFacts
                    download={session.statistics.downloadBytesPerSecond}
                    upload={session.statistics.uploadBytesPerSecond}
                    latency={session.statistics.latency}
                    latencyTitle="Round trip to the tunnel's DNS server"
                  />
                )}
                <Issues issues={issuesFor(TUNNEL)} onFix={fix} />
              </div>
              {shownProfiles.map((profile) => {
                const use = check.uses[profile.id];
                return (
                  <div
                    key={profile.id}
                    className="routing-node routing-exit"
                    {...exitNode(profile.id)}
                  >
                    <span
                      className="routing-port routing-port-in"
                      data-port={`exit:${profile.id}`}
                    />
                    <div className="routing-node-face">
                      <Shield size={16} />
                      <span className="routing-node-text">
                        <strong>{profile.name}</strong>
                        <small>{profile.summary.protocol}</small>
                      </span>
                    </div>
                    <p className="routing-exit-line">
                      {use?.kind !== "map" ? (
                        <span className="routing-tag">Own routing</span>
                      ) : !use.compiled.valid ? (
                        <>
                          <span className="routing-tag" data-tone="danger">
                            Does not fit
                          </span>
                          <span className="routing-tag">Own routing</span>
                        </>
                      ) : use.via === "profile" ? (
                        <span className="routing-tag" data-tone="brand">
                          Only what is wired here
                        </span>
                      ) : (
                        <span className="routing-tag" data-tone="brand">
                          Follows Tunnel
                        </span>
                      )}
                    </p>
                    {use?.kind === "map" && use.via === "profile" && (
                      <ProfileFacts profile={profile} dns={dnsFact(profile)} />
                    )}
                    <Issues issues={issuesFor(profile.id)} onFix={fix} />
                  </div>
                );
              })}
              {limited && shownProfiles.length < profileExits.length && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="routing-more justify-self-start text-muted-foreground"
                  onClick={() => setEveryProfile(true)}
                >
                  Show all VPNs
                </Button>
              )}
              <div className="routing-node routing-exit" {...exitNode(DIRECT)}>
                <span
                  className="routing-port routing-port-in"
                  data-port={`exit:${DIRECT}`}
                />
                <div className="routing-node-face">
                  <Globe size={16} />
                  <span className="routing-node-text">
                    <strong>Direct</strong>
                    <small>Outside the VPN</small>
                  </span>
                </div>
                <DirectFacts
                  direct={
                    features.includes("splitDns") ? dns.direct : undefined
                  }
                  onDirect={(direct) => onDns({ ...dns, direct })}
                  live={connected ? session?.dns : undefined}
                />
                {hostRoutes && (
                  <button
                    type="button"
                    className="routing-host-toggle"
                    aria-expanded={hostOpen}
                    aria-controls={hostOpen ? hostPanel : undefined}
                    onClick={toggleHost}
                  >
                    This computer
                    <span className="routing-tag">
                      {hostRoutes.defaults.length + hostRoutes.others.length}
                    </span>
                    <ChevronDown size={14} aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
      {hostRoutes && hostOpen && (
        <HostRoutes
          id={hostPanel}
          entries={hostRoutes}
          incomplete={hostRouting!.host.incomplete}
        />
      )}
      {/* Not a list: the board's destinations are the only list items here. */}
      <div className="routing-legend">
        <p>Drag a dot to an exit to wire it.</p>
        <p className="routing-order">
          When destinations overlap
          {["Narrowest network", "Longest name", "Everything else"].map(
            (step, index) => (
              <Fragment key={step}>
                {index > 0 && (
                  <>
                    <ChevronRight size={12} aria-hidden="true" />
                    <span className="sr-only">, then</span>
                  </>
                )}
                <span className="routing-tag">{step}</span>
              </Fragment>
            ),
          )}
        </p>
      </div>
    </div>
  );
}

/** What a profile's tunnel can carry, as far as the profile says. */
function ProfileFacts({
  profile,
  dns,
}: {
  profile: ProfileRecord;
  /** The profile's DNS line, see `DnsFact`. */
  dns: React.ReactNode;
}) {
  return (
    <dl className="routing-facts">
      {profile.summary.endpoints.length > 0 && (
        <div>
          <dt>Server</dt>
          <dd className="routing-tagged">
            {profile.summary.endpoints.slice(0, 3).map((value, index) => {
              const { address, transport } = readEndpoint(value);
              return (
                <span key={`${value}:${index}`}>
                  <span className="network-value">{address}</span>
                  {transport && (
                    <span className="routing-tag">{transport}</span>
                  )}
                </span>
              );
            })}
            {profile.summary.endpoints.length > 3 &&
              `+${profile.summary.endpoints.length - 3}`}
          </dd>
        </div>
      )}
      {profile.summary.protocol === "WireGuard" ? (
        <Fact label="Peers allow" values={profile.summary.routes} />
      ) : (
        <div>
          <dt>Routes</dt>
          <dd>Assigned by the server, checked when you connect</dd>
        </div>
      )}
      {dns}
    </dl>
  );
}

/**
 * The tunnel's DNS servers: a WireGuard profile's own; for OpenVPN the ones
 * the server assigned while connected, else the replacements set here, else
 * the server's to come. OpenVPN's replacements are edited in place.
 */
function DnsFact({
  profile,
  label = "DNS",
  live,
  reconnecting,
  servers,
  onServers,
}: {
  profile: ProfileRecord;
  label?: string;
  /** This profile's session DNS, while it is connected. */
  live?: SessionDns;
  reconnecting: boolean;
  /** OpenVPN only: servers that replace the assigned ones. */
  servers: string[];
  /** Absent when the controller does not take replacements. */
  onServers?: (servers: string[]) => void;
}) {
  const id = useId();
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const openvpn = serverAssignsDns(profile.summary.protocol);
  const values = !openvpn
    ? profile.summary.dnsServers
    : live?.tunnel.length
      ? live.tunnel.map((resolver) => resolver.address)
      : servers;
  const editable = openvpn && onServers !== undefined;
  const save = () => {
    const read = readServers(text);
    if (read.error !== null) return setError(read.error);
    onServers?.(read.servers);
    setEditing(false);
  };
  return (
    <div className="routing-dns">
      <dt>{label}</dt>
      <dd className={values.length > 0 ? "network-value" : undefined}>
        {values.length > 0
          ? `${values.slice(0, 3).join(", ")}${values.length > 3 ? ` +${values.length - 3}` : ""}`
          : openvpn
            ? "Assigned by the server"
            : "None"}
      </dd>
      {reconnecting && <dd>Tunnel lookups fail until it reconnects.</dd>}
      {editable && !editing && (
        <dd>
          <button
            className="routing-fact-action"
            onClick={() => {
              setText(servers.join("\n"));
              setError("");
              setEditing(true);
            }}
          >
            {servers.length > 0 ? "Change servers" : "Use other servers"}
          </button>
        </dd>
      )}
      {editable && editing && (
        <dd className="grid gap-2 pt-1">
          <Textarea
            id={id}
            aria-label={`DNS servers for ${profile.name}`}
            className="min-h-0 font-mono text-[13px]"
            value={text}
            rows={2}
            maxLength={MAX_DNS_SERVERS * 48}
            spellCheck={false}
            placeholder="10.8.0.1, 2001:db8::53"
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? `${id}-error` : undefined}
            onChange={(event) => {
              setText(event.target.value);
              setError("");
            }}
          />
          {error && (
            <p id={`${id}-error`} className="text-destructive">
              {error}
            </p>
          )}
          <div className="flex flex-wrap gap-1.5">
            <Button size="xs" onClick={save}>
              Save
            </Button>
            <Button size="xs" variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
            {servers.length > 0 && (
              <Button
                size="xs"
                variant="ghost"
                onClick={() => {
                  onServers?.([]);
                  setEditing(false);
                }}
              >
                Use the server's
              </Button>
            )}
          </div>
        </dd>
      )}
    </div>
  );
}

/**
 * This computer's address and gateway on the ordinary connection, and where
 * names sent direct are looked up.
 */
function DirectFacts({
  direct,
  onDirect,
  live,
}: {
  /** Absent when the controller does not build split DNS. */
  direct?: DirectDns;
  onDirect: (direct: DirectDns) => void;
  /** The session's DNS, while connected. */
  live?: SessionDns;
}) {
  const id = useId();
  const [network, setNetwork] = useState<DirectNetwork | null>(null);
  const measured = useDirectStatistics();
  // Readings of another interface than the one shown are not this card's.
  const statistics =
    measured && measured.interface === network?.interface ? measured : null;
  useEffect(() => {
    let current = true;
    const read = () =>
      void backend
        .directNetwork()
        .then((value) => {
          if (current) setNetwork(value);
        })
        .catch(() => {});
    const unlisten = onDesktopChange(read);
    read();
    return () => {
      current = false;
      unlisten();
    };
  }, []);
  return (
    <dl className="routing-facts">
      {network?.address && (
        <div>
          <dt>Address</dt>
          <dd className="routing-tagged">
            <span>
              <span className="network-value">{network.address}</span>
              <span className="routing-tag">{network.interface}</span>
            </span>
          </dd>
        </div>
      )}
      {network?.gateway && <Fact label="Gateway" values={[network.gateway]} />}
      {statistics && (
        <LiveFacts
          download={statistics.downloadBytesPerSecond}
          upload={statistics.uploadBytesPerSecond}
          latency={statistics.latency}
          rateTitle={`Everything on ${statistics.interface}, the tunnel's own packets included`}
          latencyTitle="Round trip to the gateway"
          inline
        />
      )}
      {direct !== undefined && (
        <div className="routing-dns">
          <dt>
            <label htmlFor={id}>DNS</label>
          </dt>
          <dd>
            <NativeSelect
              id={id}
              size="sm"
              className="h-7 text-xs"
              value={direct}
              onChange={(event) =>
                onDirect(event.target.value === "tunnel" ? "tunnel" : "network")
              }
            >
              <NativeSelectOption value="network">
                This network
              </NativeSelectOption>
              <NativeSelectOption value="tunnel">
                Through the tunnel
              </NativeSelectOption>
            </NativeSelect>
          </dd>
          {live?.split && (
            <dd
              className={live.direct.length > 0 ? "network-value" : undefined}
            >
              {live.direct.length > 0
                ? live.direct.map(resolverName).join(", ")
                : "None found, so lookups use the tunnel"}
            </dd>
          )}
        </div>
      )}
    </dl>
  );
}

/**
 * An exit's speed and latency right now; each line only once measured.
 * `inline` puts the lines in the caller's own list.
 */
function LiveFacts({
  download,
  upload,
  latency,
  rateTitle,
  latencyTitle,
  inline,
}: {
  download: string | null;
  upload: string | null;
  latency?: LatencyStatistics;
  rateTitle?: string;
  latencyTitle: string;
  inline?: boolean;
}) {
  const facts = (
    <>
      {(download !== null || upload !== null) && (
        <div title={rateTitle}>
          <dt>Speed</dt>
          <dd className="routing-speed">
            <span>
              <ArrowDown size={12} aria-label="Download" />
              {formatRate(download)}
            </span>
            <span>
              <ArrowUp size={12} aria-label="Upload" />
              {formatRate(upload)}
            </span>
          </dd>
        </div>
      )}
      {latency && (
        <div title={latencyTitle}>
          <dt>Latency</dt>
          <dd className="network-value">
            {formatLatency(latency.roundTripMicros)}
          </dd>
        </div>
      )}
    </>
  );
  if (inline) return facts;
  if (download === null && upload === null && !latency) return null;
  return <dl className="routing-facts routing-live">{facts}</dl>;
}

function Fact({ label, values }: { label: string; values: string[] }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className="network-value">
        {values.slice(0, 3).join(", ") || "None"}
        {values.length > 3 && ` +${values.length - 3}`}
      </dd>
    </div>
  );
}

type PortHandlers = {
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
            className="min-w-0 shrink flex-auto px-2 data-[state=on]:bg-info-soft data-[state=on]:text-info-foreground"
          >
            {label}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
    </div>
  );
}

function RuleNode({
  rule,
  map,
  first,
  last,
  exit,
  path,
  label,
  options,
  open,
  held,
  issues,
  port,
  onToggle,
  onUpdate,
  onMap,
  onMove,
  onRemove,
}: {
  rule: MapRule;
  /** The whole map, for the groups the rule can attach. */
  map: RoutingMap;
  first: boolean;
  last: boolean;
  /** The rule's exit, or null when it is unwired or its exit is gone. */
  exit: ExitId | null;
  path: Path;
  label: string;
  options: ExitOption[] | null;
  open: boolean;
  held: boolean;
  issues: MapIssue[];
  port: PortHandlers;
  onToggle: () => void;
  onUpdate: (patch: Partial<MapRule>) => void;
  onMap: (map: RoutingMap) => void;
  onMove: (by: -1 | 1) => void;
  onRemove: () => void;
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
      data-path={path}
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
        <span className="routing-via">{label}</span>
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
      <Issues issues={cardIssues} />
      <span
        className="routing-port routing-port-out"
        data-port={`out:${rule.id}`}
        data-held={held ? "" : undefined}
        aria-hidden="true"
        {...port}
      />
    </li>
  );
}

function AutomaticNode({
  row,
  path,
  label,
  open,
  full,
  onToggle,
  onCopy,
}: {
  row: Automatic;
  path: Path;
  label: string;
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
      data-path={path}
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
        <span className="routing-via">{label}</span>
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

function FallbackNode({
  exit,
  path,
  label,
  options,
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
  path: Path;
  label: string;
  options: ExitOption[] | null;
  open: boolean;
  held: boolean;
  issues: MapIssue[];
  port: PortHandlers;
  onToggle: () => void;
  onWire: (exit: ExitId) => void;
  onFix: (issue: MapIssue) => void;
}) {
  return (
    <li
      className="routing-node routing-rule routing-fallback"
      data-exit={exit ?? "none"}
      data-path={path}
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
          <small>Any destination not listed here</small>
        </span>
        <span className="routing-via">{label}</span>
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
        </div>
      )}
      <Issues issues={issues} onFix={onFix} />
      <span
        className="routing-port routing-port-out"
        data-port={`out:${FALLBACK}`}
        data-held={held ? "" : undefined}
        aria-hidden="true"
        {...port}
      />
    </li>
  );
}
