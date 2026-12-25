import { useMemo, useState } from "react";
import {
  Check,
  ChevronDown,
  CircleAlert,
  Globe,
  Plus,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import type {
  ControllerFeature,
  HostNetwork,
  ProfileRecord,
} from "../bindings/models";
import { HostRouting } from "../host-routes";
import { loadAllowLan } from "../lan-access";
import type { DnsSettings } from "../dns-settings";
import { failureLabel } from "../connection";
import { usePhone } from "../platform";
import { vpnConflict, type OtherVpn } from "../other-vpns";
import {
  UNSUPPORTED,
  checkMap,
  connectRouting,
  defaultMap,
  isAppsAlone,
  lookedUpThroughTunnel,
  offersMap,
  sameMap,
  sameRouting,
  unsupportedFeature,
  type CompiledRouting,
  type ConnectRouting,
  type MapCheck,
  type MapIssue,
  type RoutingMap,
} from "../routing-plan";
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
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Chips } from "@/components/app/chips";
import { cn } from "@/lib/utils";
import { FormError, FormWarning } from "@/components/app/form-field";
import { Issues } from "./RoutingIssues";
import { GroupsSheet, Overlaps, groupProblem } from "./RoutingGroups";
import { RoutingGraph, type LiveSession } from "./RoutingGraph";
import { NowAndAfter } from "./HostRouting";

/** Networks or names listed in the breakdown before the rest fold away. */
const SHOWN_CHIPS = 6;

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
  tunnelDns = false,
  dns,
  onDns,
  features,
  appsDetached = false,
  session,
  host,
  others,
  onReachable,
  onEditProfile,
}: {
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  /** The one map every profile shares, if one is saved. */
  saved?: RoutingMap;
  /** Without a saved map, everything else is wired to the VPN's DNS. */
  tunnelDns?: boolean;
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
  /** DNS choices beside the map; they apply at once, without saving it. */
  dns: DnsSettings;
  onDns: (dns: DnsSettings) => void;
  /** What the controller builds; controls for the rest are hidden. */
  features: readonly ControllerFeature[];
  /** The controller lost the slice of the session's apps. */
  appsDetached?: boolean;
  /** The session of the profile `connectedId` names. */
  session?: LiveSession;
  /** This computer's own network; null until it is read. */
  host: HostNetwork | null;
  others: OtherVpn[];
  onReachable: (vpn: OtherVpn, reachable: boolean) => void;
  /** Opens a profile's settings, for problems only the profile can fix. */
  onEditProfile?: (id: string) => void;
}) {
  const [message, setMessage] = useState("");
  const [groupsOpen, setGroupsOpen] = useState(false);
  const phone = usePhone();
  // checkMap compiles the map once per profile, so it runs only when its
  // inputs change, not on every render.
  const base = useMemo(() => {
    if (saved) return saved;
    const own = defaultMap(profiles);
    return tunnelDns ? lookedUpThroughTunnel(own) : own;
  }, [saved, profiles, tunnelDns]);
  const map = draft ?? base;
  const replacements = features.includes("dnsServers")
    ? dns.servers
    : undefined;
  const check = useMemo(
    () => checkMap(map, profiles, replacements, phone),
    [map, profiles, replacements, phone],
  );
  const hostRouting = useMemo(() => host && new HostRouting(host), [host]);
  const connected = profiles.find((profile) => profile.id === connectedId);
  const offered = useMemo(
    () =>
      saved && connected
        ? connectRouting(saved, connected, features, phone)
        : null,
    [saved, connected, features, phone],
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
  const unsupported = Object.values(check.uses)
    .map((use) =>
      use.kind === "map" && use.compiled.valid
        ? unsupportedFeature(map, use.compiled, features, phone)
        : null,
    )
    .find((feature) => feature !== null);
  const issues = shownIssues(check.issues, profiles);
  const problems = issues.filter((issue) => issue.blocking).length;
  const groupMarked = groupProblem(check.issues);
  // A map applies when a connection starts, so a session from before it was
  // saved (or started with other routing) keeps what it started with.
  const inUse = Boolean(
    offered && offersMap(offered) && live && sameRouting(live, offered),
  );
  const unused = offersMap(offered) && !inUse;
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
          {unsupported && (
            <Badge variant="outline">{UNSUPPORTED[unsupported]}</Badge>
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
        saved={saved}
        appsDetached={appsDetached}
        check={check}
        issues={issues}
        hostRouting={hostRouting}
        others={others}
        onReachable={onReachable}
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
        appsAlone={isAppsAlone(map, phone)}
        profiles={profiles}
        selected={selected}
        blockAppDns={dns.blockAppDns && features.includes("blockAppDns")}
        features={features}
        check={check}
        hostRouting={hostRouting}
        others={others}
        allowLan={
          (selected.id === connectedId
            ? session?.localNetworksExcluded
            : undefined) ?? loadAllowLan(selected.id)
        }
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
  appsAlone,
  profiles,
  selected,
  blockAppDns,
  features,
  check,
  hostRouting,
  others,
  allowLan,
  connected,
  onSelect,
}: {
  map: RoutingMap;
  /** Only the map's apps use the VPN. */
  appsAlone: boolean;
  profiles: ProfileRecord[];
  selected: ProfileRecord;
  blockAppDns: boolean;
  features: readonly ControllerFeature[];
  check: MapCheck;
  hostRouting: HostRouting | null;
  others: OtherVpn[];
  /** Local networks stay reachable around the selected profile's tunnel. */
  allowLan: boolean;
  /** Whether any session is running. */
  connected: boolean;
  onSelect: (id: string) => void;
}) {
  const several = profiles.length > 1;
  const use = check.uses[selected.id];
  const compiled = use?.kind === "map" ? use.compiled : null;
  const marked =
    check.issues.some((issue) => issue.blocking && !issue.fit) ||
    (!several && !appsAlone && !compiled?.valid);
  // While Connect is refused there is no session to describe.
  const conflict = vpnConflict(
    hostRouting?.host ?? null,
    features.includes("otherVpns"),
  );
  const result = !conflict && !marked && compiled?.valid ? compiled : null;
  const nameRules = features.includes("nameRules");
  const general = check.issues.filter((issue) => issue.target === "plan");
  // The breakdown says what a fitting map sends; a sentence only says why
  // there is none.
  const note = conflict
    ? null
    : marked
      ? "Fix the marked parts of the map to see what it sends."
      : appsAlone
        ? "Only the apps use the VPN. What the profile does not carry is blocked for them."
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
          <CardAction className="max-sm:col-span-full max-sm:col-start-1 max-sm:row-span-1 max-sm:row-start-2 max-sm:justify-self-start">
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
      </CardHeader>
      <CardContent className="grid grid-cols-1 gap-4">
        {conflict && <FormError>{failureLabel(conflict)}</FormError>}
        {general.map((issue) => (
          <FormError key={issue.message}>{issue.message}</FormError>
        ))}
        {!conflict && !marked && compiled && !compiled.valid && (
          <div className="routing-misfit overflow-hidden rounded-lg border">
            <Issues
              issues={compiled.issues.filter((issue) => issue.blocking)}
            />
          </div>
        )}
        {result && <Breakdown key={selected.id} compiled={result} />}
        {result && hostRouting && (
          <NowAndAfter
            key={`routes-${selected.id}`}
            routing={hostRouting}
            map={map}
            compiled={result}
            allowLan={allowLan}
            others={others}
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
function Breakdown({ compiled }: { compiled: CompiledRouting }) {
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
    carved.length > 0 || directNames.length > 0 || rest !== null || blocked;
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
      className="routing-more tap-target inline-flex cursor-pointer items-center gap-0.5 rounded-full border px-2 py-0.5 text-xs font-medium text-foreground outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50"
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

/** What hostname rules cannot do, stated wherever they can be added. */
function DomainLimits({
  wireguard,
  blockAppDns,
}: {
  wireguard: boolean;
  blockAppDns: boolean;
}) {
  const phone = usePhone();
  return (
    <details className="routing-limits group text-xs text-muted-foreground">
      <summary className="tap-target inline-flex cursor-pointer list-none items-center gap-1 rounded-full border px-2.5 py-1 font-medium text-foreground outline-none select-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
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
          next lookup.
          {!phone &&
            " MasterVPN flushes the system DNS cache and looks up exact names when you connect."}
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
