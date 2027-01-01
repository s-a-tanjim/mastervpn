import { useCallback, useMemo, useRef } from "react";
import type {
  ConnectionPhase,
  ControllerFeature,
  ProfileRecord,
  TrafficStatistics,
} from "./bindings/models";
import { failureLabel } from "./connection";
import {
  APP_DNS_ROW,
  NETWORK_NAMES,
  automaticRows,
  dnsLens,
  hostResolvers,
  namesText,
  resolverPath,
  type Automatic,
  type ResolverId,
  type SessionLookups,
} from "./dns-lens";
import type { DnsSettings } from "./dns-settings";
import {
  compareRoutes,
  otherVpnOutcome,
  type HostRouting,
} from "./host-routes";
import { loadAllowLan } from "./lan-access";
import {
  claimedNames,
  reachableVpns,
  vpnConflict,
  type OtherVpn,
} from "./other-vpns";
import { usePhone } from "./platform";
import { serverAssignsDns } from "./profile";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  NETWORK_DNS,
  TUNNEL,
  appMode,
  applyFix,
  groupLabel,
  newRule,
  resolverTarget,
  ruleHolds,
  withLookup,
  type ExitId,
  type MapCheck,
  type MapIssue,
  type MapRule,
  type ResolverRef,
  type RoutingMap,
} from "./routing-plan";
import { readQuestion, whereItGoes, type Leaves } from "./where-it-goes";
import {
  BLOCKED_NAME,
  NETWORK_DNS_NAME,
  type VpnResolver,
} from "./views/DnsLens";
import { pathText } from "./views/HostRouting";
import type { Lens, Step, WhereLine } from "./views/LensBar";
import { APPS_ROW } from "./views/RoutingApps";
import {
  APP_DNS_TITLE,
  type ExitOption,
  type LookupChoice,
  type Path,
  type RowLook,
} from "./views/RoutingNodes";

/** Added and left as it was: still the generated name, nothing entered or attached. */
function untouched(rule: MapRule): boolean {
  return (
    rule.networks.trim() === "" &&
    !rule.groups?.length &&
    /^Destination \d+$/.test(rule.name)
  );
}

/** Beyond this many VPN exits, only the wired ones and the selected one show. */
const SHOWN_PROFILES = 6;

/** What the routing page reads from the active session. */
export type LiveSession = SessionLookups & {
  reconnecting: boolean;
  phase?: ConnectionPhase;
  statistics?: TrafficStatistics | null;
};

const CROSSES = {
  network: "Lookup outside tunnel",
  tunnel: "Lookup through the tunnel",
};

/** What an answer's traffic takes, as the last step of its line. */
function leavesStep(leaves: Leaves[], tunnel: string, other = ""): Step {
  const names: Record<Leaves["to"], string> = {
    tunnel,
    direct: "Direct",
    blocked: "Blocked",
    local: "This computer",
    none: "No route",
    other,
  };
  const value = leaves
    .map(({ to, scope }) => (scope ? `${names[to]} for ${scope}` : names[to]))
    .join(", ");
  return leaves.some(({ to }) => ["tunnel", "direct", "other"].includes(to))
    ? { label: "Leaves through", value }
    : { value };
}

/** A row's wire: where it ends and how it is drawn. */
export type RowWire = {
  exit: string;
  path: Path;
  /** The lookup goes where the traffic does. */
  follows: boolean;
  conflict: boolean;
  lit: boolean;
};
export type RoutingBoard = ReturnType<typeof useRoutingBoard>;

/**
 * What a drawing of the map needs, through the lens in use: its rows and
 * exits, how they look, what can be wired where, and the changes to it.
 */
export function useRoutingBoard({
  profiles,
  selected,
  connected,
  session,
  dns,
  features,
  map,
  check,
  issues,
  hostRouting,
  others,
  lens,
  question,
  everyProfile,
  onChange,
  onEditProfile,
}: {
  profiles: ProfileRecord[];
  selected: ProfileRecord;
  /** The profile with a session right now, if any. */
  connected?: ProfileRecord;
  session?: LiveSession;
  dns: DnsSettings;
  features: readonly ControllerFeature[];
  map: RoutingMap;
  check: MapCheck;
  /** The map's issues as shown, see `shownIssues`. */
  issues: MapIssue[];
  /** This computer's own routing, once it is read. */
  hostRouting: HostRouting | null;
  /** Exits of other programs, applied before the map. */
  others: OtherVpn[];
  lens: Lens;
  /** The text in "Where does this go?". */
  question: string;
  /** Has an exit for each profile, however many there are. */
  everyProfile: boolean;
  onChange: (map: RoutingMap) => void;
  onEditProfile?: (id: string) => void;
}) {
  const phone = usePhone();
  const asked = useMemo(() => readQuestion(question), [question]);
  const latest = useRef({ map, onChange });
  latest.current = { map, onChange };
  /** Removes a destination left as it was added. */
  const discardUntouched = useCallback((id: string): boolean => {
    const { map, onChange } = latest.current;
    const rule = map.rules.find((item) => item.id === id);
    if (!rule || !untouched(rule)) return false;
    onChange({ ...map, rules: map.rules.filter((item) => item.id !== id) });
    return true;
  }, []);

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
  // Who takes Tunnel when connected; a profile it does not fit uses its own routing.
  const followers = profiles.filter((profile) => {
    const use = check.uses[profile.id];
    return use?.kind === "map" && use.via === "tunnel" && use.compiled.valid;
  });
  // One profile without wires of its own: Tunnel is simply that profile.
  const single = profiles.length === 1 && profileExits.length === 0;

  // Whose plan the lens and the question follow: the connected VPN's, else
  // the selected one's. Without a valid plan a VPN uses its own routing.
  const subject =
    connected && check.uses[connected.id]?.kind === "map"
      ? connected
      : selected;
  const use = check.uses[subject.id];
  const broken = check.issues.some((issue) => issue.blocking && !issue.fit);
  const compiled =
    use?.kind === "map" && use.compiled.valid && !broken ? use.compiled : null;
  const vpn =
    use?.kind === "map" && use.via === "profile" ? subject.id : TUNNEL;
  // The session's own names belong to the connected VPN alone.
  const current = connected?.id === subject.id ? session : undefined;
  const automatic = automaticRows(
    session,
    current ? vpn : TUNNEL,
    current ? compiled : null,
  );
  const lookups = dnsLens({
    map,
    compiled,
    vpn,
    live,
    automatic,
    dns,
    features,
    phone,
    session: session?.dns,
  });
  const resolverLabel = (resolver: ResolverId) =>
    resolver === NETWORK_DNS
      ? NETWORK_DNS_NAME
      : resolver === BLOCKED
        ? BLOCKED_NAME
        : (map.resolvers?.find(({ id }) => id === resolver)?.name ??
          `${labelOf(resolver)} DNS`);
  /** Shorter than the card's name, which would squeeze a row's own. */
  const shortLabel = (resolver: ResolverId) =>
    resolver === NETWORK_DNS ? "Network DNS" : resolverLabel(resolver);

  const allowLan = current?.localNetworksExcluded ?? loadAllowLan(subject.id);
  // The rows of "When you connect", so that both say the same.
  const changes = useMemo(
    () =>
      hostRouting && compiled
        ? compareRoutes(hostRouting, compiled, allowLan, reachableVpns(others))
        : [],
    [hostRouting, compiled, allowLan, others],
  );
  /** Where the networks of another VPN go; without a plan, what its exit says. */
  const otherWire = (other: OtherVpn): { exit: ExitId; path: Path } => {
    const outcome =
      otherVpnOutcome(changes, other.interface) ??
      (other.reachable ? "own" : "blocked");
    if (outcome === "tunnel") return { exit: vpn, path: "vpn" };
    return { exit: other.id, path: outcome === "own" ? "other" : "blocked" };
  };

  const conflict = vpnConflict(
    hostRouting?.host ?? null,
    features.includes("otherVpns"),
  );
  const otherNames = hostResolvers(hostRouting?.host ?? null).others;
  const namesOf = (vpn: OtherVpn) =>
    otherNames
      .filter((resolver) => resolver.interface === vpn.interface)
      .flatMap((resolver) => resolver.names)
      .filter((name) => name !== ".");
  const claimedBy = (vpn: OtherVpn) =>
    vpn.claimed ?? claimedNames(namesOf(vpn));
  const answer =
    asked && asked.kind !== "unreadable" && compiled
      ? whereItGoes(asked, {
          compiled: lookups.routes
            ? compiled
            : { ...compiled, looked: new Map(), fallbackResolver: undefined },
          directDns: lookups.direct === NETWORK_DNS ? "network" : "tunnel",
          networkDns:
            lookups.rows[NETWORK_NAMES]?.resolver === NETWORK_DNS
              ? "network"
              : "tunnel",
          blockAppDns: dns.blockAppDns && features.includes("blockAppDns"),
          vpnNames: current?.dns?.vpnNames ?? [],
          networkNames: current?.dns?.networkNames ?? [],
          vpnNamesPushed: serverAssignsDns(subject.summary.protocol),
          allowLan,
          host: hostRouting,
          others: others.map((vpn) => ({ vpn, names: namesOf(vpn) })),
        })
      : null;
  const answeredBy =
    answer?.resolver === TUNNEL
      ? vpn
      : answer?.resolver === "other"
        ? (answer.other?.id ?? null)
        : (answer?.resolver ?? null);
  /** Whether the answer ends at this card of the lens in use. */
  const endsAt = (target: string) =>
    lens === "dns"
      ? answeredBy === target
      : answer !== null &&
        answer.leaves.some(
          ({ to }) =>
            (to === "tunnel" && target === vpn) ||
            (to === "other" && target === answer.other?.id) ||
            (to === "direct" && target === DIRECT),
        );
  const rowName = (id: string) =>
    id === FALLBACK
      ? "Everything else"
      : id === APP_DNS_ROW
        ? APP_DNS_TITLE
        : id === APPS_ROW
          ? "Apps"
          : (
              automatic.find((row) => row.id === id) ??
              others.find((vpn) => vpn.id === id)
            )?.name ||
            map.rules.find((rule) => rule.id === id)?.name.trim() ||
            "Unnamed destination";
  const line = ((): WhereLine | null => {
    if (!asked) return null;
    if (asked.kind === "unreadable")
      return { problem: "Not a hostname or an address." };
    if (broken) return { problem: "Fix the marked parts of the map first." };
    if (!answer || !compiled)
      return { problem: `${subject.name} connects with its own routing.` };
    const steps: Step[] = [
      {
        label: "Matched by",
        value: rowName(answer.row),
        tag: (answer.group && groupLabel(map, answer.group)) || undefined,
      },
    ];
    if (answeredBy === BLOCKED) steps.push({ value: BLOCKED_NAME });
    else if (answeredBy)
      steps.push({
        label: "Looked up by",
        value:
          answer.resolver === "other"
            ? `${answer.other!.name} DNS`
            : resolverLabel(answeredBy),
      });
    if (answer.leaves.length > 0)
      steps.push(leavesStep(answer.leaves, labelOf(vpn), answer.other?.name));
    if (answer.now)
      steps.push({
        label: connected ? "Without VPN" : "Now",
        value: pathText(answer.now),
      });
    const tags = profiles.length > 1 ? [subject.name] : [];
    return { steps, tags };
  })();

  /** How the lens in use shows a row whose traffic goes to `exit`. */
  const look = (id: string, exit: ExitId | null): RowLook => {
    const lit = answer?.row === id;
    if (lens === "traffic")
      return {
        path: pathOf(exit),
        via: labelOf(live(exit)),
        tags: [],
        dimmed: false,
        lit,
      };
    const row = lookups.rows[id];
    const tags = [
      ...(row.reverse ? [`Reverse lookups: ${shortLabel(row.reverse)}`] : []),
      ...(row.crosses ? [CROSSES[row.crosses]] : []),
    ];
    return {
      path: resolverPath(row.resolver, map.resolvers),
      via: row.resolver
        ? shortLabel(row.resolver)
        : row.dimmed
          ? null
          : "Not connected",
      tags,
      dimmed: row.dimmed,
      lit,
    };
  };

  // Each VPN with wires of its own answers names itself; the others are
  // whichever VPN takes Tunnel, whose card shows the one connected, else
  // the selected one.
  const ownWires = shownProfiles.filter((profile) => {
    const use = check.uses[profile.id];
    return use?.kind === "map" && use.via === "profile";
  });
  const takesTunnel = single || (use?.kind === "map" && use.via === "tunnel");
  const vpns: VpnResolver[] = [
    {
      id: TUNNEL,
      name: resolverLabel(TUNNEL),
      detail: takesTunnel ? subject.name : "Connected VPN",
      profile: takesTunnel ? subject : undefined,
    },
    ...ownWires.map((profile) => ({
      id: profile.id,
      name: resolverLabel(profile.id),
      detail: profile.summary.protocol,
      profile,
    })),
  ];

  // The controller does not ask another VPN's server for the map's names.
  const takenServers: MapIssue[] = (map.resolvers ?? []).flatMap(
    ({ id, servers }) => {
      const owner = otherNames.find((other) =>
        other.servers.some((server) => servers.includes(server)),
      );
      return owner
        ? [
            {
              target: resolverTarget(id),
              message: `Another program's DNS server${owner.interface ? ` (${owner.interface})` : ""} has this address.`,
              blocking: false,
            },
          ]
        : [];
    },
  );
  // The DNS lens leaves out notes on traffic, but not what blocks the map.
  const issuesFor = (target: string) =>
    [
      ...(target.startsWith("resolver:") ? takenServers : []),
      // Connect is refused for as long as other software takes everything.
      ...(conflict
        ? [
            {
              target: FALLBACK,
              message: failureLabel(conflict),
              blocking: true,
            },
          ]
        : []),
      ...issues,
    ]
      .filter(
        (issue) =>
          issue.target === target &&
          (lens === "traffic" || issue.blocking || !issue.traffic),
      )
      .map((issue) =>
        issue.fix?.kind === "editProfile" && !onEditProfile
          ? { ...issue, fix: undefined }
          : issue,
      );
  const canSetApart = features.includes("appRules");
  // Apps take the other way than everything else.
  const appExit = appMode(map) === "direct" ? DIRECT : vpn;
  const exitOf = (id: string) =>
    id === FALLBACK
      ? map.fallback
      : id === APPS_ROW
        ? appExit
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

  const wirable = [
    TUNNEL,
    ...shownProfiles.map((profile) => profile.id),
    DIRECT,
  ];
  const added = (map.resolvers ?? []).map(({ id }) => id);
  /** Whether the row's lookups follow its traffic or a wire of their own. */
  const looksUp = (id: string) => {
    const rule = map.rules.find((item) => item.id === id);
    return (
      id === FALLBACK || (rule !== undefined && ruleHolds(map, rule).names)
    );
  };
  const rewires = features.includes("dnsRoutes");
  /**
   * The card a row's wire to TUNNEL ends at: its own VPN's, else that of the
   * VPN the lens follows.
   */
  const tunnelCard = (id: string) => {
    const exit = live(exitOf(id));
    return exit === null || exit === DIRECT || exit === TUNNEL ? vpn : exit;
  };
  const lookup = (id: string): LookupChoice | undefined =>
    lens === "dns" && rewires && looksUp(id)
      ? {
          value:
            (id === FALLBACK
              ? map.fallbackResolver
              : map.rules.find((rule) => rule.id === id)?.resolver) ?? null,
          options: [TUNNEL, NETWORK_DNS, ...added, BLOCKED].map((resolver) => ({
            resolver,
            label: resolverLabel(
              resolver === TUNNEL ? tunnelCard(id) : resolver,
            ),
          })),
          onChange: (resolver) => onChange(withLookup(map, id, resolver)),
        }
      : undefined;
  /** The cards that row `id` can be wired to. */
  const targets = (id: string): string[] =>
    lens === "dns" ? [tunnelCard(id), NETWORK_DNS, ...added, BLOCKED] : wirable;
  // The right column from top to bottom, as far as wires can reach it.
  const order =
    lens === "dns"
      ? [...vpns.map(({ id }) => id), NETWORK_DNS, ...added, BLOCKED]
      : [...others.map(({ id }) => id), ...wirable];

  /** Plugs a row's wire into a card, or null to unplug it. */
  const plug = (id: string, card: string | null) => {
    if (lens === "dns") {
      const resolver: ResolverRef | null =
        card === tunnelCard(id) ? TUNNEL : card;
      onChange(withLookup(map, id, resolver));
    } else if (card !== null || id !== FALLBACK) wire(id, card);
  };
  /** Every row's id, from top to bottom. */
  const rows = [
    ...(lens === "traffic" ? others.map(({ id }) => id) : []),
    ...(lens === "traffic" && (canSetApart || map.apps) ? [APPS_ROW] : []),
    ...map.rules.map((rule) => rule.id),
    ...automatic.map((row) => row.id),
    ...(lens === "dns" && lookups.rows[APP_DNS_ROW] ? [APP_DNS_ROW] : []),
    FALLBACK,
  ];
  const wireOf = (id: string): RowWire | null => {
    const other = others.find((vpn) => vpn.id === id);
    const taken = other && otherWire(other);
    const exit = taken
      ? taken.exit
      : lens === "dns"
        ? lookups.rows[id].resolver
        : live(exitOf(id));
    if (!exit) return null;
    return {
      exit,
      path: taken
        ? taken.path
        : lens === "dns"
          ? resolverPath(exit, map.resolvers)
          : pathOf(exit),
      // Set wires are solid; the others go where the traffic does.
      follows: lens === "dns" && looksUp(id) && !lookups.rows[id].set,
      conflict: id === FALLBACK && conflict !== null,
      lit: answer?.row === id && endsAt(exit),
    };
  };
  /** Adds a destination and returns its id. */
  const addRule = (
    rule = newRule(`Destination ${map.rules.length + 1}`),
  ): string => {
    onChange({ ...map, rules: [...map.rules, rule] });
    return rule.id;
  };
  /** Adds a destination that overrides one of the session's rows. */
  const copyAutomatic = ({ name, names, other }: Automatic): string =>
    addRule(newRule(name, namesText(names), other));
  const removeRule = (id: string) =>
    onChange({ ...map, rules: map.rules.filter((rule) => rule.id !== id) });

  /** The exit that the session's traffic takes, if the map has it. */
  const connectedExit = current && use?.kind === "map" ? vpn : null;

  return {
    addRule,
    answer,
    answeredBy,
    appExit,
    automatic,
    broken,
    canSetApart,
    change: onChange,
    check,
    claimedBy,
    compiled,
    connected,
    connectedExit,
    copyAutomatic,
    discardUntouched,
    endsAt,
    exitOf,
    fix,
    followers,
    issuesFor,
    labelOf,
    lens,
    limited: limited && shownProfiles.length < profileExits.length,
    line,
    live,
    look,
    lookup,
    lookups,
    looksUp,
    map,
    options,
    order,
    otherWire,
    pathOf,
    plug,
    removeRule,
    resolverLabel,
    rewires,
    rowName,
    rows,
    session,
    shortLabel,
    shownProfiles,
    single: single ? selected : undefined,
    subject,
    targets,
    update,
    vpn,
    vpns,
    wire,
    wireOf,
  };
}
