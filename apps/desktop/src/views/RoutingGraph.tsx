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
  ChevronDown,
  ChevronRight,
  Globe,
  Laptop,
  Plus,
  Shield,
  ShieldCheck,
} from "lucide-react";
import type {
  ControllerFeature,
  ProfileRecord,
  TrafficStatistics,
} from "../bindings/models";
import {
  APP_DNS_ROW,
  NETWORK_NAMES,
  automaticRows,
  dnsLens,
  hostResolvers,
  namesText,
  resolverPath,
  type ResolverId,
  type SessionLookups,
} from "../dns-lens";
import type { DnsSettings } from "../dns-settings";
import {
  compareRoutes,
  hostEntries,
  otherVpnOutcome,
  type HostRouting,
} from "../host-routes";
import { failureLabel } from "../connection";
import { loadAllowLan } from "../lan-access";
import {
  claimedNames,
  reachableVpns,
  vpnConflict,
  type OtherVpn,
} from "../other-vpns";
import { usePhone } from "../platform";
import { serverAssignsDns } from "../profile";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  MAX_RULES,
  NETWORK_DNS,
  TUNNEL,
  appMode,
  applyFix,
  groupLabel,
  moveRule,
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
} from "../routing-plan";
import { layWires, trace, type Point, type Run } from "../wires";
import { readQuestion, whereItGoes, type Leaves } from "../where-it-goes";
import { Button } from "@/components/ui/button";
import {
  BLOCKED_NAME,
  NETWORK_DNS_NAME,
  Resolvers,
  type VpnResolver,
} from "./DnsLens";
import { withoutEdited } from "../host-edit";
import { useHostEdit } from "../use-host-edit";
import { DirectFacts, LiveFacts, ProfileFacts } from "./ExitFacts";
import {
  HostRoutes,
  pathText,
  routesToShow,
  useHostRoutesOpen,
} from "./HostRouting";
import { LensBar, useLens, type Step, type WhereLine } from "./LensBar";
import { OtherVpnExit, OtherVpnRow } from "./OtherVpns";
import { APPS_ROW, AppsNode } from "./RoutingApps";
import { Issues } from "./RoutingIssues";
import {
  APP_DNS_TITLE,
  AppDnsNode,
  AutomaticNode,
  FallbackNode,
  RuleNode,
  type ExitOption,
  type LookupChoice,
  type Path,
  type PortHandlers,
  type RowLook,
} from "./RoutingNodes";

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

/** Beyond this many VPN exits, only the wired ones and the selected one show. */
const SHOWN_PROFILES = 6;

/** What the routing page reads from the active session. */
export type LiveSession = SessionLookups & {
  reconnecting: boolean;
  statistics?: TrafficStatistics | null;
};

const TUNNEL_DETAIL = "Whichever VPN is connected";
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

const round = (value: number) => Math.round(value * 2) / 2;

/**
 * The map as wires, through one of two lenses: destinations to the exits
 * their traffic takes, or to the DNS that answers their names.
 */
export function RoutingGraph({
  profiles,
  selected,
  connected,
  session,
  dns,
  onDns,
  features,
  map,
  saved,
  appsDetached,
  check,
  issues,
  hostRouting,
  others,
  onReachable,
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
  /** The map connections use, if one is saved. */
  saved?: RoutingMap;
  appsDetached: boolean;
  check: MapCheck;
  /** The map's issues as shown, see `shownIssues`. */
  issues: MapIssue[];
  /** This computer's own routing, once it is read. */
  hostRouting: HostRouting | null;
  /** Exits of other programs, applied before the map. */
  others: OtherVpn[];
  onReachable: (vpn: OtherVpn, reachable: boolean) => void;
  onChange: (map: RoutingMap) => void;
  onEditProfile?: (id: string) => void;
}) {
  const phone = usePhone();
  const board = useRef<HTMLDivElement>(null);
  const held = useRef<(Drag & { origin: Point }) | null>(null);
  const [geometry, setGeometry] = useState<Geometry | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [drag, setDrag] = useState<Drag | null>(null);
  const [everyProfile, setEveryProfile] = useState(false);
  const [lens, setLens] = useLens();
  const [question, setQuestion] = useState("");
  const asked = useMemo(() => readQuestion(question), [question]);
  const hostPanel = useId();
  const [hostOpen, toggleHost] = useHostRoutesOpen();
  const editable = features.includes("hostNetwork");
  const hostEditing = useHostEdit(editable);
  const inSession = connected !== undefined || session !== undefined;
  const edited = inSession ? undefined : hostEditing.state?.connections;
  const hostRoutes = useMemo(() => {
    if (!hostRouting || !editable)
      return hostRouting && routesToShow(hostRouting);
    return withoutEdited(hostEntries(hostRouting), edited ?? []);
  }, [hostRouting, editable, edited]);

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
  // The resolver that answers may be further down than the question's row.
  const shownResolver = lens === "dns" ? answeredBy : null;
  useEffect(() => {
    if (shownResolver)
      board.current
        ?.querySelector(".routing-exit[data-lit]")
        ?.scrollIntoView({ block: "nearest" });
  }, [shownResolver]);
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
  // The right column from top to bottom, as far as wires can reach it.
  const order =
    lens === "dns"
      ? [...vpns.map(({ id }) => id), NETWORK_DNS, ...added, BLOCKED]
      : [...others.map(({ id }) => id), ...wirable];

  const boardPoint = (event: ReactPointerEvent): Point => {
    const origin = board.current!.getBoundingClientRect();
    return {
      x: round(event.clientX - origin.left),
      y: round(event.clientY - origin.top),
    };
  };
  /** The card under the pointer that row `id` can be wired to. */
  const cardAt = (event: ReactPointerEvent, id: string): string | null => {
    const targets =
      lens === "dns"
        ? [tunnelCard(id), NETWORK_DNS, ...added, BLOCKED]
        : wirable;
    const cards =
      board.current?.querySelectorAll<HTMLElement>(".routing-exit") ?? [];
    for (const card of cards) {
      const target = card.dataset.exit ?? card.dataset.resolver;
      const box = card.getBoundingClientRect();
      if (
        target !== undefined &&
        targets.includes(target) &&
        event.clientX >= box.left - 12 &&
        event.clientX <= box.right + 12 &&
        event.clientY >= box.top - 12 &&
        event.clientY <= box.bottom + 12
      )
        return target;
    }
    return null;
  };
  /** Plugs a dragged wire into a card, or null to unplug it. */
  const plug = (id: string, card: string | null) => {
    if (lens === "dns") {
      const resolver: ResolverRef | null =
        card === tunnelCard(id) ? TUNNEL : card;
      onChange(withLookup(map, id, resolver));
    } else if (card !== null || id !== FALLBACK) wire(id, card);
  };
  const drags = (id: string): PortHandlers => ({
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
      held.current = { ...current, point, moved, over: cardAt(event, id) };
      if (moved) setDrag(held.current);
    },
    onPointerUp: () => {
      const current = held.current;
      held.current = null;
      setDrag(null);
      if (!current) return;
      // A dot dropped on a card plugs in; dropped elsewhere it is unplugged.
      if (!current.moved) setOpen(id);
      else plug(id, current.over);
    },
    onPointerCancel: () => {
      held.current = null;
      setDrag(null);
    },
  });
  const port = (id: string) =>
    lens === "traffic" || (rewires && looksUp(id)) ? drags(id) : undefined;
  const exitNode = (exit: ExitId) => ({
    "data-exit": exit,
    "data-path": pathOf(exit),
    "data-over": drag?.over === exit ? "" : undefined,
    "data-lit": endsAt(exit) ? "" : undefined,
    "data-issue": issuesFor(exit).some((issue) => issue.blocking)
      ? ""
      : undefined,
  });

  const ports = geometry?.ports ?? {};
  const source = ports.source;
  const nodes = [
    ...(lens === "traffic" ? others.map(({ id }) => id) : []),
    ...(lens === "traffic" && (canSetApart || map.apps) ? [APPS_ROW] : []),
    ...map.rules.map((rule) => rule.id),
    ...automatic.map((row) => row.id),
    ...(lens === "dns" && lookups.rows[APP_DNS_ROW] ? [APP_DNS_ROW] : []),
    FALLBACK,
  ];
  /** The resolvers a wire ends at. */
  const answering = new Set(
    Object.entries(lookups.rows).flatMap(([id, { resolver }]) =>
      resolver && id !== drag?.id ? [resolver] : [],
    ),
  );
  const planned = nodes.flatMap((id) => {
    const other = others.find((vpn) => vpn.id === id);
    const taken = other && otherWire(other);
    const exit = taken
      ? taken.exit
      : lens === "dns"
        ? lookups.rows[id].resolver
        : live(exitOf(id));
    const from = ports[`out:${id}`];
    const to = exit && ports[`exit:${exit}`];
    return !exit || !from || !to
      ? []
      : [
          {
            key: `${id}:${exit}`,
            id,
            from,
            to,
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
          },
        ];
  });
  const paths = layWires(
    planned.map(({ id, exit, from, to }): Run => ({
      id,
      target: exit,
      from,
      to,
    })),
  );
  // A wire being dragged keeps its lane, so the others stay where they are.
  const wires = planned
    .filter(({ id }) => id !== drag?.id)
    .map((wire) => ({ ...wire, d: paths.get(wire.id) }));

  return (
    <div className="routing-canvas">
      <LensBar
        lens={lens}
        onLens={setLens}
        question={question}
        onQuestion={setQuestion}
        line={line}
      />
      <div className="routing-scroll">
        <div
          className="routing-board"
          ref={board}
          data-lens={lens}
          data-asked={order.some(endsAt) ? "" : undefined}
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
                      data-conflict={wire.conflict ? "" : undefined}
                      data-lit={wire.lit ? "" : undefined}
                      data-follows={wire.follows ? "" : undefined}
                      d={wire.d}
                      pathLength={wire.follows ? undefined : 1}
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
                  data-conflict={
                    wire.conflict && wire.path !== "direct" ? "" : undefined
                  }
                  data-lit={wire.lit ? "" : undefined}
                  data-follows={wire.follows ? "" : undefined}
                  d={wire.d}
                  pathLength={
                    wire.path === "blocked" || wire.follows ? undefined : 1
                  }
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
                {lens === "traffic" &&
                  others.map((other) => {
                    const { exit, path } = otherWire(other);
                    return (
                      <OtherVpnRow
                        key={other.id}
                        vpn={other}
                        claimed={claimedBy(other)}
                        path={path}
                        via={
                          path === "vpn"
                            ? labelOf(exit)
                            : path === "blocked"
                              ? "Blocked"
                              : "Own exit"
                        }
                        lit={answer?.row === other.id}
                        open={open === other.id}
                        onToggle={() =>
                          setOpen(open === other.id ? null : other.id)
                        }
                      />
                    );
                  })}
                {lens === "traffic" &&
                  (map.apps || (canSetApart && open === APPS_ROW)) && (
                    <AppsNode
                      map={map}
                      saved={saved}
                      exit={appExit}
                      look={look(APPS_ROW, appExit)}
                      supported={canSetApart}
                      detached={appsDetached}
                      open={open === APPS_ROW}
                      onToggle={() =>
                        setOpen(open === APPS_ROW ? null : APPS_ROW)
                      }
                      onMap={onChange}
                    />
                  )}
                {map.rules.map((rule, index) => (
                  <RuleNode
                    key={rule.id}
                    rule={rule}
                    map={map}
                    first={index === 0}
                    last={index === map.rules.length - 1}
                    exit={live(rule.exit)}
                    look={look(rule.id, rule.exit)}
                    options={options}
                    lookup={lookup(rule.id)}
                    onFix={fix}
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
                  {lens === "traffic" &&
                    canSetApart &&
                    !map.apps &&
                    open !== APPS_ROW && (
                      <button
                        className="routing-add-button"
                        onClick={() => setOpen(APPS_ROW)}
                      >
                        <Plus size={15} />
                        <strong>Add app</strong>
                      </button>
                    )}
                </li>
                {automatic.map((row) => (
                  <AutomaticNode
                    key={row.id}
                    row={row}
                    look={look(row.id, row.exit)}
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
                {lens === "dns" && lookups.rows[APP_DNS_ROW] && (
                  <AppDnsNode
                    look={look(APP_DNS_ROW, null)}
                    blocked={dns.blockAppDns}
                    onBlocked={(blockAppDns) => onDns({ ...dns, blockAppDns })}
                  />
                )}
                <FallbackNode
                  exit={live(map.fallback)}
                  look={look(FALLBACK, map.fallback)}
                  options={options}
                  lookup={lookup(FALLBACK)}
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

            {lens === "dns" ? (
              <Resolvers
                vpns={vpns}
                host={hostRouting?.host ?? null}
                otherVpns={others}
                dns={dns}
                onDns={onDns}
                map={map}
                onMap={onChange}
                over={drag?.over ?? null}
                wired={answering}
                features={features}
                connected={connected}
                session={session}
                lit={answeredBy}
                issuesFor={issuesFor}
                onFix={fix}
              />
            ) : (
              <div className="routing-column routing-column-exits">
                <p className="routing-column-title">Through</p>
                {others.map((vpn) => (
                  <OtherVpnExit
                    key={vpn.id}
                    vpn={vpn}
                    claimed={claimedBy(vpn)}
                    lit={endsAt(vpn.id)}
                    connected={connected !== undefined}
                    onReachable={
                      features.includes("otherVpns")
                        ? (reachable) => onReachable(vpn, reachable)
                        : undefined
                    }
                  />
                ))}
                <div
                  className="routing-node routing-exit"
                  {...exitNode(TUNNEL)}
                >
                  <span
                    className="routing-port routing-port-in"
                    data-port={`exit:${TUNNEL}`}
                  />
                  <div className="routing-node-face">
                    <ShieldCheck size={16} />
                    <span className="routing-node-text">
                      <strong>Tunnel</strong>
                      <small>{single ? selected.name : TUNNEL_DETAIL}</small>
                    </span>
                  </div>
                  {single ? (
                    <ProfileFacts profile={selected} />
                  ) : (
                    followers.length > 0 && (
                      <p className="routing-exit-line">
                        Used by
                        {followers.map((profile) => (
                          <span key={profile.id} className="routing-tag">
                            {profile.name}
                          </span>
                        ))}
                      </p>
                    )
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
                        <ProfileFacts profile={profile} />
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
                <div
                  className="routing-node routing-exit"
                  {...exitNode(DIRECT)}
                >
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
                  <DirectFacts />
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
            )}
          </div>
        </div>
      </div>
      {lens === "traffic" && hostRoutes && hostOpen && (
        <HostRoutes
          id={hostPanel}
          entries={hostRoutes}
          incomplete={hostRouting!.host.incomplete}
          editing={editable ? hostEditing : undefined}
          connected={inSession}
        />
      )}
      {/* Not a list: the board's destinations are the only list items here. */}
      <div className="routing-legend">
        {lens === "traffic" ? (
          <p>Drag a dot to an exit to wire it.</p>
        ) : (
          <p>
            {rewires && "Drag a dot to a resolver to wire it. "}Dashed wires
            follow traffic.
          </p>
        )}
        <p className="routing-order">
          When destinations overlap
          {(lens === "dns"
            ? ["Longest name", "Everything else"]
            : [
                ...(others.length > 0 ? ["Other VPNs"] : []),
                ...(canSetApart && map.apps ? ["Apps"] : []),
                "Narrowest network",
                "Longest name",
                "Everything else",
              ]
          ).map((step, index) => (
            <Fragment key={step}>
              {index > 0 && (
                <>
                  <ChevronRight size={12} aria-hidden="true" />
                  <span className="sr-only">, then</span>
                </>
              )}
              <span className="routing-tag">{step}</span>
            </Fragment>
          ))}
        </p>
      </div>
    </div>
  );
}
