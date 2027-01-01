import type {
  ConnectionPhase,
  ControllerFeature,
  ProfileRecord,
} from "./bindings/models";
import { profileFeatures } from "./connection";
import { APP_DNS_ROW, resolverPath } from "./dns-lens";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  NETWORK_DNS,
  TUNNEL,
  UNSUPPORTED,
  appMode,
  connectRouting,
  isAppsAlone,
  resolverTarget,
  ruleHolds,
  type Exit,
  type ExitId,
  type MapApp,
  type MapIssue,
  type MapRule,
  type ProfileUse,
  type ResolverRef,
  type RoutingMap,
} from "./routing-plan";
import type { RoutingBoard, RowWire } from "./use-routing-board";
import { APPS_ROW } from "./views/RoutingApps";
import {
  firstTwo,
  ruleSummary,
  type Path,
  type RowLook,
} from "./views/RoutingNodes";

/**
 * The routing map as areas: each exit with what goes there. A phone's screen
 * has no room for a wire per destination.
 */

export type AreaItem = {
  id: string;
  /** What it holds; names win over networks. */
  kind: "rest" | "apps" | "names" | "networks" | "session" | "appDns";
  name: string;
  detail: string;
  /** Null while it is not wired. */
  wire: RowWire | null;
  look: RowLook;
  /** Differs from the saved map. */
  draft: boolean;
  /** Where the saved map sends it, when that differs. */
  was?: string;
  /** What the session makes of it; null when the map is not in use. */
  session: "used" | "unused" | { instead: Exit } | null;
  /** Its wire can be given another exit. */
  rewirable: boolean;
  issues: MapIssue[];
};

export type AreaExit = {
  /** An exit, or in the DNS lens a resolver. */
  id: string;
  name: string;
  detail?: string;
  kind: "tunnel" | "profile" | "direct" | "network" | "server" | "blocked";
  path: Path;
  /** The answer to "Where does this go?" ends here. */
  lit: boolean;
  /** Of the session whose traffic it takes. */
  phase?: ConnectionPhase;
  /** What Connect refuses the map for, if anything. */
  refusals: string[];
  issues: MapIssue[];
};

export type Area = {
  /** Null for what is not wired. */
  exit: AreaExit | null;
  items: AreaItem[];
  /** The session uses nothing of it. */
  idle: boolean;
};

const sameRule = (a: MapRule, b: MapRule) =>
  a.name === b.name &&
  a.networks === b.networks &&
  a.exit === b.exit &&
  a.resolver === b.resolver &&
  JSON.stringify(a.groups ?? []) === JSON.stringify(b.groups ?? []);

const appsText = (map: RoutingMap) =>
  JSON.stringify([map.apps?.map(({ id }) => id), appMode(map)]);

/** How an item differs from the saved map. */
function changeOf(
  board: RoutingBoard,
  base: RoutingMap,
  id: string,
): Pick<AreaItem, "draft" | "was"> {
  const { map, lens } = board;
  const ends = (exit: ExitId | null, resolver?: ResolverRef) =>
    lens === "traffic"
      ? board.live(exit)
        ? board.labelOf(exit)
        : "not wired"
      : resolver
        ? board.shortLabel(resolver)
        : "following traffic";
  const moved = (now: string, before: string) =>
    now === before ? {} : { was: before };
  if (id === APPS_ROW) return { draft: appsText(map) !== appsText(base) };
  if (id === FALLBACK)
    return {
      draft:
        map.fallback !== base.fallback ||
        map.fallbackResolver !== base.fallbackResolver,
      ...moved(
        ends(map.fallback, map.fallbackResolver),
        ends(base.fallback, base.fallbackResolver),
      ),
    };
  const rule = map.rules.find((item) => item.id === id);
  const saved = base.rules.find((item) => item.id === id);
  if (!rule) return { draft: false };
  if (!saved) return { draft: true };
  return {
    draft: !sameRule(rule, saved),
    ...moved(ends(rule.exit, rule.resolver), ends(saved.exit, saved.resolver)),
  };
}

/** What the session makes of an item of the map it was started with. */
function sessionOf(board: RoutingBoard, id: string): AreaItem["session"] {
  const use = board.connected && board.check.uses[board.connected.id];
  if (use?.kind !== "map") return "used";
  const { plan } = use;
  if (id === FALLBACK)
    return board.map.fallback !== DIRECT && plan.fallback === "direct"
      ? { instead: "direct" }
      : "used";
  const wired = board.map.rules.some((rule) => rule.id === id);
  return wired && !plan.rules.some((rule) => rule.id === id)
    ? "unused"
    : "used";
}

function detailOf({ map, automatic }: RoutingBoard, id: string): string {
  if (id === FALLBACK) return "Any other destination";
  if (id === APP_DNS_ROW) return "DNS-over-HTTPS services";
  if (id === APPS_ROW) return firstTwo((map.apps ?? []).map((app) => app.name));
  const rule = map.rules.find((item) => item.id === id);
  if (rule) return ruleSummary(map, rule);
  return firstTwo(automatic.find((row) => row.id === id)?.names ?? []);
}

function kindOf({ map }: RoutingBoard, id: string): AreaItem["kind"] {
  if (id === FALLBACK) return "rest";
  if (id === APPS_ROW) return "apps";
  if (id === APP_DNS_ROW) return "appDns";
  const rule = map.rules.find((item) => item.id === id);
  if (!rule) return "session";
  return ruleHolds(map, rule).names ? "names" : "networks";
}

/** One app by its name, several as a count. */
export const appsName = (apps: MapApp[]) =>
  apps.length === 1 ? apps[0].name : `${apps.length} apps`;

/** In the DNS lens, whether an item says nothing: it holds no names. */
const isNameless = (board: RoutingBoard, id: string) =>
  board.look(id, board.exitOf(id)).dimmed && board.issuesFor(id).length === 0;

/** The items the DNS lens leaves out. */
export const namelessItems = (board: RoutingBoard): number =>
  board.map.rules.filter(({ id }) => isNameless(board, id)).length;

/** Every item to draw; everything else comes first, then map order. */
export function areaItems(
  board: RoutingBoard,
  { base, inUse }: { base: RoutingMap; inUse: boolean },
): AreaItem[] {
  const { map, lens } = board;
  const shown = board.rows.filter(
    (id) =>
      !(id === APPS_ROW && !map.apps) &&
      !(id === APP_DNS_ROW && !board.wireOf(id)) &&
      !isNameless(board, id),
  );
  return [FALLBACK, ...shown.filter((id) => id !== FALLBACK)].map((id) => ({
    id,
    kind: kindOf(board, id),
    name: id === APPS_ROW ? appsName(map.apps ?? []) : board.rowName(id),
    detail: detailOf(board, id),
    wire: board.wireOf(id),
    look: board.look(id, board.exitOf(id)),
    ...changeOf(board, base, id),
    session: inUse ? sessionOf(board, id) : null,
    rewirable:
      lens === "dns"
        ? board.rewires && board.looksUp(id)
        : id === FALLBACK || map.rules.some((rule) => rule.id === id),
    issues: board.issuesFor(id),
  }));
}

function trafficExit(
  board: RoutingBoard,
  id: ExitId,
): Pick<AreaExit, "name" | "detail" | "kind" | "path"> {
  const name = board.labelOf(id);
  const path = board.pathOf(id);
  if (id === DIRECT) return { name, path, kind: "direct", detail: "No VPN" };
  if (id !== TUNNEL) {
    const profile = board.shownProfiles.find((item) => item.id === id);
    return { name, path, kind: "profile", detail: profile?.summary.protocol };
  }
  const taken = board.connectedExit === TUNNEL ? board.connected : board.single;
  return { name, path, kind: "tunnel", detail: taken?.name ?? "Any VPN" };
}

function resolver(
  { map, vpns, shortLabel }: RoutingBoard,
  id: string,
): Pick<AreaExit, "name" | "detail" | "kind" | "path"> {
  const name = shortLabel(id);
  const path = resolverPath(id, map.resolvers);
  if (id === NETWORK_DNS)
    return { name, path, kind: "network", detail: "This phone's servers" };
  if (id === BLOCKED)
    return { name, path, kind: "blocked", detail: "No answer" };
  const vpn = vpns.find((item) => item.id === id);
  if (vpn)
    return {
      name,
      path,
      kind: id === TUNNEL ? "tunnel" : "profile",
      detail: vpn.detail,
    };
  return {
    name,
    path,
    kind: "server",
    detail: firstTwo(
      map.resolvers?.find((item) => item.id === id)?.servers ?? [],
    ),
  };
}

/** What the controller builds, for what Connect refuses. */
export type Refusing = {
  profiles: ProfileRecord[];
  features: readonly ControllerFeature[];
  /** The page says this one itself, as it holds for every profile. */
  unsupported?: keyof typeof UNSUPPORTED;
};

/**
 * What Connect refuses the map for with the profiles that take `exit`. It
 * names them where others take the exit too.
 */
function refusalsAt(
  { map, check }: RoutingBoard,
  exit: string,
  { profiles, features, unsupported }: Refusing,
): string[] {
  const takers = profiles.filter(({ id }) => {
    const use = check.uses[id];
    return (
      exit === (use?.kind === "map" && use.via === "profile" ? id : TUNNEL)
    );
  });
  const refused = new Map<keyof typeof UNSUPPORTED, string[]>();
  for (const profile of takers) {
    const reason = refusalFor(map, profile, features, true);
    if (reason && reason !== unsupported)
      refused.set(reason, [...(refused.get(reason) ?? []), profile.name]);
  }
  return [...refused].map(([reason, names]) =>
    names.length < takers.length
      ? `${names.join(", ")}: ${UNSUPPORTED[reason]}`
      : UNSUPPORTED[reason],
  );
}

/** Every exit of the lens in use, from top to bottom. */
export const areaExits = (
  board: RoutingBoard,
  refusing: Refusing,
): AreaExit[] =>
  board.order.map((id) => {
    const shown =
      board.lens === "dns" ? resolver(board, id) : trafficExit(board, id);
    return {
      id,
      ...shown,
      lit: board.endsAt(id),
      phase: board.connectedExit === id ? board.session?.phase : undefined,
      refusals: refusalsAt(board, id, refusing),
      issues: board.issuesFor(
        shown.kind === "server" ? resolverTarget(id) : id,
      ),
    };
  });

const isUnused = ({ session }: AreaItem) =>
  session !== null && session !== "used";

/** Whether an exit shows while nothing goes there. */
const showsEmpty = (exit: AreaExit) =>
  exit.kind === "server" ||
  exit.phase !== undefined ||
  exit.issues.length > 0 ||
  exit.refusals.length > 0;

/**
 * Each exit with its items, the one that takes everything else first and what
 * is not wired last. `offers` says what has an area as somewhere to move an
 * item to, null being "Not wired".
 */
export function areas(
  items: AreaItem[],
  exits: AreaExit[],
  offers: (exit: string | null) => boolean = () => false,
): Area[] {
  const area = (exit: AreaExit | null, own: AreaItem[]): Area => ({
    exit,
    items: own,
    idle: own.length > 0 && own.every(isUnused),
  });
  const wired = exits
    .map((exit) =>
      area(
        exit,
        items.filter((item) => item.wire?.exit === exit.id),
      ),
    )
    .filter(
      ({ exit, items }) =>
        items.length > 0 || showsEmpty(exit!) || offers(exit!.id),
    );
  const takesRest = ({ items }: Area) =>
    items.some(({ id }) => id === FALLBACK);
  const unwired = items.filter(
    ({ wire }) => !exits.some((exit) => exit.id === wire?.exit),
  );
  return [
    ...wired.filter(takesRest),
    ...wired.filter((item) => !takesRest(item)),
    ...(unwired.length > 0 || offers(null) ? [area(null, unwired)] : []),
  ];
}

/** One exit of the map in short, and what goes there. */
export type SummaryLine = {
  exit: ExitId;
  name: string;
  path: "vpn" | "direct";
  everythingElse: boolean;
  apps: MapApp[];
  /** Names of its destinations, in map order. */
  rules: string[];
};

/**
 * What a profile's connection sends where, one line per exit. Empty when it
 * connects with the profile's own routing.
 */
export function summaryLines(
  map: RoutingMap,
  profile: ProfileRecord,
  use: ProfileUse | undefined,
): SummaryLine[] {
  const onMap = use?.kind === "map" && use.compiled.valid;
  // Apps alone in the VPN wire nothing to it, so no profile is on the map.
  const appsAlone = use?.kind !== "map" && isAppsAlone(map, true);
  if (!onMap && !appsAlone) return [];
  const own = use?.kind === "map" && use.via === "profile";
  const tunnel = own ? profile.id : TUNNEL;
  const restTunneled = map.fallback === tunnel;
  const line = (exit: ExitId, takesRest: boolean): SummaryLine => ({
    exit,
    name:
      exit === DIRECT ? "Direct" : exit === TUNNEL ? "Tunnel" : profile.name,
    path: exit === DIRECT ? "direct" : "vpn",
    everythingElse: takesRest,
    apps:
      (appMode(map) === "direct") === (exit === DIRECT) ? (map.apps ?? []) : [],
    rules: map.rules
      .filter((rule) => rule.exit === exit)
      .map((rule) => rule.name.trim() || "Unnamed destination"),
  });
  const lines = [line(tunnel, restTunneled), line(DIRECT, !restTunneled)];
  return (restTunneled ? lines : lines.reverse()).filter(
    ({ everythingElse, apps, rules }) =>
      everythingElse || apps.length > 0 || rules.length > 0,
  );
}

/** What Connect will refuse the map for with this profile, if anything. */
export const refusalFor = (
  map: RoutingMap,
  profile: ProfileRecord,
  features: readonly ControllerFeature[],
  phone: boolean,
): keyof typeof UNSUPPORTED | null =>
  connectRouting(
    map,
    profile,
    profileFeatures([...features], profile.summary.protocol, phone),
    phone,
  )?.unsupported ?? null;
