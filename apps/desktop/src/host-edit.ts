import {
  MAX_METRIC,
  type HostConnection,
  type HostConnectionChange,
  type HostEditField,
  type HostEditProblem,
  type HostEditReason,
  type HostIpEdit,
  type HostIpSettings,
} from "./bindings/models";
import type { HostEntries } from "./host-routes";

export type RouteDraft = {
  key: string;
  destination: string;
  gateway: string;
  metric: string;
};

/**
 * One connection's settings while they are edited, IPv4 and IPv6 together.
 * Null where the two differ, which leaves both as they are.
 */
export type ConnectionDraft = {
  metric: string | null;
  neverDefault: boolean | null;
  onlyTheseDns: boolean | null;
  routes: RouteDraft[];
  /** Separated by commas or spaces. */
  dnsServers: string;
  searchDomains: string;
};

export type Family = "ipv4" | "ipv6";
const FAMILIES: Family[] = ["ipv4", "ipv6"];

const familyOf = (address: string): Family =>
  address.includes(":") ? "ipv6" : "ipv4";

const words = (text: string) => text.split(/[\s,]+/).filter(Boolean);

const parts = (connection: HostConnection) =>
  FAMILIES.flatMap((family) => {
    const settings = connection[family];
    return settings ? [{ family, settings }] : [];
  });

const unique = <T>(values: T[]) => [...new Set(values)];

const listed = (
  connection: HostConnection,
  field: "dnsServers" | "searchDomains",
) =>
  unique(parts(connection).flatMap(({ settings }) => settings.values[field]));

/** The one value of both IP versions, or null. */
function shared<T>(values: T[]): T | null {
  return unique(values).length === 1 ? values[0] : null;
}

export function draftOf(connection: HostConnection): ConnectionDraft {
  const values = parts(connection).map(({ settings }) => settings.values);
  return {
    metric: shared(values.map(({ metric }) => metric?.toString() ?? "")),
    neverDefault: shared(values.map(({ neverDefault }) => neverDefault)),
    onlyTheseDns: shared(values.map(({ ignoreAutoDns }) => ignoreAutoDns)),
    routes: parts(connection).flatMap(({ family, settings }) =>
      settings.values.routes.map((route, index) => ({
        key: `${family}:${index}`,
        destination: route.destination,
        gateway: route.gateway ?? "",
        metric: route.metric?.toString() ?? "",
      })),
    ),
    dnsServers: listed(connection, "dnsServers").join(", "),
    searchDomains: listed(connection, "searchDomains").join(", "),
  };
}

/** Where a problem is shown: a setting, and which route of the draft. */
export type ProblemPlace = {
  connection: string;
  field: HostEditField | null;
  route: string | null;
  reason: HostEditReason;
};

export type DraftChange = {
  /** Null while the draft is what the connection has. */
  change: HostConnectionChange | null;
  /** The draft's route behind each route that `change` sends. */
  routes: Record<Family, string[]>;
  /** What cannot be sent at all. */
  problems: ProblemPlace[];
};

const sameList = (left: string[], right: string[]) =>
  left.length === right.length && left.every((item, i) => item === right[i]);

/** The settings a draft asks for, split into its IP versions again. */
export function changeOf(
  connection: HostConnection,
  draft: ConnectionDraft,
): DraftChange {
  const problems: ProblemPlace[] = [];
  const refuse = (field: HostEditField, route: string | null = null) =>
    problems.push({
      connection: connection.id,
      field,
      route,
      reason: "invalid",
    });
  const readMetric = (
    text: string,
    field: HostEditField,
    route: string | null = null,
  ) => {
    const metric = text.trim();
    if (!metric) return null;
    const value = /^\d{1,9}$/.test(metric) ? Number(metric) : Infinity;
    if (value > MAX_METRIC) refuse(field, route);
    return value > MAX_METRIC ? null : value;
  };
  const editable = parts(connection);
  // An entry of an IP version this connection does not have goes to the
  // other one, which refuses it.
  const target = (address: string) =>
    editable.find(({ family }) => family === familyOf(address))?.family ??
    editable[0]?.family;

  const routes: Record<Family, string[]> = { ipv4: [], ipv6: [] };
  const wanted = Object.fromEntries(
    editable.map(({ family, settings }) => [
      family,
      { ...settings.values, routes: [] as HostIpEdit["routes"] },
    ]),
  ) as Partial<Record<Family, HostIpEdit>>;

  for (const route of draft.routes) {
    const destination = route.destination.trim();
    const family = target(destination);
    if (!family) continue;
    routes[family].push(route.key);
    wanted[family]!.routes.push({
      destination,
      gateway: route.gateway.trim() || null,
      metric: readMetric(route.metric, "routeMetric", route.key),
    });
  }

  const metric =
    draft.metric === null ? undefined : readMetric(draft.metric, "metric");
  const servers = unique(words(draft.dnsServers));
  const domains = unique(words(draft.searchDomains));
  const newServers = !sameList(servers, listed(connection, "dnsServers"));
  const newDomains = !sameList(domains, listed(connection, "searchDomains"));
  for (const { family, settings } of editable) {
    const values = wanted[family]!;
    if (metric !== undefined) values.metric = metric;
    if (draft.neverDefault !== null) values.neverDefault = draft.neverDefault;
    if (draft.onlyTheseDns !== null) values.ignoreAutoDns = draft.onlyTheseDns;
    if (newServers)
      values.dnsServers = servers.filter((server) => target(server) === family);
    // A new domain needs one IP version; the other keeps what it had.
    if (newDomains)
      values.searchDomains = domains.filter(
        (domain) =>
          settings.values.searchDomains.includes(domain) ||
          (family === editable[0].family &&
            !listed(connection, "searchDomains").includes(domain)),
      );
  }

  const changed = (family: Family) => {
    const values = wanted[family];
    return values &&
      JSON.stringify(values) !== JSON.stringify(connection[family]!.values)
      ? values
      : null;
  };
  const change = {
    id: connection.id,
    ipv4: changed("ipv4"),
    ipv6: changed("ipv6"),
  };
  return {
    change: change.ipv4 || change.ipv6 || problems.length > 0 ? change : null,
    routes,
    problems,
  };
}

const ROUTE_FIELDS: HostEditField[] = ["route", "routeGateway", "routeMetric"];

/** The controller's problems at the drafts they came from. */
export function placeProblems(
  problems: HostEditProblem[],
  changes: Map<string, DraftChange>,
): ProblemPlace[] {
  return problems.map(({ connection, ipv6, field, index, reason }) => {
    if (!field || !ROUTE_FIELDS.includes(field))
      return { connection, field, route: null, reason };
    const sent = changes.get(connection)?.routes[ipv6 ? "ipv6" : "ipv4"];
    const route = index === null ? null : (sent?.[index] ?? null);
    // Without its route, a problem is the whole list's.
    return { connection, field: route ? field : "route", route, reason };
  });
}

/** The read-only rows beside the editor: without the routes it lists. */
export function withoutEdited(
  entries: HostEntries,
  connections: HostConnection[],
): HostEntries {
  const edited = new Set(
    connections.flatMap((connection) =>
      parts(connection).flatMap(({ settings }: { settings: HostIpSettings }) =>
        [...settings.values.routes, ...settings.fixedRoutes].map(
          ({ destination }) => `${connection.interface} ${destination}`,
        ),
      ),
    ),
  );
  return {
    defaults: entries.defaults,
    others: entries.others.filter(
      ({ destination, answer }) =>
        answer.kind !== "via" ||
        !["networkManager", "static"].includes(answer.route.owner) ||
        !edited.has(`${answer.route.interface} ${destination}`),
    ),
  };
}

export const REASONS: Record<HostEditReason, string> = {
  invalid: "Invalid",
  reserved: "Reserved range",
  defaultRoute: "Default route",
  notOnLink: "Gateway not on this network",
  duplicate: "Duplicate",
  tooMany: "Too many",
  fixedGateway: "Fixed gateway",
  notEditable: "Not editable",
};

export const FIELDS: Record<HostEditField, string> = {
  route: "Destination",
  routeGateway: "Gateway",
  routeMetric: "Metric",
  neverDefault: "Never default",
  metric: "Metric",
  dnsServers: "DNS servers",
  ignoreAutoDns: "Only these DNS servers",
  searchDomains: "Search domains",
};

/**
 * Whether NetworkManager would drop a gateway that was configured by hand if
 * the connection were never used for the default route.
 */
export const fixedGateway = (connection: HostConnection) =>
  parts(connection).some(
    ({ settings }) => settings.fixedGateway && !settings.values.neverDefault,
  );

/** `4:59` */
export const clock = (seconds: number) =>
  `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
