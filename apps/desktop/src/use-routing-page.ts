import { useMemo } from "react";
import type {
  ControllerFeature,
  HostNetwork,
  ProfileRecord,
} from "./bindings/models";
import type { DnsSettings } from "./dns-settings";
import { HostRouting } from "./host-routes";
import type { OtherVpn } from "./other-vpns";
import { usePhone } from "./platform";
import {
  DRAG_TO_WIRE,
  checkMap,
  connectRouting,
  defaultMap,
  isAppsAlone,
  lookedUpThroughTunnel,
  offersMap,
  sameMap,
  sameRouting,
  unsupportedFeature,
  type ConnectRouting,
  type MapIssue,
  type ProfileUse,
  type RoutingMap,
} from "./routing-plan";
import type { LiveSession } from "./use-routing-board";
import { groupProblem } from "./views/RoutingGroups";

/** What the routing page is given, on a desktop and on a phone. */
export type RoutingProps = {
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
};

export type RoutingPage = ReturnType<typeof useRoutingPage>;

/** The map being shown, what is wrong with it, and how far it is applied. */
export function useRoutingPage({
  profiles,
  saved,
  draft,
  connectedId,
  live,
  tunnelDns,
  dns,
  features,
  host,
}: Pick<
  RoutingProps,
  | "profiles"
  | "saved"
  | "draft"
  | "connectedId"
  | "live"
  | "tunnelDns"
  | "dns"
  | "features"
  | "host"
>) {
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
  const dirty = !sameMap(map, base);
  const unsupported = Object.values(check.uses)
    .map((use) =>
      use.kind === "map" && use.compiled.valid
        ? unsupportedFeature(map, use.compiled, features, phone)
        : null,
    )
    .find((feature) => feature !== null);
  const issues = shownIssues(check.issues, profiles).map((issue) =>
    phone
      ? { ...issue, message: issue.message.replace(` ${DRAG_TO_WIRE}`, "") }
      : issue,
  );
  const problems = issues.filter((issue) => issue.blocking).length;
  const groupMarked = groupProblem(check.issues);
  // A map applies when a connection starts, so a session from before it was
  // saved (or started with other routing) keeps what it started with.
  const inUse = Boolean(
    offered && offersMap(offered) && live && sameRouting(live, offered),
  );
  const unused = offersMap(offered) && !inUse;
  return {
    appsAlone: isAppsAlone(map, phone),
    base,
    check,
    connected,
    dirty,
    groupMarked,
    hostRouting,
    inUse,
    issues,
    map,
    problems,
    saved,
    unsupported,
    unused,
  };
}

/** Why a profile's connection is not simply what the map draws, if so. */
export function outcomeNote(
  { name }: ProfileRecord,
  use: ProfileUse | undefined,
  appsAlone: boolean,
): string | null {
  if (appsAlone)
    return "Only the apps use the VPN. What the profile does not carry is blocked for them.";
  if (use?.kind !== "map")
    return `${name} is not on the map. It connects with the profile's own routing.`;
  return use.compiled.valid
    ? null
    : `The map does not fit ${name}, so it connects with the profile's own routing.`;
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
