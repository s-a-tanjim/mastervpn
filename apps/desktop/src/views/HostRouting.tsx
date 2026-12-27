import { useMemo, useState } from "react";
import { ChevronDown, Globe } from "lucide-react";
import type { HostOwner } from "../bindings/models";
import {
  compareRoutes,
  hostEntries,
  type HostAnswer,
  type HostEntries,
  type HostEntry,
  type HostRouting,
  type RouteChange,
} from "../host-routes";
import { reachableVpns, type OtherVpn } from "../other-vpns";
import {
  FALLBACK,
  type CompiledRouting,
  type RoutingMap,
} from "../routing-plan";
import type { HostEditing } from "../use-host-edit";
import { FormError } from "@/components/app/form-field";
import { cn } from "@/lib/utils";
import { Comparison } from "./Comparison";
import {
  ConnectionEditor,
  HostEditControls,
  HostEditFooter,
  showsEditor,
} from "./HostEdit";
import { saveSettings } from "../saved-settings";

/** Rows shown before the rest fold behind a count. */
const SHOWN_ROWS = 6;

export const OWNERS: Record<HostOwner, string> = {
  kernel: "Kernel",
  dhcp: "DHCP",
  router: "Router",
  networkManager: "NetworkManager",
  static: "Static",
  tailscale: "Tailscale",
  twingate: "Twingate",
  docker: "Docker",
  libvirt: "libvirt",
  masterVpn: "MasterVPN",
  unknown: "Unknown",
};

/** `eth0 · 192.0.2.1`, or what happens instead of leaving. */
export function pathText(answer: HostAnswer): string {
  switch (answer.kind) {
    case "via":
      return (
        [answer.route.interface, answer.route.gateway]
          .filter(Boolean)
          .join(" · ") || "Unknown interface"
      );
    case "local":
      return "This computer";
    case "blocked":
      return "Blocked";
    case "none":
      return "No route";
  }
}

const DEFAULTS: Record<string, string> = {
  "0.0.0.0/0": "Default",
  "::/0": "Default IPv6",
};

/** Folds a list past `SHOWN_ROWS`; folding a single row would save nothing. */
function useFold<T>(rows: T[], always = SHOWN_ROWS) {
  const [open, setOpen] = useState(false);
  const folds = rows.length > always + 1;
  return {
    shown: folds && !open ? rows.slice(0, always) : rows,
    toggle: folds && (
      <button
        type="button"
        className="inline-flex cursor-pointer items-center gap-0.5 justify-self-start rounded-full border px-2 py-0.5 text-xs font-medium text-foreground outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50"
        aria-expanded={open}
        aria-label={open ? "Show fewer" : `Show all ${rows.length}`}
        onClick={() => setOpen(!open)}
      >
        {open ? "Show fewer" : `+${rows.length - always}`}
        <ChevronDown
          aria-hidden="true"
          className={cn(
            "size-3.5 text-muted-foreground transition-transform",
            open && "rotate-180",
          )}
        />
      </button>
    ),
  };
}

const OPEN_KEY = "mastervpn.thisComputerOpen";

/** Whether the Direct exit is opened into "This computer"; remembered. */
export function useHostRoutesOpen(): [boolean, () => void] {
  const [open, setOpen] = useState(() => {
    try {
      return localStorage.getItem(OPEN_KEY) === "true";
    } catch {
      return false;
    }
  });
  const toggle = () => {
    try {
      saveSettings({ [OPEN_KEY]: String(!open) });
    } catch {
      // Storage is optional; the list still opens.
    }
    setOpen(!open);
  };
  return [open, toggle];
}

/**
 * What the Direct exit opens into; null when its card already says it all.
 * The card reads the default gateway on Linux only, which has policy rules.
 */
export function routesToShow(routing: HostRouting): HostEntries | null {
  const entries = hostEntries(routing);
  return entries.others.length > 0 ||
    (routing.singleTable && entries.defaults.length > 0)
    ? entries
    : null;
}

/**
 * This computer's own routes, which the Direct exit opens into: the default
 * route and each network that leaves another way. One line each. Unlocked,
 * its connections' settings follow; a review or a change that waits takes the
 * place of both.
 */
export function HostRoutes({
  id,
  entries,
  incomplete,
  editing,
  connected = false,
}: {
  id: string;
  entries: HostEntries;
  incomplete: boolean;
  /** Absent where the controller cannot edit connections. */
  editing?: HostEditing;
  /** Any session is running. */
  connected?: boolean;
}) {
  const state = connected ? null : (editing?.state ?? null);
  const { shown, toggle } = useFold(entries.others);
  // One from the buttons below is shown there, while they are.
  const error =
    editing?.error && (editing.error.at === "head" || !state)
      ? editing.error
      : null;
  const listed = !editing || !state || showsEditor(editing);
  return (
    <section id={id} className="routing-host" aria-label="This computer">
      <h3>
        <Globe size={14} aria-hidden="true" />
        This computer
        {(incomplete || state?.incomplete) && (
          <span className="routing-tag">Incomplete</span>
        )}
        {editing && (
          <HostEditControls editing={editing} connected={connected} />
        )}
      </h3>
      {error && <FormError>{error.text}</FormError>}
      {listed && (
        <>
          <table>
            <tbody>
              {[...entries.defaults, ...shown].map((entry, index) => (
                <HostRow key={`${entry.destination}:${index}`} entry={entry} />
              ))}
            </tbody>
          </table>
          {toggle}
          {editing &&
            state?.connections.map((connection) => (
              <ConnectionEditor
                key={connection.id}
                connection={connection}
                editing={editing}
              />
            ))}
        </>
      )}
      {editing && state && <HostEditFooter editing={editing} />}
    </section>
  );
}

function HostRow({
  entry: { destination, answer, marked },
}: {
  entry: HostEntry;
}) {
  const label = DEFAULTS[destination];
  const owner =
    answer.kind === "via"
      ? answer.route.owner
      : answer.kind === "blocked"
        ? answer.owner
        : null;
  return (
    <tr>
      <td className={label ? undefined : "network-value"}>
        {label ?? destination}
      </td>
      <td>{pathText(answer)}</td>
      <td>
        {owner && <span className="routing-tag">{OWNERS[owner]}</span>}
        {marked && <span className="routing-tag">Marked traffic only</span>}
      </td>
    </tr>
  );
}

function afterText({ now, after }: RouteChange, others: OtherVpn[]): string {
  const other =
    after.kind === "via" &&
    others.find((vpn) => vpn.interface === after.route.interface);
  if (other) return other.name;
  if (after.kind === "tunnel") return "Tunnel";
  if (after.kind === "blocked") return "Blocked";
  if (now?.kind === "via") return "Direct";
  return now ? pathText(now) : "Direct";
}

/** Where a profile's destinations go now and once it is connected. */
export function NowAndAfter({
  routing,
  map,
  compiled,
  allowLan,
  others,
  connected,
}: {
  routing: HostRouting;
  map: RoutingMap;
  compiled: CompiledRouting;
  /** Local networks stay reachable around the tunnel. */
  allowLan: boolean;
  others: OtherVpn[];
  /** A session is running, so traffic does not take the first path now. */
  connected: boolean;
}) {
  const rows = useMemo(
    () => compareRoutes(routing, compiled, allowLan, reachableVpns(others)),
    [routing, compiled, allowLan, others],
  );
  const changed = rows.filter((row) => row.changed).length;
  const long = changed > 0 && rows.length > SHOWN_ROWS;
  const { shown, toggle } = useFold(
    rows,
    long ? Math.min(changed, SHOWN_ROWS) : SHOWN_ROWS,
  );
  if (rows.length === 0) return null;
  return (
    <Comparison
      label="Now and after Connect"
      head={["Destination", connected ? "Without VPN" : "Now", "After Connect"]}
      footer={toggle}
    >
      {shown.map((row, index) => (
        <tr
          key={`${row.rule}:${row.destinations[0]}:${index}`}
          className="border-t"
          data-changed={row.changed || undefined}
        >
          <td className="max-w-0 truncate px-3 py-1.5">
            <Destination row={row} map={map} />
          </td>
          <td className="px-3 py-1.5 whitespace-nowrap text-muted-foreground">
            {row.now ? (
              pathText(row.now)
            ) : (
              <>
                <span aria-hidden="true">–</span>
                <span className="sr-only">Not looked up</span>
              </>
            )}
          </td>
          <td
            className={cn(
              "px-3 py-1.5 whitespace-nowrap",
              row.changed ? "font-medium" : "text-muted-foreground",
            )}
          >
            {afterText(row, others)}
          </td>
        </tr>
      ))}
    </Comparison>
  );
}

function Destination({ row, map }: { row: RouteChange; map: RoutingMap }) {
  const { rule, destinations } = row;
  if (rule === FALLBACK)
    return (
      <>
        Everything else
        {destinations.length === 1 && (
          <span className="routing-tag ml-2">
            {destinations[0].includes(":") ? "IPv6" : "IPv4"}
          </span>
        )}
      </>
    );
  const list = `${destinations.slice(0, 2).join(", ")}${
    destinations.length > 2 ? ` +${destinations.length - 2}` : ""
  }`;
  const name = map.rules.find((item) => item.id === rule)?.name.trim();
  return (
    <span title={destinations.slice(0, 40).join(", ")}>
      {rule !== null && (name || "Unnamed destination")}
      <span
        className={cn(
          rule !== null && "ml-2 text-muted-foreground",
          row.now && "network-value",
        )}
      >
        {list}
      </span>
    </span>
  );
}
