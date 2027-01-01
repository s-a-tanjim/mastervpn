import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import {
  ChevronDown,
  Globe,
  Laptop,
  Plus,
  Shield,
  ShieldCheck,
} from "lucide-react";
import type { ControllerFeature, ProfileRecord } from "../bindings/models";
import { APP_DNS_ROW } from "../dns-lens";
import type { DnsSettings } from "../dns-settings";
import { hostEntries, type HostRouting } from "../host-routes";
import type { OtherVpn } from "../other-vpns";
import {
  DIRECT,
  FALLBACK,
  MAX_RULES,
  TUNNEL,
  moveRule,
  type ExitId,
  type MapCheck,
  type MapIssue,
  type RoutingMap,
} from "../routing-plan";
import { useRoutingBoard, type LiveSession } from "../use-routing-board";
import { layWires, trace, type Point, type Run } from "../wires";
import { Button } from "@/components/ui/button";
import { Resolvers } from "./DnsLens";
import { withoutEdited } from "../host-edit";
import { useHostEdit } from "../use-host-edit";
import { DirectFacts, ProfileExitFacts, TunnelFacts } from "./ExitFacts";
import { HostRoutes, routesToShow, useHostRoutesOpen } from "./HostRouting";
import { LensBar, useLens } from "./LensBar";
import { OverlapOrder } from "./OverlapOrder";
import { OtherVpnExit, OtherVpnRow } from "./OtherVpns";
import { APPS_ROW, AppsNode } from "./RoutingApps";
import { Issues } from "./RoutingIssues";
import {
  AppDnsNode,
  AutomaticNode,
  FallbackNode,
  RuleNode,
  type PortHandlers,
} from "./RoutingNodes";
import { round, usePorts } from "./use-ports";
import { WirePaths } from "./WirePaths";

type Drag = { id: string; point: Point; over: ExitId | null; moved: boolean };

const TUNNEL_DETAIL = "Whichever VPN is connected";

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
  const board = useRef<HTMLDivElement>(null);
  const held = useRef<(Drag & { origin: Point }) | null>(null);
  const geometry = usePorts(board);
  const [open, setOpen] = useState<string | null>(null);
  const [drag, setDrag] = useState<Drag | null>(null);
  const [everyProfile, setEveryProfile] = useState(false);
  const [lens, setLens] = useLens();
  const [question, setQuestion] = useState("");
  const {
    addRule,
    answer,
    answeredBy,
    appExit,
    automatic,
    canSetApart,
    claimedBy,
    copyAutomatic,
    discardUntouched,
    endsAt,
    fix,
    followers,
    issuesFor,
    labelOf,
    limited,
    line,
    live,
    look,
    lookup,
    lookups,
    looksUp,
    options,
    order,
    otherWire,
    pathOf,
    plug,
    removeRule,
    rewires,
    rows,
    shownProfiles,
    single,
    targets,
    update,
    vpns,
    wire,
    wireOf,
  } = useRoutingBoard({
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
  });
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

  /** Collapses a card; a destination left untouched since it was added goes away. */
  const close = useCallback(
    (id: string): boolean => {
      setOpen((current) => (current === id ? null : current));
      return discardUntouched(id);
    },
    [discardUntouched],
  );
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

  // The resolver that answers may be further down than the question's row.
  const shownResolver = lens === "dns" ? answeredBy : null;
  useEffect(() => {
    if (shownResolver)
      board.current
        ?.querySelector(".routing-exit[data-lit]")
        ?.scrollIntoView({ block: "nearest" });
  }, [shownResolver]);

  const boardPoint = (event: ReactPointerEvent): Point => {
    const origin = board.current!.getBoundingClientRect();
    return {
      x: round(event.clientX - origin.left),
      y: round(event.clientY - origin.top),
    };
  };
  /** The card under the pointer that row `id` can be wired to. */
  const cardAt = (event: ReactPointerEvent, id: string): string | null => {
    const reachable = targets(id);
    const cards =
      board.current?.querySelectorAll<HTMLElement>(".routing-exit") ?? [];
    for (const card of cards) {
      const target = card.dataset.exit ?? card.dataset.resolver;
      const box = card.getBoundingClientRect();
      if (
        target !== undefined &&
        reachable.includes(target) &&
        event.clientX >= box.left - 12 &&
        event.clientX <= box.right + 12 &&
        event.clientY >= box.top - 12 &&
        event.clientY <= box.bottom + 12
      )
        return target;
    }
    return null;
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
  /** The resolvers a wire ends at. */
  const answering = new Set(
    Object.entries(lookups.rows).flatMap(([id, { resolver }]) =>
      resolver && id !== drag?.id ? [resolver] : [],
    ),
  );
  const planned = rows.flatMap((id) => {
    const wire = wireOf(id);
    const from = ports[`out:${id}`];
    const to = wire && ports[`exit:${wire.exit}`];
    return wire && from && to ? [{ ...wire, id, from, to }] : [];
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
    .map((wire) => ({ ...wire, d: paths.get(wire.id)! }));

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
                rows.map((id) => {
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
              <WirePaths wires={wires} />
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
                      removeRule(rule.id);
                    }}
                  />
                ))}
                <li className="routing-add">
                  <button
                    className="routing-add-button"
                    disabled={map.rules.length >= MAX_RULES}
                    onClick={() => {
                      setOpen(addRule());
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
                    onCopy={() => setOpen(copyAutomatic(row))}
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
                  <TunnelFacts
                    single={single}
                    followers={followers}
                    statistics={connected && session?.statistics}
                  />
                  <Issues issues={issuesFor(TUNNEL)} onFix={fix} />
                </div>
                {shownProfiles.map((profile) => (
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
                    <ProfileExitFacts
                      profile={profile}
                      use={check.uses[profile.id]}
                    />
                    <Issues issues={issuesFor(profile.id)} onFix={fix} />
                  </div>
                ))}
                {limited && (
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
        <OverlapOrder
          lens={lens}
          otherVpns={others.length > 0}
          apps={canSetApart && map.apps !== undefined}
        />
      </div>
    </div>
  );
}
