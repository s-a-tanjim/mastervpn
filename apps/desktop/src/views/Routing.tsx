import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import {
  CircleAlert,
  Globe,
  Laptop,
  Plus,
  ShieldCheck,
  Trash2,
  Waypoints,
} from "lucide-react";
import type { DirectNetwork, ProfileRecord } from "../bindings/models";
import { backend } from "../bridge";
import {
  FALLBACK,
  MAX_NAME,
  MAX_NETWORKS_TEXT,
  MAX_RULES,
  applyFix,
  compileRouting,
  defaultPlan,
  networkList,
  newRule,
  readEntry,
  routingSentence,
  samePlan,
  type CompiledRouting,
  type Exit,
  type RoutingFix,
  type RoutingIssue,
  type RoutingPlan,
  type RoutingRule,
} from "../routing-plan";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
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
import { FormError, FormField, HelpText } from "@/components/app/form-field";
import { cn } from "@/lib/utils";

const exitLabel: Record<Exit, string> = { tunnel: "Tunnel", direct: "Direct" };
const SHOWN_DESTINATIONS = 14;

export function Routing({
  profiles,
  selected,
  saved,
  draft,
  connected = false,
  onSelect,
  onImport,
  onDraft,
  onSave,
}: {
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  /** The map stored for the selected profile, if any. */
  saved?: RoutingPlan;
  /** Unsaved edits for the selected profile, kept while moving between pages. */
  draft?: RoutingPlan;
  /** The selected profile has a session right now. */
  connected?: boolean;
  onSelect: (id: string) => void;
  onImport: () => void;
  onDraft: (plan: RoutingPlan | null) => void;
  /** Null removes the saved map so connections use the profile's own routing. */
  onSave: (plan: RoutingPlan | null) => void;
}) {
  const [message, setMessage] = useState("");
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

  const base = saved ?? defaultPlan(selected.summary);
  const plan = draft ?? base;
  const dirty = !samePlan(plan, base);
  const compiled = compileRouting(plan, selected.summary);
  const problems = compiled.issues.filter((issue) => issue.blocking).length;
  const change = (next: RoutingPlan) => {
    setMessage("");
    onDraft(next);
  };

  return (
    <section
      className="routing grid gap-4"
      aria-label={`Routing for ${selected.name}`}
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <div className="flex min-w-0 items-center gap-2.5">
          {profiles.length > 1 ? (
            <NativeSelect
              aria-label="Profile"
              className="max-w-64 font-medium"
              value={selected.id}
              onChange={(event) => {
                setMessage("");
                onSelect(event.target.value);
              }}
            >
              {profiles.map((profile) => (
                <NativeSelectOption key={profile.id} value={profile.id}>
                  {profile.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          ) : (
            <h2 className="truncate text-base font-semibold">
              {selected.name}
            </h2>
          )}
          <Badge variant="secondary">{selected.summary.protocol}</Badge>
        </div>
        <p
          className={cn(
            "routing-state text-xs text-muted-foreground max-md:basis-full md:ml-auto",
            dirty && "font-medium text-foreground",
          )}
          data-dirty={dirty || undefined}
        >
          {dirty
            ? problems > 0
              ? `${problems} ${problems === 1 ? "problem" : "problems"} to fix before saving`
              : "Unsaved changes"
            : saved
              ? compiled.valid
                ? "Saved. Offered each time you connect."
                : "The saved map no longer fits this profile."
              : "This is the profile's own routing."}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          {saved && (
            <Button
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => {
                onSave(null);
                setMessage(
                  "Saved map removed. Connections use the profile's own routing.",
                );
              }}
            >
              Remove saved map
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={!dirty}
            onClick={() => change(base)}
          >
            Discard changes
          </Button>
          <Button
            size="sm"
            disabled={!dirty || !compiled.valid}
            onClick={() => {
              onSave(plan);
              setMessage("Routing map saved.");
            }}
          >
            Save routing
          </Button>
        </div>
      </div>
      <p className="sr-only" role="status">
        {message}
      </p>

      <RoutingGraph
        key={selected.id}
        profile={selected}
        plan={plan}
        compiled={compiled}
        onChange={change}
      />

      <Outcome
        profile={selected}
        compiled={compiled}
        saved={Boolean(saved)}
        connected={connected}
      />
    </section>
  );
}

function Outcome({
  profile,
  compiled,
  saved,
  connected,
}: {
  profile: ProfileRecord;
  compiled: CompiledRouting;
  saved: boolean;
  connected: boolean;
}) {
  const general = compiled.issues.filter((issue) => issue.target === "plan");
  const shown = compiled.destinations.slice(0, SHOWN_DESTINATIONS);
  const { ipv4, ipv6 } = compiled.defaults;
  // Exclude mode: everything uses the tunnel apart from what is sent direct.
  const except = ipv4 === "tunnel" && ipv6 === "tunnel";
  const carved = ipv4 === "tunnel" || ipv6 === "tunnel" ? compiled.direct : [];
  const tunnelNames = compiled.domains?.tunnel ?? [];
  const directNames = compiled.domains?.direct ?? [];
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
        <CardDescription>
          {compiled.valid
            ? `${routingSentence(compiled)}.`
            : "Fix the marked parts of the map to see what it sends."}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {general.map((issue) => (
          <FormError key={issue.message}>{issue.message}</FormError>
        ))}
        {compiled.valid && (
          <div className="grid gap-px overflow-hidden rounded-lg border bg-border md:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            <div className="grid content-start gap-2 bg-card p-4">
              <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <ShieldCheck className="size-3.5 text-primary" />
                Through the tunnel
              </h3>
              {compiled.full ? (
                <p className="text-sm">All IPv4 and IPv6 traffic.</p>
              ) : except ? (
                <p className="text-sm">
                  All IPv4 and IPv6 traffic, except what goes direct.
                </p>
              ) : (
                <>
                  <Chips className="routing-destinations" values={shown} />
                  {compiled.destinations.length > shown.length && (
                    <p className="text-xs text-muted-foreground">
                      and {compiled.destinations.length - shown.length} more
                      networks.
                    </p>
                  )}
                </>
              )}
              <Names values={tunnelNames} />
            </div>
            <div className="grid content-start gap-2 bg-card p-4">
              <h3 className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <Globe className="size-3.5" />
                Direct
              </h3>
              {carved.length > 0 && (
                <Chips
                  className="routing-direct"
                  values={carved.slice(0, SHOWN_DESTINATIONS)}
                  more={
                    carved.length > SHOWN_DESTINATIONS &&
                    `and ${carved.length - SHOWN_DESTINATIONS} more`
                  }
                />
              )}
              <Names values={directNames} />
              <p className="text-sm">
                {compiled.full
                  ? directNames.length > 0
                    ? "Only the addresses these names resolve to."
                    : "Nothing. No destination bypasses the tunnel."
                  : except
                    ? "Only these destinations use your ordinary connection."
                    : compiled.ipv6Blocked
                      ? "Other IPv4 destinations, including your local network, use your ordinary connection. Other IPv6 is blocked while connected, so it cannot bypass the tunnel."
                      : "Every other destination, including your local network, uses your ordinary connection."}
              </p>
            </div>
          </div>
        )}
        <HelpText className="text-xs">
          Tunnel destinations stay blocked if the tunnel fails. System DNS goes
          through the VPN for all traffic; this is not split DNS.
          {profile.summary.protocol === "OpenVPN" &&
            !compiled.full &&
            " The server's tunnel network and DNS servers must fall inside the tunnel destinations, which is checked when you connect."}
          {connected &&
            ` ${profile.name} is connected now; ${saved ? "a changed map" : "a saved map"} applies the next time you connect.`}
        </HelpText>
        <DomainLimits wireguard={profile.summary.protocol === "WireGuard"} />
      </CardContent>
    </Card>
  );
}

function Names({ values }: { values: string[] }) {
  if (values.length === 0) return null;
  return (
    <Chips
      kind="name"
      className="routing-names"
      values={values.slice(0, SHOWN_DESTINATIONS)}
      more={
        values.length > SHOWN_DESTINATIONS &&
        `and ${values.length - SHOWN_DESTINATIONS} more names`
      }
    />
  );
}

/** What hostname rules cannot do, stated wherever they can be added. */
function DomainLimits({ wireguard }: { wireguard: boolean }) {
  return (
    <section
      className="grid gap-1.5 rounded-lg border bg-muted/50 px-3.5 py-3 text-xs text-muted-foreground"
      aria-labelledby="domain-limits"
    >
      <h3 id="domain-limits" className="font-medium text-foreground">
        Limits of domain rules
      </h3>
      <ul className="grid list-disc gap-1 pl-4">
        <li>Only hostnames are matched. URL paths are ignored.</li>
        <li>
          Apps that do their own DNS, for example browsers using DNS-over-HTTPS,
          bypass the rules. MasterVPN answers Firefox's canary domain so its
          default DNS-over-HTTPS turns off.
        </li>
        <li>
          Sites that share a CDN address with a ruled site follow that site's
          exit.
        </li>
        <li>
          Names resolved before you connect follow the new rules after their
          next lookup. MasterVPN flushes the system DNS cache and looks up exact
          names when you connect.
        </li>
        <li>Names sent direct are still resolved through the tunnel's DNS.</li>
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
    </section>
  );
}

type Point = { x: number; y: number };
type Geometry = { width: number; height: number; ports: Record<string, Point> };
type Drag = { id: string; point: Point; over: Exit | null; moved: boolean };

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

function RoutingGraph({
  profile,
  plan,
  compiled,
  onChange,
}: {
  profile: ProfileRecord;
  plan: RoutingPlan;
  compiled: CompiledRouting;
  onChange: (plan: RoutingPlan) => void;
}) {
  const board = useRef<HTMLDivElement>(null);
  const exits = useRef<Partial<Record<Exit, HTMLElement | null>>>({});
  const held = useRef<(Drag & { origin: Point }) | null>(null);
  const [geometry, setGeometry] = useState<Geometry | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [drag, setDrag] = useState<Drag | null>(null);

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
  useEffect(() => {
    const element = board.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    void document.fonts?.ready.then(measure);
    return () => observer.disconnect();
  }, [measure]);

  const issuesFor = (target: string) =>
    compiled.issues.filter((issue) => issue.target === target);
  const exitOf = (id: string) =>
    id === FALLBACK
      ? plan.fallback
      : (plan.rules.find((rule) => rule.id === id)?.exit ?? null);
  const wire = (id: string, exit: Exit | null) =>
    onChange(
      id === FALLBACK
        ? { ...plan, fallback: exit ?? plan.fallback }
        : {
            ...plan,
            rules: plan.rules.map((rule) =>
              rule.id === id ? { ...rule, exit } : rule,
            ),
          },
    );
  const update = (id: string, patch: Partial<RoutingRule>) =>
    onChange({
      ...plan,
      rules: plan.rules.map((rule) =>
        rule.id === id ? { ...rule, ...patch } : rule,
      ),
    });
  const fix = (target: RoutingFix) =>
    onChange(applyFix(plan, target, profile.summary));

  const boardPoint = (event: ReactPointerEvent): Point => {
    const origin = board.current!.getBoundingClientRect();
    return {
      x: round(event.clientX - origin.left),
      y: round(event.clientY - origin.top),
    };
  };
  const exitAt = (event: ReactPointerEvent): Exit | null => {
    for (const exit of ["tunnel", "direct"] as const) {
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

  const ports = geometry?.ports ?? {};
  const source = ports.source;
  const lanes = (from: Point, to: Point) => ({
    // The tunnel lane runs nearer the exits, so a direct wire leaving the top
    // row turns away before it could overlap the tunnel's final stretch.
    tunnel: from.x + (to.x - from.x) * 0.66,
    direct: from.x + (to.x - from.x) * 0.36,
  });
  const nodes = [...plan.rules.map((rule) => rule.id), FALLBACK];
  const tunnelIssues = issuesFor("tunnel");
  const wires = nodes.flatMap((id) => {
    const exit = exitOf(id);
    const from = ports[`out:${id}`];
    const to = exit && ports[`exit:${exit}`];
    return !from || !to || drag?.id === id
      ? []
      : [
          {
            key: `${id}:${exit}`,
            exit,
            d: trace(from, to, lanes(from, to)[exit]),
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
                  wire.exit === "direct" && (
                    <path
                      key={wire.key}
                      className="routing-wire"
                      data-exit="direct"
                      d={wire.d}
                      pathLength={1}
                    />
                  ),
              )}
              {wires.map((wire) => (
                <path
                  key={`${wire.key}:core`}
                  className={
                    wire.exit === "direct"
                      ? "routing-wire-core"
                      : "routing-wire"
                  }
                  data-exit={wire.exit}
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
              <ul className="routing-rules" aria-label="Destinations">
                {plan.rules.map((rule) => (
                  <RuleNode
                    key={rule.id}
                    rule={rule}
                    open={open === rule.id}
                    held={drag?.id === rule.id}
                    issues={issuesFor(rule.id)}
                    port={port(rule.id)}
                    onToggle={() => setOpen(open === rule.id ? null : rule.id)}
                    onUpdate={(patch) => update(rule.id, patch)}
                    onRemove={() => {
                      setOpen(null);
                      onChange({
                        ...plan,
                        rules: plan.rules.filter((item) => item.id !== rule.id),
                      });
                    }}
                  />
                ))}
                <li className="routing-add">
                  <button
                    className="routing-add-button"
                    disabled={plan.rules.length >= MAX_RULES}
                    onClick={() => {
                      const rule = newRule(
                        `Destination ${plan.rules.length + 1}`,
                      );
                      onChange({ ...plan, rules: [...plan.rules, rule] });
                      setOpen(rule.id);
                    }}
                  >
                    <Plus size={15} />
                    <span>
                      <strong>Add destination</strong>
                      {plan.rules.length === 0 && (
                        <small>
                          Send chosen networks or sites a different way from
                          everything else.
                        </small>
                      )}
                    </span>
                  </button>
                </li>
                <FallbackNode
                  exit={plan.fallback}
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
              <div
                className="routing-node routing-exit"
                data-exit="tunnel"
                data-over={drag?.over === "tunnel" ? "" : undefined}
                data-issue={tunnelIssues.length > 0 ? "" : undefined}
                ref={(element) => {
                  exits.current.tunnel = element;
                }}
              >
                <span
                  className="routing-port routing-port-in"
                  data-port="exit:tunnel"
                />
                <div className="routing-node-face">
                  <ShieldCheck size={16} />
                  <span className="routing-node-text">
                    <strong>Tunnel</strong>
                    <small>{profile.name}</small>
                  </span>
                </div>
                <dl className="routing-facts">
                  {profile.summary.endpoints.length > 0 && (
                    <Fact label="Server" values={profile.summary.endpoints} />
                  )}
                  {profile.summary.protocol === "WireGuard" ? (
                    <>
                      <Fact
                        label="Peers allow"
                        values={profile.summary.routes}
                      />
                      <Fact label="DNS" values={profile.summary.dnsServers} />
                    </>
                  ) : (
                    <div>
                      <dt>Routes and DNS</dt>
                      <dd>Assigned by the server, checked when you connect</dd>
                    </div>
                  )}
                </dl>
                <Issues issues={tunnelIssues} onFix={fix} />
              </div>
              <div
                className="routing-node routing-exit"
                data-exit="direct"
                data-over={drag?.over === "direct" ? "" : undefined}
                ref={(element) => {
                  exits.current.direct = element;
                }}
              >
                <span
                  className="routing-port routing-port-in"
                  data-port="exit:direct"
                />
                <div className="routing-node-face">
                  <Globe size={16} />
                  <span className="routing-node-text">
                    <strong>Direct</strong>
                    <small>Your ordinary connection, outside the VPN</small>
                  </span>
                </div>
                <DirectFacts />
              </div>
            </div>
          </div>
        </div>
      </div>
      <p className="routing-legend text-xs">
        Drag a destination's dot to an exit to wire it. When destinations
        overlap, the most specific network wins. Networks win over names, and
        the longest matching name wins among names.
      </p>
    </div>
  );
}

/** This computer's address and gateway on the ordinary connection. */
function DirectFacts() {
  const [network, setNetwork] = useState<DirectNetwork | null>(null);
  useEffect(() => {
    let current = true;
    backend
      .directNetwork()
      .then((value) => {
        if (current) setNetwork(value);
      })
      .catch(() => {});
    return () => {
      current = false;
    };
  }, []);
  if (!network?.address && !network?.gateway) return null;
  return (
    <dl className="routing-facts">
      {network.address && (
        <Fact
          label="Address"
          values={[`${network.address} (${network.interface})`]}
        />
      )}
      {network.gateway && <Fact label="Gateway" values={[network.gateway]} />}
    </dl>
  );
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

function Issues({
  issues,
  onFix,
  inline = false,
}: {
  issues: RoutingIssue[];
  onFix?: (fix: RoutingFix) => void;
  /** Under the field it is about, rather than at the foot of the card. */
  inline?: boolean;
}) {
  return issues.map((issue) => (
    <div
      className="routing-issue"
      data-inline={inline ? "" : undefined}
      data-blocking={issue.blocking ? "" : undefined}
      key={issue.message}
    >
      <CircleAlert size={14} />
      <p>
        {issue.message}
        {issue.fix && onFix && (
          <>
            {" "}
            <button
              className="font-medium underline underline-offset-3 hover:no-underline"
              onClick={() => onFix(issue.fix!)}
            >
              {issue.fix.label}
            </button>
          </>
        )}
      </p>
    </div>
  ));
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
  optional,
  onChange,
}: {
  name: string;
  value: Exit | null;
  optional: boolean;
  onChange: (exit: Exit | null) => void;
}) {
  const options: Array<{ exit: Exit | null; label: string }> = [
    { exit: "tunnel", label: "Tunnel" },
    { exit: "direct", label: "Direct" },
    ...(optional ? [{ exit: null, label: "Not connected" }] : []),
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
        className="justify-self-start"
        value={value ?? "none"}
        // A single toggle group reports "" when its pressed item is clicked
        // again; one exit is always chosen, so that is ignored.
        onValueChange={(next) => {
          if (next) onChange(next === "none" ? null : (next as Exit));
        }}
      >
        {options.map(({ exit, label }) => (
          <ToggleGroupItem
            key={label}
            value={exit ?? "none"}
            className="px-3 data-[state=on]:bg-info-soft data-[state=on]:text-info-foreground"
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
  open,
  held,
  issues,
  port,
  onToggle,
  onUpdate,
  onRemove,
}: {
  rule: RoutingRule;
  open: boolean;
  held: boolean;
  issues: RoutingIssue[];
  port: PortHandlers;
  onToggle: () => void;
  onUpdate: (patch: Partial<RoutingRule>) => void;
  onRemove: () => void;
}) {
  const entries = networkList(rule.networks).map(readEntry);
  const shown = entries.map((entry) => entry.value);
  const networks = entries.flatMap((entry) =>
    entry.kind === "network" ? [entry.value] : [],
  );
  const names = entries.flatMap((entry) =>
    entry.kind === "name" ? [entry.value] : [],
  );
  // While the field is visible its problems sit under it; a closed card
  // still shows them at its foot.
  const fieldIssues = open
    ? issues.filter((issue) => issue.field === "networks")
    : [];
  const cardIssues = issues.filter((issue) => !fieldIssues.includes(issue));
  return (
    <li
      className="routing-node routing-rule"
      data-exit={rule.exit ?? "none"}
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
        <span className="routing-via">
          {rule.exit ? exitLabel[rule.exit] : "Not connected"}
        </span>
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
            label="Networks and names"
            description={
              fieldIssues.length > 0
                ? undefined
                : "CIDRs such as 10.20.0.0/16, hostnames such as example.com, or *.example.com for subdomains only. Separate them with commas or lines."
            }
          >
            {(id) => (
              <>
                <Textarea
                  id={id}
                  className="font-mono text-[13px]"
                  autoFocus={rule.networks === ""}
                  value={rule.networks}
                  rows={3}
                  maxLength={MAX_NETWORKS_TEXT}
                  spellCheck={false}
                  placeholder="10.20.0.0/16, example.com"
                  aria-invalid={
                    fieldIssues.some((issue) => issue.blocking) || undefined
                  }
                  aria-describedby={
                    fieldIssues.length > 0 ? `${id}-issues` : undefined
                  }
                  onChange={(event) =>
                    onUpdate({ networks: event.target.value })
                  }
                />
                {fieldIssues.length > 0 && (
                  <div id={`${id}-issues`} className="grid gap-1.5">
                    <Issues issues={fieldIssues} inline />
                  </div>
                )}
              </>
            )}
          </FormField>
          {(networks.length > 0 || names.length > 0) && (
            <div className="grid gap-1.5">
              {networks.length > 0 && <Chips values={networks} />}
              {names.length > 0 && <Chips kind="name" values={names} />}
            </div>
          )}
          <ExitChoice
            name={`exit-${rule.id}`}
            value={rule.exit}
            optional
            onChange={(exit) => onUpdate({ exit })}
          />
          <Button
            variant="ghost"
            size="sm"
            className="justify-self-start text-destructive hover:bg-destructive-soft hover:text-destructive"
            onClick={onRemove}
          >
            <Trash2 />
            Remove destination
          </Button>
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

function FallbackNode({
  exit,
  open,
  held,
  issues,
  port,
  onToggle,
  onWire,
  onFix,
}: {
  exit: Exit;
  open: boolean;
  held: boolean;
  issues: RoutingIssue[];
  port: PortHandlers;
  onToggle: () => void;
  onWire: (exit: Exit) => void;
  onFix: (fix: RoutingFix) => void;
}) {
  return (
    <li
      className="routing-node routing-rule routing-fallback"
      data-exit={exit}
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
        <span className="routing-via">{exitLabel[exit]}</span>
      </button>
      {open && (
        <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
          <ExitChoice
            name="exit-fallback"
            value={exit}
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
