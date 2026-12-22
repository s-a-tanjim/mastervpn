import { useId, useState, type ReactNode } from "react";
import { Ban, Globe, Plus, Server, Shield, ShieldCheck } from "lucide-react";
import type {
  AddedResolverActivity,
  ControllerFeature,
  HostNetwork,
  ProfileRecord,
  SessionDns,
} from "../bindings/models";
import {
  hostResolvers,
  resolverPath,
  type NetworkServer,
  type OtherResolver,
  type ResolverId,
} from "../dns-lens";
import {
  MAX_DNS_SERVERS,
  readResolverServers,
  readServers,
  withServers,
  type DnsSettings,
} from "../dns-settings";
import { otherExit, type OtherVpn } from "../other-vpns";
import { serverAssignsDns } from "../profile";
import {
  BLOCKED,
  DIRECT,
  MAX_NAME,
  MAX_RESOLVERS,
  MAX_RESOLVER_SERVERS,
  NETWORK_DNS,
  TUNNEL,
  newResolver,
  resolverTarget,
  withResolver,
  withoutResolver,
  type MapIssue,
  type MapResolver,
  type RoutingMap,
} from "../routing-plan";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Textarea } from "@/components/ui/textarea";
import { ResolverLookups, resolverName } from "@/components/app/resolvers";
import { OWNERS } from "./HostRouting";
import { BLOCKED_WHILE_CONNECTED } from "./OtherVpns";
import { Issues } from "./RoutingIssues";

/** `a, b, c +2`. */
const listed = (values: string[]) =>
  `${values.slice(0, 3).join(", ")}${values.length > 3 ? ` +${values.length - 3}` : ""}`;

/** A VPN whose DNS is on the board. */
export type VpnResolver = {
  id: ResolverId;
  name: string;
  detail: string;
  /** Whose servers it shows; absent when no VPN takes the exit. */
  profile?: ProfileRecord;
};

/** The DNS lens's right column: everything that can answer a lookup. */
export function Resolvers({
  vpns,
  host,
  otherVpns,
  dns,
  onDns,
  map,
  onMap,
  features,
  connected,
  session,
  lit,
  over,
  issuesFor,
  onFix,
}: {
  vpns: VpnResolver[];
  host: HostNetwork | null;
  otherVpns: OtherVpn[];
  dns: DnsSettings;
  onDns: (dns: DnsSettings) => void;
  map: RoutingMap;
  onMap: (map: RoutingMap) => void;
  features: readonly ControllerFeature[];
  connected?: ProfileRecord;
  session?: { dns?: SessionDns; reconnecting: boolean };
  /** The one that answers what was asked. */
  lit: ResolverId | null;
  /** The one a dragged wire is over. */
  over: ResolverId | null;
  issuesFor: (target: string) => MapIssue[];
  onFix: (issue: MapIssue) => void;
}) {
  const { network, others } = hostResolvers(host);
  const card = (id: ResolverId) => ({ id, lit: lit === id, over: over === id });
  const routes = features.includes("dnsRoutes");
  const added = map.resolvers ?? [];
  const [adding, setAdding] = useState<MapResolver | null>(null);
  const replaces = features.includes("dnsServers");
  return (
    <div className="routing-column routing-column-exits">
      <p className="routing-column-title">Looked up by</p>
      {vpns.map(({ id, name, detail, profile }) => {
        const Icon = id === TUNNEL ? ShieldCheck : Shield;
        const issues = issuesFor(id);
        const current = profile !== undefined && profile.id === connected?.id;
        return (
          <ResolverCard
            key={id}
            {...card(id)}
            icon={<Icon size={16} />}
            name={name}
            detail={detail}
            marked={issues.some((issue) => issue.blocking)}
          >
            {profile && (
              <dl className="routing-facts">
                <DnsFact
                  key={profile.id}
                  profile={profile}
                  live={current ? session?.dns : undefined}
                  reconnecting={current && !!session?.reconnecting}
                  servers={replaces ? (dns.servers[profile.id] ?? []) : []}
                  onServers={
                    replaces
                      ? (servers) =>
                          onDns(withServers(dns, profile.id, servers))
                      : undefined
                  }
                />
              </dl>
            )}
            <Issues issues={issues} onFix={onFix} />
          </ResolverCard>
        );
      })}
      {features.includes("splitDns") && (
        <ResolverCard
          {...card(NETWORK_DNS)}
          icon={<Globe size={16} />}
          name={NETWORK_DNS_NAME}
        >
          <NetworkDnsFacts
            servers={network}
            live={connected ? session?.dns : undefined}
          />
        </ResolverCard>
      )}
      {added.map((resolver) => (
        <AddedResolverCard
          key={resolver.id}
          {...card(resolver.id)}
          resolver={resolver}
          live={session?.dns?.added?.find(({ id }) => id === resolver.id)}
          issues={issuesFor(resolverTarget(resolver.id))}
          onFix={onFix}
          onSave={routes ? (next) => onMap(withResolver(map, next)) : undefined}
          onRemove={() => onMap(withoutResolver(map, resolver.id))}
        />
      ))}
      {routes &&
        (adding ? (
          <div className="routing-node routing-exit">
            <ResolverForm
              resolver={adding}
              onSave={(next) => {
                onMap(withResolver(map, next));
                setAdding(null);
              }}
              onCancel={() => setAdding(null)}
            />
          </div>
        ) : (
          <button
            className="routing-add-button"
            disabled={added.length >= MAX_RESOLVERS}
            onClick={() =>
              setAdding(newResolver(`Resolver ${added.length + 1}`))
            }
          >
            <Plus size={15} />
            <span>
              <strong>Add resolver</strong>
            </span>
          </button>
        ))}
      {(routes || (features.includes("blockAppDns") && dns.blockAppDns)) && (
        <ResolverCard
          {...card(BLOCKED)}
          icon={<Ban size={16} />}
          name={BLOCKED_NAME}
          detail={
            session?.dns?.blocked ? `${session.dns.blocked} refused` : undefined
          }
        />
      )}
      {others.map((resolver, index) => (
        <OtherResolverCard
          key={`${resolver.interface}:${index}`}
          resolver={resolver}
          vpn={otherVpns.find((vpn) => vpn.interface === resolver.interface)}
          lit={lit !== null && lit === otherExit(resolver.interface ?? "")}
        />
      ))}
    </div>
  );
}

export const NETWORK_DNS_NAME = "This network's DNS";
export const BLOCKED_NAME = "Blocked";

function ResolverCard({
  id,
  lit = false,
  over = false,
  direct = false,
  marked = false,
  icon,
  name,
  detail,
  children,
}: {
  /** Absent for a resolver no destination can use. */
  id?: ResolverId;
  lit?: boolean;
  /** A dragged wire would plug in here. */
  over?: boolean;
  /** An added one that is asked around the tunnel. */
  direct?: boolean;
  /** It holds a problem that blocks the map. */
  marked?: boolean;
  icon: ReactNode;
  name: string;
  detail?: string;
  children?: ReactNode;
}) {
  return (
    <div
      className="routing-node routing-exit"
      data-resolver={id ?? "other"}
      data-path={direct ? "direct" : resolverPath(id ?? null)}
      data-over={over ? "" : undefined}
      data-lit={lit ? "" : undefined}
      data-issue={marked ? "" : undefined}
    >
      {id !== undefined && (
        <span
          className="routing-port routing-port-in"
          data-port={`exit:${id}`}
        />
      )}
      <div className="routing-node-face">
        {icon}
        <span className="routing-node-text">
          <strong>{name}</strong>
          {detail && <small>{detail}</small>}
        </span>
      </div>
      {children}
    </div>
  );
}

/** Another program's resolver: it takes these names by itself. */
function OtherResolverCard({
  resolver,
  vpn,
  lit,
}: {
  resolver: OtherResolver;
  /** The VPN it belongs to, if one was recognised. */
  vpn?: OtherVpn;
  lit: boolean;
}) {
  const { owner, servers } = resolver;
  const names = resolver.names.map((name) =>
    name === "." ? "All names" : name,
  );
  return (
    <ResolverCard
      lit={lit}
      icon={<Globe size={16} />}
      name={`${owner === "unknown" ? (resolver.interface ?? "Other") : OWNERS[owner]} DNS`}
      detail="Read-only"
    >
      <dl className="routing-facts">
        {servers.length > 0 && (
          <div>
            <dt>Servers</dt>
            <dd className="network-value">{listed(servers)}</dd>
          </div>
        )}
        <div title={names.slice(0, 40).join(", ")}>
          <dt>Names</dt>
          <dd>{listed(names)}</dd>
        </div>
      </dl>
      {vpn && !vpn.reachable && (
        <p className="routing-exit-line routing-tagged">
          <span className="routing-tag">{BLOCKED_WHILE_CONNECTED}</span>
        </p>
      )}
    </ResolverCard>
  );
}

/** Shown for lookups that leave outside the tunnel to an added resolver. */
const SEEN_BY = "Visible to operator and network";

/** A resolver the user added, edited in place. */
function AddedResolverCard({
  resolver,
  live,
  issues,
  onFix,
  onSave,
  onRemove,
  ...card
}: {
  id: ResolverId;
  lit: boolean;
  over: boolean;
  resolver: MapResolver;
  /** Its lookups this session. */
  live?: AddedResolverActivity;
  issues: MapIssue[];
  onFix: (issue: MapIssue) => void;
  /** Absent when the controller does not take added resolvers. */
  onSave?: (resolver: MapResolver) => void;
  onRemove: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const direct = resolver.exit === DIRECT;
  return (
    <ResolverCard
      {...card}
      direct={direct}
      marked={issues.some((issue) => issue.blocking)}
      icon={<Server size={16} />}
      name={resolver.name.trim() || "Unnamed resolver"}
      detail={direct ? "Direct" : "Through the tunnel"}
    >
      {editing && onSave ? (
        <ResolverForm
          resolver={resolver}
          onSave={(next) => {
            onSave(next);
            setEditing(false);
          }}
          onCancel={() => setEditing(false)}
          onRemove={onRemove}
        />
      ) : (
        <dl className="routing-facts">
          <div className="routing-dns">
            <dt>Servers</dt>
            <dd className="network-value">{listed(resolver.servers)}</dd>
            {live && (
              <dd>
                {live.answered} answered
                {live.failed > 0 && `, ${live.failed} failed`}
              </dd>
            )}
            {onSave && (
              <dd>
                <button
                  className="routing-fact-action"
                  aria-label={`Edit ${resolver.name}`}
                  onClick={() => setEditing(true)}
                >
                  Edit
                </button>
              </dd>
            )}
          </div>
        </dl>
      )}
      {direct && !editing && (
        <p className="routing-exit-line routing-tagged">
          <span className="routing-tag">{SEEN_BY}</span>
        </p>
      )}
      <Issues issues={issues} onFix={onFix} />
    </ResolverCard>
  );
}

function ResolverForm({
  resolver,
  onSave,
  onCancel,
  onRemove,
}: {
  resolver: MapResolver;
  onSave: (resolver: MapResolver) => void;
  onCancel: () => void;
  /** Absent for one that is not on the map yet. */
  onRemove?: () => void;
}) {
  const id = useId();
  const [name, setName] = useState(resolver.name);
  const [text, setText] = useState(resolver.servers.join("\n"));
  const [exit, setExit] = useState(resolver.exit);
  const [error, setError] = useState("");
  return (
    <form
      className="routing-resolver-form grid gap-2 border-t px-4 pt-3 pb-3"
      onSubmit={(event) => {
        event.preventDefault();
        const read = readResolverServers(text);
        if (read.error !== null) return setError(read.error);
        onSave({
          ...resolver,
          name: name.trim() || resolver.name,
          servers: read.servers,
          exit,
        });
      }}
    >
      <Input
        aria-label="Resolver name"
        className="h-8"
        value={name}
        maxLength={MAX_NAME}
        onChange={(event) => setName(event.target.value)}
      />
      <Textarea
        id={id}
        aria-label="Server addresses"
        className="min-h-0 font-mono text-[13px]"
        value={text}
        rows={2}
        maxLength={MAX_RESOLVER_SERVERS * 48}
        spellCheck={false}
        autoFocus={resolver.servers.length === 0}
        placeholder="192.0.2.53, 2001:db8::53"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(event) => {
          setText(event.target.value);
          setError("");
        }}
      />
      {error && (
        <p id={`${id}-error`} className="text-xs text-destructive">
          {error}
        </p>
      )}
      <ToggleGroup
        type="single"
        variant="outline"
        size="sm"
        aria-label="Ask through"
        className="w-full max-w-full"
        value={exit}
        onValueChange={(next) => {
          if (next) setExit(next === DIRECT ? "direct" : "tunnel");
        }}
      >
        {(["tunnel", "direct"] as const).map((exit) => (
          <ToggleGroupItem
            key={exit}
            value={exit}
            className="min-w-0 shrink flex-auto px-2 data-[state=on]:bg-info-soft data-[state=on]:text-info-foreground"
          >
            {exit === "tunnel" ? "Tunnel" : "Direct"}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      <div className="flex flex-wrap gap-1.5">
        <Button size="xs" type="submit">
          {onRemove ? "Done" : "Add"}
        </Button>
        <Button size="xs" type="button" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        {onRemove && (
          <Button
            size="xs"
            type="button"
            variant="ghost"
            className="ml-auto text-destructive hover:bg-destructive-soft hover:text-destructive"
            onClick={onRemove}
          >
            Remove
          </Button>
        )}
      </div>
    </form>
  );
}

/** This computer's own DNS servers. */
function NetworkDnsFacts({
  servers,
  live,
}: {
  servers: NetworkServer[];
  /** The session's DNS, while connected. */
  live?: SessionDns;
}) {
  if (!live?.split && servers.length === 0) return null;
  return (
    <dl className="routing-facts">
      {live?.split ? (
        <div>
          <dt>Servers</dt>
          <dd>
            {live.direct.length > 0 ? (
              <ResolverLookups resolvers={live.direct} />
            ) : (
              "None found, so lookups use the tunnel"
            )}
          </dd>
        </div>
      ) : (
        <div>
          <dt>Servers</dt>
          <dd className="network-value">{listed(servers.map(resolverName))}</dd>
        </div>
      )}
    </dl>
  );
}

/**
 * A VPN's DNS servers: the session's with their lookups while connected,
 * else a WireGuard profile's own, or the replacements set here for what a
 * server assigns, which are edited in place.
 */
function DnsFact({
  profile,
  live,
  reconnecting,
  servers,
  onServers,
}: {
  profile: ProfileRecord;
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
  const values = openvpn ? servers : profile.summary.dnsServers;
  const editable = openvpn && onServers !== undefined;
  const save = () => {
    const read = readServers(text);
    if (read.error !== null) return setError(read.error);
    onServers?.(read.servers);
    setEditing(false);
  };
  return (
    <div className="routing-dns">
      <dt>Servers</dt>
      {live?.tunnel.length ? (
        <dd>
          <ResolverLookups resolvers={live.tunnel} />
        </dd>
      ) : (
        <dd className={values.length > 0 ? "network-value" : undefined}>
          {values.length > 0
            ? listed(values)
            : openvpn
              ? "Assigned by the server"
              : "None"}
        </dd>
      )}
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
