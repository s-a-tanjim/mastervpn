import { useState, type ReactNode } from "react";
import { Lock, LockOpen, Plus, X } from "lucide-react";
import type {
  HostConnection,
  HostEditField,
  HostEditRow,
  HostStaticRoute,
} from "../bindings/models";
import {
  clock,
  FIELDS,
  fixedGateway,
  REASONS,
  type ConnectionDraft,
  type ProblemPlace,
  type RouteDraft,
} from "../host-edit";
import type { HostEditing } from "../use-host-edit";
import { FormError } from "@/components/app/form-field";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Comparison } from "./Comparison";

/** Whether the settings can be edited now: nothing is reviewed or waits. */
export const showsEditor = ({ state, pending, review }: HostEditing) =>
  state !== null && !pending && !review;

function RevertsIn({ seconds }: { seconds: number }) {
  return (
    <span className="routing-tag" data-tone="brand" role="timer">
      {seconds > 0 ? `Reverts in ${seconds} s` : "Reverting"}
    </span>
  );
}

/** Unlock, or the time left and what an unlocked page offers. */
export function HostEditControls({
  editing,
  connected,
}: {
  editing: HostEditing;
  /** Any session is running. */
  connected: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  const { state, busy, pending } = editing;
  if (connected || !state)
    return (
      <span className="routing-host-controls">
        {connected && (
          <span className="routing-tag" data-tone="brand">
            Disconnect to edit
          </span>
        )}
        <Button
          size="xs"
          variant="outline"
          disabled={connected || busy}
          onClick={editing.unlock}
        >
          <Lock aria-hidden="true" />
          Unlock
        </Button>
      </span>
    );
  return (
    <span className="routing-host-controls">
      {showsEditor(editing) &&
        state.restorable &&
        (confirming ? (
          <>
            <Button
              size="xs"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                setConfirming(false);
                void editing.restore();
              }}
            >
              Restore original settings
            </Button>
            <Button
              size="xs"
              variant="outline"
              onClick={() => setConfirming(false)}
            >
              Cancel
            </Button>
          </>
        ) : (
          <Button
            size="xs"
            variant="outline"
            disabled={busy}
            onClick={() => setConfirming(true)}
          >
            Restore original
          </Button>
        ))}
      <span className="routing-tag" data-tone="brand">
        Editing unlocked
      </span>
      <span role="timer" className="network-value">
        {clock(editing.seconds)}
      </span>
      {pending && <RevertsIn seconds={pending.seconds} />}
      <Button
        size="xs"
        variant="outline"
        disabled={busy}
        onClick={editing.lock}
      >
        <LockOpen aria-hidden="true" />
        Lock
      </Button>
    </span>
  );
}

/** Below the settings, or in their place: Review, what it shows, or Keep. */
export function HostEditFooter({ editing }: { editing: HostEditing }) {
  const { state, pending, review, busy, error } = editing;
  if (!state) return null;
  const failed = error?.at === "foot" && <FormError>{error.text}</FormError>;
  if (pending)
    return (
      <>
        <div className="routing-host-bar" role="status">
          <RevertsIn seconds={pending.seconds} />
          <Button
            size="xs"
            disabled={busy || pending.seconds === 0}
            onClick={() => editing.keep(pending.id)}
          >
            Keep changes
          </Button>
          <Button
            size="xs"
            variant="outline"
            disabled={busy || pending.seconds === 0}
            onClick={() => editing.revert(pending.id)}
          >
            Revert
          </Button>
        </div>
        {failed}
      </>
    );
  if (review)
    return (
      <>
        <HostEditReview rows={review.rows} />
        <div className="routing-host-bar">
          <Button
            size="xs"
            disabled={busy}
            onClick={() => editing.apply(review.review!)}
          >
            Apply
          </Button>
          <Button
            size="xs"
            variant="outline"
            disabled={busy}
            onClick={editing.back}
          >
            Back
          </Button>
        </div>
      </>
    );
  return (
    <>
      <div className="routing-host-bar">
        <Button
          size="xs"
          disabled={busy || !editing.edited}
          onClick={editing.preview}
        >
          Review
        </Button>
        {state.notRestored.map((name, index) => (
          <span key={index} className="routing-tag" data-tone="danger">
            Not restored: {name}
          </span>
        ))}
      </div>
      {failed}
    </>
  );
}

/** Now and after Apply, in the controller's words for each setting. */
export function HostEditReview({ rows }: { rows: HostEditRow[] }) {
  return (
    <Comparison
      label="Now and after Apply"
      head={["Setting", "Now", "After"]}
      className="routing-host-review"
    >
      {rows.map((row, index) => (
        <tr key={index} className="border-t" data-changed>
          <td className="px-3 py-1.5">
            <span className={row.field === "route" ? "network-value" : ""}>
              {row.field === "route" ? row.destination : FIELDS[row.field]}
            </span>
            <span className="routing-tag ml-2">
              {row.ipv6 ? "IPv6" : "IPv4"}
            </span>
            <small>{row.connection}</small>
          </td>
          <td className="px-3 py-1.5 text-muted-foreground">
            <Value of={row.before} row={row} />
          </td>
          <td className="px-3 py-1.5 font-medium">
            <Value of={row.after} row={row} />
          </td>
        </tr>
      ))}
    </Comparison>
  );
}

function Value({ of, row }: { of: string | null; row: HostEditRow }) {
  if (of === null) return row.field === "metric" ? "Automatic" : "None";
  if (row.field !== "route") return of;
  // A network can have several routes, told apart by their metric.
  return of.split(", ").map((path) => (
    <span key={path} className="routing-host-path">
      {path}
    </span>
  ));
}

/** One connection's settings: its own line, its routes, and its DNS. */
export function ConnectionEditor({
  connection,
  editing,
}: {
  connection: HostConnection;
  editing: HostEditing;
}) {
  const draft = editing.draft(connection.id);
  const disabled = editing.busy;
  const change = (patch: Partial<ConnectionDraft>) =>
    editing.change(connection.id, { ...draft, ...patch });
  const problems = (field: HostEditField | null, route: string | null = null) =>
    editing.problems.filter(
      (item) =>
        item.connection === connection.id &&
        item.field === field &&
        item.route === route,
    );
  const fixed = [
    ...(connection.ipv4?.fixedRoutes ?? []),
    ...(connection.ipv6?.fixedRoutes ?? []),
  ];
  const { name } = connection;
  const keepsDefault = fixedGateway(connection);
  const listProblems = problems("route");
  return (
    <div className="routing-host-connection" role="group" aria-label={name}>
      <div className="routing-host-line">
        <strong>{name}</strong>
        <span>{connection.interface}</span>
        <Problems of={problems(null)} />
        <label>
          Metric
          <Input
            className="routing-host-metric"
            inputMode="numeric"
            placeholder={draft.metric === null ? "Mixed" : "Automatic"}
            aria-label={`Metric of ${name}`}
            aria-invalid={problems("metric").length > 0 || undefined}
            disabled={disabled}
            value={draft.metric ?? ""}
            onChange={(event) => change({ metric: event.target.value })}
          />
          <Problems of={problems("metric")} />
        </label>
        <Choice
          label={`Never use ${name} as default`}
          disabled={disabled || keepsDefault}
          value={draft.neverDefault}
          onChange={(neverDefault) => change({ neverDefault })}
          problems={problems("neverDefault")}
        >
          Never default
        </Choice>
        {keepsDefault && problems("neverDefault").length === 0 && (
          <span className="routing-tag">{REASONS.fixedGateway}</span>
        )}
        <Button
          size="xs"
          variant="ghost"
          aria-label={`Add route to ${name}`}
          disabled={disabled}
          onClick={() =>
            change({
              routes: [
                ...draft.routes,
                {
                  key: `new:${crypto.randomUUID()}`,
                  destination: "",
                  gateway: "",
                  metric: "",
                },
              ],
            })
          }
        >
          <Plus aria-hidden="true" />
          Add route
        </Button>
        <Problems of={listProblems} />
      </div>
      {draft.routes.length + fixed.length > 0 && (
        <table className="routing-host-routes">
          <thead>
            <tr>
              <th>Destination</th>
              <th>Gateway</th>
              <th>Metric</th>
              <th>
                <span className="sr-only">Remove</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {draft.routes.map((route) => (
              <RouteRow
                key={route.key}
                connection={name}
                route={route}
                disabled={disabled}
                problems={(field) => problems(field, route.key)}
                onChange={(patch) =>
                  change({
                    routes: draft.routes.map((item) =>
                      item.key === route.key ? { ...item, ...patch } : item,
                    ),
                  })
                }
                onRemove={() =>
                  change({
                    routes: draft.routes.filter(({ key }) => key !== route.key),
                  })
                }
              />
            ))}
            {fixed.map((route, index) => (
              <FixedRow key={`fixed:${index}`} route={route} />
            ))}
          </tbody>
        </table>
      )}
      <div className="routing-host-line">
        <span className="routing-host-label">DNS servers</span>
        <Input
          className="network-value"
          placeholder="Automatic"
          aria-label={`DNS servers of ${name}`}
          aria-invalid={problems("dnsServers").length > 0 || undefined}
          disabled={disabled}
          value={draft.dnsServers}
          onChange={(event) => change({ dnsServers: event.target.value })}
        />
        <Problems of={problems("dnsServers")} />
        <Choice
          label={`Only these DNS servers for ${name}`}
          title="Ignore the DNS servers this network supplies"
          disabled={disabled}
          value={draft.onlyTheseDns}
          onChange={(onlyTheseDns) => change({ onlyTheseDns })}
          problems={problems("ignoreAutoDns")}
        >
          Only these
        </Choice>
      </div>
      <div className="routing-host-line">
        <span className="routing-host-label">Search domains</span>
        <Input
          className="network-value"
          placeholder="None"
          aria-label={`Search domains of ${name}`}
          aria-invalid={problems("searchDomains").length > 0 || undefined}
          disabled={disabled}
          value={draft.searchDomains}
          onChange={(event) => change({ searchDomains: event.target.value })}
        />
        <Problems of={problems("searchDomains")} />
      </div>
    </div>
  );
}

/** A check box that is mixed while IPv4 and IPv6 differ. */
function Choice({
  label,
  title,
  value,
  disabled,
  problems,
  onChange,
  children,
}: {
  label: string;
  title?: string;
  value: boolean | null;
  disabled: boolean;
  problems: ProblemPlace[];
  onChange: (value: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label title={title}>
      <Checkbox
        aria-label={label}
        aria-invalid={problems.length > 0 || undefined}
        disabled={disabled}
        checked={value ?? "indeterminate"}
        onCheckedChange={(checked) => onChange(checked === true)}
      />
      {children}
      {value === null && <span className="routing-tag">Mixed</span>}
      <Problems of={problems} />
    </label>
  );
}

function RouteRow({
  connection,
  route,
  disabled,
  problems,
  onChange,
  onRemove,
}: {
  connection: string;
  route: RouteDraft;
  disabled: boolean;
  problems: (field: HostEditField) => ProblemPlace[];
  onChange: (patch: Partial<RouteDraft>) => void;
  onRemove: () => void;
}) {
  const named = route.destination || "new route";
  const cell = (
    key: "destination" | "gateway" | "metric",
    field: HostEditField,
    label: string,
    placeholder: string,
  ) => (
    <td>
      <Input
        className={key === "metric" ? undefined : "network-value"}
        inputMode={key === "metric" ? "numeric" : undefined}
        placeholder={placeholder}
        aria-label={label}
        aria-invalid={problems(field).length > 0 || undefined}
        disabled={disabled}
        value={route[key]}
        onChange={(event) => onChange({ [key]: event.target.value })}
      />
      <Problems of={problems(field)} />
    </td>
  );
  return (
    <tr>
      {cell(
        "destination",
        "route",
        `Destination in ${connection}`,
        "198.51.100.0/24",
      )}
      {cell("gateway", "routeGateway", `Gateway for ${named}`, "No gateway")}
      {cell("metric", "routeMetric", `Metric for ${named}`, "Automatic")}
      <td>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={`Remove ${named}`}
          disabled={disabled}
          onClick={onRemove}
        >
          <X aria-hidden="true" />
        </Button>
      </td>
    </tr>
  );
}

function FixedRow({ route }: { route: HostStaticRoute }) {
  return (
    <tr>
      <td className="network-value">{route.destination}</td>
      <td className="network-value">{route.gateway}</td>
      <td colSpan={2}>
        {route.metric} <span className="routing-tag">Read-only</span>
      </td>
    </tr>
  );
}

function Problems({ of }: { of: ProblemPlace[] }) {
  return [...new Set(of.map(({ reason }) => REASONS[reason]))].map((text) => (
    <span key={text} className="routing-tag" data-tone="danger">
      {text}
    </span>
  ));
}
