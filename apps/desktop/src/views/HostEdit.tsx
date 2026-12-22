import { useState } from "react";
import { Lock, LockOpen, Plus, X } from "lucide-react";
import type {
  HostConnection,
  HostEditField,
  HostEditRow,
} from "../bindings/models";
import {
  clock,
  FIELDS,
  REASONS,
  type ConnectionDraft,
  type ProblemPlace,
  type RouteDraft,
} from "../host-edit";
import type { HostEditing } from "../use-host-edit";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Comparison } from "./Comparison";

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
        {connected && <span className="routing-tag">Disconnect to edit</span>}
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
      {confirming ? (
        <>
          <Button
            size="xs"
            variant="destructive"
            disabled={busy || pending !== null}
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
        state.restorable && (
          <Button
            size="xs"
            variant="ghost"
            disabled={busy || pending !== null}
            onClick={() => setConfirming(true)}
          >
            Restore original
          </Button>
        )
      )}
      <span className="routing-tag" data-tone="brand">
        Editing unlocked
      </span>
      <span role="timer" className="network-value">
        {clock(editing.seconds)}
      </span>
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

/** What follows the table: the change that waits, its review, or Review. */
export function HostEditFooter({ editing }: { editing: HostEditing }) {
  const { state, pending, review, busy } = editing;
  if (!state) return null;
  if (pending)
    return (
      <div className="routing-host-bar" role="status">
        <span>
          {pending.seconds > 0
            ? `Reverts in ${pending.seconds} s`
            : "Reverting"}
        </span>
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
  );
}

/** Now and after Apply, in the controller's words for each setting. */
export function HostEditReview({ rows }: { rows: HostEditRow[] }) {
  return (
    <Comparison label="Now and after Apply" head={["Setting", "Now", "After"]}>
      {rows.map((row, index) => (
        <tr key={index} className="border-t" data-changed>
          <td className="max-w-0 truncate px-3 py-1.5">
            {row.field === "route" ? (
              <span className="network-value">{row.destination}</span>
            ) : (
              <>
                {FIELDS[row.field]}
                <span className="routing-tag ml-2">
                  {row.ipv6 ? "IPv6" : "IPv4"}
                </span>
              </>
            )}
            <span className="ml-2 text-muted-foreground">{row.connection}</span>
          </td>
          <td className="px-3 py-1.5 text-muted-foreground">
            {row.before ?? absent(row.field)}
          </td>
          <td className="px-3 py-1.5 font-medium">
            {row.after ?? absent(row.field)}
          </td>
        </tr>
      ))}
    </Comparison>
  );
}

const absent = (field: HostEditField) =>
  field === "metric" ? "Automatic" : "None";

/** One connection's settings, a line each, in the table of routes. */
export function ConnectionRows({
  connection,
  editing,
}: {
  connection: HostConnection;
  editing: HostEditing;
}) {
  const draft = editing.draft(connection.id);
  const disabled = editing.busy || editing.pending !== null || !!editing.review;
  const change = (patch: Partial<ConnectionDraft>) =>
    editing.change(connection.id, { ...draft, ...patch });
  const problems = editing.problems.filter(
    (problem) => problem.connection === connection.id,
  );
  const problem = (field: HostEditField | null, route: string | null = null) =>
    problems.find((item) => item.field === field && item.route === route);
  const changeRoute = (key: string, patch: Partial<RouteDraft>) =>
    change({
      routes: draft.routes.map((route) =>
        route.key === key ? { ...route, ...patch } : route,
      ),
    });
  const fixed = [
    ...(connection.ipv4?.fixedRoutes ?? []),
    ...(connection.ipv6?.fixedRoutes ?? []),
  ];
  const { name } = connection;
  return (
    <tbody className="routing-host-connection" aria-label={name}>
      <tr>
        <td>
          <strong>{name}</strong>
        </td>
        <td>{connection.interface}</td>
        <td>
          <span className="routing-host-fields">
            <label>
              Metric
              <Input
                className="routing-host-metric"
                inputMode="numeric"
                placeholder={draft.metric === null ? "Mixed" : "Automatic"}
                aria-label={`Metric of ${name}`}
                aria-invalid={!!problem("metric") || undefined}
                disabled={disabled}
                value={draft.metric ?? ""}
                onChange={(event) => change({ metric: event.target.value })}
              />
            </label>
            <label>
              <Checkbox
                aria-label={`Never use ${name} as default`}
                disabled={disabled}
                checked={draft.neverDefault ?? "indeterminate"}
                onCheckedChange={(checked) =>
                  change({ neverDefault: checked === true })
                }
              />
              Never default
            </label>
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
            <Problem of={problem("metric")} />
            <Problem of={problem("neverDefault")} />
            <Problem of={problem(null)} />
          </span>
        </td>
      </tr>
      {draft.routes.map((route) => (
        <tr key={route.key}>
          <td>
            <Input
              className="network-value"
              placeholder="198.51.100.0/24"
              aria-label={`Destination in ${name}`}
              aria-invalid={!!problem("route", route.key) || undefined}
              disabled={disabled}
              value={route.destination}
              onChange={(event) =>
                changeRoute(route.key, { destination: event.target.value })
              }
            />
          </td>
          <td>
            <Input
              className="network-value"
              placeholder="No gateway"
              aria-label={`Gateway for ${route.destination || "new route"}`}
              disabled={disabled}
              value={route.gateway}
              onChange={(event) =>
                changeRoute(route.key, { gateway: event.target.value })
              }
            />
          </td>
          <td>
            <span className="routing-host-fields">
              <label>
                Metric
                <Input
                  className="routing-host-metric"
                  inputMode="numeric"
                  placeholder="Automatic"
                  aria-label={`Metric for ${route.destination || "new route"}`}
                  disabled={disabled}
                  value={route.metric}
                  onChange={(event) =>
                    changeRoute(route.key, { metric: event.target.value })
                  }
                />
              </label>
              <Button
                size="icon-xs"
                variant="ghost"
                aria-label={`Remove ${route.destination || "new route"}`}
                disabled={disabled}
                onClick={() =>
                  change({
                    routes: draft.routes.filter(({ key }) => key !== route.key),
                  })
                }
              >
                <X aria-hidden="true" />
              </Button>
              <Problem of={problem("route", route.key)} />
            </span>
          </td>
        </tr>
      ))}
      {fixed.map((route, index) => (
        <tr key={`fixed:${index}`}>
          <td className="network-value">{route.destination}</td>
          <td>
            {[connection.interface, route.gateway].filter(Boolean).join(" · ")}
          </td>
          <td>
            <span className="routing-tag">Read-only</span>
          </td>
        </tr>
      ))}
      <tr>
        <td>DNS servers</td>
        <td colSpan={2}>
          <span className="routing-host-fields">
            <Input
              className="network-value"
              placeholder="Automatic"
              aria-label={`DNS servers of ${name}`}
              aria-invalid={!!problem("dnsServers") || undefined}
              disabled={disabled}
              value={draft.dnsServers}
              onChange={(event) => change({ dnsServers: event.target.value })}
            />
            <label>
              <Checkbox
                aria-label={`Only these DNS servers for ${name}`}
                disabled={disabled}
                checked={draft.onlyTheseDns ?? "indeterminate"}
                onCheckedChange={(checked) =>
                  change({ onlyTheseDns: checked === true })
                }
              />
              Only these
            </label>
            <Problem of={problem("dnsServers")} />
          </span>
        </td>
      </tr>
      <tr>
        <td>Search domains</td>
        <td colSpan={2}>
          <span className="routing-host-fields">
            <Input
              className="network-value"
              placeholder="None"
              aria-label={`Search domains of ${name}`}
              aria-invalid={!!problem("searchDomains") || undefined}
              disabled={disabled}
              value={draft.searchDomains}
              onChange={(event) =>
                change({ searchDomains: event.target.value })
              }
            />
            <Problem of={problem("searchDomains")} />
          </span>
        </td>
      </tr>
    </tbody>
  );
}

function Problem({ of }: { of: ProblemPlace | undefined }) {
  return (
    of && (
      <span className="routing-tag" data-tone="danger">
        {REASONS[of.reason]}
      </span>
    )
  );
}
