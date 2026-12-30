import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { RuntimeStatus } from "./bindings/models";
import { ReadinessRow } from "./ReadinessRow";
import { Diagnostics } from "./views/Diagnostics";

const runtime: RuntimeStatus = {
  platform: "linux",
  version: "test",
  controllerAvailable: true,
  supportedProtocols: ["WireGuard"],
  unavailableProtocols: [],
  supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
  appRules: null,
  controllerReachable: true,
  checks: [],
  lockdown: null,
  message: "Test",
  connection: {
    session: null,
    sequence: "8",
    phase: "disconnected",
    protection: "off",
    cleanupRequired: false,
    retryCount: 0,
    failure: null,
    statistics: null,
    routing: null,
    history: {
      truncated: true,
      events: [
        {
          sequence: "2",
          elapsedMillis: "5000",
          unixMillis: String(new Date(2026, 11, 19, 14, 2, 5).getTime()),
          phase: "reconnecting",
          protection: "blocking",
          cleanupRequired: true,
          retryCount: 1,
          failure: "transport",
        },
        {
          sequence: "3",
          elapsedMillis: "9000",
          unixMillis: null,
          phase: "disconnected",
          protection: "off",
          cleanupRequired: false,
          retryCount: 0,
          failure: null,
        },
      ],
    },
  },
};

describe("diagnostic presentation", () => {
  it("shows blocked startup separately from access and never invents connection status", () => {
    const check = {
      id: "controller-startup",
      label: "Controller startup",
      state: "blocked" as const,
      detail:
        "Ask an administrator to repair the controller package. <private>",
    };
    const row = renderToStaticMarkup(
      <ReadinessRow
        title={check.label}
        state={check.state}
        detail={check.detail}
      />,
    );
    expect(row).toContain(">Blocked</span>");
    expect(row).not.toContain("ready");
    expect(row).not.toContain("Access denied");
    expect(row).toContain("&lt;private&gt;");
    const html = renderToStaticMarkup(
      <Diagnostics
        status={{
          ...runtime,
          controllerAvailable: false,
          controllerReachable: false,
          connection: null,
          checks: [check],
        }}
        busy={false}
        onRefresh={() => {}}
      />,
    );
    expect(html).toContain("Controller startup");
    expect(html).toContain("repair the controller package");
    expect(html).toContain("The controller timeline is unavailable.");
    expect(html).not.toContain(">Disconnected<");
    expect(html).not.toContain("Protection off");
  });

  it("folds the detail of a passed check, and never of one that needs reading", () => {
    const row = (state: "detected" | "missing", fold: boolean) =>
      renderToStaticMarkup(
        <ReadinessRow title="Tools" detail="Why" state={state} fold={fold} />,
      );
    expect(row("detected", true)).toMatch(/^<details(?! open)/);
    expect(row("detected", true)).toContain("Why");
    expect(row("missing", true)).not.toContain("<details");
    expect(row("detected", false)).not.toContain("<details");
  });

  it("shows newest transitions first, independent protection, and bounded-history disclosure", () => {
    const html = renderToStaticMarkup(
      <Diagnostics status={runtime} busy={false} onRefresh={() => {}} />,
    );
    expect(html).toContain("Controller timeline");
    expect(html).toContain("Earlier transitions were omitted");
    expect(html).toContain("Blocking traffic");
    expect(html).toContain("The tunnel connection was interrupted");
    expect(html.indexOf('data-sequence="3"')).toBeLessThan(
      html.indexOf('data-sequence="2"'),
    );
    // One attempt: its outcome and failure head it, its retry tags the state.
    expect(html).toContain("Did not connect");
    expect(html.split("The tunnel connection was interrupted")).toHaveLength(2);
    expect(html).toContain("Retry 1");
    // The time a state began, where the controller's clock gave one.
    expect(html).toContain(">14:02:05</time>");
    expect(html.match(/<time /g)).toHaveLength(2);
    expect(html).toContain("Cleaned up");
    expect(html).not.toContain("controller start");
    expect(html).toContain("Copy diagnostics");
    expect(html).not.toContain("support report");
  });

  it("distinguishes an unavailable timeline from a controller with no recorded changes", () => {
    const unknown = renderToStaticMarkup(
      <Diagnostics status={null} busy={false} onRefresh={() => {}} />,
    );
    expect(unknown).toContain("The controller timeline is unavailable.");
    const empty = {
      ...runtime,
      connection: {
        ...runtime.connection!,
        routing: null,
        history: { truncated: false, events: [] },
      },
    };
    const html = renderToStaticMarkup(
      <Diagnostics status={empty} busy={false} onRefresh={() => {}} />,
    );
    expect(html).toContain("No state changes have been recorded");
    expect(html).not.toContain("The controller timeline is unavailable.");
  });

  it("counts DNS lookups per server for the current session, and hides the card without any", () => {
    const connected: RuntimeStatus = {
      ...runtime,
      connection: {
        ...runtime.connection!,
        session: { id: "s", profileId: "p", profileRevision: 1 },
        phase: "connected",
        routing: {
          mode: "split",
          destinationCount: 0,
          localNetworksExcluded: false,
          incomingAllowed: false,
          dns: {
            tunnel: [{ address: "10.8.0.1", answered: 40, failed: 2 }],
            direct: [],
            split: true,
            vpnNames: [],
            networkNames: [],
            blocked: 0,
          },
        },
      },
    };
    const html = renderToStaticMarkup(
      <Diagnostics status={connected} busy={false} onRefresh={() => {}} />,
    );
    expect(html).toContain('aria-label="DNS lookups"');
    expect(html).toContain(
      '<span class="network-value text-foreground">10.8.0.1</span> <span class="whitespace-nowrap">40 answered, 2 failed',
    );
    expect(html).not.toContain(">Direct</p>");
    const quiet = renderToStaticMarkup(
      <Diagnostics
        status={{
          ...connected,
          connection: {
            ...connected.connection!,
            routing: {
              ...connected.connection!.routing!,
              dns: { ...connected.connection!.routing!.dns!, tunnel: [] },
            },
          },
        }}
        busy={false}
        onRefresh={() => {}}
      />,
    );
    expect(quiet).not.toContain("DNS lookups");
  });
});
