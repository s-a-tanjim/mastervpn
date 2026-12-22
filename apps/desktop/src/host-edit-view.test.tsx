import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { HostConnection, HostEditState } from "./bindings/models";
import { draftOf } from "./host-edit";
import { buttonTag } from "./test-markup";
import type { HostEditing } from "./use-host-edit";
import { HostEditReview } from "./views/HostEdit";
import { HostRoutes } from "./views/HostRouting";

const office: HostConnection = {
  id: "office",
  name: "<b>Office</b>",
  interface: "eth0",
  ipv4: {
    values: {
      routes: [],
      neverDefault: false,
      metric: null,
      dnsServers: [],
      ignoreAutoDns: false,
      searchDomains: [],
    },
    fixedRoutes: [
      { destination: "10.2.0.0/16", gateway: "192.0.2.1", metric: null },
    ],
    fixedGateway: false,
  },
  ipv6: null,
};
const unlocked: HostEditState = {
  unlockedSeconds: 299,
  connections: [office],
  incomplete: false,
  pending: null,
  restorable: true,
  notRestored: [],
};
const editing = (rest: Partial<HostEditing> = {}): HostEditing => ({
  state: unlocked,
  seconds: 299,
  pending: null,
  busy: false,
  error: "",
  review: null,
  problems: [],
  edited: false,
  draft: () => draftOf(office),
  change: vi.fn(),
  unlock: vi.fn(),
  lock: vi.fn(),
  preview: vi.fn(),
  back: vi.fn(),
  apply: vi.fn(),
  keep: vi.fn(),
  revert: vi.fn(),
  restore: vi.fn(),
  ...rest,
});
const render = (host?: HostEditing, connected = false) =>
  renderToStaticMarkup(
    <HostRoutes
      id="panel"
      entries={{ defaults: [], others: [] }}
      incomplete={false}
      editing={host}
      connected={connected}
    />,
  );

describe("editing this computer", () => {
  it("is view-only without the feature", () => {
    expect(render()).not.toMatch(/<(button|input)/);
  });

  it("offers an unlock, but not beside a session", () => {
    const locked = editing({ state: null, seconds: 0 });
    expect(buttonTag(render(locked), "Unlock")).not.toContain("disabled=");
    const beside = render(editing(), true);
    expect(buttonTag(beside, "Unlock")).toContain("disabled=");
    expect(beside).toContain("Disconnect to edit");
    expect(beside).not.toContain("<input");
  });

  it("shows the time left, the settings and what stays read-only", () => {
    const html = render(editing());
    expect(html).toContain("Editing unlocked");
    expect(html).toContain("4:59");
    expect(html).toContain("&lt;b&gt;Office&lt;/b&gt;");
    expect(html).toMatch(/10\.2\.0\.0\/16.*Read-only/);
    expect(buttonTag(html, "Review")).toContain("disabled=");
  });

  it("holds everything but Keep and Revert while a change waits", () => {
    const html = render(editing({ pending: { id: "x", seconds: 12 } }));
    expect(html).toContain("Reverts in 12 s");
    expect(buttonTag(html, "Keep changes")).not.toContain("disabled=");
    expect(buttonTag(html, "Restore original")).toContain("disabled=");
    for (const [input] of html.matchAll(/<input[^>]*>/g))
      expect(input).toContain("disabled=");
    const over = render(editing({ pending: { id: "x", seconds: 0 } }));
    expect(over).toContain("Reverting");
    expect(buttonTag(over, "Keep changes")).toContain("disabled=");
  });

  it("reviews what is now and after, line by line", () => {
    const html = renderToStaticMarkup(
      <HostEditReview
        rows={[
          {
            connection: "Office",
            ipv6: false,
            field: "route",
            destination: "10.9.0.0/16",
            before: null,
            after: "eth0 · 192.0.2.1",
          },
          {
            connection: "Office",
            ipv6: true,
            field: "metric",
            destination: null,
            before: "50",
            after: null,
          },
        ]}
      />,
    );
    const rows = [...html.matchAll(/<tr[^>]*>(.*?)<\/tr>/g)].map(([, row]) =>
      row
        .replace(/<[^>]+>/g, "|")
        .split("|")
        .filter(Boolean),
    );
    expect(rows).toEqual([
      ["Setting", "Now", "After"],
      ["10.9.0.0/16", "Office", "None", "eth0 · 192.0.2.1"],
      ["Metric", "IPv6", "Office", "50", "Automatic"],
    ]);
  });
});
