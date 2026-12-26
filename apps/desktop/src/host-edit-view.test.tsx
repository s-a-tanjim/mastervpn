import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type {
  HostConnection,
  HostEditField,
  HostEditReason,
  HostEditState,
} from "./bindings/models";
import { changeOf, draftOf, FIELDS, placeProblems, REASONS } from "./host-edit";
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
  error: null,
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

  it("shows only Keep and Revert while a change waits", () => {
    const html = render(editing({ pending: { id: "x", seconds: 12 } }));
    // Beside "Editing unlocked", and beside the buttons.
    expect(html.match(/Reverts in 12 s/g)).toHaveLength(2);
    expect(buttonTag(html, "Keep changes")).not.toContain("disabled=");
    expect(html).not.toMatch(/<(input|table)|Restore original/);
    const over = render(editing({ pending: { id: "x", seconds: 0 } }));
    expect(over).toContain("Reverting");
    expect(buttonTag(over, "Keep changes")).toContain("disabled=");
  });

  it("shows only the review while there is one", () => {
    const html = render(
      editing({ review: { review: "x", rows: [], problems: [] } }),
    );
    expect(html).toContain("Now and after Apply");
    expect(html).not.toMatch(/<input|Restore original/);
  });

  it("shows every problem the controller can name", () => {
    const connection: HostConnection = {
      ...office,
      ipv4: {
        ...office.ipv4!,
        values: {
          ...office.ipv4!.values,
          routes: [{ destination: "10.9.0.0/16", gateway: null, metric: null }],
        },
      },
    };
    const change = changeOf(connection, draftOf(connection));
    for (const field of [null, ...Object.keys(FIELDS)])
      for (const index of [null, 0, 7])
        for (const reason of Object.keys(REASONS) as HostEditReason[]) {
          const html = render(
            editing({
              state: { ...unlocked, connections: [connection] },
              draft: () => draftOf(connection),
              problems: placeProblems(
                [
                  {
                    connection: "office",
                    ipv6: false,
                    field: field as HostEditField | null,
                    index,
                    reason,
                  },
                ],
                new Map([["office", change]]),
              ),
            }),
          );
          expect(html, `${field} ${index} ${reason}`).toContain(
            `data-tone="danger">${REASONS[reason]}<`,
          );
        }
  });

  it("marks the field of a route that a problem names", () => {
    const connection: HostConnection = {
      ...office,
      ipv4: {
        ...office.ipv4!,
        values: {
          ...office.ipv4!.values,
          routes: [{ destination: "10.9.0.0/16", gateway: null, metric: null }],
        },
      },
    };
    for (const [field, label] of [
      ["route", "Destination in"],
      ["routeGateway", "Gateway for"],
      ["routeMetric", "Metric for"],
    ] as const) {
      const html = render(
        editing({
          state: { ...unlocked, connections: [connection] },
          draft: () => draftOf(connection),
          problems: [
            { connection: "office", field, route: "ipv4:0", reason: "invalid" },
          ],
        }),
      );
      const invalid = [
        ...html.matchAll(/<input[^>]*aria-invalid="true"[^>]*>/g),
      ];
      expect(invalid).toHaveLength(1);
      expect(invalid[0][0]).toContain(`aria-label="${label}`);
    }
  });

  it("says that a gateway is fixed, and that IPv4 and IPv6 differ", () => {
    const fixed = {
      ...office,
      ipv4: { ...office.ipv4!, fixedGateway: true },
    };
    const never = (html: string) =>
      html.match(/<button[^>]*aria-label="Never use[^>]*>/)![0];
    const html = render(
      editing({ state: { ...unlocked, connections: [fixed] } }),
    );
    expect(html).toContain("Fixed gateway");
    expect(never(html)).toContain("disabled=");
    const mixed = render(
      editing({ draft: () => ({ ...draftOf(office), neverDefault: null }) }),
    );
    expect(never(mixed)).toContain('aria-checked="mixed"');
    expect(mixed).toMatch(/Never default<span[^>]*>Mixed</);
  });

  it("shows a failure beside the buttons that caused it", () => {
    const at = (at: "head" | "foot") =>
      render(editing({ error: { at, text: "It failed." } }));
    const place = (html: string) => [
      html.indexOf("It failed."),
      html.indexOf(">Review<"),
    ];
    const [head, before] = place(at("head"));
    expect(head).toBeLessThan(before);
    const [foot, after] = place(at("foot"));
    expect(foot).toBeGreaterThan(after);
    // Locked by now, the buttons are gone; the failure is not.
    const locked = editing({
      state: null,
      error: { at: "foot", text: "It failed." },
    });
    expect(render(locked).match(/It failed\./g)).toHaveLength(1);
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
      ["10.9.0.0/16", "IPv4", "Office", "None", "eth0 · 192.0.2.1"],
      ["Metric", "IPv6", "Office", "50", "Automatic"],
    ]);
  });
});
