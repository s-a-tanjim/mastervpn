import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { AlwaysOnVpn } from "./bridge";
import { Settings } from "./views/Settings";

const render = (alwaysOn?: AlwaysOnVpn | null) =>
  renderToStaticMarkup(
    <Settings
      theme="system"
      setTheme={() => {}}
      alwaysOn={alwaysOn}
      onVpnSettings={() => {}}
    />,
  );

const tags = (html: string) =>
  [...html.matchAll(/data-slot="badge"[^>]*>([^<]*)</g)].map(([, tag]) => tag);

it.each([
  ["unknown", []],
  ["off", ["Off"]],
  ["on", ["On"]],
  ["blocking", ["On", "Blocks without VPN"]],
] as const)("tags always-on VPN while it is %s", (state, expected) => {
  const html = render(state);
  expect(html).toContain("Always-on VPN");
  expect(html).toContain("Open settings");
  expect(tags(html)).toEqual(expected);
});

it("has no always-on row where the system has no such setting", () => {
  expect(render(null)).not.toContain("Always-on VPN");
  expect(render(undefined)).not.toContain("Always-on VPN");
});
