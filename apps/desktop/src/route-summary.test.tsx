import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { SummaryLine } from "./routing-areas";
import { RouteSummary } from "./views/phone/RouteSummary";

const line = (more: Partial<SummaryLine>): SummaryLine => ({
  exit: "tunnel",
  name: "Tunnel",
  path: "vpn",
  everythingElse: false,
  apps: [],
  rules: [],
  ...more,
});
const app = (name: string) => ({ id: `org.example.${name}`, name });
const text = (lines: SummaryLine[]) =>
  renderToStaticMarkup(
    <RouteSummary lines={lines} state={<b>Saved</b>} onOpen={() => {}} />,
  )
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

describe("RouteSummary", () => {
  it("names the first of what each exit takes and counts the rest", () => {
    expect(
      text([
        line({ everythingElse: true, rules: ["Intranet", "Wiki"] }),
        line({
          exit: "direct",
          name: "Direct",
          path: "direct",
          apps: [app("Maps"), app("Browser")],
          rules: ["Printer"],
        }),
      ]),
    ).toBe("Routing Saved Everything else +2 Tunnel Maps, Browser +1 Direct");
    expect(text([line({ apps: [app("Maps")] })])).toContain("Maps Tunnel");
    const many = [app("Maps"), app("Browser"), app("Mail")];
    expect(text([line({ apps: many })])).toContain("3 apps Tunnel");
  });

  it("keeps the state without any line", () => {
    expect(text([])).toBe("Routing Saved");
  });
});
