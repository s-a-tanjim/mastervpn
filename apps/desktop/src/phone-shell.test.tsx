import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { RuntimeStatus } from "./bindings/models";
import { buttonTag } from "./test-markup";
import { PhoneShell } from "./views/phone/PhoneShell";
import type { Page } from "./views/Sidebar";

const render = (page: Page, status: RuntimeStatus | null = null) =>
  renderToStaticMarkup(
    <PhoneShell
      page={page}
      status={status}
      session={null}
      onNavigate={() => {}}
      onBack={() => {}}
    >
      The page
    </PhoneShell>,
  );

describe("a phone's shell", () => {
  it("has four tabs, and marks the open one", () => {
    const html = render("routing");
    for (const label of ["Home", "Routing", "Connections", "Settings"])
      expect(buttonTag(html, label).includes('aria-current="page"')).toBe(
        label === "Routing",
      );
    expect(html).not.toContain("Sidebar");
    expect(html).not.toContain('aria-label="Back"');
  });

  it("has a way back from a page that is no tab", () => {
    const html = render("diagnostics");
    expect(html).toMatch(/<h1[^>]*>Diagnostics<\/h1>/);
    expect(html).toContain('aria-label="Back"');
    expect(html).not.toContain("aria-current");
  });

  it("never calls an unreported connection disconnected", () => {
    const html = render("settings");
    expect(html).toContain("Controller unavailable");
    expect(html).toContain('data-phase="unknown"');
    expect(html).not.toContain("Disconnected");
    expect(html).not.toContain("Protection");
  });

  it("leaves the status to Home on Home", () => {
    const html = render("overview");
    expect(html).toMatch(/<h1[^>]*>Home<\/h1>/);
    expect(html).not.toContain("Controller unavailable");
  });
});
