import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { projectPages, repositoryUrl } from "./ProjectLink";
import { Diagnostics } from "./views/Diagnostics";
import { Sidebar } from "./views/Sidebar";
import { SidebarProvider } from "@/components/ui/sidebar";

describe("project links", () => {
  it("uses the repository the native side opens", () => {
    const manifest = readFileSync(
      new URL("../../../Cargo.toml", import.meta.url),
      "utf8",
    );
    expect(manifest).toContain(`repository = "${repositoryUrl}"`);
    expect(projectPages.newIssue).toBe(`${repositoryUrl}/issues/new`);
  });

  it("offers a new issue beside the diagnostics copy", () => {
    const html = renderToStaticMarkup(
      <Diagnostics status={null} busy={false} onRefresh={() => {}} />,
    );
    expect(html).toContain(`href="${repositoryUrl}/issues/new"`);
    expect(html).toContain('aria-label="Report issue"');
  });

  it("links the repository from the sidebar", () => {
    const html = renderToStaticMarkup(
      <SidebarProvider>
        <Sidebar page="overview" version="0.2.0" onNavigate={() => {}} />
      </SidebarProvider>,
    );
    expect(html).toContain(`href="${repositoryUrl}"`);
    expect(html).toContain('aria-label="MasterVPN on GitHub"');
  });
});
