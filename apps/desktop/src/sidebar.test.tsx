import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { Sidebar } from "./views/Sidebar";
import { Settings } from "./views/Settings";
import { SidebarProvider } from "@/components/ui/sidebar";

const native = vi.hoisted(() => ({ isTauri: vi.fn(() => true) }));
vi.mock("@tauri-apps/api/core", () => ({
  isTauri: native.isTauri,
  invoke: vi.fn(),
}));
beforeEach(() => native.isTauri.mockReturnValue(true));

const sidebar = () =>
  renderToStaticMarkup(
    <SidebarProvider>
      <Sidebar page="overview" onNavigate={() => {}} onQuit={() => {}} />
    </SidebarProvider>,
  );

describe("quit placement", () => {
  it("offers quitting in the sidebar of the desktop app", () => {
    expect(sidebar()).toContain("Quit MasterVPN…");
  });

  it("has nothing to quit in the browser preview", () => {
    native.isTauri.mockReturnValue(false);
    expect(sidebar()).not.toContain("Quit MasterVPN…");
  });

  it("is no longer a setting", () => {
    const html = renderToStaticMarkup(
      <Settings theme="system" setTheme={() => {}} onBlockAppDns={() => {}} />,
    );
    expect(html).not.toContain("Quit");
  });
});
