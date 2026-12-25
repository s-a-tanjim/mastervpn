import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ImportDialog } from "./ImportDialog";
import { PhoneContext } from "./platform";

const render = (phone: boolean) =>
  renderToStaticMarkup(
    <PhoneContext value={phone}>
      <ImportDialog dtls={false} onClose={vi.fn()} onSave={vi.fn()} />
    </PhoneContext>,
  );

describe("importing on a phone", () => {
  it("offers any file and the clipboard instead of dropping", () => {
    const phone = render(true);
    expect(phone).toContain("Paste");
    expect(phone).not.toContain("Drop your");
    expect(phone).not.toContain("accept=");
    const desktop = render(false);
    expect(desktop).not.toContain("Paste");
    expect(desktop).toContain("Drop your");
    expect(desktop).toContain('accept=".conf,.ovpn,.sswan,');
  });
});
