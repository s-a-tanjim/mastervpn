import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ImportDialog } from "./ImportDialog";

describe("import dialog", () => {
  it("says OpenVPN cannot connect only when the controller lacks it", () => {
    const render = (openVpnAvailable: boolean) =>
      renderToStaticMarkup(
        <ImportDialog
          onClose={() => {}}
          onSave={() => {}}
          openVpnAvailable={openVpnAvailable}
        />,
      );
    const refusal = "This controller cannot start OpenVPN connections";
    expect(render(false)).toContain(refusal);
    expect(render(true)).not.toContain(refusal);
    expect(render(true)).toContain("Have an OpenVPN profile?");
  });
});
