import { expect, it } from "vitest";
import { buttonTag } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { MaterialPicker } from "./MaterialPicker";
import { readSelectedMaterials } from "./profile";

it("asks for every requested file in one selection and offers review before save", () => {
  const html = renderToStaticMarkup(
    <MaterialPicker
      required={["ca", "clientCertificate", "privateKey"]}
      busy={false}
      error="Wrong key"
      onBack={() => {}}
      onContinue={() => {}}
      onContinueAll={() => {}}
    />,
  );
  expect(html).toContain(
    "server ca certificate, client certificate and client private key",
  );
  expect(html.match(/type="file"/g)).toHaveLength(1);
  expect(html).toContain("multiple");
  expect(html).toContain("Choose each file separately");
  const review = buttonTag(html, "Review combined profile");
  expect(review).toContain('data-variant="default"');
  expect(review).toContain('disabled=""');
  expect(html).toContain("Review combined profile");
  expect(html).toContain('role="alert"');
  expect(html).not.toContain("Save connection");
});

function file(name: string, text: string): File {
  return new File([text], name);
}

it("sends only PEM contents from a combined selection, never names", async () => {
  const contents = await readSelectedMaterials([
    file("readme.txt", "Notes from the administrator"),
    file("client.key", "-----BEGIN PRIVATE KEY-----\nAA==\n"),
  ]);
  expect(contents).toEqual(["-----BEGIN PRIVATE KEY-----\nAA==\n"]);
  await expect(
    readSelectedMaterials([file("readme.txt", "notes")]),
  ).rejects.toThrow("None of the selected files");
  await expect(
    readSelectedMaterials([file("big.pem", "x".repeat(17 * 1024))]),
  ).rejects.toThrow("big.pem");
});
