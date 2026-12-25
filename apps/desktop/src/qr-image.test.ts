import encodeQR from "qr";
import { describe, expect, it } from "vitest";
import { decodeQr, readQrImage } from "./qr-image";

const key = (letter: string) => `${letter.repeat(43)}=`;
const PROFILE = `[Interface]
PrivateKey = ${key("A")}
Address = 10.8.0.2/32, 2001:db8::2/128
DNS = 10.8.0.1

[Peer]
PublicKey = ${key("B")}
PresharedKey = ${key("C")}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
`;

/** A grey photo of the modules, turned as a hand would hold the phone. */
function photo(modules: boolean[][], degrees: number) {
  const [width, height] = [1200, 900];
  const size = (height * 0.6) / modules.length;
  const [cos, sin] = [Math.cos, Math.sin].map((f) =>
    f((degrees * Math.PI) / 180),
  );
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++)
    for (let x = 0; x < width; x++) {
      const [dx, dy] = [(x - width / 2) / size, (y - height / 2) / size];
      const column = Math.floor(dx * cos + dy * sin + modules.length / 2);
      const row = Math.floor(dy * cos - dx * sin + modules.length / 2);
      const grey = modules[row]?.[column] ? 60 : 190;
      data.set([grey, grey, grey, 255], (y * width + x) * 4);
    }
  return { width, height, data };
}

describe("a profile in a QR code", () => {
  it("is read from a photo, also a turned one", async () => {
    const modules = encodeQR(PROFILE, "raw", { ecc: "medium" });
    for (const degrees of [0, 12, 90, 200])
      expect(await decodeQr(photo(modules, degrees))).toBe(PROFILE);
  });

  it("is nothing where no code can be read", async () => {
    expect(await decodeQr(photo([[true]], 0))).toBeNull();
    const damaged = encodeQR(PROFILE, "raw", { ecc: "low" }).map((row, y) =>
      row.map((module, x) => (y > 20 && x > 20 ? false : module)),
    );
    expect(await decodeQr(photo(damaged, 0))).toBeNull();
    expect(await readQrImage(new File(["no image"], "a.jpg"))).toBeNull();
  });
});
