import { describe, expect, it } from "vitest";
import {
  MAX_PROFILE_BYTES,
  MAX_MATERIAL_BYTES,
  nameFromFile,
  readEndpoint,
  validateFile,
  readUtf8,
  readMaterials,
} from "./profile";

describe("profile file selection", () => {
  it("rejects empty, oversized and unsupported files before reading them", () => {
    expect(validateFile({ name: "profile.conf", size: 0 })).toContain("empty");
    expect(
      validateFile({ name: "profile.conf", size: MAX_PROFILE_BYTES + 1 }),
    ).toContain("large");
    expect(validateFile({ name: "key.pem", size: 300 })).toContain(".conf");
    expect(validateFile({ name: "OFFICE.CONF", size: 300 })).toBeNull();
    expect(validateFile({ name: "OFFICE.OVPN", size: 300 })).toBeNull();
  });
  it("suggests readable names without discarding meaningful dots", () => {
    expect(nameFromFile("office_eu-west.conf")).toBe("office eu west");
    expect(nameFromFile("vpn.example.com.conf")).toBe("vpn.example.com");
    expect(nameFromFile(".conf")).toBe("New connection");
    expect(nameFromFile("a".repeat(100))).toHaveLength(80);
  });
});

describe("explicit material selection", () => {
  it("sends exactly the requested roles and content without filenames or extra files", async () => {
    const selected = await readMaterials(["ca", "privateKey"], {
      ca: new File(["CA text"], "private-name.pem"),
      privateKey: new File(["key text"], "private-key.pem"),
      tlsAuth: new File(["unrequested"], "extra.key"),
    });
    expect(selected).toEqual([
      { kind: "ca", content: "CA text" },
      { kind: "privateKey", content: "key text" },
    ]);
    expect(JSON.stringify(selected)).not.toContain("private-name");
  });
  it("rejects missing, empty, oversized, and invalid UTF-8 material", async () => {
    await expect(readMaterials(["ca"], {})).rejects.toThrow("Choose a file");
    await expect(
      readMaterials(["ca"], { ca: new File([], "ca.pem") }),
    ).rejects.toThrow("nonempty");
    await expect(
      readMaterials(["ca"], {
        ca: new File([new Uint8Array(MAX_MATERIAL_BYTES + 1)], "ca.pem"),
      }),
    ).rejects.toThrow("16 KiB");
    await expect(
      readMaterials(["privateKey"], {
        privateKey: new File([new Uint8Array([0xff])], "key.pem"),
      }),
    ).rejects.toThrow("UTF-8");
  });
  it("checks the actual byte length and decodes BOM/CRLF text without replacement characters", async () => {
    await expect(
      readUtf8(
        {
          size: 1,
          arrayBuffer: async () => new ArrayBuffer(MAX_MATERIAL_BYTES + 1),
        },
        MAX_MATERIAL_BYTES,
      ),
    ).rejects.toThrow("16 KiB");
    await expect(readUtf8(new File(["\uFEFFCA\r\n"], "ca.pem"))).resolves.toBe(
      "CA\r\n",
    );
  });
});

describe("endpoint summaries", () => {
  it("splits an OpenVPN endpoint from its transport", () => {
    expect(readEndpoint("198.51.100.1:443 (tcp-client)")).toEqual({
      address: "198.51.100.1:443",
      transport: "TCP",
    });
    expect(readEndpoint("[2001:db8::4]:443 (tcp6-client)")).toEqual({
      address: "[2001:db8::4]:443",
      transport: "TCP · IPv6",
    });
    expect(readEndpoint("vpn.example.com:1194 (udp4)").transport).toBe(
      "UDP · IPv4",
    );
  });

  it("leaves a WireGuard endpoint whole", () => {
    expect(readEndpoint("192.0.2.2:51820")).toEqual({
      address: "192.0.2.2:51820",
      transport: null,
    });
  });
});
