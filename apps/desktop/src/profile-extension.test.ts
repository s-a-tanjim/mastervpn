import { describe, expect, it } from "vitest";
import {
  MAX_PROFILE_BYTES,
  profileExtension,
  withProfileExtension,
} from "./profile";

const WIREGUARD = "[Interface]\nPrivateKey = test\n";
const OPENVPN = "client\ndev tun\nremote vpn.example.com 1194\n";

describe("a profile's type from its content", () => {
  it("is WireGuard's when it starts with an interface", () => {
    expect(profileExtension(WIREGUARD)).toBe("conf");
    expect(profileExtension(`\uFEFF# Office\r\n\r\n; x\r\n${WIREGUARD}`)).toBe(
      "conf",
    );
    expect(profileExtension("[Peer]\nPublicKey = test")).toBeNull();
    expect(profileExtension("[Unit]\nDescription = x")).toBeNull();
  });

  it("is OpenVPN's when it is a client with a server", () => {
    expect(profileExtension(`# Office\n${OPENVPN}`)).toBe("ovpn");
    expect(profileExtension("client\ndev tun\n")).toBeNull();
    expect(profileExtension("dev tun\nremote vpn.example.com")).toBeNull();
    expect(profileExtension("# client\n; remote vpn.example.com")).toBeNull();
    expect(profileExtension("<ca>\nclient\nremote x\n</ca>")).toBeNull();
    expect(profileExtension("our client sits at a remote office")).toBeNull();
  });

  it("is strongSwan's when its JSON names a type and a server", () => {
    const profile = { type: "ikev2-eap", remote: { addr: "vpn.example.com" } };
    expect(profileExtension(JSON.stringify(profile))).toBe("sswan");
    expect(profileExtension('{"type":"ikev2-eap"}')).toBeNull();
    expect(profileExtension('{"type":"ikev2-eap","remote":null}')).toBeNull();
    expect(profileExtension('{"type":')).toBeNull();
    expect(profileExtension("")).toBeNull();
  });
});

describe("a file whose name does not tell", () => {
  const named = async (name: string, content: BlobPart) =>
    (await withProfileExtension(new File([content], name))).name;

  it("is named for its content", async () => {
    expect(await named("1000004213", WIREGUARD)).toBe("1000004213.conf");
    expect(await named("office.txt", OPENVPN)).toBe("office.ovpn");
    expect(await named("office.ovpn.txt", OPENVPN)).toBe("office.ovpn");
    const file = await withProfileExtension(new File([WIREGUARD], "office"));
    expect(await file.text()).toBe(WIREGUARD);
  });

  it("stays as it is when the name tells or the content is no profile", async () => {
    expect(await named("office.conf", OPENVPN)).toBe("office.conf");
    expect(await named("client.key", OPENVPN)).toBe("client.key");
    expect(await named("ca.txt", "-----BEGIN CERTIFICATE-----")).toBe("ca.txt");
    expect(await named("photo", new Uint8Array([0xff, 0xd8]))).toBe("photo");
    const large = WIREGUARD + "#".repeat(MAX_PROFILE_BYTES);
    expect(await named("large", large)).toBe("large");
  });
});
