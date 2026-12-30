import { describe, expect, it } from "vitest";
import type { OpenVpnAdvanced, OpenVpnSettings } from "./bindings/models";
import {
  blankServers,
  numberErrors,
  settingsChanges,
  type SettingsChange,
} from "./openvpn-settings";

const defaults: OpenVpnAdvanced = {
  remoteRandom: false,
  randomHostname: false,
  proxy: null,
  dataCiphers: [],
  cipher: null,
  auth: null,
  tlsVersionMin: "1.2",
  serverName: null,
  tunMtu: null,
  mssfix: null,
  renegotiateSeconds: null,
  connectTimeoutSeconds: null,
  silenceSeconds: null,
  pushPeerInfo: false,
  webSignIn: null,
};
const settings = (
  advanced: Partial<OpenVpnAdvanced> = {},
  ...endpoints: string[]
): OpenVpnSettings => ({
  remotes: (endpoints.length ? endpoints : ["192.0.2.1:1194"]).map(
    (endpoint) => ({ endpoint, transport: "udp" }),
  ),
  advanced: { ...defaults, ...advanced },
});
/** The only change between two sets of advanced settings. */
function change(
  before: Partial<OpenVpnAdvanced>,
  after: Partial<OpenVpnAdvanced>,
): SettingsChange {
  const changes = settingsChanges(settings(before), settings(after));
  expect(changes).toHaveLength(1);
  return changes[0];
}

describe("OpenVPN settings", () => {
  it("names every number that is out of range at once", () => {
    expect(
      numberErrors({
        ...defaults,
        tunMtu: 100,
        mssfix: { size: 1400.5, mode: "mtu" },
        renegotiateSeconds: 10,
        connectTimeoutSeconds: NaN,
        silenceSeconds: 20,
      }),
    ).toEqual({
      tunMtu: "Use 1280 to 1500.",
      mssfix: "Use 576 to 1500.",
      renegotiateSeconds: "Use 300 to 43200.",
      connectTimeoutSeconds: "Use 5 to 120.",
    });
    expect(numberErrors({ ...defaults, renegotiateSeconds: 0 })).toEqual({
      renegotiateSeconds: "Use 300 to 43200.",
    });
    expect(blankServers(settings({}, "192.0.2.1:1194", " "))).toEqual({
      remote1: "Enter an address and port.",
    });
  });

  it("reviews each changed setting and nothing else", () => {
    expect(settingsChanges(settings(), settings())).toEqual([]);
    expect(
      settingsChanges(
        settings({}, "192.0.2.1:1194", "192.0.2.2:1194"),
        settings({ tunMtu: 1400 }, "192.0.2.1:1194"),
      ),
    ).toEqual([
      { name: "Server 2", before: "192.0.2.2:1194 · UDP", after: "None" },
      { name: "Tunnel MTU", before: "Automatic", after: "1400 bytes" },
    ]);
  });

  it("covers every advanced setting", () => {
    const every: OpenVpnAdvanced = {
      remoteRandom: true,
      randomHostname: true,
      proxy: { endpoint: "proxy.example.com:3128", signIn: "digest" },
      dataCiphers: ["AES-256-GCM"],
      cipher: "AES-256-GCM",
      auth: "SHA512",
      tlsVersionMin: "1.3",
      serverName: { name: "vpn.example.com", kind: "name" },
      tunMtu: 1400,
      mssfix: { size: 1300, mode: "mtu" },
      renegotiateSeconds: 600,
      connectTimeoutSeconds: 20,
      silenceSeconds: 60,
      pushPeerInfo: true,
      webSignIn: { sites: ["example.com"] },
    };
    // The proxy has a row for its address and one for its sign-in.
    expect(settingsChanges(settings(), settings(every))).toHaveLength(
      Object.keys(every).length + 1,
    );
  });

  it("marks a change that lowers protection, and not its reverse", () => {
    const proxy = { endpoint: "192.0.2.8:3128" };
    const name = { name: "vpn.example.com" };
    const weakening: Array<
      [Partial<OpenVpnAdvanced>, Partial<OpenVpnAdvanced>]
    > = [
      [
        { proxy: { ...proxy, signIn: "digest" } },
        { proxy: { ...proxy, signIn: "basic" } },
      ],
      [{ tlsVersionMin: "1.3" }, { tlsVersionMin: "1.2" }],
      [{ serverName: { ...name, kind: "name" } }, { serverName: null }],
      [
        { serverName: { ...name, kind: "subject" } },
        { serverName: { ...name, kind: "namePrefix" } },
      ],
      [{}, { dataCiphers: ["AES-256-GCM", "AES-128-CBC"] }],
      [{}, { cipher: "AES-128-CBC" }],
      [{}, { auth: "SHA1" }],
      [{}, { webSignIn: { sites: [] } }],
    ];
    for (const [strong, weak] of weakening) {
      expect(change(strong, weak)).toMatchObject({ weaker: true });
      expect(change(strong, weak).tag).toBeTruthy();
      expect(change(weak, strong).weaker ?? false).toBe(false);
    }
    expect(
      change(
        { webSignIn: { sites: [] } },
        { webSignIn: { sites: ["*.idp.example", "example.com"] } },
      ),
    ).toMatchObject({ before: "On", after: "*.idp.example, example.com" });
    expect(change({}, { dataCiphers: ["AES-128-GCM"] })).toMatchObject({
      tag: "Encryption",
      weaker: false,
    });
    expect(change({}, { pushPeerInfo: true })).toMatchObject({
      tag: "TLS library version",
      weaker: false,
    });
  });
});
