import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ProfileEditor, settingsList } from "./ProfileEditor";
import { Overview } from "./views/Overview";
import type {
  OpenVpnAdvanced,
  ProfileSettings,
  RuntimeStatus,
} from "./bindings/models";
import { chosenCiphers, OpenVpnAdvancedFields } from "./OpenVpnAdvancedFields";

const initial: ProfileSettings = {
  profile: {
    id: "profile",
    name: "Office",
    revision: 2,
    storage: "session",
    summary: {
      protocol: "WireGuard",
      addresses: ["10.8.0.2/32"],
      endpoints: ["192.0.2.2:51820"],
      dnsServers: ["10.8.0.53"],
      routes: ["10.8.0.0/16"],
      routing: "split",
      peerCount: 1,
      legacyCrypto: false,
      warnings: [],
    },
  },
  settings: {
    protocol: "WireGuard",
    addresses: ["10.8.0.2/32"],
    dnsServers: ["10.8.0.53"],
    mtu: 1380,
    listenPort: null,
    peers: [
      {
        endpoint: "192.0.2.2:51820",
        allowedIps: ["10.8.0.0/16"],
        persistentKeepalive: 25,
      },
    ],
  },
};

const advanced: OpenVpnAdvanced = {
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

describe("profile editing presentation", () => {
  it("offers OpenVPN endpoint and transport controls without exposing authentication", () => {
    const html = renderToStaticMarkup(
      <ProfileEditor
        initial={{
          ...initial,
          profile: {
            ...initial.profile,
            summary: { ...initial.profile.summary, protocol: "OpenVPN" },
          },
          settings: {
            protocol: "OpenVPN",
            remotes: [
              { endpoint: "[2001:db8::1]:443", transport: "tcp6-client" },
            ],
            advanced,
          },
        }}
        webSignIn={false}
        dtls
        active={false}
        onClose={() => {}}
        onSaved={() => {}}
        onStorageChange={() => {}}
      />,
    );
    expect(html).not.toContain("Web sign-in");
    for (const text of [
      "Server endpoint",
      "Transport",
      "TCP · IPv6",
      "Add server",
      "Review changes",
      "Import a new profile to change certificates or keys",
    ])
      expect(html).toContain(text);
    expect(html).toContain('disabled="" aria-label="Remove server 1"');
    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
    expect(html).not.toContain("Keepalive interval");
    expect(html).not.toContain("Tunnel addresses</label>");
    expect(html).not.toContain("BEGIN PRIVATE KEY");
  });
  it("offers legacy ciphers only with the profile's consent and Basic only with a proxy password", () => {
    const render = (patch: Partial<OpenVpnAdvanced>, legacyCrypto = false) =>
      renderToStaticMarkup(
        <OpenVpnAdvancedFields
          settings={{ ...advanced, ...patch }}
          legacyCrypto={legacyCrypto}
          webSignIn
          servers={1}
          busy={false}
          errors={{}}
          onChange={() => {}}
        />,
      );
    const plain = render({});
    expect(plain).not.toContain("CBC");
    expect(plain).not.toContain("SHA1");
    expect(plain).not.toContain("Allow Basic proxy auth");
    expect(plain).not.toContain("Random server");
    expect(plain).toContain("TLS library version");
    expect(plain).toContain("Web sign-in");
    expect(plain).not.toContain("Sign-in sites");
    const sites = render({ webSignIn: { sites: ["example.com", "a.test"] } });
    expect(sites).toContain('value="example.com, a.test"');
    expect(sites).toContain("outside the VPN");
    const legacy = render({}, true);
    expect(legacy).toContain("AES-256-CBC");
    expect(legacy).toContain('value="SHA1"');
    const proxy = { endpoint: "proxy.example.com:3128" };
    expect(render({ proxy: { ...proxy, signIn: "none" } })).not.toContain(
      "Allow Basic proxy auth",
    );
    const digest = render({ proxy: { ...proxy, signIn: "digest" } });
    expect(digest).toContain("Unencrypted password");
    expect(digest).toContain("Not with a proxy");
  });
  it("keeps the order of preference and never leaves a profile without a data cipher", () => {
    expect(chosenCiphers([], "AES-256-GCM", false)).toEqual([
      "AES-128-GCM",
      "CHACHA20-POLY1305",
    ]);
    expect(chosenCiphers(["CHACHA20-POLY1305"], "AES-256-GCM", true)).toEqual([
      "CHACHA20-POLY1305",
      "AES-256-GCM",
    ]);
    expect(
      chosenCiphers(["AES-256-GCM", "AES-128-GCM"], "CHACHA20-POLY1305", true),
    ).toEqual([]);
    expect(chosenCiphers(["AES-128-GCM"], "AES-128-GCM", false)).toEqual([
      "AES-128-GCM",
    ]);
  });
  it("accepts common list separators while leaving validation to the native parser", () => {
    expect(settingsList("10.8.0.2/32,\n fd00::2/128\n")).toEqual([
      "10.8.0.2/32",
      "fd00::2/128",
    ]);
    expect(settingsList("  \n")).toEqual([]);
    expect(settingsList("bad # input")).toEqual(["bad # input"]); // Must reach native validation, not be silently stripped.
  });
  it("shows supported controls and explains the active-session boundary", () => {
    const html = renderToStaticMarkup(
      <ProfileEditor
        initial={initial}
        webSignIn={false}
        dtls
        active
        onClose={() => {}}
        onSaved={() => {}}
        onStorageChange={() => {}}
      />,
    );
    for (const field of [
      "Tunnel addresses",
      "DNS servers",
      "MTU",
      "Listen port",
      "Allowed tunnel routes",
      "Keepalive interval",
      "Review changes",
    ])
      expect(html).toContain(field);
    expect(html).toContain("The active session keeps its current settings");
    expect(html).toContain("Import a new profile to change keys");
    expect(html).not.toContain("PrivateKey");
    expect(html).not.toContain("Save settings");
  });
  it("does not describe newer saved routes as the active tunnel policy", () => {
    const status: RuntimeStatus = {
      platform: "linux",
      version: "test",
      controllerAvailable: true,
      supportedProtocols: ["WireGuard"],
      unavailableProtocols: [],
      supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
      appRules: null,
      controllerReachable: true,
      checks: [],
      lockdown: null,
      message: "Lab",
      connection: {
        phase: "connected",
        protection: "enforcing",
        sequence: "1",
        cleanupRequired: true,
        retryCount: 0,
        failure: null,
        statistics: null,
        routing: null,
        history: { events: [], truncated: false },
        session: { id: "session", profileId: "profile", profileRevision: 1 },
      },
    };
    const html = renderToStaticMarkup(
      <Overview
        profileLoadState="ready"
        onRetryProfiles={() => {}}
        onDiagnostics={() => {}}
        status={status}
        activeProfile={initial.profile}
        pending={false}
        onConnect={() => {}}
        onDisconnect={() => {}}
        onImport={() => {}}
      />,
    );
    expect(html).toContain("Connected with older settings");
    expect(html).toContain("Routing unverified");
  });
});
