import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ProfileEditor, settingsList } from "./ProfileEditor";
import { Overview } from "./views/Overview";
import type { ProfileSettings, RuntimeStatus } from "./bindings/models";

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
          },
        }}
        active={false}
        onClose={() => {}}
        onSaved={() => {}}
        onStorageChange={() => {}}
      />,
    );
    for (const text of [
      "Server endpoint",
      "Transport",
      "TCP · IPv6",
      "Add server",
      "Review changes",
      "Import a new profile to change authentication or TLS settings",
    ])
      expect(html).toContain(text);
    expect(html).toContain('disabled="" aria-label="Remove server 1"');
    expect(html).not.toContain("Keepalive interval");
    expect(html).not.toContain("Tunnel addresses</label>");
    expect(html).not.toContain("BEGIN PRIVATE KEY");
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
