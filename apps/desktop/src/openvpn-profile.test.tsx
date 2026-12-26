import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ProfileRecord, RuntimeStatus } from "./bindings/models";
import { Connections } from "./views/Connections";
import { Overview } from "./views/Overview";
import { connectionControl } from "./connection";

const profile: ProfileRecord = {
  id: "openvpn",
  name: "Office VPN",
  revision: 1,
  storage: "session",
  summary: {
    protocol: "OpenVPN",
    addresses: [],
    endpoints: ["vpn.example.com:443 (tcp-client)"],
    routes: [],
    dnsServers: [],
    peerCount: 0,
    routing: "serverAssigned",
    legacyCrypto: false,
    warnings: ["This profile requires a username and password."],
  },
};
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
  message: "Test",
  connection: {
    session: null,
    phase: "disconnected",
    protection: "off",
    cleanupRequired: false,
    sequence: "1",
    retryCount: 0,
    failure: null,
    statistics: null,
    routing: null,
    history: { events: [], truncated: false },
  },
};
const noop = () => {};

describe("saved OpenVPN profile", () => {
  it("hides values the server decides and enables endpoint editing", () => {
    const html = renderToStaticMarkup(
      <Connections
        profiles={[profile]}
        onImport={noop}
        onRename={noop}
        onDelete={noop}
        onEdit={noop}
      />,
    );
    expect(html).not.toContain("Negotiated on connection");
    expect(html).not.toContain("Assigned on connection");
    expect(html).not.toContain("Proposed by the server");
    expect(html).toContain("Edit settings");
    expect(html).not.toContain('disabled=""');
    expect(html).toContain("Rename");
    expect(html).toContain("Delete");
  });
  it("tags a profile whose proxy may take the password by Basic", () => {
    const render = (basicAuth: boolean) =>
      renderToStaticMarkup(
        <Connections
          profiles={[
            {
              ...profile,
              summary: {
                ...profile.summary,
                proxy: { endpoint: "192.0.2.8:3128", basicAuth },
              },
            },
          ]}
          onImport={noop}
          onRename={noop}
          onDelete={noop}
          onEdit={noop}
        />,
      );
    expect(render(true)).toContain("Basic proxy auth");
    expect(render(false)).not.toContain("Basic proxy auth");
  });
  it("never enables OpenVPN connect just because the WireGuard controller is available", () => {
    const control = connectionControl(status, true, false, "OpenVPN");
    expect(control.disabled).toBe(true);
    expect(control.reason).toContain("OpenVPN");
    const html = renderToStaticMarkup(
      <Overview
        profileLoadState="ready"
        onRetryProfiles={() => {}}
        onDiagnostics={() => {}}
        selected={profile}
        status={status}
        pending={false}
        onConnect={noop}
        onDisconnect={noop}
        onImport={noop}
      />,
    );
    expect(html).toContain(
      "The connected controller does not support OpenVPN.",
    );
    // Profile facts and notes live on Connections only.
    expect(html).not.toContain("Negotiated on connection");
  });
  it("uses protocol capabilities while retaining the build gate", () => {
    const openvpn: RuntimeStatus = {
      ...status,
      supportedProtocols: ["OpenVPN"],
      unavailableProtocols: [],
    };
    expect(connectionControl(openvpn, true, false, "OpenVPN").disabled).toBe(
      false,
    );
    expect(
      connectionControl(openvpn, true, false, "WireGuard").reason,
    ).toContain("does not support WireGuard");
    expect(
      connectionControl(
        { ...openvpn, controllerAvailable: false },
        true,
        false,
        "OpenVPN",
      ).disabled,
    ).toBe(true);
  });
  it("preserves cleanup controls for an existing session when OpenVPN is selected", () => {
    const active: RuntimeStatus = {
      ...status,
      connection: {
        ...status.connection!,
        session: { id: "active", profileId: "wireguard", profileRevision: 1 },
        phase: "failed",
        protection: "blocking",
        cleanupRequired: true,
      },
    };
    const control = connectionControl(active, true, false, "OpenVPN");
    expect(control.disabled).toBe(false);
    expect(control.action).toBe("disconnect");
    expect(control.label).toBe("Restore networking");
  });
});
