import { describe, expect, it } from "vitest";
import { NO_DNS_ROUTES, type ConnectRouting } from "./routing-plan";
import { renderToStaticMarkup } from "react-dom/server";
import { RemoteAccessConnect, remoteDestinations } from "./RemoteAccessConnect";
import { RemoteAccessFields } from "./RemoteAccessFields";
import {
  emptyDraft,
  remoteAccessDocument,
  type RemoteAccessDraft,
} from "./RemoteAccessForm";
import { isProfileFile, nameFromFile, protocolTags } from "./profile";
import type {
  Protocol,
  RemoteAccessConnectionOptions,
} from "./bindings/models";

const options = (
  protocol: Protocol,
  extra: Partial<RemoteAccessConnectionOptions> = {},
): RemoteAccessConnectionOptions => ({
  profile: {
    id: "profile",
    name: "Office",
    revision: 1,
    storage: "keychain",
    summary: {
      protocol,
      addresses: [],
      endpoints: ["vpn.example.com"],
      dnsServers: [],
      routes: [],
      routing: "serverAssigned",
      peerCount: 1,
      warnings: [],
      // PPTP always imports with legacy consent.
      legacyCrypto: protocol === "PPTP",
    },
  },
  requiresBootstrapDns: true,
  requiresPassword: true,
  savedUsername: null,
  unavailable: null,
  ...extra,
});

const render = (
  value: RemoteAccessConnectionOptions,
  unavailable = "",
  routing: ConnectRouting | null = null,
) =>
  renderToStaticMarkup(
    <RemoteAccessConnect
      options={value}
      routing={routing}
      dns={{ split: false, blockAppDns: false, servers: [], ...NO_DNS_ROUTES }}
      otherVpns={[]}
      unavailable={unavailable}
      onClose={() => {}}
      onConnect={async () => null}
    />,
  );

it("does not start a map that the controller would not follow", () => {
  const connect =
    /<button[^>]*disabled=""[^>]*>(?:(?!<button).)*Connect<\/button>/s;
  const html = render(options("IKEv2"), "", {
    destinations: null,
    domains: null,
    unsupported: "dnsRoutes",
  });
  expect(html).toContain('value="map" selected=""');
  expect(html).toContain("DNS routes unsupported");
  expect(html).toMatch(connect);
  expect(render(options("IKEv2"))).not.toMatch(connect);
});

describe("remote-access documents", () => {
  it("writes only the fields a protocol and sign-in use", () => {
    const pptp = JSON.parse(
      remoteAccessDocument({
        ...emptyDraft(),
        protocol: "PPTP",
        server: " 192.0.2.1 ",
        psk: "ignored",
        legacyCrypto: true,
      }),
    );
    expect(pptp).toEqual({
      format: "mastervpn-remote-access",
      version: 1,
      protocol: "PPTP",
      server: "192.0.2.1",
      dnsServers: [],
      legacyCrypto: false,
    });
    const l2tp = JSON.parse(
      remoteAccessDocument({
        ...emptyDraft(),
        protocol: "L2TP",
        server: "vpn.example.com",
        psk: "secret",
        dnsServers: "192.0.2.53, 192.0.2.54",
      }),
    );
    expect(l2tp.l2tp).toEqual({ psk: "secret" });
    expect(l2tp.dnsServers).toEqual(["192.0.2.53", "192.0.2.54"]);
    expect(l2tp.ikev2).toBeUndefined();
    const ikev2 = JSON.parse(
      remoteAccessDocument({
        ...emptyDraft(),
        server: "vpn.example.com",
        auth: "certificate",
        remoteId: " CN=gateway ",
        psk: "not sent",
        caCertificate: "CA",
        clientCertificate: "CERT",
        clientKey: "KEY",
      }),
    );
    expect(ikev2.ikev2).toEqual({
      auth: "certificate",
      remoteId: "CN=gateway",
      caCertificates: ["CA"],
      clientCertificate: "CERT",
      clientKey: "KEY",
    });
  });
});

describe("SSTP documents", () => {
  const document = (port: string, trust: Partial<RemoteAccessDraft> = {}) =>
    JSON.parse(
      remoteAccessDocument({
        ...emptyDraft(),
        protocol: "SSTP",
        server: "vpn.example.com",
        port,
        psk: "ignored",
        legacyCrypto: true,
        ...trust,
      }),
    );

  it("carries the port, and a CA or a certificate only when given", () => {
    expect(emptyDraft().port).toBe("443");
    expect(document("8443")).toEqual({
      format: "mastervpn-remote-access",
      version: 1,
      protocol: "SSTP",
      server: "vpn.example.com",
      dnsServers: [],
      legacyCrypto: false,
      sstp: { port: 8443 },
    });
    expect(document("443", { caCertificate: "CA" }).sstp).toEqual({
      port: 443,
      caCertificates: ["CA"],
    });
    expect(document("443", { certificateSha256: " 0A:0B " }).sstp).toEqual({
      port: 443,
      certificateSha256: "0A:0B",
    });
  });

  it("edits the port and the certificate of an SSTP profile only", () => {
    const fields = (protocol: Protocol, port: number | null) =>
      renderToStaticMarkup(
        <RemoteAccessFields
          settings={{
            remoteProtocol: protocol,
            server: "vpn.example.com",
            dnsServers: [],
            mtu: null,
            remoteId: null,
            port,
            certificateSha256: port === null ? null : "0a0b",
          }}
          dns=""
          busy={false}
          onChange={() => {}}
          onDns={() => {}}
        />,
      );
    const sstp = fields("SSTP", 8443);
    expect(sstp).toContain('value="8443"');
    expect(sstp).toContain('value="0a0b"');
    const l2tp = fields("L2TP", null);
    expect(l2tp).not.toContain("Port");
    expect(l2tp).not.toContain("SHA-256");
  });
});

describe("remote-access connect", () => {
  it("routes IPv4 only for all but IKEv2", () => {
    expect(remoteDestinations("full", false, null, "")).toEqual(["0.0.0.0/0"]);
    expect(remoteDestinations("full", true, null, "")).toEqual([
      "0.0.0.0/0",
      "::/0",
    ]);
    expect(
      remoteDestinations("split", false, null, "10.0.0.0/8, 192.0.2.0/24"),
    ).toEqual(["10.0.0.0/8", "192.0.2.0/24"]);
    expect(remoteDestinations("map", false, ["198.51.100.0/24"], "")).toEqual([
      "198.51.100.0/24",
    ]);
  });

  it("offers IPv6 only for IKEv2 and asks for credentials and lookup consent", () => {
    const ikev2 = render(options("IKEv2"));
    expect(ikev2).toContain("All IPv4 and IPv6 traffic");
    expect(ikev2).toContain("Allow system DNS lookup");
    expect(ikev2).toContain("Username");
    const pptp = render(options("PPTP", { requiresBootstrapDns: false }));
    expect(pptp).not.toContain("All IPv4 and IPv6 traffic");
    expect(pptp).toContain("All traffic (IPv6 blocked)");
    expect(pptp).toContain("Insecure");
    expect(pptp).not.toContain("Legacy crypto");
    expect(pptp).not.toContain("Allow system DNS lookup");
    const sstp = render(options("SSTP"));
    expect(sstp).toContain("All traffic (IPv6 blocked)");
    expect(sstp).toContain("Allow system DNS lookup");
    expect(sstp).toContain("Username");
    expect(sstp).not.toContain("Insecure");
  });

  it("shows why a profile cannot run here and disables Connect", () => {
    const reason = "Windows chooses its own IKEv2 algorithms.";
    const html = render(options("IKEv2", { unavailable: reason }));
    expect(html).toContain(reason);
    expect(html).toMatch(/<button[^>]*disabled[^>]*>.*Connect<\/button>/s);
  });

  it("omits credentials for certificate sign-in", () => {
    expect(render(options("IKEv2", { requiresPassword: false }))).not.toContain(
      "Username",
    );
  });
});

describe("profile helpers", () => {
  it("accepts .sswan files and tags insecure or legacy profiles", () => {
    expect(isProfileFile("office.sswan")).toBe(true);
    expect(nameFromFile("vpn.example.com.json")).toBe("vpn.example.com");
    expect(protocolTags({ protocol: "PPTP", legacyCrypto: false })).toEqual([
      "Insecure",
    ]);
    expect(protocolTags({ protocol: "PPTP", legacyCrypto: true })).toEqual([
      "Insecure",
    ]);
    expect(protocolTags({ protocol: "L2TP", legacyCrypto: true })).toEqual([
      "Legacy crypto",
    ]);
    expect(protocolTags({ protocol: "OpenVPN", legacyCrypto: true })).toEqual(
      [],
    );
  });
});
