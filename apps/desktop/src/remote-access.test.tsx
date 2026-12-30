import { describe, expect, it } from "vitest";
import { NO_DNS_ROUTES, type ConnectRouting } from "./routing-plan";
import { renderToStaticMarkup } from "react-dom/server";
import { RemoteAccessConnect, remoteDestinations } from "./RemoteAccessConnect";
import { RemoteAccessFields } from "./RemoteAccessFields";
import {
  emptyDraft,
  offeredProtocols,
  RemoteAccessForm,
  remoteAccessDocument,
  type RemoteAccessDraft,
} from "./RemoteAccessForm";
import { PhoneContext } from "./platform";
import { isProfileFile, nameFromFile, protocolTags } from "./profile";
import type {
  OpenConnectSettings,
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
  requiresCode: false,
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
      features={[]}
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

it("offers for a new server only what a phone's controller runs", () => {
  const phone = offeredProtocols(true, ["WireGuard", "SSTP"]);
  expect(phone).toEqual(["SSTP"]);
  expect(offeredProtocols(true, ["WireGuard"])).toEqual([]);
  // A desktop's can be saved before their programs are installed.
  expect(offeredProtocols(false, [])).toHaveLength(7);
  const html = renderToStaticMarkup(
    <RemoteAccessForm
      busy={false}
      error=""
      protocols={phone}
      dtls={false}
      onBack={() => {}}
      onContinue={() => {}}
    />,
  );
  expect(html.match(/<option/g)).toHaveLength(1);
  expect(html).toContain("Certificate SHA-256");
});

it("gives the apps that alone use the VPN all of it", () => {
  const html = render(options("SSTP"), "", {
    destinations: null,
    domains: null,
    appRules: "tunnelOnly",
    apps: ["org.example.maps"],
  });
  expect(html).toContain('value="map" selected=""');
  expect(html).toContain("Apps on the VPN: 1");
  expect(remoteDestinations("map", false, null, "")).toEqual(["0.0.0.0/0"]);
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
            openconnect: null,
          }}
          dns=""
          busy={false}
          dtls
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

describe("openconnect documents", () => {
  const section = (
    protocol: RemoteAccessDraft["protocol"],
    openconnect: Partial<OpenConnectSettings> = {},
    draft: Partial<RemoteAccessDraft> = {},
  ) =>
    JSON.parse(
      remoteAccessDocument({
        ...emptyDraft(),
        protocol,
        server: "vpn.example.com",
        ...draft,
        openconnect: { ...emptyDraft().openconnect, ...openconnect },
      }),
    ).openconnect;
  const pin = `pin-sha256:${"A".repeat(43)}=`;

  it("carries only what was filled in", () => {
    expect(section("AnyConnect")).toEqual({ port: 443, signIn: "password" });
    expect(
      section(
        "AnyConnect",
        {
          signIn: "certificate",
          path: " staff ",
          authGroup: "Staff",
          publicKeyPin: pin,
          dtls: true,
        },
        { port: "8443", clientCertificate: "CERT", clientKey: "KEY" },
      ),
    ).toEqual({
      port: 8443,
      signIn: "certificate",
      path: "staff",
      authGroup: "Staff",
      publicKeyPin: pin,
      dtls: true,
      clientCertificate: "CERT",
      clientKey: "KEY",
    });
  });

  it("drops what the protocol or the sign-in has no use for", () => {
    const filled = {
      path: "staff",
      authGroup: "Staff",
      signInSites: ["idp.example"],
      dtls: true,
    };
    const files = { clientCertificate: "CERT", clientKey: "KEY" };
    expect(section("Fortinet", filled, files)).toEqual({
      port: 443,
      signIn: "password",
    });
    expect(
      section("AnyConnect", { ...filled, signIn: "browser" }, files),
    ).toEqual({
      port: 443,
      signIn: "browser",
      path: "staff",
      authGroup: "Staff",
      signInSites: ["idp.example"],
      dtls: true,
    });
  });

  it("edits a group and path for AnyConnect only", () => {
    const fields = (protocol: Protocol, dtls = true) =>
      renderToStaticMarkup(
        <RemoteAccessFields
          settings={{
            remoteProtocol: protocol,
            server: "vpn.example.com",
            dnsServers: [],
            mtu: null,
            remoteId: null,
            port: 443,
            certificateSha256: null,
            openconnect: { ...emptyDraft().openconnect, publicKeyPin: pin },
          }}
          dns=""
          busy={false}
          dtls={dtls}
          onChange={() => {}}
          onDns={() => {}}
        />,
      );
    for (const label of ["Group", "Path", "DTLS"]) {
      expect(fields("AnyConnect")).toContain(label);
      expect(fields("GlobalProtect")).not.toContain(label);
    }
    const withoutDtls = fields("AnyConnect", false);
    expect(withoutDtls).toContain("Group");
    expect(withoutDtls).not.toContain("DTLS");
    expect(fields("GlobalProtect")).toContain(pin);
    expect(fields("AnyConnect")).not.toContain("Sign-in sites");
  });
});

describe("remote-access connect", () => {
  it("asks for a one-time code only when the profile needs one", () => {
    expect(render(options("AnyConnect"))).not.toContain("One-time code");
    const code = render(options("GlobalProtect", { requiresCode: true }));
    expect(code).toContain("One-time code");
    expect(code).toContain("Untested");
    expect(code).toContain("All IPv4 and IPv6 traffic");
  });

  it("routes IPv6 only where it is carried", () => {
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

  it("offers IPv6 where it is carried and asks for credentials and lookup consent", () => {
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
    const signIn = { legacyCrypto: false, webSignIn: { sites: [] } };
    expect(protocolTags({ protocol: "AnyConnect", ...signIn })).toEqual([
      "Browser sign-in",
      "Untested",
    ]);
    expect(
      protocolTags({ protocol: "AnyConnect", legacyCrypto: false }),
    ).toEqual([]);
    expect(
      protocolTags({ protocol: "AnyConnect", legacyCrypto: true }),
    ).toEqual(["Legacy crypto"]);
    expect(protocolTags({ protocol: "Fortinet", legacyCrypto: false })).toEqual(
      ["Untested"],
    );
    const ipsec = { protocol: "L2TP" as const, sharedKey: true };
    expect(protocolTags({ ...ipsec, legacyCrypto: true })).toEqual([
      "Shared key",
      "Legacy crypto",
    ]);
    expect(protocolTags({ ...ipsec, legacyCrypto: false })).toEqual([
      "Shared key",
    ]);
    expect(protocolTags({ protocol: "IKEv2", legacyCrypto: true })).toEqual([
      "Legacy crypto",
    ]);
    expect(protocolTags({ protocol: "OpenVPN", legacyCrypto: true })).toEqual(
      [],
    );
  });
});

describe("IKEv2 settings that a phone's own client does not take", () => {
  const show = (phone: boolean, field: React.ReactNode) =>
    renderToStaticMarkup(
      <PhoneContext.Provider value={phone}>{field}</PhoneContext.Provider>,
    );

  it("are not in the form for a new server", () => {
    const form = (
      <RemoteAccessForm
        busy={false}
        error=""
        protocols={["IKEv2", "SSTP"]}
        dtls={false}
        onBack={() => {}}
        onContinue={() => {}}
      />
    );
    for (const text of [
      'value="certificate"',
      "DNS servers",
      "Legacy algorithms",
    ]) {
      expect(show(true, form)).not.toContain(text);
      expect(show(false, form)).toContain(text);
    }
  });

  it("can only be removed from a saved profile", () => {
    const fields = (dns: string) => (
      <RemoteAccessFields
        settings={{
          remoteProtocol: "IKEv2",
          server: "vpn.example.com",
          dnsServers: [],
          mtu: null,
          remoteId: null,
          port: null,
          certificateSha256: null,
          openconnect: null,
        }}
        dns={dns}
        busy={false}
        dtls={false}
        onChange={() => {}}
        onDns={() => {}}
      />
    );
    expect(show(true, fields(""))).not.toContain("DNS servers");
    expect(show(true, fields("10.8.0.1"))).toContain("DNS servers");
    expect(show(false, fields(""))).toContain("DNS servers");
    expect(show(true, fields(""))).toContain('min="1280"');
    expect(show(false, fields(""))).toContain('min="576"');
  });
});
