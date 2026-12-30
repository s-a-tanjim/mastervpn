import { describe, expect, it } from "vitest";
import { NO_DNS_ROUTES } from "./routing-plan";
import { buttonTag, roleTags } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { OpenVpnConnect } from "./OpenVpnConnect";
import type { OpenVpnConnectionOptions } from "./bindings/models";

const options: OpenVpnConnectionOptions = {
  profile: {
    id: "profile",
    name: "Office",
    revision: 2,
    storage: "session",
    summary: {
      protocol: "OpenVPN",
      addresses: [],
      endpoints: ["192.0.2.1:1194 (udp)"],
      dnsServers: [],
      routes: [],
      routing: "serverAssigned",
      peerCount: 0,
      legacyCrypto: false,
      warnings: [],
    },
  },
  remotes: [
    {
      endpoint: "vpn.example.com:1194",
      transport: "udp",
      requiresBootstrapDns: true,
    },
    {
      endpoint: "192.0.2.1:1194",
      transport: "udp",
      requiresBootstrapDns: false,
    },
  ],
  proxy: null,
  requiresPassword: true,
  staticChallenge: null,
  savedUsername: null,
};

describe("OpenVPN connection review", () => {
  it("does not start a map that the controller would not follow", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={options}
        routing={{
          destinations: null,
          domains: null,
          unsupported: "dnsRoutes",
        }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="map" selected=""');
    expect(html).toContain("DNS routes unsupported");
    expect(buttonTag(html, "Connect")).toContain('disabled=""');
  });

  it("labels and escapes the profile prompt, obeys echo, and explains single-attempt cleanup", () => {
    for (const echo of [true, false]) {
      const html = renderToStaticMarkup(
        <OpenVpnConnect
          options={{
            ...options,
            requiresPassword: false,
            staticChallenge: {
              prompt: '<a href="https://invalid">Code</a>',
              echo,
            },
          }}
          dns={{
            split: true,
            blockAppDns: true,
            servers: [],
            ...NO_DNS_ROUTES,
          }}
          otherVpns={[]}
          features={[]}
          unavailable=""
          onClose={() => {}}
          onConnect={async () => null}
        />,
      );
      expect(html).toContain("Profile challenge");
      expect(html).toContain("prompt comes from the imported profile");
      expect(html).toContain("&lt;a href=");
      expect(html).not.toContain('<a href="https://invalid">');
      expect(html).toContain(`type="${echo ? "text" : "password"}"`);
      expect(html).toContain("Automatic retry is disabled");
      expect(html).toContain("fresh response");
    }
  });
  it("ticks the hostname lookup to begin with and explains DNS before protection", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={options}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    for (const text of [
      "Traffic to protect",
      "All IPv4 and IPv6 traffic",
      "All IPv4 traffic",
      "If yours assigns only IPv4, choose All IPv4 traffic.",
      "Selected destinations",
      "Credentials",
      "Username",
      "Password",
      "not saved to the profile",
      "restore networking",
    ])
      expect(html).toContain(text);
    expect(html).toContain('value="0" selected=""');
    const [approval, lan] = roleTags(html, "checkbox");
    // The lookup a hostname needs is ticked to begin with; LAN access is not.
    expect(approval).toContain('aria-checked="true"');
    expect(lan).toContain('aria-checked="false"');
    expect(roleTags(html, "checkbox")).toHaveLength(2);
    expect(html).toContain("Allow system DNS lookup for this connection");
    expect(html).toContain("traffic protection is off");
    expect(html).toContain("retries and authentication replies");
    expect(buttonTag(html, "Connect")).not.toContain('disabled=""');
    expect(html).toContain('type="password"');
    expect(html).not.toContain("BEGIN");
    expect(html).not.toContain('value="synthetic');
  });
  it("numeric server selection needs no DNS approval", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={{ ...options, remotes: options.remotes.slice(1) }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(roleTags(html, "checkbox")).toHaveLength(1);
    expect(html).toContain("Allow access to my local network");
    const connect = buttonTag(html, "Connect");
    expect(connect).toContain('data-variant="default"');
    expect(connect).not.toContain('disabled=""');
  });
  it("omits unused credential entry and disables submit when controller availability changes", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={{ ...options, requiresPassword: false }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable="Controller unavailable"
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    // A profile that signs in with its certificate asks for nothing.
    expect(html).not.toContain("certificate");
    expect(html).not.toContain('type="password"');
    expect(html).not.toContain("Credentials");
    expect(buttonTag(html, "Connect")).toContain('disabled=""');
    expect(html).toContain('role="alert">Controller unavailable');
  });
});

describe("OpenVPN remembered credentials", () => {
  const kept = {
    ...options,
    remotes: options.remotes.slice(1),
    profile: { ...options.profile, storage: "keychain" as const },
  };
  it("offers to remember only for a keychain profile", () => {
    const session = renderToStaticMarkup(
      <OpenVpnConnect
        options={options}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(session).not.toContain("Remember username and password");
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={kept}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain("Remember username and password");
    expect(html).not.toContain("not saved to the profile");
    const [, remember] = roleTags(html, "checkbox");
    expect(remember).toContain('aria-checked="false"');
    expect(html).not.toContain('placeholder="Saved"');
    expect(html).toMatch(/aria-label="Show password" aria-pressed="false"/);
  });
  it("fills the saved username and lets the saved password stand", () => {
    const html = renderToStaticMarkup(
      <OpenVpnConnect
        options={{ ...kept, savedUsername: "synthetic-user" }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    expect(html).toContain('value="synthetic-user"');
    expect(html).toContain('placeholder="Saved"');
    const password = html.match(/<input[^>]*type="password"[^>]*>/)![0];
    expect(password).not.toContain("required");
    const [, remember] = roleTags(html, "checkbox");
    expect(remember).toContain('aria-checked="true"');
  });
});

describe("OpenVPN servers and proxy", () => {
  const render = (changed: Partial<OpenVpnConnectionOptions>) =>
    renderToStaticMarkup(
      <OpenVpnConnect
        options={{ ...options, ...changed }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
  const profile = (
    summary: Partial<OpenVpnConnectionOptions["profile"]["summary"]>,
  ) => ({
    ...options.profile,
    storage: "keychain" as const,
    summary: { ...options.profile.summary, ...summary },
  });
  it("leaves a random server to the controller, with the lookup any of them can need", () => {
    const html = render({ profile: profile({ randomServer: true }) });
    expect(html).toContain('value="random" selected="">Random');
    expect(html).toContain("Allow system DNS lookup for this connection");
    expect(render({})).not.toContain('value="random"');
  });
  it("asks for the proxy's own sign-in and the lookup of its name alone", () => {
    const proxy = {
      endpoint: "proxy.example.com:3128",
      requiresBootstrapDns: true,
      requiresPassword: true,
      savedUsername: "proxy-user",
    };
    const html = render({
      profile: profile({
        proxy: { endpoint: proxy.endpoint, basicAuth: true },
      }),
      remotes: options.remotes.slice(1),
      proxy,
      requiresPassword: false,
    });
    expect(html).toContain("The proxy name is looked up");
    expect(html).toContain("Basic proxy auth");
    expect(html).toContain("Proxy password");
    expect(html).toContain('value="proxy-user"');
    expect(html.match(/type="password"/g)).toHaveLength(1);
    expect(html).toContain("Remember username and password");
    const open = render({
      proxy: {
        ...proxy,
        requiresBootstrapDns: false,
        requiresPassword: false,
        savedUsername: null,
      },
      remotes: options.remotes.slice(1),
      requiresPassword: false,
    });
    expect(open).toContain("proxy.example.com:3128");
    expect(open).not.toContain("Credentials");
    expect(open).not.toContain("Allow system DNS lookup");
  });
});

describe("OpenVPN legacy encryption reminder", () => {
  it("appears only for a profile whose user allowed legacy encryption", () => {
    const render = (legacyCrypto: boolean) =>
      renderToStaticMarkup(
        <OpenVpnConnect
          options={{
            ...options,
            profile: {
              ...options.profile,
              summary: { ...options.profile.summary, legacyCrypto },
            },
          }}
          dns={{
            split: true,
            blockAppDns: true,
            servers: [],
            ...NO_DNS_ROUTES,
          }}
          otherVpns={[]}
          features={[]}
          unavailable=""
          onClose={() => {}}
          onConnect={async () => null}
        />,
      );
    expect(render(true)).toContain(">Legacy encryption</span>");
    expect(render(true)).toContain("AES-CBC");
    expect(render(false)).not.toContain("Legacy encryption");
  });
});
