import { describe, expect, it } from "vitest";
import { NO_DNS_ROUTES } from "./routing-plan";
import { buttonTag, roleTags } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { WireGuardConnect } from "./WireGuardConnect";
import type { WireGuardConnectionOptions } from "./bindings/models";

const options: WireGuardConnectionOptions = {
  requiresBootstrapDns: true,
  profile: {
    id: "profile",
    name: "Office",
    revision: 3,
    storage: "session",
    summary: {
      protocol: "WireGuard",
      routing: "full",
      peerCount: 1,
      endpoints: ["<script>endpoint</script>"],
      addresses: [],
      routes: [],
      dnsServers: [],
      legacyCrypto: false,
      warnings: [],
    },
  },
};

describe("WireGuard bootstrap DNS review", () => {
  it("reviews numeric profiles without DNS consent and explains independent routing and global DNS", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={{ ...options, requiresBootstrapDns: false }}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    // Only the local network choice, off unless chosen for this profile.
    const [lan] = roleTags(html, "checkbox");
    expect(roleTags(html, "checkbox")).toHaveLength(1);
    expect(lan).toContain('aria-checked="false"');
    expect(html).toContain("Allow access to my local network");
    const connect = buttonTag(html, "Connect");
    expect(connect).toContain('data-variant="default"');
    expect(connect).not.toContain('disabled=""');
    expect(html).toContain('value="profile" selected=""');
    expect(html).toContain("Selected destinations");
    expect(html).toContain("Peers allow");
    // A profile without DNS servers says so.
    expect(html).toMatch(/>DNS<\/dt><dd[^>]*>None<\/dd>/);
    expect(html).not.toContain("must be inside the selected routes");
    expect(html).not.toContain("this is not split DNS");
    expect(html).not.toContain("traffic protection is off");
  });
  it("ticks the lookup to begin with and explains the unprotected lookup and pinned retry addresses", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={options}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable=""
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    const [, approval] = roleTags(html, "checkbox");
    expect(approval).toContain('aria-checked="true"');
    expect(roleTags(html, "checkbox")).toHaveLength(2);
    expect(buttonTag(html, "Connect")).not.toContain('disabled=""');
    expect(html).toContain("traffic protection is off");
    expect(html).toContain("stays fixed for this session and its retries");
    expect(html).toContain("&lt;script&gt;endpoint&lt;/script&gt;");
    expect(html).not.toContain("<script>");
  });
  it("keeps cancellation available when controller capability disappears", () => {
    const html = renderToStaticMarkup(
      <WireGuardConnect
        options={options}
        dns={{ split: true, blockAppDns: true, servers: [], ...NO_DNS_ROUTES }}
        otherVpns={[]}
        features={[]}
        unavailable="Controller unavailable"
        onClose={() => {}}
        onConnect={async () => null}
      />,
    );
    for (const checkbox of roleTags(html, "checkbox"))
      expect(checkbox).toContain('disabled=""');
    expect(html).toContain('role="alert">Controller unavailable');
    expect(buttonTag(html, "Cancel")).not.toContain('disabled=""');
  });
});
