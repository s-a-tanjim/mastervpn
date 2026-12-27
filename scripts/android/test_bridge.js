// Stands in for the app behind its window, for test_webview.py: the commands of the real one that the
// smoke test meets, and a session that does what the test tells it. Runs before the page's own scripts.
(() => {
  const session = { phase: "disconnected", protection: "off", failure: null, id: null };
  const smoke = { session, profiles: [], previews: [], connections: [], refuses: null, invoked: [] };
  window.__SMOKE__ = smoke;
  window.isTauri = true;
  const summary = {
    protocol: "WireGuard", addresses: ["198.51.100.2/32"], endpoints: ["10.0.2.2:51820"], dnsServers: ["198.51.100.1"],
    routes: ["0.0.0.0/0"], peerCount: 1, routing: "full", warnings: [], legacyCrypto: false,
  };
  const status = () => ({
    platform: "android", version: "test", controllerAvailable: true, controllerReachable: true,
    supportedProtocols: ["WireGuard", "OpenVPN", "SSTP"], unavailableProtocols: [],
    supportedFeatures: ["appRules", "nameRules", "splitDns", "blockAppDns", "dnsRoutes"],
    appRules: null, lockdown: null, checks: [], message: "",
    connection: {
      phase: session.phase, protection: session.protection, failure: session.failure,
      session: session.id && { id: session.id, profileId: smoke.profiles[0].id, profileRevision: 1 },
      sequence: "1", cleanupRequired: false, retryCount: 0, statistics: null, routing: null,
      history: { events: [], truncated: false },
    },
  });
  const commands = {
    runtime_status: status,
    profile_storage_status: () => false,
    always_on_vpn: () => "unknown",
    system_start: () => ({ refused: null, paused: false }),
    saved_settings: () => null,
    save_settings: () => null,
    list_apps: () => [],
    list_profiles: () => structuredClone(smoke.profiles),
    controller_logs: () => ({ records: [], next: "0", missed: false, more: false }),
    direct_network: () => ({ interface: "wlan0", address: "10.0.2.16", gateway: "10.0.2.2" }),
    preview_import: ({ content }) => {
      smoke.previews.push(content);
      return { kind: "ready", preview: { token: "test-token", summary, serverChecks: [], ignored: [], proxySignIn: null } };
    },
    save_import: ({ name }) => {
      const profile = { id: crypto.randomUUID(), name, storage: "keychain", revision: 1, summary };
      smoke.profiles.push(profile);
      return structuredClone(profile);
    },
    delete_profile: ({ id }) => { smoke.profiles = smoke.profiles.filter((profile) => profile.id !== id); },
    wireguard_connection_options: () => ({ profile: structuredClone(smoke.profiles[0]), requiresBootstrapDns: false }),
    connect_profile: ({ input }) => {
      if (smoke.refuses) throw smoke.refuses;
      smoke.connections.push(input);
      Object.assign(session, { phase: "connected", protection: "enforcing", id: crypto.randomUUID() });
      return status();
    },
    disconnect_session: ({ sessionId }) => {
      if (sessionId !== session.id) throw "Another session.";
      Object.assign(session, { phase: "disconnected", protection: "off", failure: null, id: null });
      return status();
    },
  };
  let callbacks = 0;
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" }, currentWebview: { windowLabel: "main", label: "main" } },
    transformCallback: () => ++callbacks,
    invoke: async (command, input = {}) => {
      smoke.invoked.push(command);
      return commands[command] ? (commands[command](input) ?? null) : null;
    },
  };
})();
