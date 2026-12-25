import type { Page } from "@playwright/test";
import type {
  AutoConnectCandidate,
  AutoConnectInput,
  AutoConnectSettings,
  KnownVpn,
  NetworkState,
  RuntimeStatus,
  TrayAction,
} from "../../apps/desktop/src/bindings/models";

/** What a runtime status says of the platform and its controller. */
export type Host = Pick<
  RuntimeStatus,
  "platform" | "supportedProtocols" | "supportedFeatures"
>;
/** A phone's controller runs in the app and builds none of the features. */
export const PHONE: Host = {
  platform: "android",
  supportedProtocols: ["WireGuard", "SSTP"],
  supportedFeatures: [
    "appRules",
    "nameRules",
    "splitDns",
    "blockAppDns",
    "dnsRoutes",
  ],
};
export const IPHONE: Host = {
  ...PHONE,
  platform: "ios",
  supportedFeatures: [],
};

type NativeEvent = { event: string; id: number; payload: string | null };
declare global {
  interface Window {
    __QUIT__: {
      /** Absent on a desktop, whose specs each have their own. */
      host?: Host;
      register: (callback: (event: NativeEvent) => void) => number;
      handles: (command: string) => boolean;
      invoke: (command: string, args?: Record<string, unknown>) => unknown;
      request: () => string;
      tray: (action: TrayAction) => void;
      /** Null: no tray host, so the setting is not offered. */
      closeToTray: boolean | null;
      failCloseToTray: boolean;
      openAtLogin: boolean;
      autoConnect: AutoConnectSettings | null;
      /** Server names a newly marked profile looks up. */
      serverNames: string[];
      candidates: AutoConnectCandidate[];
      network: NetworkState;
      surfaced: number;
      /** The window is hidden to the tray. */
      hidden: boolean;
      /** The notifications auto-connect asked for. */
      notices: string[];
      knownVpns: KnownVpn[];
      /** What the desktop sends after a status change and every 30 s. */
      wake: () => void;
      confirmed: number;
      cancelled: number;
      failConfirm: boolean;
    };
  }
}

/** Desktop event delivery and quit arguments only; never a native process exit. */
export async function quitFixture(page: Page, host?: Host) {
  await page.addInitScript((host) => {
    const phone = host?.platform === "android" || host?.platform === "ios";
    let nextId = 0;
    const callbacks = new Map<
      number,
      (event: { event: string; id: number; payload: string | null }) => void
    >();
    const listeners = new Map<number, string>();
    let pending: string | null = null;
    let pendingTray: TrayAction | null = null;
    const state = {
      host,
      closeToTray: true as boolean | null,
      failCloseToTray: false,
      openAtLogin: false,
      autoConnect: null as AutoConnectSettings | null,
      serverNames: [] as string[],
      candidates: [] as AutoConnectCandidate[],
      network: {
        generation: 1,
        name: "Cafe",
        trustBlock: null,
        trusted: false,
        trustedNetworks: [],
      } as NetworkState,
      surfaced: 0,
      hidden: false,
      notices: [] as string[],
      knownVpns: [] as KnownVpn[],
      wake: () => {
        for (const [id, event] of listeners)
          if (event === "desktop-changed")
            callbacks.get(id)?.({ event, id, payload: null });
      },
      confirmed: 0,
      cancelled: 0,
      failConfirm: false,
      register: (
        callback: (event: {
          event: string;
          id: number;
          payload: string | null;
        }) => void,
      ) => {
        callbacks.set(++nextId, callback);
        return nextId;
      },
      handles: (command: string) =>
        [
          "plugin:event|listen",
          "plugin:event|unlisten",
          "pending_desktop_quit",
          "request_desktop_quit",
          "cancel_desktop_quit",
          "confirm_desktop_quit",
          "take_tray_action",
          "close_to_tray",
          "set_close_to_tray",
          "open_at_login",
          "set_open_at_login",
          "auto_connect_settings",
          "auto_connect_candidates",
          "set_auto_connect",
          "approve_auto_connect_lookup",
          "set_stay_off_trusted",
          "network_state",
          "trust_current_network",
          "forget_network",
          "surface_window",
          "notify_auto_connect",
          "window_hidden",
          "note_other_vpns",
          "set_other_vpn",
        ].includes(command),
      request: () => {
        pending ??= crypto.randomUUID();
        for (const [id, event] of listeners)
          if (event === "desktop-quit-requested")
            callbacks.get(id)?.({
              event: "desktop-quit-requested",
              id,
              payload: pending,
            });
        return pending;
      },
      tray: (action: TrayAction) => {
        pendingTray ??= structuredClone(action);
        for (const [id, event] of listeners)
          if (event === "desktop-tray-action")
            callbacks.get(id)?.({ event, id, payload: null });
      },
      invoke: (
        command: string,
        args: Record<string, unknown> = {},
      ): unknown => {
        if (command === "plugin:event|listen") {
          if (
            ![
              "desktop-quit-requested",
              "desktop-tray-action",
              "desktop-changed",
            ].includes(String(args.event)) ||
            JSON.stringify(args.target) !==
              JSON.stringify({ kind: "WebviewWindow", label: "main" })
          )
            throw new Error("Unexpected event subscription.");
          listeners.set(Number(args.handler), String(args.event));
          return Number(args.handler);
        }
        if (command === "plugin:event|unlisten") {
          listeners.delete(Number(args.eventId));
          return;
        }
        // On a phone these answer with nothing, or that there is no such thing.
        if (phone) {
          if (
            [
              "close_to_tray",
              "open_at_login",
              "pending_desktop_quit",
              "take_tray_action",
            ].includes(command)
          )
            return null;
          if (
            ![
              "window_hidden",
              "note_other_vpns",
              "auto_connect_settings",
              "auto_connect_candidates",
              "set_auto_connect",
              "approve_auto_connect_lookup",
            ].includes(command)
          )
            throw "Not available on a phone.";
        }
        if (command === "close_to_tray") return state.closeToTray;
        if (command === "set_close_to_tray") {
          if (state.failCloseToTray)
            throw new Error("The setting could not be saved.");
          if (typeof args.enabled !== "boolean")
            throw new Error("Unexpected close-to-tray value.");
          state.closeToTray = args.enabled;
          return;
        }
        if (command === "open_at_login") return state.openAtLogin;
        if (command === "set_open_at_login") {
          state.openAtLogin = args.enabled === true;
          return;
        }
        if (command === "auto_connect_candidates")
          return structuredClone(state.candidates);
        if (command === "set_auto_connect") {
          const input = args.input as AutoConnectInput | null;
          if (
            input &&
            Object.keys(input).sort().join() !==
              "allowLan,destinations,profileId,traffic"
          )
            throw new Error("Unexpected auto-connect choice.");
          const same =
            input && state.autoConnect?.profileId === input.profileId;
          state.autoConnect = input && {
            ...structuredClone(input),
            serverNames: state.serverNames,
            lookupApproved: same ? state.autoConnect!.lookupApproved : false,
            stayOffTrusted: state.autoConnect?.stayOffTrusted ?? false,
            knownVpns: [],
            block: null,
          };
        }
        if (command === "approve_auto_connect_lookup") {
          if (
            args.profileId !== state.autoConnect?.profileId ||
            JSON.stringify(args.names) !==
              JSON.stringify(state.autoConnect?.serverNames)
          )
            throw new Error("The server name changed.");
          state.autoConnect!.lookupApproved = true;
        }
        if (command === "set_stay_off_trusted")
          state.autoConnect!.stayOffTrusted = args.enabled === true;
        if (
          [
            "auto_connect_settings",
            "set_auto_connect",
            "approve_auto_connect_lookup",
            "set_stay_off_trusted",
          ].includes(command)
        )
          return structuredClone(state.autoConnect);
        if (command === "trust_current_network") {
          state.network.trusted = true;
          state.network.trustedNetworks.push({
            id: 1,
            name: state.network.name!,
          });
        }
        if (command === "forget_network") {
          state.network.trusted = false;
          state.network.trustedNetworks = [];
        }
        if (
          ["network_state", "trust_current_network", "forget_network"].includes(
            command,
          )
        )
          return structuredClone(state.network);
        if (command === "notify_auto_connect") {
          state.notices.push(String(args.notice));
          return;
        }
        if (command === "window_hidden") return state.hidden;
        if (command === "note_other_vpns") {
          const vpns = args.vpns as KnownVpn[];
          const added = vpns.filter(
            (vpn) =>
              !state.knownVpns.some(
                (known) =>
                  known.program === vpn.program &&
                  known.interface === vpn.interface,
              ),
          );
          state.knownVpns.push(...structuredClone(added));
          return structuredClone(added);
        }
        if (command === "set_other_vpn") {
          const vpn = args.vpn as KnownVpn;
          state.knownVpns = [
            ...state.knownVpns.filter(
              (known) => known.interface !== vpn.interface,
            ),
            structuredClone(vpn),
          ];
          return;
        }
        if (command === "surface_window") {
          state.surfaced++;
          return;
        }
        if (command === "pending_desktop_quit") return pending;
        if (command === "take_tray_action") {
          const action = pendingTray;
          pendingTray = null;
          return action;
        }
        if (command === "request_desktop_quit") return state.request();
        if (!pending || args.token !== pending)
          throw new Error("Stale quit confirmation.");
        if (command === "confirm_desktop_quit") {
          if (state.failConfirm)
            throw new Error(
              "A profile operation is still running. Wait for it to finish, then try quitting again.",
            );
          state.confirmed++;
        } else if (command === "cancel_desktop_quit") state.cancelled++;
        else throw new Error("Unexpected quit command.");
        pending = null;
      },
    };
    Object.defineProperty(window, "__QUIT__", { value: state });
    Object.defineProperty(window, "__TAURI_EVENT_PLUGIN_INTERNALS__", {
      value: {
        unregisterListener: (_event: string, id: number) => {
          listeners.delete(id);
          callbacks.delete(id);
        },
      },
    });
  }, host);
}
