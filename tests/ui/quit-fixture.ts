import type { Page } from "@playwright/test";
import type {
  AutoConnectCandidate,
  AutoConnectInput,
  AutoConnectSettings,
  NetworkState,
  TrayAction,
} from "../../apps/desktop/src/bindings/models";

type NativeEvent = { event: string; id: number; payload: string | null };
declare global {
  interface Window {
    __QUIT__: {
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
      /** What the desktop sends after a status change and every 30 s. */
      wake: () => void;
      confirmed: number;
      cancelled: number;
      failConfirm: boolean;
    };
  }
}

/** Desktop event delivery and quit arguments only; never a native process exit. */
export async function quitFixture(page: Page) {
  await page.addInitScript(() => {
    let nextId = 0;
    const callbacks = new Map<
      number,
      (event: { event: string; id: number; payload: string | null }) => void
    >();
    const listeners = new Map<number, string>();
    let pending: string | null = null;
    let pendingTray: TrayAction | null = null;
    const state = {
      closeToTray: true as boolean | null,
      failCloseToTray: false,
      openAtLogin: false,
      autoConnect: null as AutoConnectSettings | null,
      serverNames: [] as string[],
      candidates: [] as AutoConnectCandidate[],
      network: {
        generation: 1,
        name: "Cafe",
        recognised: true,
        trusted: false,
        trustedNetworks: [],
      } as NetworkState,
      surfaced: 0,
      wake: () => {
        for (const [id, event] of listeners)
          if (event === "desktop-auto-connect")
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
          "notify_auto_connect_failed",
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
              "desktop-auto-connect",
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
        if (command === "notify_auto_connect_failed") return;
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
  });
}
