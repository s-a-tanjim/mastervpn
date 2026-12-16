import type { Page } from "@playwright/test";
import type { TrayAction } from "../../apps/desktop/src/bindings/models";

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
            !["desktop-quit-requested", "desktop-tray-action"].includes(
              String(args.event),
            ) ||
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
