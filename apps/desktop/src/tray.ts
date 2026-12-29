import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { isDesktop } from "./bridge";
import type {
  ProfileRecord,
  RuntimeStatus,
  TrayAction,
} from "./bindings/models";
import { authenticationSession, connectionControl } from "./connection";

export type PauseAction = Extract<TrayAction, { type: "pauseLockdown" }>;

/** Drain each native intent once; neither reloads nor repeated events replay it. */
export function watchTray(
  action: (value: TrayAction) => void,
  failed: () => void,
): () => void {
  if (!isDesktop()) return () => {};
  let active = true,
    reading = false,
    again = false;
  let unlisten: UnlistenFn | undefined;
  async function drain() {
    if (!active) return;
    if (reading) {
      again = true;
      return;
    }
    reading = true;
    try {
      do {
        again = false;
        const request = await invoke<TrayAction | null>("take_tray_action");
        if (active && request) action(request);
      } while (active && again);
    } catch {
      if (active) failed();
    } finally {
      reading = false;
    }
  }
  void (async () => {
    try {
      unlisten = await listen(
        "desktop-tray-action",
        () => {
          void drain();
        },
        { target: { kind: "WebviewWindow", label: "main" } },
      );
      if (!active) {
        unlisten();
        return;
      }
      await drain();
    } catch {
      if (active) failed();
    }
  })();
  return () => {
    active = false;
    unlisten?.();
  };
}

export function validateTrayAction(
  action: TrayAction,
  status: RuntimeStatus | null,
  profiles: ProfileRecord[],
): void {
  if (!status?.controllerReachable)
    throw new Error("Refresh controller status before using this tray action.");
  if (action.type === "connect") {
    const profile = profiles.find((p) => p.id === action.profileId);
    if (!profile || profile.revision !== action.profileRevision)
      throw new Error(
        "This profile changed. Select it again before connecting.",
      );
    if (status?.connection?.session)
      throw new Error(
        "A controller session is already active. Review it before connecting again.",
      );
    const control = connectionControl(
      status,
      true,
      false,
      profile.summary.protocol,
    );
    if (control.disabled) throw new Error(control.reason);
    if (
      !status?.controllerReachable ||
      status.connection?.phase !== "disconnected" ||
      status.connection.protection !== "off" ||
      status.connection.cleanupRequired
    )
      throw new Error(
        "The controller has not confirmed an idle connection. Review its current status.",
      );
  } else if (action.type === "pauseLockdown") {
    if (!status.lockdown?.enabled || status.connection?.session)
      throw new Error(
        "Traffic is no longer blocked by MasterVPN. Review its current status.",
      );
  } else {
    if (status?.connection?.session?.id !== action.sessionId)
      throw new Error(
        "The controller session changed. Review its current status.",
      );
    if (action.type === "authentication") {
      if (authenticationSession(status) !== action.sessionId)
        throw new Error(
          "This session is no longer waiting for authentication.",
        );
    } else {
      const control = connectionControl(status, false, false);
      if (control.disabled) throw new Error(control.reason);
    }
  }
}
