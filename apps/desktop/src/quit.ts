import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { isDesktop } from "./bridge";
import type { RuntimeStatus } from "./bindings/models";

export const desktopQuit = {
  request: (): Promise<string | null> => invoke("request_desktop_quit"),
  cancel: (token: string): Promise<void> =>
    invoke("cancel_desktop_quit", { token }),
  confirm: (token: string): Promise<void> =>
    invoke("confirm_desktop_quit", { token }),
};

export function watchQuit(
  requested: (token: string) => void,
  failed: () => void,
): () => void {
  if (!isDesktop()) return () => {};
  let active = true;
  let revision = 0;
  let unlisten: UnlistenFn | undefined;
  const receive = (token: unknown) => {
    if (
      active &&
      typeof token === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
        token,
      )
    ) {
      revision++;
      requested(token);
    }
  };
  void (async () => {
    try {
      unlisten = await listen<string>(
        "desktop-quit-requested",
        (event) => receive(event.payload),
        { target: { kind: "WebviewWindow", label: "main" } },
      );
      if (!active) {
        unlisten();
        return;
      }
      const pending = await invoke<string | null>("pending_desktop_quit");
      if (revision === 0) receive(pending);
    } catch {
      if (active) failed();
    }
  })();
  return () => {
    active = false;
    unlisten?.();
  };
}

/** Describe controller ownership, without promising that a tunnel stays healthy. */
export function quitMessage(status: RuntimeStatus | null): string {
  const connection = status?.controllerReachable ? status.connection : null;
  if (!connection)
    return "Connection status is unavailable. The controller may still have an active session or retained traffic protection. Quitting closes the desktop only; reopen MasterVPN to check or restore networking.";
  if (
    connection.phase === "awaitingAuthentication" &&
    connection.protection === "blocking" &&
    !connection.cleanupRequired &&
    connection.session
  )
    return "The VPN is waiting for your authentication response. Quitting leaves the controller waiting until the challenge expires; selected traffic remains blocked while protection is retained. Stay to answer or cancel the connection.";
  if (
    connection.cleanupRequired ||
    connection.protection === "blocking" ||
    connection.protection === "degraded"
  )
    return "The controller retains this session's network settings. Traffic may remain blocked after quitting. Stay and use the connection controls if you want to release them.";
  if (connection.session)
    return connection.phase === "disconnecting"
      ? "The controller is still removing this session's network settings. It will continue cleanup after the desktop quits. Stay to verify that networking is restored."
      : "The controller will continue managing this VPN session after the desktop quits, including connection attempts and retries. Stay and use Disconnect or Cancel connection if you want to end it.";
  if (connection.phase === "disconnected" && connection.protection === "off")
    return "The controller currently reports no active VPN session or retained traffic protection.";
  return "The controller has not confirmed that networking is restored. Quitting closes the desktop only; stay to check the connection and traffic protection.";
}
