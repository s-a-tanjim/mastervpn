import { listen } from "@tauri-apps/api/event";
import { isDesktop } from "./bridge";

/**
 * Calls `listener` when the controller's status or this computer's network
 * changed, at least every 30 seconds (controller_watch.rs), and when the
 * window gains focus.
 */
export function onDesktopChange(listener: () => void): () => void {
  if (!isDesktop()) return () => {};
  const notify = () => listener();
  window.addEventListener("focus", notify);
  const listening = listen("desktop-changed", notify, {
    target: { kind: "WebviewWindow", label: "main" },
  });
  // Without events, focus still calls it.
  listening.catch(() => {});
  return () => {
    window.removeEventListener("focus", notify);
    listening.then((unlisten) => unlisten()).catch(() => {});
  };
}
