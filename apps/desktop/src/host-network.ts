import { useEffect, useState } from "react";
import type { HostNetwork } from "./bindings/models";
import { backend } from "./bridge";
import { onDesktopChange } from "./desktop-changes";

/**
 * Reads this computer's network now and after every change, and tells
 * `onRead` when it is not what it was. One read runs at a time.
 */
export function watchHostNetwork(
  read: () => Promise<HostNetwork | null>,
  changes: (listener: () => void) => () => void,
  onRead: (host: HostNetwork | null) => void,
): () => void {
  let stopped = false;
  let running = false;
  let again = false;
  let last: string | null = null;
  const refresh = async () => {
    again = true;
    if (running) return;
    running = true;
    while (again && !stopped) {
      again = false;
      const host = await read().catch(() => null);
      const text = JSON.stringify(host);
      if (stopped || text === last) continue;
      last = text;
      onRead(host);
    }
    running = false;
  };
  const unlisten = changes(() => void refresh());
  void refresh();
  return () => {
    stopped = true;
    unlisten();
  };
}

/** Null until it is read, and where it cannot be. */
export function useHostNetwork(): HostNetwork | null {
  const [host, setHost] = useState<HostNetwork | null>(null);
  useEffect(
    () => watchHostNetwork(backend.hostNetwork, onDesktopChange, setHost),
    [],
  );
  return host;
}
