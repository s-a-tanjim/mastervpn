import { useCallback, useEffect, useRef, useState } from "react";
import type { AutoConnectSettings } from "./bindings/models";
import { backend, type ConnectInput, type SystemStart } from "./bridge";
import { onDesktopChange } from "./desktop-changes";

/**
 * The profile that a phone's system connects by itself, without this window:
 * the window leaves it the request, made from what only the window knows.
 */
export function useSystemStart(
  phone: boolean,
  request: (settings: AutoConnectSettings) => ConnectInput | null | undefined,
  onError: (error: unknown) => void,
) {
  const [settings, setSettings] = useState<AutoConnectSettings | null>(null);
  const [state, setState] = useState<SystemStart | null>(null);
  /** The request that the system has, or is being given. */
  const left = useRef<string | null>(null);
  /** The one it did not take. It is left again at the next change. */
  const [failed, setFailed] = useState<string | null>(null);
  const reported = useRef<string | null>(null);
  const report = useRef(onError);
  report.current = onError;

  const readState = useCallback(
    () => backend.systemStart().then(setState, () => setState(null)),
    [],
  );
  const reload = useCallback(async () => {
    if (!phone) return;
    setSettings(await backend.autoConnectSettings());
    await readState();
  }, [phone, readState]);

  useEffect(() => {
    // Nothing is chosen, as far as this window can tell.
    void reload().catch(() => {});
  }, [reload]);

  // Undefined until the controller has said what it can do.
  const wanted = settings && request(settings);
  const text =
    settings && wanted !== undefined
      ? JSON.stringify([settings.profileId, wanted])
      : null;
  useEffect(() => {
    if (!text || text === left.current || text === failed) return;
    const [profileId, input] = JSON.parse(text) as [
      string,
      ConnectInput | null,
    ];
    left.current = text;
    backend.prepareSystemStart(profileId, input).then(
      () => {
        reported.current = null;
        void readState();
      },
      (error) => {
        // Another one can have followed it.
        if (left.current !== text) return;
        left.current = null;
        setFailed(text);
        if (reported.current !== text) report.current(error);
        reported.current = text;
      },
    );
    // `settings` too: the same choice made again is to be left again.
  }, [text, settings, failed, readState]);

  useEffect(() => {
    if (failed) return onDesktopChange(() => setFailed(null));
  }, [failed]);

  /** The choice changed: what was left for the last one is gone. */
  const change = async (saved: Promise<AutoConnectSettings | null>) => {
    const settings = await saved;
    left.current = null;
    reported.current = null;
    setFailed(null);
    setSettings(settings);
    await readState();
  };

  return { settings, state, reload, readState, change };
}
