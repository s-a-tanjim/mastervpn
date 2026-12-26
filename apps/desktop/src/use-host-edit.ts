import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { HostEditPreview, HostEditState } from "./bindings/models";
import { backend, errorMessage } from "./bridge";
import { onDesktopChange } from "./desktop-changes";
import {
  changeOf,
  draftOf,
  placeProblems,
  type ConnectionDraft,
  type DraftChange,
  type ProblemPlace,
} from "./host-edit";

/** What the controller last said, and when it was heard. */
type Heard = { state: HostEditState; at: number };

/** A failure, shown beside the buttons that caused it. */
type EditError = { at: "head" | "foot"; text: string };

const left = (seconds: number, at: number, now: number) =>
  Math.max(0, seconds - Math.floor((now - at) / 1000));

/**
 * Editing this computer's connections. The controller decides everything;
 * this keeps the drafts and counts its times down between answers.
 */
export function useHostEdit(enabled: boolean) {
  const [heard, setHeard] = useState<Heard | null>(null);
  const [now, setNow] = useState(() => performance.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<EditError | null>(null);
  const [drafts, setDrafts] = useState<Record<string, ConnectionDraft>>({});
  const [review, setReview] = useState<HostEditPreview | null>(null);
  const [refused, setRefused] = useState<ProblemPlace[]>([]);
  /** Counts commands, so that a read begun before one is dropped. */
  const commands = useRef(0);

  const hear = useCallback((state: HostEditState | null) => {
    const at = performance.now();
    setNow(at);
    setHeard(state && { state, at });
    if (!state) setReview(null);
  }, []);

  const refresh = useCallback(async () => {
    const before = commands.current;
    const state = await backend.hostEditState().catch(() => null);
    if (commands.current === before) hear(state);
  }, [hear]);

  useEffect(() => {
    if (!enabled) return;
    void refresh();
    return onDesktopChange(() => void refresh());
  }, [enabled, refresh]);

  const active = enabled ? heard : null;
  const seconds = active
    ? left(active.state.unlockedSeconds, active.at, now)
    : 0;
  const pending = active?.state.pending
    ? {
        id: active.state.pending.id,
        seconds: left(active.state.pending.seconds, active.at, now),
      }
    : null;
  const over = active !== null && (seconds === 0 || pending?.seconds === 0);
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => {
      setNow(performance.now());
      // Locked or reverted by now: only the controller knows.
      if (over) void refresh();
    }, 1000);
    return () => clearInterval(timer);
  }, [active, over, refresh]);

  /** Runs one command at a time; its answer replaces the state. */
  const run = async <T>(
    at: EditError["at"],
    command: () => Promise<T>,
    done: (answer: T) => void,
  ) => {
    commands.current += 1;
    setBusy(true);
    setError(null);
    try {
      done(await command());
    } catch (failure) {
      setError({ at, text: errorMessage(failure) });
      // It may have changed something all the same.
      void refresh();
    } finally {
      setBusy(false);
    }
  };

  const connections = useMemo(
    () => active?.state.connections ?? [],
    [active?.state.connections],
  );
  const changes = useMemo(
    () =>
      new Map<string, DraftChange>(
        connections.flatMap((connection) => {
          const draft = drafts[connection.id];
          const change = draft && changeOf(connection, draft);
          return change?.change ? [[connection.id, change] as const] : [];
        }),
      ),
    [connections, drafts],
  );
  const invalid = [...changes.values()].flatMap(({ problems }) => problems);

  return {
    /** Null while editing is locked. */
    state: active?.state ?? null,
    seconds,
    pending,
    busy,
    error,
    review,
    problems: invalid.length > 0 ? invalid : refused,
    /** Whether there is something to review. */
    edited: changes.size > 0 && invalid.length === 0,
    draft: (id: string) => {
      const connection = connections.find((item) => item.id === id)!;
      return drafts[id] ?? draftOf(connection);
    },
    change: (id: string, draft: ConnectionDraft) => {
      setRefused([]);
      setDrafts((current) => ({ ...current, [id]: draft }));
    },
    unlock: () => run("head", backend.unlockHostNetwork, hear),
    lock: () => run("head", backend.lockHostNetwork, () => hear(null)),
    preview: () =>
      run(
        "foot",
        () =>
          backend.previewHostNetwork(
            [...changes.values()].map(({ change }) => change!),
          ),
        (preview) => {
          if (!preview) hear(null);
          else if (preview.review) setReview(preview);
          else {
            setRefused(placeProblems(preview.problems, changes));
            // The same settings, spelled differently.
            if (preview.problems.length === 0) setDrafts({});
          }
        },
      ),
    back: () => setReview(null),
    apply: (review: string) =>
      run(
        "foot",
        async () => {
          // A review applies once, whatever comes of it.
          setReview(null);
          return backend.applyHostNetwork(review);
        },
        (state) => {
          if (state) setDrafts({});
          hear(state);
        },
      ),
    keep: (id: string) => run("foot", () => backend.keepHostNetwork(id), hear),
    revert: (id: string) =>
      run("foot", () => backend.revertHostNetwork(id), hear),
    restore: () =>
      run("head", backend.restoreHostNetwork, (state) => {
        if (state) setDrafts({});
        hear(state);
      }),
  };
}

export type HostEditing = ReturnType<typeof useHostEdit>;
