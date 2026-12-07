import { useEffect, useRef, useState } from "react";
import { LoaderCircle } from "lucide-react";
import type {
  AuthenticationPrompt,
  AuthenticationResponse,
} from "./bindings/models";
import { errorMessage } from "./bridge";
import type { ControllerState } from "./controller";
import { Modal } from "./Modal";
import {
  advancePromptTimer,
  authenticationTime,
  type PromptTimer,
} from "./authentication-time";

type PendingPrompt = { prompt: AuthenticationPrompt; timer: PromptTimer };

export function AuthenticationDialog({
  sessionId,
  controller,
  busy,
  onClose,
}: {
  sessionId: string;
  controller: ControllerState;
  busy: boolean;
  onClose: () => void;
}) {
  const [pending, setPending] = useState<PendingPrompt | null>(null);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const mounted = useRef(true);
  const working = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  useEffect(() => {
    let current = true;
    const requested = authenticationTime();
    setLoading(true);
    setPending(null);
    setError("");
    controller
      .authentication(sessionId)
      .then((prompt) => {
        if (!current) return;
        // Count the entire request latency against the remaining lifetime. Reads
        // cannot grant extra response time; the controller owns the actual deadline.
        setPending({
          prompt,
          timer: advancePromptTimer(
            { remaining: prompt.expiresInMillis, sampled: requested },
            authenticationTime(),
          ),
        });
      })
      .catch((error) => {
        if (current) setError(errorMessage(error));
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
    };
  }, [controller, sessionId, attempt]);
  useEffect(() => {
    const timer = setInterval(() => {
      const now = authenticationTime();
      setPending((current) =>
        current
          ? { ...current, timer: advancePromptTimer(current.timer, now) }
          : null,
      );
    }, 250);
    return () => clearInterval(timer);
  }, []);

  const expired = pending !== null && pending.timer.remaining <= 0;
  useEffect(() => {
    if (expired) void controller.refresh();
  }, [controller, expired]);

  async function answer(input: AuthenticationResponse) {
    if (
      working.current ||
      busy ||
      !pending ||
      advancePromptTimer(pending.timer, authenticationTime()).remaining <= 0
    ) {
      input.response = "";
      return;
    }
    working.current = true;
    setSubmitting(true);
    setError("");
    try {
      await controller.answerAuthentication(input);
      if (mounted.current) {
        const current = controller.getSnapshot();
        if (current.error) setError(current.error);
        else if (current.status?.connection?.phase !== "awaitingAuthentication")
          onClose();
      }
    } catch (error) {
      if (mounted.current) setError(errorMessage(error));
    } finally {
      input.response = "";
      working.current = false;
      if (mounted.current) setSubmitting(false);
    }
  }

  return (
    <Modal
      title="VPN authentication"
      busy={busy || submitting}
      onClose={onClose}
    >
      <p className="modal-intro">
        Your VPN server needs a response before this connection can continue.
        Selected traffic remains blocked while you wait.
      </p>
      {loading && (
        <p className="authentication-loading" role="status">
          <LoaderCircle size={16} className="spin" /> Loading the server's
          prompt…
        </p>
      )}
      {error && (
        <p className="notice error" role="alert">
          {error}
        </p>
      )}
      {pending ? (
        <AuthenticationForm
          key={pending.prompt.challengeId}
          prompt={pending.prompt}
          remainingSeconds={Math.ceil(pending.timer.remaining / 1000)}
          busy={busy || submitting}
          onAnswer={answer}
          onCancel={() => void controller.disconnect(sessionId)}
        />
      ) : (
        <div className="modal-footer authentication-actions">
          {!loading && (
            <button
              className="button secondary"
              disabled={busy}
              onClick={() => setAttempt((value) => value + 1)}
            >
              Retry prompt
            </button>
          )}
          <button
            className="button secondary"
            disabled={busy}
            onClick={() => void controller.disconnect(sessionId)}
          >
            Cancel connection
          </button>
        </div>
      )}
      <p className="field-help">
        Closing this dialog keeps the session waiting. Cancel connection to
        release its traffic protection after cleanup.
      </p>
    </Modal>
  );
}

export function AuthenticationForm({
  prompt,
  remainingSeconds,
  busy,
  onAnswer,
  onCancel,
}: {
  prompt: AuthenticationPrompt;
  remainingSeconds: number;
  busy: boolean;
  onAnswer: (input: AuthenticationResponse) => Promise<void>;
  onCancel: () => void;
}) {
  const response = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const field = response.current;
    return () => {
      if (field) field.value = "";
    };
  }, []);
  const expired = remainingSeconds <= 0;
  useEffect(() => {
    if (expired && response.current) response.current.value = "";
  }, [expired]);
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (busy || expired) return;
        const input: AuthenticationResponse = {
          sessionId: prompt.sessionId,
          challengeId: prompt.challengeId,
          response: response.current?.value ?? "",
        };
        if (response.current) response.current.value = "";
        void onAnswer(input).finally(() => {
          input.response = "";
        });
      }}
    >
      <fieldset className="peer-settings" disabled={busy || expired}>
        <legend>Message from your VPN server</legend>
        <p className="field-help" id="authentication-source">
          Only enter the response expected by your VPN provider.
        </p>
        <p className="authentication-prompt" id="authentication-prompt">
          {prompt.prompt}
        </p>
        {prompt.responseRequired ? (
          <label className="field">
            Response
            <input
              ref={response}
              type={prompt.echo ? "text" : "password"}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={4096}
              required
              aria-describedby="authentication-source authentication-prompt authentication-expiry"
            />
          </label>
        ) : (
          <p className="field-help">
            This prompt only needs your acknowledgement. Continue when you are
            ready.
          </p>
        )}
      </fieldset>
      <p className="field-help" id="authentication-expiry">
        {expired ? (
          <span role="alert">
            The response time has elapsed. Cancel this connection, then connect
            again for a new prompt.
          </span>
        ) : (
          `Time remaining: ${Math.floor(remainingSeconds / 60)}:${String(remainingSeconds % 60).padStart(2, "0")}.`
        )}
      </p>
      <div className="modal-footer authentication-actions">
        <button
          type="button"
          className="button secondary"
          disabled={busy}
          onClick={onCancel}
        >
          Cancel connection
        </button>
        <button
          type="submit"
          className="button primary"
          disabled={busy || expired}
        >
          {busy ? (
            <>
              <LoaderCircle size={16} className="spin" /> Sending…
            </>
          ) : prompt.responseRequired ? (
            "Send response"
          ) : (
            "Continue"
          )}
        </button>
      </div>
    </form>
  );
}
