import { useEffect, useRef, useState } from "react";
import type {
  AuthenticationPrompt,
  AuthenticationResponse,
} from "./bindings/models";
import { errorMessage } from "./bridge";
import type { ControllerState } from "./controller";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { FormError, FormField, HelpText } from "@/components/app/form-field";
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
      <ModalDescription>
        Your VPN server needs a response before this connection can continue.
        Selected traffic remains blocked while you wait.
      </ModalDescription>
      <HelpText className="text-xs">
        Closing this dialog keeps the session waiting. Cancel connection to
        release its traffic protection after cleanup.
      </HelpText>
      {loading && (
        <p
          className="flex items-center gap-2 text-sm text-muted-foreground"
          role="status"
        >
          <Spinner /> Loading the server's prompt…
        </p>
      )}
      {error && <FormError>{error}</FormError>}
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
        <ModalFooter>
          {!loading && (
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setAttempt((value) => value + 1)}
            >
              Retry prompt
            </Button>
          )}
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => void controller.disconnect(sessionId)}
          >
            Cancel connection
          </Button>
        </ModalFooter>
      )}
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
      className="grid gap-4"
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
      <FieldSet
        className="gap-3 rounded-lg border p-4"
        disabled={busy || expired}
      >
        <FieldLegend className="mb-0 px-1 text-sm">
          Message from your VPN server
        </FieldLegend>
        <HelpText className="text-xs" id="authentication-source">
          Only enter the response expected by your VPN provider.
        </HelpText>
        <p
          className="rounded-md border bg-muted px-3 py-2.5 text-sm whitespace-pre-wrap [overflow-wrap:anywhere]"
          id="authentication-prompt"
        >
          {prompt.prompt}
        </p>
        {prompt.responseRequired ? (
          <FormField label="Response">
            {(id) => (
              <Input
                id={id}
                ref={response}
                type={prompt.echo ? "text" : "password"}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={4096}
                required
                aria-describedby="authentication-source authentication-prompt authentication-expiry"
              />
            )}
          </FormField>
        ) : (
          <HelpText>
            This prompt only needs your acknowledgement. Continue when you are
            ready.
          </HelpText>
        )}
      </FieldSet>
      <p
        className="tabular text-xs text-muted-foreground"
        id="authentication-expiry"
      >
        {expired ? (
          <span role="alert" className="text-destructive">
            The response time has elapsed. Cancel this connection, then connect
            again for a new prompt.
          </span>
        ) : (
          `Time remaining: ${Math.floor(remainingSeconds / 60)}:${String(remainingSeconds % 60).padStart(2, "0")}.`
        )}
      </p>
      <ModalFooter>
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={onCancel}
        >
          Cancel connection
        </Button>
        <Button type="submit" disabled={busy || expired}>
          {busy ? (
            <>
              <Spinner /> Sending…
            </>
          ) : prompt.responseRequired ? (
            "Send response"
          ) : (
            "Continue"
          )}
        </Button>
      </ModalFooter>
    </form>
  );
}
