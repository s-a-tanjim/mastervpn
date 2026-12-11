import { useEffect, useRef, useState } from "react";
import type { RuntimeStatus } from "./bindings/models";
import { errorMessage } from "./bridge";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import { FormError, FormWarning } from "@/components/app/form-field";
import { desktopQuit, quitMessage, watchQuit } from "./quit";

export function QuitManager({
  token,
  onRequest,
  onCancel,
  onError,
  status,
  busy,
  refresh,
}: {
  token: string | null;
  onRequest: (token: string) => void;
  onCancel: () => void;
  onError: (message: string) => void;
  status: RuntimeStatus | null;
  busy: boolean;
  refresh: () => Promise<void>;
}) {
  const cancelled = useRef<string | null>(null);
  useEffect(
    () =>
      watchQuit(
        (request) => {
          if (request !== cancelled.current) onRequest(request);
        },
        () =>
          onError(
            "Window quit controls are unavailable. Use Quit MasterVPN in Settings to review quitting.",
          ),
      ),
    [onRequest, onError],
  );
  // The native request is retained across an early close or a WebView reload.
  useEffect(() => {
    if (token) void refresh();
  }, [token, refresh]);
  return (
    <>
      {token && (
        <QuitDialog
          key={token}
          token={token}
          status={status}
          busy={busy}
          onCancel={() => {
            cancelled.current = token;
            onCancel();
          }}
        />
      )}
    </>
  );
}

function otherDialogBusy() {
  return Array.from(document.querySelectorAll("dialog[open]")).some(
    (dialog) =>
      dialog.getAttribute("aria-busy") === "true" &&
      !dialog.querySelector("[data-quit-actions]"),
  );
}

function QuitDialog({
  token,
  status,
  busy,
  onCancel,
}: {
  token: string;
  status: RuntimeStatus | null;
  busy: boolean;
  onCancel: () => void;
}) {
  const [otherDialog, setOtherDialog] = useState(otherDialogBusy);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const working = useRef(false);
  useEffect(() => {
    const check = () => setOtherDialog(otherDialogBusy());
    check();
    const observer = new MutationObserver(check);
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["open", "aria-busy"],
    });
    return () => observer.disconnect();
  }, []);

  async function respond(confirm: boolean) {
    if (working.current || (confirm && (busy || otherDialogBusy()))) return;
    working.current = true;
    setSubmitting(true);
    setError("");
    try {
      if (confirm) await desktopQuit.confirm(token);
      else {
        await desktopQuit.cancel(token);
        onCancel();
      }
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      working.current = false;
      setSubmitting(false);
    }
  }
  return (
    <Modal
      title="Quit MasterVPN?"
      busy={submitting}
      onClose={() => void respond(false)}
    >
      <QuitContents
        status={status}
        blocked={busy || otherDialog}
        submitting={submitting}
        error={error}
        onStay={() => void respond(false)}
        onQuit={() => void respond(true)}
      />
    </Modal>
  );
}

export function QuitContents({
  status,
  blocked,
  submitting,
  error,
  onStay,
  onQuit,
}: {
  status: RuntimeStatus | null;
  blocked: boolean;
  submitting: boolean;
  error: string;
  onStay: () => void;
  onQuit: () => void;
}) {
  return (
    <>
      <p className="text-sm leading-relaxed" role="status">
        {quitMessage(status)}
      </p>
      <ModalDescription>
        Session-only profiles and unsaved changes will be removed from this app.
        Saved profiles remain on this device. Reopen MasterVPN to manage a
        session left with the controller.
      </ModalDescription>
      {blocked && (
        <FormWarning role="status">
          An operation is still running. You can choose Stay or wait for it to
          finish before quitting.
        </FormWarning>
      )}
      {error && <FormError>{error}</FormError>}
      <ModalFooter data-quit-actions>
        <Button
          variant="outline"
          data-autofocus
          disabled={submitting}
          onClick={onStay}
        >
          Stay
        </Button>
        <Button disabled={blocked || submitting} onClick={onQuit}>
          {submitting ? "Please wait…" : "Quit desktop"}
        </Button>
      </ModalFooter>
    </>
  );
}
