import { useState } from "react";
import { errorMessage } from "./bridge";
import type { ControllerState } from "./controller";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import { FormError } from "@/components/app/form-field";
import { validateTrayAction, type PauseAction } from "./tray";

/** Asks before the tray's pause of "Block traffic without VPN". */
export function AllowTraffic({
  action,
  controller,
  onClose,
}: {
  action: PauseAction;
  controller: ControllerState;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function allow() {
    setBusy(true);
    setError("");
    try {
      await controller.refresh();
      validateTrayAction(action, controller.getSnapshot().status, []);
      await controller.pauseLockdown(action.seconds);
      const failed = controller.getSnapshot().error;
      if (failed) setError(failed);
      else onClose();
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="Allow traffic without VPN?" busy={busy} onClose={onClose}>
      <ModalDescription>
        Blocking resumes after {Math.round(action.seconds / 60)} minutes.
      </ModalDescription>
      {error && <FormError>{error}</FormError>}
      <ModalFooter>
        <Button
          variant="outline"
          data-autofocus
          disabled={busy}
          onClick={onClose}
        >
          Cancel
        </Button>
        <Button disabled={busy} onClick={() => void allow()}>
          Allow
        </Button>
      </ModalFooter>
    </Modal>
  );
}
