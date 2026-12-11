import { useEffect, useRef, useState } from "react";
import { Download, FileSearch } from "lucide-react";
import type { DiagnosticPreview } from "./bindings/models";
import { backend, errorMessage, isDesktop } from "./bridge";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { FormError } from "@/components/app/form-field";

export function SupportExport() {
  const [preview, setPreview] = useState<DiagnosticPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  const active = useRef(true);
  const working = useRef(false);
  const token = useRef<string | null>(null);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      if (token.current)
        void backend.discardDiagnostics(token.current).catch(() => {});
    };
  }, []);

  async function prepare() {
    if (working.current) return;
    working.current = true;
    setBusy(true);
    setError("");
    setSaved("");
    try {
      const result = await backend.previewDiagnostics();
      if (!active.current) {
        await backend.discardDiagnostics(result.token);
        return;
      }
      token.current = result.token;
      setPreview(result);
    } catch (error) {
      if (active.current) setError(errorMessage(error));
    } finally {
      working.current = false;
      if (active.current) setBusy(false);
    }
  }

  function close() {
    if (working.current) return;
    if (token.current)
      void backend.discardDiagnostics(token.current).catch(() => {});
    token.current = null;
    setPreview(null);
    setError("");
  }

  async function save() {
    if (working.current || !preview) return;
    working.current = true;
    setBusy(true);
    setError("");
    try {
      const name = await backend.exportDiagnostics(preview.token);
      token.current = null;
      if (active.current) {
        setSaved(name);
        setPreview(null);
      }
    } catch (error) {
      if (active.current) setError(errorMessage(error));
    } finally {
      working.current = false;
      if (active.current) setBusy(false);
    }
  }

  return (
    <Card className="gap-4" role="region" aria-label="Support report">
      <CardHeader>
        <CardTitle>
          <h3>Share a support report</h3>
        </CardTitle>
        <CardDescription className="grid gap-1">
          <p>
            Preview app versions, capability checks, connection state, and
            recent transitions. Profiles, addresses, names, credentials, and
            traffic counters are excluded.
          </p>
          {!isDesktop() && <p>Open the desktop app to prepare a report.</p>}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid justify-items-start gap-3">
        <Button
          variant="outline"
          size="sm"
          disabled={!isDesktop() || busy}
          onClick={() => void prepare()}
        >
          {busy ? <Spinner /> : <FileSearch />}
          Preview support report
        </Button>
        {saved && (
          <p className="text-xs text-success-foreground" role="status">
            Saved {saved} in Downloads. Nothing was uploaded.
          </p>
        )}
        {error && !preview && <FormError>{error}</FormError>}
      </CardContent>
      {preview && (
        <Modal
          title="Preview support report"
          onClose={close}
          busy={busy}
          className="max-w-2xl"
        >
          <ModalDescription>
            This is the exact JSON that will be saved. It reflects the
            controller when this preview was created and may now be out of date.
            Review it before sharing.
          </ModalDescription>
          <pre
            className="network-value max-h-80 overflow-auto rounded-lg border bg-well p-4 text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]"
            tabIndex={0}
            aria-label="Support report JSON"
          >
            {preview.content}
          </pre>
          <ModalDescription>
            Export creates a new file in your Downloads folder. It does not
            upload the report. This preview expires after 10 minutes.
          </ModalDescription>
          {error && <FormError>{error}</FormError>}
          <ModalFooter>
            <Button variant="outline" onClick={close} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={() => void save()} disabled={busy}>
              {busy ? <Spinner /> : <Download />}
              Export to Downloads
            </Button>
          </ModalFooter>
        </Modal>
      )}
    </Card>
  );
}
