import { useEffect, useRef, useState } from "react";
import { Download, FileSearch, LoaderCircle } from "lucide-react";
import type { DiagnosticPreview } from "./bindings/models";
import { backend, errorMessage, isDesktop } from "./bridge";
import { Modal } from "./Modal";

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
    <section
      className="details-panel support-export"
      aria-label="Support report"
    >
      <div>
        <h3>Share a support report</h3>
        <p>
          Preview app versions, capability checks, connection state, and recent
          transitions. Profiles, addresses, names, credentials, and traffic
          counters are excluded.
        </p>
        {!isDesktop() && <p>Open the desktop app to prepare a report.</p>}
      </div>
      <button
        className="button secondary small"
        disabled={!isDesktop() || busy}
        onClick={() => void prepare()}
      >
        {busy ? (
          <LoaderCircle size={16} className="spin" />
        ) : (
          <FileSearch size={16} />
        )}{" "}
        Preview support report
      </button>
      {saved && (
        <p className="support-message" role="status">
          Saved {saved} in Downloads. Nothing was uploaded.
        </p>
      )}
      {error && !preview && (
        <p className="form-error support-message" role="alert">
          {error}
        </p>
      )}
      {preview && (
        <Modal title="Preview support report" onClose={close} busy={busy}>
          <p className="modal-description">
            This is the exact JSON that will be saved. It reflects the
            controller when this preview was created and may now be out of date.
            Review it before sharing.
          </p>
          <pre
            className="support-preview"
            tabIndex={0}
            aria-label="Support report JSON"
          >
            {preview.content}
          </pre>
          <p className="modal-description">
            Export creates a new file in your Downloads folder. It does not
            upload the report. This preview expires after 10 minutes.
          </p>
          {error && (
            <p className="form-error" role="alert">
              {error}
            </p>
          )}
          <div className="modal-actions">
            <button
              className="button secondary"
              onClick={close}
              disabled={busy}
            >
              Cancel
            </button>
            <button
              className="button primary"
              onClick={() => void save()}
              disabled={busy}
            >
              {busy ? (
                <LoaderCircle size={16} className="spin" />
              ) : (
                <Download size={16} />
              )}{" "}
              Export to Downloads
            </button>
          </div>
        </Modal>
      )}
    </section>
  );
}
