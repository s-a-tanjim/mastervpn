import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  FileUp,
  FileCheck2,
  KeyRound,
  AlertCircle,
  ArrowLeft,
  LoaderCircle,
  ShieldCheck,
} from "lucide-react";
import { backend, errorMessage, isDesktop } from "./bridge";
import type {
  ImportPreview,
  ProfileRecord,
  MaterialKind,
} from "./bindings/models";
import { Modal } from "./Modal";
import {
  nameFromFile,
  routingLabel,
  validateFile,
  readUtf8,
  readMaterials,
  readSelectedMaterials,
  isProfileFile,
  type MaterialFiles,
} from "./profile";
import { MaterialPicker } from "./MaterialPicker";

export function ImportDialog({
  onClose,
  onSave,
}: {
  onClose: () => void;
  onSave: (profile: ProfileRecord) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const token = useRef<string | null>(null);
  const mounted = useRef(true);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [required, setRequired] = useState<MaterialKind[] | null>(null);
  const [name, setName] = useState("");
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (token.current) void backend.discard(token.current).catch(() => {});
    };
  }, []);

  async function readFiles(selection: File[]) {
    if (selection.length === 0 || busy) return;
    setError("");
    const profiles = selection.filter((f) => isProfileFile(f.name));
    if (profiles.length !== 1) {
      if (input.current) input.current.value = "";
      setError(
        profiles.length === 0
          ? "Include one WireGuard .conf or OpenVPN .ovpn file. You can select its certificate and key files with it."
          : "Select one VPN configuration at a time, together with its certificate and key files.",
      );
      return;
    }
    const file = profiles[0];
    const others = selection.filter((f) => f !== file);
    const invalid = validateFile(file);
    if (invalid) {
      setError(invalid);
      return;
    }
    setBusy(true);
    try {
      const result = await backend.preview(await readUtf8(file));
      const resultToken =
        result.kind === "ready" ? result.preview.token : result.token;
      if (!mounted.current) {
        await backend.discard(resultToken);
        return;
      }
      token.current = resultToken;
      setName(nameFromFile(file.name));
      if (result.kind === "ready") setPreview(result.preview);
      else {
        setRequired(result.required);
        // Files chosen with the profile complete it directly. On failure the
        // picker stays open with the reason, so nothing has to be reselected
        // except the files that were wrong or missing.
        if (others.length > 0) await attach(result.token, others);
      }
    } catch (err) {
      if (mounted.current) setError(errorMessage(err));
    } finally {
      if (mounted.current) setBusy(false);
      if (input.current) input.current.value = "";
    }
  }

  async function attach(requestToken: string, files: File[]) {
    try {
      const result = await backend.completeImportFiles(
        requestToken,
        await readSelectedMaterials(files),
      );
      if (!mounted.current) {
        await backend.discard(result.token);
        return;
      }
      token.current = result.token;
      setRequired(null);
      setPreview(result);
    } catch (err) {
      if (mounted.current) setError(errorMessage(err));
    }
  }

  async function completeAll(files: File[]) {
    if (!required || !token.current || busy) return;
    setBusy(true);
    setError("");
    try {
      await attach(token.current, files);
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function complete(files: MaterialFiles) {
    if (!required || !token.current || busy) return;
    setBusy(true);
    setError("");
    try {
      const materials = await readMaterials(required, files);
      const result = await backend.completeImport(token.current, materials);
      if (!mounted.current) {
        await backend.discard(result.token);
        return;
      }
      token.current = result.token;
      setRequired(null);
      setPreview(result);
    } catch (err) {
      if (mounted.current) setError(errorMessage(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  function onDrop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    if (!isDesktop()) return;
    void readFiles([...event.dataTransfer.files]);
  }

  async function save() {
    if (!preview || busy) return;
    setBusy(true);
    setError("");
    try {
      const profile = await backend.save(preview.token, name.trim(), remember);
      token.current = null;
      onSave(profile);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    if (busy) return;
    setBusy(true);
    try {
      if (token.current) await backend.discard(token.current);
      token.current = null;
      if (!mounted.current) return;
      setPreview(null);
      setRequired(null);
      setError("");
    } catch (err) {
      if (mounted.current) setError(errorMessage(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <Modal
      title={
        preview
          ? "Review your connection"
          : required
            ? "Select certificate files"
            : "Add a connection"
      }
      onClose={onClose}
      busy={busy}
    >
      {required ? (
        <MaterialPicker
          required={required}
          busy={busy}
          error={error}
          onBack={() => void reset()}
          onContinue={(files) => void complete(files)}
          onContinueAll={(files) => void completeAll(files)}
        />
      ) : preview ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <div className="import-file">
            <FileCheck2 size={24} />
            <div>
              <strong>{preview.summary.protocol} configuration</strong>
              <span>Checked locally. Private keys are hidden.</span>
            </div>
            <span className="pill">Ready to save</span>
          </div>
          <label className="field">
            Connection name
            <input
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              required
              disabled={busy}
            />
          </label>
          <dl className="review-grid">
            <div>
              <dt>Endpoint</dt>
              <dd className="network-value">
                {preview.summary.endpoints.join(", ")}
              </dd>
            </div>
            <div>
              <dt>Traffic routing</dt>
              <dd>{routingLabel[preview.summary.routing]}</dd>
            </div>
            <div>
              <dt>Tunnel address</dt>
              <dd
                className={
                  preview.summary.addresses.length ? "network-value" : undefined
                }
              >
                {preview.summary.addresses.join(", ") ||
                  "Assigned on connection"}
              </dd>
            </div>
            <div>
              <dt>DNS</dt>
              <dd
                className={
                  preview.summary.dnsServers.length
                    ? "network-value"
                    : undefined
                }
              >
                {preview.summary.dnsServers.join(", ") ||
                  (preview.summary.protocol === "OpenVPN"
                    ? "Proposed by the server"
                    : "Not specified")}
              </dd>
            </div>
          </dl>
          {preview.summary.warnings.map((warning) => (
            <p key={warning} className="notice warning">
              <AlertCircle size={18} />
              {warning}
            </p>
          ))}
          <label className="storage-choice" data-checked={remember}>
            <input
              type="checkbox"
              checked={remember}
              onChange={(e) => setRemember(e.target.checked)}
              disabled={busy}
            />
            <KeyRound size={20} />
            <span>
              <strong>Keep this profile in my system keychain</strong>
              <small>
                {remember
                  ? "Keys stay in your operating system’s credential store."
                  : "Session only. The profile is removed when you quit the app."}
              </small>
            </span>
          </label>
          {error && (
            <p className="notice error" role="alert">
              <AlertCircle size={18} />
              {error}
            </p>
          )}
          <footer className="modal-footer">
            <button
              type="button"
              className="button subtle"
              onClick={() => void reset()}
              disabled={busy}
            >
              <ArrowLeft size={16} />
              Choose another file
            </button>
            <button className="button primary" disabled={busy || !name.trim()}>
              {busy && <LoaderCircle size={17} className="spin" />}Save
              connection
            </button>
          </footer>
        </form>
      ) : (
        <>
          <p className="modal-intro">
            Bring a configuration from your VPN provider or network
            administrator.
          </p>
          <input
            ref={input}
            className="visually-hidden"
            type="file"
            accept=".conf,.ovpn,.pem,.crt,.cer,.key,.txt"
            multiple
            aria-label="Choose VPN configuration"
            onChange={(e) => void readFiles([...(e.target.files ?? [])])}
            disabled={busy || !isDesktop()}
          />
          <div
            className={`drop-zone ${dragging ? "dragging" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              if (isDesktop()) setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <div className="file-emblem">
              {busy ? (
                <LoaderCircle className="spin" size={30} />
              ) : (
                <FileUp size={30} />
              )}
            </div>
            <h3>
              {busy
                ? "Checking your profile…"
                : "Drop your VPN configuration here"}
            </h3>
            <p>
              WireGuard .conf or OpenVPN .ovpn. Add the certificate and key
              files too if your profile came with them.
            </p>
            <button
              className="button primary"
              onClick={() => input.current?.click()}
              disabled={busy || !isDesktop()}
            >
              Choose files
            </button>
          </div>
          {!isDesktop() && (
            <p className="notice">
              File import is available in the desktop app. This browser preview
              does not store VPN credentials.
            </p>
          )}
          {error && (
            <p className="notice error" role="alert">
              <AlertCircle size={18} />
              {error}
            </p>
          )}
          <p className="local-note">
            <ShieldCheck size={18} />
            Your configuration stays on this device.
          </p>
          <div className="import-coming">
            <strong>Have an OpenVPN profile?</strong>
            <p>
              Select the .ovpn file together with its certificate and key files.
              OpenVPN connections are not available yet.
            </p>
          </div>
        </>
      )}
    </Modal>
  );
}
