import { useState } from "react";
import { AlertCircle, ArrowLeft, LoaderCircle } from "lucide-react";
import type { MaterialKind } from "./bindings/models";
import { materialLabel, type MaterialFiles } from "./profile";

const accept = ".pem,.crt,.cer,.key,.txt";

function listRoles(required: MaterialKind[]) {
  const names = required.map((kind) => materialLabel[kind].toLowerCase());
  return names.length < 2
    ? names.join("")
    : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

export function MaterialPicker({
  required,
  busy,
  error,
  onBack,
  onContinue,
  onContinueAll,
}: {
  required: MaterialKind[];
  busy: boolean;
  error: string;
  onBack: () => void;
  onContinue: (files: MaterialFiles) => void;
  onContinueAll: (files: File[]) => void;
}) {
  const [separate, setSeparate] = useState(false);
  const [files, setFiles] = useState<MaterialFiles>({});
  const [all, setAll] = useState<File[]>([]);
  const ready = separate
    ? required.every((kind) => files[kind])
    : all.length > 0;
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (separate) onContinue(files);
        else onContinueAll(all);
      }}
    >
      <p className="modal-intro">
        This profile needs its {listRoles(required)}. Files stay on this device.
      </p>
      {separate ? (
        required.map((kind, index) => (
          <label className="field" key={kind}>
            {materialLabel[kind]}
            <input
              type="file"
              accept={accept}
              autoFocus={index === 0}
              disabled={busy}
              required
              onChange={(event) =>
                setFiles((current) => ({
                  ...current,
                  [kind]: event.target.files?.[0],
                }))
              }
            />
            <small>
              {kind === "tlsAuth" || kind === "tlsCrypt"
                ? "OpenVPN static key file."
                : "Unencrypted PEM text. Select the file for this role."}
            </small>
          </label>
        ))
      ) : (
        <label className="field">
          Certificate and key files
          <input
            type="file"
            accept={accept}
            multiple
            autoFocus
            disabled={busy}
            required
            onChange={(event) => setAll([...(event.target.files ?? [])])}
          />
          <small>
            Select them all at once. MasterVPN works out which file is which
            from its contents.
          </small>
        </label>
      )}
      <button
        type="button"
        className="button subtle"
        disabled={busy}
        onClick={() => setSeparate((value) => !value)}
      >
        {separate ? "Select all files at once" : "Choose each file separately"}
      </button>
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
          disabled={busy}
          onClick={onBack}
        >
          <ArrowLeft size={16} />
          Choose another profile
        </button>
        <button className="button primary" disabled={busy || !ready}>
          {busy && <LoaderCircle size={17} className="spin" />}Review combined
          profile
        </button>
      </footer>
    </form>
  );
}
