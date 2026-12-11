import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  FileUp,
  FileCheck2,
  KeyRound,
  ArrowLeft,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { backend, errorMessage, isDesktop } from "./bridge";
import type {
  ImportPreview,
  ProfileRecord,
  MaterialKind,
} from "./bindings/models";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import {
  CheckboxCard,
  FormError,
  FormField,
  FormWarning,
} from "@/components/app/form-field";
import { Detail } from "./views/ProfileDetails";
import { cn } from "@/lib/utils";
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
  openVpnAvailable = false,
}: {
  onClose: () => void;
  onSave: (profile: ProfileRecord) => void;
  /** Whether the connected controller can start OpenVPN sessions. */
  openVpnAvailable?: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  const token = useRef<string | null>(null);
  const mounted = useRef(true);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [required, setRequired] = useState<MaterialKind[] | null>(null);
  // A profile that imports only with legacy encryption. Nothing is pending on
  // the backend until the user consents and the file is checked again.
  const [legacy, setLegacy] = useState<{
    algorithms: string[];
    file: File;
    others: File[];
  } | null>(null);
  const [legacyConsent, setLegacyConsent] = useState(false);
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
    await start(file, others, false);
  }

  async function start(file: File, others: File[], allowLegacyCrypto: boolean) {
    setBusy(true);
    setError("");
    try {
      const result = await backend.preview(
        await readUtf8(file),
        allowLegacyCrypto,
      );
      if (result.kind === "needsLegacyCrypto") {
        if (mounted.current) {
          setLegacyConsent(false);
          setLegacy({ algorithms: result.algorithms, file, others });
        }
        return;
      }
      const resultToken =
        result.kind === "ready" ? result.preview.token : result.token;
      if (!mounted.current) {
        await backend.discard(resultToken);
        return;
      }
      token.current = resultToken;
      setLegacy(null);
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
      setLegacy(null);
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
            : legacy
              ? "Allow legacy encryption?"
              : "Add a connection"
      }
      onClose={onClose}
      busy={busy}
    >
      {legacy ? (
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (legacyConsent && !busy)
              void start(legacy.file, legacy.others, true);
          }}
        >
          <ModalDescription>
            {legacy.file.name} uses encryption that MasterVPN refuses by
            default:{" "}
            <span className="font-mono text-foreground">
              {legacy.algorithms.join(", ")}
            </span>
            .
          </ModalDescription>
          <FormWarning>
            These algorithms protect traffic less well than AES-GCM or
            ChaCha20-Poly1305. Allow them only for a server that offers nothing
            newer, such as an older OpenVPN or SoftEther server.
          </FormWarning>
          <CheckboxCard
            checked={legacyConsent}
            onCheckedChange={setLegacyConsent}
            disabled={busy}
            icon={<ShieldAlert />}
            title="Allow legacy encryption for this profile"
            description="Applies to this profile only. Other profiles keep modern encryption, and the connect screen shows a reminder."
          />
          {error && <FormError>{error}</FormError>}
          <ModalFooter className="sm:justify-between">
            <Button
              type="button"
              variant="ghost"
              onClick={() => void reset()}
              disabled={busy}
            >
              <ArrowLeft />
              Choose another file
            </Button>
            <Button disabled={busy || !legacyConsent}>
              {busy && <Spinner />}Continue
            </Button>
          </ModalFooter>
        </form>
      ) : required ? (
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
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <div className="flex items-center gap-3 rounded-lg border p-4">
            <FileCheck2
              className="size-5 shrink-0 text-muted-foreground"
              aria-hidden="true"
            />
            <div className="grid min-w-0 flex-1">
              <strong className="text-sm font-semibold">
                {preview.summary.protocol} configuration
              </strong>
              <span className="text-xs text-muted-foreground">
                Checked locally. Private keys are hidden.
              </span>
            </div>
            <Badge variant="outline">
              <span
                aria-hidden="true"
                className="size-1.5 rounded-full bg-success"
              />
              Ready to save
            </Badge>
          </div>
          <FormField label="Connection name">
            {(id) => (
              <Input
                id={id}
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={80}
                required
                disabled={busy}
              />
            )}
          </FormField>
          <dl className="grid gap-x-6 gap-y-4 rounded-lg border p-4 sm:grid-cols-2">
            <Detail label="Endpoint" mono>
              {preview.summary.endpoints.join(", ")}
            </Detail>
            <Detail label="Traffic routing">
              {routingLabel[preview.summary.routing]}
            </Detail>
            <Detail
              label="Tunnel address"
              mono={preview.summary.addresses.length > 0}
            >
              {preview.summary.addresses.join(", ") || "Assigned on connection"}
            </Detail>
            <Detail label="DNS" mono={preview.summary.dnsServers.length > 0}>
              {preview.summary.dnsServers.join(", ") ||
                (preview.summary.protocol === "OpenVPN"
                  ? "Proposed by the server"
                  : "Not specified")}
            </Detail>
          </dl>
          {preview.summary.warnings.map((warning) => (
            <FormWarning key={warning}>{warning}</FormWarning>
          ))}
          <CheckboxCard
            checked={remember}
            onCheckedChange={setRemember}
            disabled={busy}
            icon={<KeyRound />}
            title="Keep this profile in my system keychain"
            description={
              remember
                ? "Keys stay in your operating system’s credential store."
                : "Session only. The profile is removed when you quit the app."
            }
          />
          {error && <FormError>{error}</FormError>}
          <ModalFooter className="sm:justify-between">
            <Button
              type="button"
              variant="ghost"
              onClick={() => void reset()}
              disabled={busy}
            >
              <ArrowLeft />
              Choose another file
            </Button>
            <Button disabled={busy || !name.trim()}>
              {busy && <Spinner />}Save connection
            </Button>
          </ModalFooter>
        </form>
      ) : (
        <>
          <ModalDescription>
            Bring a configuration from your VPN provider or network
            administrator.
          </ModalDescription>
          <input
            ref={input}
            className="sr-only"
            type="file"
            accept=".conf,.ovpn,.pem,.crt,.cer,.key,.txt"
            multiple
            aria-label="Choose VPN configuration"
            onChange={(e) => void readFiles([...(e.target.files ?? [])])}
            disabled={busy || !isDesktop()}
          />
          <div
            className={cn(
              "grid justify-items-center gap-3 rounded-xl border-2 border-dashed bg-muted/50 px-6 py-8 text-center transition-colors",
              dragging && "border-primary bg-info-soft",
            )}
            data-dragging={dragging || undefined}
            onDragOver={(e) => {
              e.preventDefault();
              if (isDesktop()) setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <div className="grid size-12 place-items-center rounded-xl border bg-card text-muted-foreground shadow-xs">
              {busy ? (
                <Spinner className="size-6" />
              ) : (
                <FileUp className="size-6" />
              )}
            </div>
            <h3 className="text-base font-semibold">
              {busy
                ? "Checking your profile…"
                : "Drop your VPN configuration here"}
            </h3>
            <p className="max-w-sm text-sm text-muted-foreground">
              WireGuard .conf or OpenVPN .ovpn. Add the certificate and key
              files too if your profile came with them.
            </p>
            <Button
              onClick={() => input.current?.click()}
              disabled={busy || !isDesktop()}
            >
              Choose files
            </Button>
          </div>
          {!isDesktop() && (
            <p className="rounded-md border bg-muted px-3 py-2 text-xs text-muted-foreground">
              File import is available in the desktop app. This browser preview
              does not store VPN credentials.
            </p>
          )}
          {error && <FormError>{error}</FormError>}
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <ShieldCheck className="size-4 text-success" />
            Your configuration stays on this device.
          </p>
          <div className="grid gap-0.5 rounded-lg border bg-muted/50 px-3.5 py-3">
            <strong className="text-sm font-medium">
              Have an OpenVPN profile?
            </strong>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Select the .ovpn file together with its certificate and key files.
              {openVpnAvailable
                ? ""
                : " This controller cannot start OpenVPN connections; you can still save the profile."}
            </p>
          </div>
        </>
      )}
    </Modal>
  );
}
