import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  ClipboardPaste,
  FileUp,
  FileCheck2,
  KeyRound,
  QrCode,
  ArrowLeft,
  ShieldAlert,
} from "lucide-react";
import { backend, errorMessage, isDesktop } from "./bridge";
import { usePhone } from "./platform";
import type {
  ImportPreview,
  ProfileRecord,
  MaterialKind,
  Protocol,
  UnavailableProtocol,
} from "./bindings/models";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import {
  CheckboxCard,
  FormError,
  FormField,
  FormWarning,
} from "@/components/app/form-field";
import { Detail } from "./views/ProfileDetails";
import { Endpoint, Endpoints } from "@/components/app/endpoints";
import { cn } from "@/lib/utils";
import {
  nameFromFile,
  routingLabel,
  validateFile,
  readUtf8,
  readMaterials,
  readSelectedMaterials,
  isProfileFile,
  protocolTags,
  withProfileExtension,
  PROFILE_EXTENSIONS,
  type MaterialFiles,
} from "./profile";
import { readQrImage } from "./qr-image";
import { MaterialPicker } from "./MaterialPicker";
import { offeredProtocols, RemoteAccessForm } from "./RemoteAccessForm";

export function ImportDialog({
  onClose,
  onSave,
  openVpnAvailable = false,
  supported = [],
  unavailable,
  dtls,
}: {
  onClose: () => void;
  onSave: (profile: ProfileRecord) => void;
  /** Whether the connected controller can start OpenVPN sessions. */
  openVpnAvailable?: boolean;
  /** Protocols the connected controller runs. */
  supported?: Protocol[];
  /** Protocols the connected controller cannot run, and why. */
  unavailable?: UnavailableProtocol[];
  /** Whether this system can use DTLS. */
  dtls: boolean;
}) {
  const phone = usePhone();
  const phoneFiles = openVpnAvailable
    ? "WireGuard .conf or OpenVPN .ovpn"
    : "WireGuard .conf";
  const servers = offeredProtocols(phone, supported);
  const input = useRef<HTMLInputElement>(null);
  const camera = useRef<HTMLInputElement>(null);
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
  // Typing a server instead of choosing a file.
  const [manual, setManual] = useState(false);
  /** Pasted by hand, once the clipboard could not be read; null before. */
  const [pasted, setPasted] = useState<string | null>(null);
  /** The ignored option whose reason shows on a phone, which has no tooltip. */
  const [explained, setExplained] = useState<string | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (token.current) void backend.discard(token.current).catch(() => {});
    };
  }, []);

  // Also a photo that was taken and not used, and on iOS chosen files.
  useEffect(
    () =>
      phone ? () => void backend.discardPhotos().catch(() => {}) : undefined,
    [phone],
  );

  async function readFiles(files: File[]) {
    if (files.length === 0 || busy) return;
    setError("");
    if (phone && files.length === 1 && files[0].type.startsWith("image/")) {
      await scan(files[0]);
      return;
    }
    let selection = files;
    if (phone) selection = await Promise.all(files.map(withProfileExtension));
    const profiles = selection.filter((f) => isProfileFile(f.name));
    if (profiles.length !== 1) {
      if (input.current) input.current.value = "";
      setError(
        profiles.length === 0
          ? phone
            ? `Include one ${phoneFiles} file.`
            : "Include one WireGuard .conf, OpenVPN .ovpn or strongSwan .sswan file. You can select its certificate and key files with it."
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

  async function paste() {
    setError("");
    let text: string;
    try {
      text = await navigator.clipboard.readText();
    } catch {
      // Refused, or a webview that cannot ask: the user pastes it instead.
      if (mounted.current) setPasted("");
      return;
    }
    await readText(text, "Pasted profile");
  }

  /** The image can hold a private key, so no copy of it stays. */
  async function scan(image: File) {
    setBusy(true);
    setError("");
    const text = await readQrImage(image);
    const deleted = await backend.discardPhotos().then(
      () => true,
      () => false,
    );
    for (const { current } of [input, camera]) if (current) current.value = "";
    if (!mounted.current) return;
    setBusy(false);
    if (text === null) setError("No readable QR code in this image.");
    else await readText(text, "Scanned profile");
    if (!deleted && mounted.current)
      setError("The photo of the QR code could not be deleted.");
  }

  async function readText(text: string, name: string) {
    const file = await withProfileExtension(new File([text], name));
    const invalid = validateFile(file);
    if (invalid) setError(invalid);
    else await start(file, [], false);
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
      setManual(false);
      setPasted(null);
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
              : manual
                ? "Add a server"
                : "Add a connection"
      }
      onClose={onClose}
      busy={busy}
      className={preview ? "max-w-xl" : undefined}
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
            newer.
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
          className="flex flex-col gap-4"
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
            </div>
            {protocolTags(preview.summary).map((tag) => (
              <Badge key={tag} variant="secondary">
                {tag}
              </Badge>
            ))}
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
          <dl className="grid grid-cols-1 gap-x-6 gap-y-4 rounded-lg border p-4 sm:grid-cols-[5fr_6fr]">
            <Detail
              label="Endpoint"
              className={preview.summary.proxy ? "sm:col-span-2" : undefined}
            >
              <Endpoints values={preview.summary.endpoints} />
            </Detail>
            {preview.summary.proxy && (
              <Detail label="Proxy" className="sm:col-span-2">
                <span className="flex min-w-0 items-center gap-1.5">
                  <Endpoint value={preview.summary.proxy.endpoint} />
                  {preview.proxySignIn === "digest" && (
                    <Badge variant="outline">Digest sign-in</Badge>
                  )}
                </span>
              </Detail>
            )}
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
                (preview.summary.protocol !== "WireGuard"
                  ? "Proposed by the server"
                  : "Not specified")}
            </Detail>
            {preview.serverChecks.length > 0 && (
              <Detail label="Server check">
                <ul className="grid gap-1">
                  {preview.serverChecks.map((check) => (
                    <li key={check.option} className="flex items-center gap-2">
                      <span className="network-value">{check.option}</span>
                      {check.added && <Badge variant="secondary">Added</Badge>}
                    </li>
                  ))}
                </ul>
              </Detail>
            )}
            {preview.ignored.length > 0 && (
              <Detail label="Ignored options" className="sm:col-span-2">
                <ul className="flex flex-wrap gap-1.5">
                  {preview.ignored.map(({ option, reason }) => (
                    <li key={option} className="flex">
                      {phone ? (
                        <Badge
                          asChild
                          variant="secondary"
                          className="tap-target font-mono text-[11px] font-normal"
                        >
                          <button
                            type="button"
                            aria-expanded={explained === option}
                            onClick={() =>
                              setExplained(explained === option ? null : option)
                            }
                          >
                            {option}
                            <span className="sr-only">: {reason}</span>
                          </button>
                        </Badge>
                      ) : (
                        <Badge
                          variant="secondary"
                          className="font-mono text-[11px] font-normal"
                          title={reason}
                        >
                          {option}
                          <span className="sr-only">: {reason}</span>
                        </Badge>
                      )}
                    </li>
                  ))}
                </ul>
                {preview.ignored
                  .filter(({ option }) => option === explained)
                  .map(({ option, reason }) => (
                    <p
                      key={option}
                      className="mt-1.5 text-xs text-muted-foreground"
                    >
                      {reason}
                    </p>
                  ))}
              </Detail>
            )}
          </dl>
          {preview.summary.warnings.map((warning) => (
            <FormWarning key={warning}>{warning}</FormWarning>
          ))}
          <CheckboxCard
            checked={remember}
            onCheckedChange={setRemember}
            disabled={busy}
            icon={<KeyRound />}
            title={
              phone
                ? "Keep this profile on this device"
                : "Keep this profile in my system keychain"
            }
            description={
              remember
                ? undefined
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
      ) : manual ? (
        <RemoteAccessForm
          busy={busy}
          protocols={servers}
          unavailable={unavailable}
          dtls={dtls}
          error={error}
          onBack={() => {
            setManual(false);
            setError("");
          }}
          onContinue={(document, server) =>
            void start(
              new File([document], `${server || "VPN"}.json`, {
                type: "application/json",
              }),
              [],
              false,
            )
          }
        />
      ) : (
        <>
          <input
            ref={input}
            className="sr-only"
            type="file"
            accept={phone ? undefined : PROFILE_EXTENSIONS}
            multiple
            aria-label="Choose VPN configuration"
            onChange={(e) => void readFiles([...(e.target.files ?? [])])}
            disabled={busy || !isDesktop()}
          />
          {phone && (
            <input
              ref={camera}
              className="sr-only"
              type="file"
              accept="image/*"
              capture="environment"
              aria-label="Photo of a QR code"
              onChange={(e) => {
                const image = e.target.files?.[0];
                if (image) void scan(image);
              }}
              disabled={busy || !isDesktop()}
            />
          )}
          <div
            className={cn(
              "grid justify-items-center gap-3 rounded-xl border-2 border-dashed bg-muted/50 px-6 py-8 text-center transition-colors",
              dragging && "border-primary bg-info-soft",
            )}
            data-dragging={dragging || undefined}
            onDragOver={(e) => {
              e.preventDefault();
              if (isDesktop() && !phone) setDragging(true);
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
                : phone
                  ? "Add your VPN configuration"
                  : "Drop your VPN configuration here"}
            </h3>
            <p className="max-w-sm text-sm text-muted-foreground">
              {phone
                ? phoneFiles
                : "WireGuard .conf, OpenVPN .ovpn or strongSwan .sswan. Add the certificate and key files too if your profile came with them."}
            </p>
            <div className="flex flex-wrap justify-center gap-2">
              <Button
                onClick={() => input.current?.click()}
                disabled={busy || !isDesktop()}
              >
                Choose files
              </Button>
              {phone && (
                <>
                  <Button
                    variant="outline"
                    onClick={() => camera.current?.click()}
                    disabled={busy || !isDesktop()}
                  >
                    <QrCode />
                    Scan QR code
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() => void paste()}
                    disabled={busy}
                  >
                    <ClipboardPaste />
                    Paste
                  </Button>
                </>
              )}
              {servers.length > 0 && (
                <Button
                  variant="outline"
                  onClick={() => {
                    setError("");
                    setManual(true);
                  }}
                  disabled={busy || !isDesktop()}
                >
                  Add server
                </Button>
              )}
            </div>
          </div>
          {pasted !== null && (
            <form
              className="grid gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                void readText(pasted, "Pasted profile");
              }}
            >
              <Textarea
                aria-label="Configuration text"
                className="max-h-40 font-mono text-[13px]"
                placeholder="Paste the configuration here"
                value={pasted}
                autoFocus
                autoCapitalize="off"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
                onChange={(event) => setPasted(event.target.value)}
              />
              <Button
                className="justify-self-end"
                disabled={busy || !pasted.trim()}
              >
                Continue
              </Button>
            </form>
          )}
          {!isDesktop() && (
            <p className="rounded-md border bg-muted px-3 py-2 text-xs text-muted-foreground">
              File import is available in the desktop app.
            </p>
          )}
          {error && <FormError>{error}</FormError>}
          {!openVpnAvailable && !phone && (
            <p className="text-xs leading-relaxed text-muted-foreground">
              This controller cannot start OpenVPN connections; you can still
              save an OpenVPN profile.
            </p>
          )}
        </>
      )}
    </Modal>
  );
}
