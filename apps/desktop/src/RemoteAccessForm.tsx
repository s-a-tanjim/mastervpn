import { useState } from "react";
import { ArrowLeft, Eye, EyeOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Badge } from "@/components/ui/badge";
import { Spinner } from "@/components/ui/spinner";
import {
  CheckboxCard,
  FormError,
  FormField,
} from "@/components/app/form-field";
import { ModalFooter } from "./Modal";
import { settingsList } from "./ProfileEditor";
import { usePhone } from "./platform";
import {
  MATERIAL_EXTENSIONS,
  MAX_MATERIAL_BYTES,
  isOpenConnect,
  isUntested,
  readUtf8,
  type OpenConnectProtocol,
} from "./profile";
import type {
  OpenConnectSettings,
  OpenConnectSignIn,
  Protocol,
  UnavailableProtocol,
} from "./bindings/models";
import { OpenConnectFields } from "./OpenConnectFields";
import {
  installPlan,
  unavailableRemedy,
  unavailableTag,
  usesSystemClient,
} from "./connection";
import { MissingPackages } from "@/components/app/install-command";

export type RemoteProtocol =
  "IKEv2" | "L2TP" | "PPTP" | "SSTP" | OpenConnectProtocol;
export type Ikev2Auth = "eapMschapv2" | "certificate" | "psk";

export type RemoteAccessDraft = {
  protocol: RemoteProtocol;
  server: string;
  /** All that connect over TLS. */
  port: string;
  auth: Ikev2Auth;
  remoteId: string;
  psk: string;
  dnsServers: string;
  legacyCrypto: boolean;
  caCertificate: string | null;
  /** SSTP only: the one server certificate accepted, in place of a CA. */
  certificateSha256: string;
  clientCertificate: string | null;
  clientKey: string | null;
  openconnect: OpenConnectSettings;
};

/** In the order they are offered. */
const REMOTE_PROTOCOLS: Record<RemoteProtocol, string> = {
  IKEv2: "IKEv2/IPsec",
  L2TP: "L2TP/IPsec",
  PPTP: "PPTP",
  SSTP: "SSTP",
  AnyConnect: "Cisco AnyConnect",
  GlobalProtect: "GlobalProtect",
  Fortinet: "Fortinet SSL VPN",
};

/**
 * What a new server can speak. A desktop's controller can gain a protocol, so
 * there all can be saved; a phone's never does, and only its own are offered.
 */
export const offeredProtocols = (
  phone: boolean,
  supported: Protocol[],
): RemoteProtocol[] =>
  (Object.keys(REMOTE_PROTOCOLS) as RemoteProtocol[]).filter(
    (protocol) => !phone || supported.includes(protocol),
  );

export const emptyDraft = (
  protocol: RemoteProtocol = "IKEv2",
): RemoteAccessDraft => ({
  protocol,
  server: "",
  port: "443",
  auth: "eapMschapv2",
  remoteId: "",
  psk: "",
  dnsServers: "",
  legacyCrypto: false,
  caCertificate: null,
  certificateSha256: "",
  clientCertificate: null,
  clientKey: null,
  openconnect: {
    signIn: "password",
    path: null,
    authGroup: null,
    publicKeyPin: null,
    signInSites: [],
    dtls: false,
  },
});

const signInLabels: Record<OpenConnectSignIn, string> = {
  password: "Username and password",
  passwordAndCode: "Password and one-time code",
  certificate: "Certificate",
  browser: "Browser",
};

/** Only AnyConnect signs in by certificate or in a browser. */
const signInMethods = (protocol: OpenConnectProtocol): OpenConnectSignIn[] =>
  protocol === "AnyConnect"
    ? ["password", "passwordAndCode", "certificate", "browser"]
    : ["password", "passwordAndCode"];

const usesTls = (protocol: RemoteProtocol) =>
  protocol === "SSTP" || isOpenConnect(protocol);

/** The others have no algorithm to choose. */
const usesIpsec = (protocol: RemoteProtocol) =>
  protocol === "IKEv2" || protocol === "L2TP";

/**
 * The profile document the backend checks (`mastervpn-remote-access`). Only
 * fields the chosen protocol and sign-in use are written.
 */
export function remoteAccessDocument(draft: RemoteAccessDraft): string {
  const document: Record<string, unknown> = {
    format: "mastervpn-remote-access",
    version: 1,
    protocol: draft.protocol,
    server: draft.server.trim(),
    dnsServers: settingsList(draft.dnsServers),
    legacyCrypto: usesIpsec(draft.protocol) && draft.legacyCrypto,
  };
  if (draft.protocol === "IKEv2") {
    const ikev2: Record<string, unknown> = { auth: draft.auth };
    if (draft.remoteId.trim()) ikev2.remoteId = draft.remoteId.trim();
    if (draft.caCertificate) ikev2.caCertificates = [draft.caCertificate];
    if (draft.auth === "certificate") {
      ikev2.clientCertificate = draft.clientCertificate;
      ikev2.clientKey = draft.clientKey;
    }
    if (draft.auth === "psk") ikev2.psk = draft.psk;
    document.ikev2 = ikev2;
  } else if (draft.protocol === "L2TP") {
    document.l2tp = { psk: draft.psk };
  } else if (draft.protocol === "SSTP") {
    const sstp: Record<string, unknown> = { port: Number(draft.port) };
    if (draft.caCertificate) sstp.caCertificates = [draft.caCertificate];
    if (draft.certificateSha256.trim())
      sstp.certificateSha256 = draft.certificateSha256.trim();
    document.sstp = sstp;
  } else if (isOpenConnect(draft.protocol)) {
    document.openconnect = openConnectSection(draft, draft.protocol);
  }
  return JSON.stringify(document);
}

function openConnectSection(
  draft: RemoteAccessDraft,
  protocol: OpenConnectProtocol,
): Record<string, unknown> {
  const { signIn, path, authGroup, publicKeyPin, signInSites, dtls } =
    draft.openconnect;
  const section: Record<string, unknown> = {
    port: Number(draft.port),
    signIn,
  };
  if (draft.caCertificate) section.caCertificates = [draft.caCertificate];
  else if (publicKeyPin?.trim()) section.publicKeyPin = publicKeyPin.trim();
  if (protocol !== "AnyConnect") return section;
  if (path?.trim()) section.path = path.trim();
  if (authGroup?.trim()) section.authGroup = authGroup.trim();
  if (dtls) section.dtls = true;
  if (signIn === "browser") {
    if (signInSites.length) section.signInSites = signInSites;
  } else if (draft.clientCertificate || draft.clientKey) {
    section.clientCertificate = draft.clientCertificate;
    section.clientKey = draft.clientKey;
  }
  return section;
}

function PemFile({
  label,
  value,
  required,
  disabled,
  onChange,
  onError,
}: {
  label: string;
  value: string | null;
  required?: boolean;
  disabled: boolean;
  onChange: (value: string | null) => void;
  onError: (message: string) => void;
}) {
  const phone = usePhone();
  return (
    <FormField label={label}>
      {(id) => (
        <div className="flex items-center gap-2">
          <Input
            id={id}
            type="file"
            accept={phone ? undefined : MATERIAL_EXTENSIONS}
            required={required && !value}
            disabled={disabled}
            onChange={async (event) => {
              const file = event.target.files?.[0];
              if (!file) return onChange(null);
              if (file.size === 0 || file.size > MAX_MATERIAL_BYTES)
                return onError(`${file.name} is empty or too large.`);
              onChange(await readUtf8(file));
            }}
          />
          {value && <Badge variant="secondary">Loaded</Badge>}
        </div>
      )}
    </FormField>
  );
}

export function RemoteAccessForm({
  busy,
  error,
  onBack,
  onContinue,
  protocols,
  unavailable,
  dtls,
}: {
  busy: boolean;
  error: string;
  onBack: () => void;
  onContinue: (document: string, name: string) => void;
  /** From `offeredProtocols`, at least one. */
  protocols: RemoteProtocol[];
  /** Protocols the controller cannot run; such a profile can still be saved. */
  unavailable?: UnavailableProtocol[];
  /** Whether this system can use DTLS. */
  dtls: boolean;
}) {
  const phone = usePhone();
  const [draft, setDraft] = useState(() => emptyDraft(protocols[0]));
  const [localError, setLocalError] = useState("");
  const [showSecret, setShowSecret] = useState(false);
  const set = (next: Partial<RemoteAccessDraft>) =>
    setDraft((current) => ({ ...current, ...next }));
  const openconnect = isOpenConnect(draft.protocol) ? draft.protocol : null;
  const { signIn } = draft.openconnect;
  // Such a client takes no certificate sign-in, DNS server or old algorithm.
  const systemClient = usesSystemClient(draft.protocol, phone);
  const changeProtocol = (protocol: RemoteProtocol) =>
    set({
      protocol,
      ...(usesSystemClient(protocol, phone) ? { dnsServers: "" } : {}),
      openconnect: {
        ...draft.openconnect,
        signIn:
          isOpenConnect(protocol) && signInMethods(protocol).includes(signIn)
            ? signIn
            : "password",
      },
    });
  const tag =
    draft.protocol === "PPTP"
      ? "Insecure"
      : openconnect && isUntested(openconnect, false)
        ? "Untested"
        : null;
  const missing = unavailable?.find(
    (item) => item.protocol === draft.protocol,
  )?.reason;
  const plan = installPlan(missing);
  const remedy = unavailableRemedy(missing);
  const usesPsk =
    draft.protocol === "L2TP" ||
    (draft.protocol === "IKEv2" && draft.auth === "psk");
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        setLocalError("");
        onContinue(remoteAccessDocument(draft), draft.server.trim());
      }}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <FormField label="Type">
          {(id) => (
            <NativeSelect
              id={id}
              className="w-full"
              value={draft.protocol}
              disabled={busy}
              onChange={(event) =>
                changeProtocol(event.target.value as RemoteProtocol)
              }
            >
              {protocols.map((protocol) => (
                <NativeSelectOption key={protocol} value={protocol}>
                  {REMOTE_PROTOCOLS[protocol]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          )}
        </FormField>
        <FormField label="Server">
          {(id) => (
            <Input
              id={id}
              value={draft.server}
              onChange={(event) => set({ server: event.target.value })}
              placeholder="vpn.example.com"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={253}
              required
              disabled={busy}
            />
          )}
        </FormField>
      </div>
      {plan ? (
        <MissingPackages plan={plan} tag={unavailableTag(missing)} />
      ) : (
        missing && (
          <p className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <Badge variant="secondary">{unavailableTag(missing)}</Badge>
            {remedy}
          </p>
        )
      )}
      {tag && (
        <div>
          <Badge variant="secondary">{tag}</Badge>
        </div>
      )}
      {openconnect && (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField
              label="Sign in with"
              tag={signIn === "browser" ? "Untested" : undefined}
            >
              {(id) => (
                <NativeSelect
                  id={id}
                  className="w-full"
                  value={signIn}
                  disabled={busy}
                  onChange={(event) =>
                    set({
                      openconnect: {
                        ...draft.openconnect,
                        signIn: event.target.value as OpenConnectSignIn,
                      },
                    })
                  }
                >
                  {signInMethods(openconnect).map((method) => (
                    <NativeSelectOption key={method} value={method}>
                      {signInLabels[method]}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              )}
            </FormField>
            <PemFile
              label="CA certificate"
              value={draft.caCertificate}
              disabled={busy || !!draft.openconnect.publicKeyPin?.trim()}
              onChange={(caCertificate) => set({ caCertificate })}
              onError={setLocalError}
            />
          </div>
          {openconnect === "AnyConnect" && signIn !== "browser" && (
            <div className="grid gap-4 sm:grid-cols-2">
              <PemFile
                label="Client certificate"
                value={draft.clientCertificate}
                required={signIn === "certificate"}
                disabled={busy}
                onChange={(clientCertificate) => set({ clientCertificate })}
                onError={setLocalError}
              />
              <PemFile
                label="Private key"
                value={draft.clientKey}
                required={signIn === "certificate"}
                disabled={busy}
                onChange={(clientKey) => set({ clientKey })}
                onError={setLocalError}
              />
            </div>
          )}
          <OpenConnectFields
            protocol={openconnect}
            settings={draft.openconnect}
            busy={busy}
            ownCa={!!draft.caCertificate}
            dtls={dtls}
            onChange={(next) => set({ openconnect: next })}
          />
        </>
      )}
      {draft.protocol === "IKEv2" && (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Sign in with">
              {(id) => (
                <NativeSelect
                  id={id}
                  className="w-full"
                  value={draft.auth}
                  disabled={busy}
                  onChange={(event) =>
                    set({ auth: event.target.value as Ikev2Auth })
                  }
                >
                  <NativeSelectOption value="eapMschapv2">
                    Username and password
                  </NativeSelectOption>
                  {!systemClient && (
                    <NativeSelectOption value="certificate">
                      Certificate
                    </NativeSelectOption>
                  )}
                  <NativeSelectOption value="psk">
                    Pre-shared key
                  </NativeSelectOption>
                </NativeSelect>
              )}
            </FormField>
            <FormField label="Server identity">
              {(id) => (
                <Input
                  id={id}
                  value={draft.remoteId}
                  onChange={(event) => set({ remoteId: event.target.value })}
                  placeholder={draft.server.trim() || "Same as server"}
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={255}
                  disabled={busy}
                />
              )}
            </FormField>
          </div>
          <PemFile
            label="CA certificate"
            value={draft.caCertificate}
            disabled={busy}
            onChange={(caCertificate) => set({ caCertificate })}
            onError={setLocalError}
          />
          {draft.auth === "certificate" && (
            <div className="grid gap-4 sm:grid-cols-2">
              <PemFile
                label="Client certificate"
                value={draft.clientCertificate}
                required
                disabled={busy}
                onChange={(clientCertificate) => set({ clientCertificate })}
                onError={setLocalError}
              />
              <PemFile
                label="Private key"
                value={draft.clientKey}
                required
                disabled={busy}
                onChange={(clientKey) => set({ clientKey })}
                onError={setLocalError}
              />
            </div>
          )}
        </>
      )}
      {draft.protocol === "SSTP" && (
        <div className="grid gap-4 sm:grid-cols-2">
          <PemFile
            label="CA certificate"
            value={draft.caCertificate}
            disabled={busy || !!draft.certificateSha256.trim()}
            onChange={(caCertificate) => set({ caCertificate })}
            onError={setLocalError}
          />
          <FormField label="Certificate SHA-256">
            {(id) => (
              <Input
                id={id}
                className="font-mono text-[13px]"
                value={draft.certificateSha256}
                onChange={(event) =>
                  set({ certificateSha256: event.target.value })
                }
                placeholder="Any trusted"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={128}
                disabled={busy || !!draft.caCertificate}
              />
            )}
          </FormField>
        </div>
      )}
      {usesPsk && (
        <FormField label="Pre-shared key">
          {(id) => (
            <div className="relative">
              <Input
                id={id}
                className="pr-9"
                type={showSecret ? "text" : "password"}
                value={draft.psk}
                onChange={(event) => set({ psk: event.target.value })}
                autoComplete="off"
                maxLength={255}
                required
                disabled={busy}
              />
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="absolute top-1/2 right-0.5 -translate-y-1/2 text-muted-foreground"
                aria-label={showSecret ? "Hide key" : "Show key"}
                aria-pressed={showSecret}
                onClick={() => setShowSecret((shown) => !shown)}
              >
                {showSecret ? <EyeOff /> : <Eye />}
              </Button>
            </div>
          )}
        </FormField>
      )}
      <div className="flex gap-4">
        {usesTls(draft.protocol) && (
          <FormField label="Port" className="w-24 shrink-0">
            {(id) => (
              <Input
                id={id}
                type="number"
                min={1}
                max={65535}
                value={draft.port}
                required
                disabled={busy}
                onChange={(event) => set({ port: event.target.value })}
              />
            )}
          </FormField>
        )}
        {!systemClient && (
          <FormField
            label="DNS servers"
            description="Optional. Commas or lines."
          >
            {(id) => (
              <Input
                id={id}
                className="font-mono text-[13px]"
                value={draft.dnsServers}
                onChange={(event) => set({ dnsServers: event.target.value })}
                placeholder="Assigned by the server"
                spellCheck={false}
                maxLength={512}
                disabled={busy}
              />
            )}
          </FormField>
        )}
      </div>
      {usesIpsec(draft.protocol) && !systemClient && (
        <CheckboxCard
          checked={draft.legacyCrypto}
          onCheckedChange={(legacyCrypto) => set({ legacyCrypto })}
          disabled={busy}
          title="Legacy algorithms"
          description="3DES and modp1024, for old servers."
        />
      )}
      {(localError || error) && <FormError>{localError || error}</FormError>}
      <ModalFooter className="sm:justify-between">
        <Button type="button" variant="ghost" onClick={onBack} disabled={busy}>
          <ArrowLeft />
          Back
        </Button>
        <Button disabled={busy || !draft.server.trim()}>
          {busy && <Spinner />}Continue
        </Button>
      </ModalFooter>
    </form>
  );
}
