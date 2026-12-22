import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import type {
  MssfixMode,
  OpenVpnAdvanced,
  ServerNameKind,
  TlsVersion,
} from "./bindings/models";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { FieldError } from "@/components/ui/field";
import { FormError, FormField } from "@/components/app/form-field";
import {
  DATA_CIPHERS,
  LEGACY_CIPHERS,
  LEGACY_DIGEST,
  LIMITS,
  mssModeLabel,
  nameKindLabel,
  type NumberSetting,
  type SettingsErrors,
} from "./openvpn-settings";
import { settingsList } from "./ProfileEditor";

const DIGESTS = ["SHA256", "SHA384", "SHA512"];

type Options = Array<[value: string, label: string]>;
const same = (values: string[]): Options => values.map((v) => [v, v]);

/** Everything an OpenVPN profile sets beyond its servers. */
export function OpenVpnAdvancedFields({
  settings,
  legacyCrypto,
  webSignIn,
  servers,
  busy,
  errors,
  refusal,
  onChange,
}: {
  settings: OpenVpnAdvanced;
  legacyCrypto: boolean;
  webSignIn: boolean;
  servers: number;
  busy: boolean;
  errors: SettingsErrors;
  /** Why the profile as a whole was refused. */
  refusal?: string;
  onChange: (settings: OpenVpnAdvanced) => void;
}) {
  const set = (change: Partial<OpenVpnAdvanced>) =>
    onChange({ ...settings, ...change });
  const { proxy, serverName, mssfix } = settings;
  // Kept while the field they belong to is emptied and typed again.
  // Without the feature, one that is on can still be turned off.
  const [hadWebSignIn] = useState(settings.webSignIn !== null);
  const [signIn, setSignIn] = useState(proxy?.signIn ?? "none");
  const [match, setMatch] = useState(serverName?.kind ?? "name");
  const [sites, setSites] = useState(
    settings.webSignIn?.sites.join(", ") ?? "",
  );
  const [mssMode, setMssMode] = useState(mssfix?.mode ?? "payload");
  const ciphers = legacyCrypto
    ? [...DATA_CIPHERS, ...LEGACY_CIPHERS]
    : DATA_CIPHERS;

  const invalid = Object.values(errors).some(Boolean);
  const section = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (invalid || refusal) section.current!.open = true;
  }, [invalid, refusal]);

  const changeSignIn = (next: typeof signIn) => {
    setSignIn(next);
    if (proxy) set({ proxy: { ...proxy, signIn: next } });
  };

  return (
    <details ref={section} className="group rounded-lg border px-4">
      <summary className="flex cursor-pointer list-none items-center gap-1.5 rounded-md py-3 text-sm font-medium outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
        <span>Advanced</span>
        <ChevronRight
          className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
          aria-hidden="true"
        />
        {invalid && (
          <Badge variant="destructive" className="group-open:hidden">
            Invalid
          </Badge>
        )}
      </summary>
      {refusal && (
        <div className="pb-3">
          <FormError>{refusal}</FormError>
        </div>
      )}
      <fieldset
        className="grid min-w-0 gap-x-4 gap-y-3 pb-4 sm:grid-cols-6"
        disabled={busy}
      >
        <TextField
          className="sm:col-span-4"
          label="HTTP proxy"
          value={proxy?.endpoint ?? ""}
          placeholder="None"
          error={errors.proxy}
          onChange={(endpoint) =>
            set(
              endpoint
                ? { proxy: { endpoint, signIn }, randomHostname: false }
                : { proxy: null },
            )
          }
        />
        <SelectField
          className="sm:col-span-2"
          label="Proxy sign-in"
          value={signIn === "none" ? "none" : "password"}
          options={[
            ["none", "None"],
            ["password", "Password"],
          ]}
          disabled={!proxy}
          onChange={(value) =>
            changeSignIn(value === "none" ? "none" : "digest")
          }
        />
        {proxy && signIn !== "none" && (
          <div className="sm:col-span-6">
            <CheckRow
              label="Allow Basic proxy auth"
              checked={signIn === "basic"}
              tag="Unencrypted password"
              onChange={(basic) => changeSignIn(basic ? "basic" : "digest")}
            />
          </div>
        )}
        {(webSignIn || hadWebSignIn) && (
          <div className="sm:col-span-6">
            <CheckRow
              label="Web sign-in"
              checked={settings.webSignIn !== null}
              onChange={(on) =>
                set({ webSignIn: on ? { sites: settingsList(sites) } : null })
              }
            />
          </div>
        )}
        {settings.webSignIn && (
          <TextField
            className="sm:col-span-6"
            label="Sign-in sites"
            value={sites}
            placeholder="example.com, *.example.com"
            maxLength={4096}
            description="While you sign in, every program can reach these sites outside the VPN."
            error={errors.webSignIn}
            onChange={(text) => {
              setSites(text);
              set({ webSignIn: { sites: settingsList(text) } });
            }}
          />
        )}
        <TextField
          className="sm:col-span-4"
          label="Server certificate name"
          value={serverName?.name ?? ""}
          placeholder="Not checked"
          error={errors.serverName}
          onChange={(name) =>
            set({ serverName: name ? { name, kind: match } : null })
          }
        />
        <SelectField
          className="sm:col-span-2"
          label="Compare with"
          value={match}
          options={Object.entries(nameKindLabel)}
          disabled={!serverName}
          onChange={(value) => {
            const kind = value as ServerNameKind;
            setMatch(kind);
            if (serverName) set({ serverName: { ...serverName, kind } });
          }}
        />
        <div
          role="group"
          aria-label="Data ciphers"
          className="grid grid-cols-2 gap-x-4 gap-y-2 sm:col-span-6 sm:grid-cols-3"
        >
          <span className="col-span-full text-sm font-medium">
            Data ciphers
          </span>
          {ciphers.map((cipher) => (
            <CheckRow
              key={cipher}
              label={cipher}
              checked={
                settings.dataCiphers.length === 0
                  ? DATA_CIPHERS.includes(cipher)
                  : settings.dataCiphers.includes(cipher)
              }
              onChange={(checked) =>
                set({
                  dataCiphers: chosenCiphers(
                    settings.dataCiphers,
                    cipher,
                    checked,
                  ),
                })
              }
            />
          ))}
          <FieldError className="col-span-full text-[13px]">
            {errors.dataCiphers}
          </FieldError>
        </div>
        <SelectField
          className="sm:col-span-2"
          label="Fallback cipher"
          error={errors.cipher}
          value={settings.cipher ?? ""}
          options={[["", "Automatic"], ...same(ciphers)]}
          onChange={(value) => set({ cipher: value || null })}
        />
        <SelectField
          className="sm:col-span-2"
          label="Packet authentication"
          error={errors.auth}
          value={settings.auth ?? ""}
          options={[
            ["", "Automatic"],
            ...same(legacyCrypto ? [...DIGESTS, LEGACY_DIGEST] : DIGESTS),
          ]}
          onChange={(value) => set({ auth: value || null })}
        />
        <SelectField
          className="sm:col-span-2"
          label="Minimum TLS version"
          value={settings.tlsVersionMin}
          options={same(["1.2", "1.3"])}
          onChange={(value) => set({ tlsVersionMin: value as TlsVersion })}
        />
        <NumberField
          className="sm:col-span-2"
          label="Tunnel MTU"
          value={settings.tunMtu}
          setting="tunMtu"
          error={errors.tunMtu}
          onChange={(tunMtu) => set({ tunMtu })}
        />
        <NumberField
          className="sm:col-span-2"
          label="MSS limit"
          value={mssfix?.size ?? null}
          setting="mssfix"
          error={errors.mssfix}
          onChange={(size) =>
            set({ mssfix: size === null ? null : { size, mode: mssMode } })
          }
        />
        <SelectField
          className="sm:col-span-2"
          label="MSS limit counts"
          value={mssMode}
          options={Object.entries(mssModeLabel)}
          disabled={!mssfix}
          onChange={(value) => {
            const mode = value as MssfixMode;
            setMssMode(mode);
            if (mssfix) set({ mssfix: { ...mssfix, mode } });
          }}
        />
        <NumberField
          className="sm:col-span-2"
          label="Renew keys"
          value={settings.renegotiateSeconds}
          setting="renegotiateSeconds"
          error={errors.renegotiateSeconds}
          onChange={(renegotiateSeconds) => set({ renegotiateSeconds })}
        />
        <NumberField
          className="sm:col-span-2"
          label="Connect timeout"
          value={settings.connectTimeoutSeconds}
          setting="connectTimeoutSeconds"
          error={errors.connectTimeoutSeconds}
          onChange={(connectTimeoutSeconds) => set({ connectTimeoutSeconds })}
        />
        <NumberField
          className="sm:col-span-2"
          label="Silence limit"
          value={settings.silenceSeconds}
          setting="silenceSeconds"
          error={errors.silenceSeconds}
          onChange={(silenceSeconds) => set({ silenceSeconds })}
        />
        <div className="grid gap-x-4 gap-y-2 sm:col-span-6 sm:grid-cols-2">
          {(servers > 1 || settings.remoteRandom) && (
            <CheckRow
              label="Random server"
              checked={settings.remoteRandom}
              onChange={(remoteRandom) => set({ remoteRandom })}
            />
          )}
          <CheckRow
            label="Random name prefix"
            checked={settings.randomHostname}
            disabled={!!proxy}
            tag={proxy ? "Not with a proxy" : undefined}
            onChange={(randomHostname) => set({ randomHostname })}
          />
          <CheckRow
            label="Send client details"
            checked={settings.pushPeerInfo}
            tag="TLS library version"
            onChange={(pushPeerInfo) => set({ pushPeerInfo })}
          />
        </div>
      </fieldset>
    </details>
  );
}

/**
 * The list after ticking or clearing one cipher, in order of preference; the
 * default set is stored as the empty list. The last cipher stays.
 */
export function chosenCiphers(
  current: string[],
  cipher: string,
  checked: boolean,
): string[] {
  const list = current.length ? current : DATA_CIPHERS;
  const next = checked
    ? [...list.filter((value) => value !== cipher), cipher]
    : list.filter((value) => value !== cipher);
  if (next.length === 0) return current;
  return next.length === DATA_CIPHERS.length &&
    next.every((value, index) => value === DATA_CIPHERS[index])
    ? []
    : next;
}

function CheckRow({
  label,
  checked,
  disabled,
  tag,
  onChange,
}: {
  label: string;
  checked: boolean;
  disabled?: boolean;
  tag?: ReactNode;
  onChange: (checked: boolean) => void;
}) {
  const id = useId();
  return (
    <span className="flex items-center gap-2">
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={(value) => onChange(value === true)}
      />
      <Label htmlFor={id} className="font-normal">
        {label}
      </Label>
      {tag && <Badge variant="secondary">{tag}</Badge>}
    </span>
  );
}

function TextField({
  label,
  value,
  placeholder,
  maxLength = 300,
  description,
  error,
  className,
  onChange,
}: {
  label: string;
  value: string;
  placeholder: string;
  maxLength?: number;
  description?: string;
  error?: string;
  className: string;
  onChange: (value: string) => void;
}) {
  return (
    <FormField
      label={label}
      description={description}
      error={error}
      className={className}
    >
      {(id, refused) => (
        <Input
          id={id}
          {...refused}
          className="font-mono text-[13px]"
          value={value}
          placeholder={placeholder}
          maxLength={maxLength}
          spellCheck={false}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </FormField>
  );
}

function NumberField({
  label,
  setting,
  value,
  error,
  className,
  onChange,
}: {
  label: string;
  setting: NumberSetting;
  value: number | null;
  error?: string;
  className: string;
  onChange: (value: number | null) => void;
}) {
  return (
    <FormField label={label} error={error} className={className}>
      {(id, refused) => (
        <span className="relative">
          <Input
            id={id}
            {...refused}
            type="number"
            step={1}
            className="[appearance:textfield] pr-13 text-sm [&::-webkit-inner-spin-button]:appearance-none"
            value={value === null || Number.isNaN(value) ? "" : value}
            placeholder="Automatic"
            onChange={({ target }) =>
              // Text that is no number reads as empty; it must not pass as unset.
              onChange(
                target.validity.badInput
                  ? NaN
                  : target.value === ""
                    ? null
                    : target.valueAsNumber,
              )
            }
          />
          <span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-muted-foreground">
            {LIMITS[setting].unit}
          </span>
        </span>
      )}
    </FormField>
  );
}

function SelectField({
  label,
  value,
  options,
  disabled,
  error,
  className,
  onChange,
}: {
  label: string;
  value: string;
  options: Options;
  disabled?: boolean;
  error?: string;
  className: string;
  onChange: (value: string) => void;
}) {
  return (
    <FormField label={label} error={error} className={className}>
      {(id, refused) => (
        <NativeSelect
          id={id}
          {...refused}
          className="w-full"
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
        >
          {options.map(([value, text]) => (
            <NativeSelectOption key={value} value={value}>
              {text}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      )}
    </FormField>
  );
}
