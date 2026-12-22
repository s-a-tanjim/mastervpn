import { useId, useState, type ReactNode } from "react";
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
import { CheckboxCard, FormField } from "@/components/app/form-field";

const DATA_CIPHERS = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];
/** Offered only for a profile whose import allowed legacy algorithms. */
const LEGACY_CIPHERS = ["AES-256-CBC", "AES-192-CBC", "AES-128-CBC"];
const DIGESTS = ["SHA256", "SHA384", "SHA512"];

type Options = Array<[value: string, label: string]>;
const same = (values: string[]): Options => values.map((v) => [v, v]);

/** Everything an OpenVPN profile sets beyond its servers. */
export function OpenVpnAdvancedFields({
  settings,
  legacyCrypto,
  servers,
  busy,
  onChange,
}: {
  settings: OpenVpnAdvanced;
  legacyCrypto: boolean;
  servers: number;
  busy: boolean;
  onChange: (settings: OpenVpnAdvanced) => void;
}) {
  const set = (change: Partial<OpenVpnAdvanced>) =>
    onChange({ ...settings, ...change });
  const { proxy, serverName, mssfix } = settings;
  // Kept while the field they belong to is emptied and typed again.
  const [signIn, setSignIn] = useState(proxy?.signIn ?? "none");
  const [match, setMatch] = useState(serverName?.kind ?? "name");
  const [mssMode, setMssMode] = useState(mssfix?.mode ?? "payload");
  const ciphers = legacyCrypto
    ? [...DATA_CIPHERS, ...LEGACY_CIPHERS]
    : DATA_CIPHERS;

  const changeSignIn = (next: typeof signIn) => {
    setSignIn(next);
    if (proxy) set({ proxy: { ...proxy, signIn: next } });
  };

  return (
    <details
      className="group rounded-lg border px-4"
      // A closed section cannot show which of its fields is invalid.
      onInvalidCapture={(event) => {
        event.currentTarget.open = true;
      }}
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 rounded-md py-3 text-sm font-medium outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
        Advanced
        <ChevronRight
          className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
          aria-hidden="true"
        />
      </summary>
      <fieldset
        className="grid min-w-0 gap-x-4 gap-y-3 pb-4 sm:grid-cols-6"
        disabled={busy}
      >
        <TextField
          className="sm:col-span-4"
          label="HTTP proxy"
          value={proxy?.endpoint ?? ""}
          placeholder="None"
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
            <CheckboxCard
              consent
              checked={signIn === "basic"}
              onCheckedChange={(basic) =>
                changeSignIn(basic ? "basic" : "digest")
              }
              title="Allow Basic proxy auth"
              description="Sends the proxy password without encryption."
            />
          </div>
        )}
        <TextField
          className="sm:col-span-4"
          label="Server certificate name"
          value={serverName?.name ?? ""}
          placeholder="Not checked"
          onChange={(name) =>
            set({ serverName: name ? { name, kind: match } : null })
          }
        />
        <SelectField
          className="sm:col-span-2"
          label="Compare with"
          value={match}
          options={[
            ["name", "Common name"],
            ["namePrefix", "Start of common name"],
            ["subject", "Full subject"],
          ]}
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
          className="flex flex-wrap items-center gap-x-5 gap-y-2 sm:col-span-6"
        >
          <span className="text-sm font-medium">Data ciphers</span>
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
        </div>
        <SelectField
          className="sm:col-span-2"
          label="Fallback cipher"
          value={settings.cipher ?? ""}
          options={[["", "Automatic"], ...same(ciphers)]}
          onChange={(value) => set({ cipher: value || null })}
        />
        <SelectField
          className="sm:col-span-2"
          label="Packet authentication"
          value={settings.auth ?? ""}
          options={[
            ["", "Automatic"],
            ...same(legacyCrypto ? [...DIGESTS, "SHA1"] : DIGESTS),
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
          min={1280}
          max={1500}
          onChange={(tunMtu) => set({ tunMtu })}
        />
        <NumberField
          className="sm:col-span-2"
          label="MSS limit"
          value={mssfix?.size ?? null}
          min={576}
          max={1500}
          onChange={(size) =>
            set({ mssfix: size === null ? null : { size, mode: mssMode } })
          }
        />
        <SelectField
          className="sm:col-span-2"
          label="MSS limit counts"
          value={mssMode}
          options={[
            ["payload", "UDP payload"],
            ["mtu", "Whole packet"],
            ["fixed", "TCP segment"],
          ]}
          disabled={!mssfix}
          onChange={(value) => {
            const mode = value as MssfixMode;
            setMssMode(mode);
            if (mssfix) set({ mssfix: { ...mssfix, mode } });
          }}
        />
        <NumberField
          className="sm:col-span-2"
          label="Renew keys (seconds)"
          value={settings.renegotiateSeconds}
          min={0}
          max={86400}
          onChange={(renegotiateSeconds) => set({ renegotiateSeconds })}
        />
        <NumberField
          className="sm:col-span-2"
          label="Connect timeout (seconds)"
          value={settings.connectTimeoutSeconds}
          min={5}
          max={120}
          onChange={(connectTimeoutSeconds) => set({ connectTimeoutSeconds })}
        />
        <NumberField
          className="sm:col-span-2"
          label="Silence limit (seconds)"
          value={settings.silenceSeconds}
          min={20}
          max={600}
          onChange={(silenceSeconds) => set({ silenceSeconds })}
        />
        <div className="flex flex-wrap gap-x-5 gap-y-2 sm:col-span-6">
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
  className,
  onChange,
}: {
  label: string;
  value: string;
  placeholder: string;
  className: string;
  onChange: (value: string) => void;
}) {
  return (
    <FormField label={label} className={className}>
      {(id) => (
        <Input
          id={id}
          className="font-mono text-[13px]"
          value={value}
          placeholder={placeholder}
          maxLength={300}
          spellCheck={false}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </FormField>
  );
}

function NumberField({
  label,
  value,
  min,
  max,
  className,
  onChange,
}: {
  label: string;
  value: number | null;
  min: number;
  max: number;
  className: string;
  onChange: (value: number | null) => void;
}) {
  return (
    <FormField label={label} className={className}>
      {(id) => (
        <Input
          id={id}
          type="number"
          min={min}
          max={max}
          step={1}
          value={value ?? ""}
          placeholder="Automatic"
          onChange={(event) =>
            onChange(
              event.target.value === "" ? null : Number(event.target.value),
            )
          }
        />
      )}
    </FormField>
  );
}

function SelectField({
  label,
  value,
  options,
  disabled,
  className,
  onChange,
}: {
  label: string;
  value: string;
  options: Options;
  disabled?: boolean;
  className: string;
  onChange: (value: string) => void;
}) {
  return (
    <FormField label={label} className={className}>
      {(id) => (
        <NativeSelect
          id={id}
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
