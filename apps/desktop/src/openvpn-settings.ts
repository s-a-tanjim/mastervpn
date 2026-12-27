import type {
  MssfixMode,
  OpenVpnAdvanced,
  OpenVpnSettings,
  ProxySignIn,
  ServerNameKind,
  SettingsField,
} from "./bindings/models";
import { transportLabel } from "./profile";

export const DATA_CIPHERS = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];
/** Offered only for a profile whose import allowed legacy algorithms. */
export const LEGACY_CIPHERS = ["AES-256-CBC", "AES-192-CBC", "AES-128-CBC"];
export const LEGACY_DIGEST = "SHA1";

export const nameKindLabel: Record<ServerNameKind, string> = {
  name: "Common name",
  namePrefix: "Start of common name",
  subject: "Full subject",
};
export const mssModeLabel: Record<MssfixMode, string> = {
  payload: "UDP payload",
  mtu: "Whole packet",
  fixed: "TCP segment",
};

type Limits = { min: number; max: number; unit: string; zero?: true };
/** `zero`: 0 is allowed below the minimum. The importer checks them again. */
export const LIMITS = {
  tunMtu: { min: 1280, max: 1500, unit: "bytes" },
  mssfix: { min: 576, max: 1500, unit: "bytes" },
  renegotiateSeconds: { min: 300, max: 86400, unit: "s", zero: true },
  connectTimeoutSeconds: { min: 5, max: 120, unit: "s" },
  silenceSeconds: { min: 20, max: 600, unit: "s" },
} satisfies Record<string, Limits>;
export type NumberSetting = keyof typeof LIMITS;

/** What is wrong with each setting, by [`fieldKey`]. */
export type SettingsErrors = Record<string, string | undefined>;

export const fieldKey = (field: SettingsField): string =>
  typeof field === "string" ? field : `remote${field.server}`;

const numberOf = (settings: OpenVpnAdvanced, name: NumberSetting) =>
  name === "mssfix" ? (settings.mssfix?.size ?? null) : settings[name];

export function numberErrors(settings: OpenVpnAdvanced): SettingsErrors {
  const errors: SettingsErrors = {};
  for (const name of Object.keys(LIMITS) as NumberSetting[]) {
    const value = numberOf(settings, name);
    const { min, max, zero }: Limits = LIMITS[name];
    if (value === null || (zero && value === 0)) continue;
    if (!Number.isInteger(value) || value < min || value > max)
      errors[name] = `Use ${zero ? "0, or " : ""}${min} to ${max}.`;
  }
  return errors;
}

export function blankServers(settings: OpenVpnSettings): SettingsErrors {
  return Object.fromEntries(
    settings.remotes.flatMap(({ endpoint }, server) =>
      endpoint.trim()
        ? []
        : [[fieldKey({ server }), "Enter an address and port."]],
    ),
  );
}

export type SettingsChange = {
  name: string;
  before: string;
  after: string;
  /** What the change means for security. */
  tag?: string;
  /** The change lowers protection. */
  weaker?: boolean;
};

const signInLabel: Record<ProxySignIn, string> = {
  none: "None",
  digest: "Password",
  basic: "Password, Basic allowed",
};

const onOff = (value: boolean) => (value ? "On" : "Off");
const orAutomatic = (value: string | null) => value ?? "Automatic";
const cipherList = (list: string[]) =>
  list.length ? list.join(", ") : "Default";
const serverName = ({ serverName }: OpenVpnAdvanced) =>
  serverName
    ? `${serverName.name} · ${nameKindLabel[serverName.kind]}`
    : "Not checked";
const measured = (settings: OpenVpnAdvanced, name: NumberSetting) => {
  const value = numberOf(settings, name);
  return value === null ? "Automatic" : `${value} ${LIMITS[name].unit}`;
};

/** Every setting that differs, in the order of the form. */
export function settingsChanges(
  before: OpenVpnSettings,
  after: OpenVpnSettings,
): SettingsChange[] {
  const [old, now] = [before.advanced, after.advanced];
  const server = ({ remotes }: OpenVpnSettings, index: number) =>
    remotes[index]
      ? `${remotes[index].endpoint} · ${transportLabel(remotes[index].transport)}`
      : "None";
  const row = (
    name: string,
    show: (settings: OpenVpnAdvanced) => string,
    tag?: string | false,
    weaker = true,
  ): SettingsChange => ({
    name,
    before: show(old),
    after: show(now),
    ...(tag && { tag, weaker }),
  });
  const gains = (legacy: string[], used: (s: OpenVpnAdvanced) => string[]) =>
    used(now).some((v) => legacy.includes(v) && !used(old).includes(v));
  const legacyData = gains(LEGACY_CIPHERS, (s) => s.dataCiphers);
  const legacyFallback = gains(LEGACY_CIPHERS, (s) => [s.cipher ?? ""]);
  const looserName =
    now.serverName?.kind === "namePrefix" &&
    old.serverName !== null &&
    old.serverName.kind !== "namePrefix";
  return [
    ...Array.from(
      { length: Math.max(before.remotes.length, after.remotes.length) },
      (_, index) => ({
        name: `Server ${index + 1}`,
        before: server(before, index),
        after: server(after, index),
      }),
    ),
    row("HTTP proxy", (s) => s.proxy?.endpoint ?? "None"),
    row(
      "Proxy sign-in",
      (s) => signInLabel[s.proxy?.signIn ?? "none"],
      now.proxy?.signIn === "basic" && "Unencrypted password",
    ),
    row(
      "Web sign-in",
      ({ webSignIn }) => webSignIn?.sites.join(", ") || onOff(!!webSignIn),
      !!now.webSignIn && "Outside the VPN",
    ),
    row(
      "Server certificate name",
      serverName,
      !now.serverName
        ? "Name check removed"
        : looserName && "Looser name check",
    ),
    row(
      "Data ciphers",
      (s) => cipherList(s.dataCiphers),
      legacyData ? "Legacy cipher" : "Encryption",
      legacyData,
    ),
    row(
      "Fallback cipher",
      (s) => orAutomatic(s.cipher),
      legacyFallback ? "Legacy cipher" : "Encryption",
      legacyFallback,
    ),
    row(
      "Packet authentication",
      (s) => orAutomatic(s.auth),
      gains([LEGACY_DIGEST], (s) => [s.auth ?? ""]) && "Legacy digest",
    ),
    row(
      "Minimum TLS version",
      (s) => s.tlsVersionMin,
      now.tlsVersionMin < old.tlsVersionMin && "Older TLS allowed",
    ),
    row("Tunnel MTU", (s) => measured(s, "tunMtu")),
    row("MSS limit", (s) =>
      s.mssfix
        ? `${measured(s, "mssfix")} · ${mssModeLabel[s.mssfix.mode]}`
        : "Automatic",
    ),
    row(
      "Renew keys",
      (s) => measured(s, "renegotiateSeconds"),
      now.renegotiateSeconds === 0 && "Up to 7 days per key",
    ),
    row("Connect timeout", (s) => measured(s, "connectTimeoutSeconds")),
    row("Silence limit", (s) => measured(s, "silenceSeconds")),
    row("Random server", (s) => onOff(s.remoteRandom)),
    row("Random name prefix", (s) => onOff(s.randomHostname)),
    row(
      "Send client details",
      (s) => onOff(s.pushPeerInfo),
      now.pushPeerInfo && "TLS library version",
      false,
    ),
  ].filter((change) => change.before !== change.after);
}
