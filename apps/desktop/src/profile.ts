import type {
  ImportMaterial,
  MaterialKind,
  ProfileSummary,
  Protocol,
  RoutingMode,
} from "./bindings/models";

export const MAX_PROFILE_BYTES = 256 * 1024;
export const MAX_MATERIAL_BYTES = 16 * 1024;
export const materialLabel: Record<MaterialKind, string> = {
  ca: "Server CA certificate",
  clientCertificate: "Client certificate",
  privateKey: "Client private key",
  tlsAuth: "TLS authentication key",
  tlsCrypt: "TLS encryption key",
  tlsCryptV2: "TLS client encryption key",
};
export type MaterialFiles = Partial<Record<MaterialKind, File>>;

export async function readUtf8(
  file: Pick<File, "size" | "arrayBuffer">,
  limit = MAX_PROFILE_BYTES,
): Promise<string> {
  if (file.size === 0 || file.size > limit)
    throw new Error(`Choose a nonempty file of at most ${limit / 1024} KiB.`);
  const bytes = await file.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > limit)
    throw new Error(`Choose a nonempty file of at most ${limit / 1024} KiB.`);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error(
      "Use a UTF-8 text file. Binary bundles and encrypted keys are not supported yet.",
    );
  }
}

export async function readMaterials(
  required: MaterialKind[],
  files: MaterialFiles,
): Promise<ImportMaterial[]> {
  for (const kind of required) {
    const file = files[kind];
    if (!file)
      throw new Error(
        `Choose a file for ${materialLabel[kind].toLowerCase()}.`,
      );
    if (file.size === 0 || file.size > MAX_MATERIAL_BYTES)
      throw new Error(
        `${materialLabel[kind]} must be a nonempty file of at most 16 KiB.`,
      );
  }
  return Promise.all(
    required.map(async (kind) => ({
      kind,
      content: await readUtf8(files[kind]!, MAX_MATERIAL_BYTES),
    })),
  );
}
export const routingLabel: Record<RoutingMode, string> = {
  full: "Full tunnel",
  ipv4Only: "IPv4 default route",
  ipv6Only: "IPv6 default route",
  split: "Selected destinations",
  serverAssigned: "Negotiated on connection",
  exceptSelected: "All except selected destinations",
};

export function nameFromFile(filename: string): string {
  return (
    filename
      .replace(/\.(conf|ovpn|sswan|json)$/i, "")
      .replace(/[_-]+/g, " ")
      .trim()
      .slice(0, 80) || "New connection"
  );
}

export const isProfileFile = (name: string) =>
  /\.(conf|ovpn|sswan)$/i.test(name);

/** The protocols openconnect connects: its program on Linux, its library elsewhere. */
export type OpenConnectProtocol = "AnyConnect" | "GlobalProtect" | "Fortinet";

export const isOpenConnect = (
  protocol: Protocol,
): protocol is OpenConnectProtocol =>
  protocol === "AnyConnect" ||
  protocol === "GlobalProtect" ||
  protocol === "Fortinet";

/** Added by server rather than by file: one engine, one connect dialog. */
export const isRemoteAccess = (protocol: Protocol) =>
  protocol === "IKEv2" ||
  protocol === "L2TP" ||
  protocol === "PPTP" ||
  protocol === "SSTP" ||
  isOpenConnect(protocol);

/** Whether the protocol can carry IPv6. */
export const carriesIpv6 = (protocol: Protocol) =>
  protocol !== "L2TP" && protocol !== "PPTP" && protocol !== "SSTP";

/** Whether the server assigns the tunnel's DNS servers (all but WireGuard). */
export const serverAssignsDns = (protocol: Protocol) =>
  protocol !== "WireGuard";
export const MAX_SELECTED_FILES = 8;

/**
 * Read certificate/key files selected together. Only file contents are
 * returned; the backend assigns each one a role. Files without a PEM envelope
 * (notes, readmes) are skipped and never leave the WebView.
 */
export async function readSelectedMaterials(files: File[]): Promise<string[]> {
  const contents: string[] = [];
  for (const file of files) {
    if (file.size === 0 || file.size > MAX_MATERIAL_BYTES)
      throw new Error(
        `${file.name} is not a certificate or key file. Those are at most 16 KiB.`,
      );
    const text = await readUtf8(file, MAX_MATERIAL_BYTES);
    if (text.includes("-----BEGIN ")) contents.push(text);
  }
  if (contents.length === 0)
    throw new Error(
      "None of the selected files contain a certificate or key. Select the .pem, .crt or .key files supplied with this profile.",
    );
  if (contents.length > MAX_SELECTED_FILES)
    throw new Error(
      `Select at most ${MAX_SELECTED_FILES} certificate and key files.`,
    );
  return contents;
}

export function validateFile(file: {
  name: string;
  size: number;
}): string | null {
  if (file.size > MAX_PROFILE_BYTES)
    return "This file is too large. Choose a profile smaller than 256 KiB.";
  if (file.size === 0)
    return "This file is empty. Choose a VPN configuration file.";
  if (!isProfileFile(file.name))
    return "Choose a WireGuard .conf, OpenVPN .ovpn or strongSwan .sswan file.";
  return null;
}

/**
 * A profile summary's endpoint: `host:port`, and for OpenVPN the transport
 * after it in brackets. The transport reads as the editor names it.
 */
export function readEndpoint(text: string): {
  address: string;
  transport: string | null;
} {
  const match = /^(.+) \(([a-z0-9-]+)\)$/.exec(text);
  return match
    ? { address: match[1], transport: transportLabel(match[2]) }
    : { address: text, transport: null };
}

/** An OpenVPN transport (`udp`, `tcp6-client`, …) as the editor names it. */
export function transportLabel(transport: string): string {
  const known = /^(udp|tcp)([46])?(?:-client)?$/.exec(transport);
  return known
    ? `${known[1].toUpperCase()}${known[2] ? ` · IPv${known[2]}` : ""}`
    : transport;
}

/** Short state tags for a profile's protocol, algorithms and sign-in. */
export function protocolTags(
  summary: Pick<
    ProfileSummary,
    "protocol" | "legacyCrypto" | "proxy" | "webSignIn"
  >,
): string[] {
  if (isOpenConnect(summary.protocol)) {
    const browser = !!summary.webSignIn;
    return [
      ...(browser ? ["Browser sign-in"] : []),
      ...(isUntested(summary.protocol, browser) ? ["Untested"] : []),
      ...(summary.legacyCrypto ? ["Legacy crypto"] : []),
    ];
  }
  // PPTP is always legacy; "Insecure" says it once.
  if (summary.protocol === "PPTP") return ["Insecure"];
  if (summary.legacyCrypto && isRemoteAccess(summary.protocol))
    return ["Legacy crypto"];
  return summary.proxy?.basicAuth ? ["Basic proxy auth"] : [];
}

/** No free server exists to test GlobalProtect, Fortinet or browser sign-in. */
export const isUntested = (protocol: OpenConnectProtocol, browser: boolean) =>
  protocol !== "AnyConnect" || browser;
