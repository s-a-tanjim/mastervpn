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

/**
 * What the file pickers offer. Not on phones, whose pickers grey out files of
 * a type they do not know.
 */
export const MATERIAL_EXTENSIONS = ".pem,.crt,.cer,.key,.txt";
export const PROFILE_EXTENSIONS = `.conf,.ovpn,.sswan,${MATERIAL_EXTENSIONS}`;

/**
 * The extension a profile's content calls for, or null for anything else. It
 * recognises no more than the importer accepts, which has the last word.
 */
export function profileExtension(
  content: string,
): "conf" | "ovpn" | "sswan" | null {
  const text = content.replace(/^\uFEFF/, "");
  if (text.trimStart().startsWith("{")) return isSswan(text) ? "sswan" : null;
  const lines = text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !/^[#;]/.test(line));
  if (lines[0] === "[Interface]") return "conf";
  const directives = new Set<string>();
  let block: string | null = null;
  for (const line of lines) {
    if (block !== null) {
      if (line === `</${block}>`) block = null;
      continue;
    }
    block = /^<([a-z0-9-]+)>$/.exec(line)?.[1] ?? null;
    if (block === null) directives.add(line.split(/\s/, 1)[0]);
  }
  return directives.has("client") && directives.has("remote") ? "ovpn" : null;
}

function isSswan(text: string): boolean {
  try {
    const { type, remote } = JSON.parse(text);
    return typeof type === "string" && typeof remote?.addr === "string";
  } catch {
    return false;
  }
}

/**
 * A profile whose name does not say so, given the extension its content calls
 * for; any other file as it is. A phone's file provider can hide the name's
 * extension, or add `.txt` to one it does not know.
 */
export async function withProfileExtension(file: File): Promise<File> {
  if (
    isProfileFile(file.name) ||
    /\.(pem|crt|cer|key)$/i.test(file.name) ||
    file.size > MAX_PROFILE_BYTES
  )
    return file;
  // Text that is not UTF-8 is no profile either.
  const extension = profileExtension(await readUtf8(file).catch(() => ""));
  if (!extension) return file;
  const name = file.name.replace(/\.txt$/i, "");
  return new File([file], isProfileFile(name) ? name : `${name}.${extension}`);
}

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
    "protocol" | "legacyCrypto" | "proxy" | "webSignIn" | "sharedKey"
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
  if (isRemoteAccess(summary.protocol))
    return [
      // Whoever knows the key can stand in for the server.
      ...(summary.sharedKey ? ["Shared key"] : []),
      ...(summary.legacyCrypto ? ["Legacy crypto"] : []),
    ];
  return summary.proxy?.basicAuth ? ["Basic proxy auth"] : [];
}

/** No free server exists to test GlobalProtect, Fortinet or browser sign-in. */
export const isUntested = (protocol: OpenConnectProtocol, browser: boolean) =>
  protocol !== "AnyConnect" || browser;
