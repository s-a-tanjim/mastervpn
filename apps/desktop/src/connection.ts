import type {
  ConnectionPhase,
  ControllerFeature,
  ConnectionSnapshot,
  FailureCode,
  ProtectionState,
  RuntimeStatus,
  SessionIdentity,
  Protocol,
  UnavailableReason,
} from "./bindings/models";
import { isPhonePlatform } from "./platform";

const phases: Record<ConnectionPhase, string> = {
  disconnected: "Disconnected",
  preparing: "Preparing",
  authenticating: "Establishing connection",
  awaitingAuthentication: "Authentication required",
  connected: "Connected",
  reconnecting: "Reconnecting",
  disconnecting: "Disconnecting",
  failed: "Connection failed",
};

const protection: Record<ProtectionState, string> = {
  off: "Protection off",
  enforcing: "Protection on",
  blocking: "Blocking traffic",
  degraded: "Protection needs attention",
};

const sessionControls: Record<ConnectionPhase, string> = {
  disconnected: "Restore networking",
  preparing: "Cancel connection",
  authenticating: "Cancel connection",
  awaitingAuthentication: "Cancel connection",
  connected: "Disconnect",
  reconnecting: "Cancel connection",
  disconnecting: "Disconnecting…",
  failed: "Restore networking",
};

/** Guidance for phases where the user has something to wait for or do. */
const sessionDescriptions: Record<ConnectionPhase, string> = {
  disconnected: "Restore networking to remove the saved session.",
  preparing: "Preparing the tunnel and its traffic protection.",
  authenticating: "Establishing the tunnel and checking its network policy.",
  awaitingAuthentication:
    "Answer the VPN server's challenge to continue, or cancel the connection.",
  connected: "",
  reconnecting: "The controller is retrying the connection.",
  disconnecting: "Cleaning up the session's network settings.",
  failed: "Restore networking to finish cleanup and clear the saved session.",
};

const failures: Record<FailureCode, string> = {
  endpointResolutionFailed:
    "The VPN server name could not be resolved. Check your ordinary DNS connection, then try again.",
  transport: "The tunnel connection was interrupted.",
  peerUnreachable: "The VPN peer did not establish a connection.",
  authenticationRejected: "The VPN server rejected authentication.",
  authenticationExpired:
    "The authentication prompt expired. Clear this session and connect again.",
  signInDisabled:
    "The server asks for a web sign-in. Turn on Web sign-in for this profile.",
  signInUnsupported:
    "The server asks for a kind of sign-in that is not supported.",
  signInPageRefused: "The server's sign-in page has an unsafe address.",
  signInTimedOut: "The web sign-in was not finished in time.",
  signInRejected: "The server rejected the web sign-in.",
  proxyUnreachable: "The HTTP proxy did not answer.",
  proxyAuthenticationRejected: "The HTTP proxy rejected the sign-in.",
  proxyRefused: "The HTTP proxy refused to connect to the VPN server.",
  serverSettingsChanged: "The VPN server changed its settings.",
  certificateRejected: "Certificate verification failed.",
  engineFailed:
    "The VPN engine failed. Disconnect, then try again or export diagnostics.",
  unsupportedConfiguration:
    "The VPN engine or profile settings are unavailable. Check Diagnostics.",
  policyVerificationFailed:
    "Routing, DNS, IPv6, or traffic protection could not be verified.",
  dnsMissing:
    "The server assigned no DNS server. Add DNS servers for this profile.",
  tailscaleExitNode: "Tailscale exit node is on. Turn it off to connect.",
  tailscaleDns: "Tailscale answers all DNS. Turn off its DNS to connect.",
  otherDns: "Another program answers all DNS. Turn off its DNS to connect.",
  otherVpnInternet:
    "Another VPN carries your Internet traffic. Turn it off to connect.",
  otherVpnChanged: "The other VPN changed. Connect again.",
  otherVpnTooWide:
    "The other VPN is too wide to stay reachable. Connect again to block it.",
  alwaysOnVpn:
    "Android's always-on VPN is on for Pyxis. Turn it off to connect.",
  privateDns: "Private DNS is on. Turn it off to route names.",
  serverAuthorityNeeded:
    "This device has added CA certificates. Add the server's CA to the profile.",
  localNetworkDenied:
    "Local network access is off. Turn it on to reach this server.",
  appsMissing: "None of the chosen apps is installed.",
  protectionLost: "Traffic protection could not be confirmed.",
  cleanupIncomplete:
    "Networking cleanup is incomplete. Restore networking before reconnecting.",
  controllerStopped:
    "The connection controller stopped. Check networking recovery.",
};

/** What Android's own client cannot tell apart, or the user cannot set for it. */
const systemClientFailures: Partial<Record<FailureCode, string>> = {
  authenticationRejected:
    "The server refused the sign-in, or its certificate was not accepted.",
  dnsMissing: "The server assigned no DNS server.",
};

/**
 * Whether the phone's system runs the session with its own client: without
 * traffic protection, app rules, name rules or DNS servers of ours.
 */
export const usesSystemClient = (
  protocol: Protocol | undefined,
  phone: boolean,
): boolean => phone && protocol === "IKEv2";

/** `session` is the one last reported, known even while the status is not. */
export function connectionLabel(
  snapshot?: Pick<ConnectionSnapshot, "phase" | "webSignIn"> | null,
  session?: SessionIdentity | null,
): string {
  if (snapshot?.webSignIn) return "Signing in";
  if (snapshot) return phases[snapshot.phase];
  return session ? "Status unreadable" : "Controller unavailable";
}

/** "4:05". */
export const signInTime = (seconds: number): string =>
  `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;

export const ALL_FEATURES: ControllerFeature[] = [
  "nameRules",
  "splitDns",
  "blockAppDns",
  "dnsServers",
  "otherVpns",
  "dnsRoutes",
  "appRules",
  "incomingConnections",
];

/**
 * What the connected controller builds. Unknown while it is unreachable:
 * everything stays shown then, and Connect is disabled anyway.
 */
export function supportedFeatures(
  status: RuntimeStatus | null,
): ControllerFeature[] {
  if (status?.controllerReachable) return status.supportedFeatures;
  // Only Linux and Android can tell apps apart, and no phone's guard decides
  // about what comes in.
  return ALL_FEATURES.filter((feature) => {
    if (!status) return true;
    if (feature === "appRules")
      return status.platform === "linux" || status.platform === "android";
    return (
      feature !== "incomingConnections" || !isPhonePlatform(status.platform)
    );
  });
}

/** What the controller builds of a routing map for a profile of `protocol`. */
export const profileFeatures = (
  features: ControllerFeature[],
  protocol: Protocol,
  phone: boolean,
): ControllerFeature[] => (usesSystemClient(protocol, phone) ? [] : features);

/** DTLS is Linux's: elsewhere a profile that allows it connects over TLS alone. */
export const offersDtls = (status: RuntimeStatus | null): boolean =>
  !status ||
  (status.platform !== "windows" &&
    status.platform !== "macos" &&
    !isPhonePlatform(status.platform));

export function authenticationSession(
  status: RuntimeStatus | null,
): string | null {
  const connection = status?.connection;
  return status?.controllerAvailable &&
    status.controllerReachable &&
    status.supportedProtocols.includes("OpenVPN") &&
    connection?.phase === "awaitingAuthentication" &&
    connection.protection === "blocking" &&
    !connection.cleanupRequired
    ? (connection.session?.id ?? null)
    : null;
}

/**
 * Lockdown's standing guard while no session holds networking: blocking,
 * paused (with the seconds left), or not in place as set. Null when
 * lockdown is off, unknown, or a session's own guard decides.
 */
export function standingGuard(status: RuntimeStatus | null): {
  state: "blocking" | "paused" | "attention";
  pausedSeconds: number;
} | null {
  const lockdown = status?.controllerReachable ? status.lockdown : null;
  const connection = status?.connection;
  if (!lockdown?.enabled || !connection || connection.session) return null;
  if (lockdown.pausedSeconds !== null)
    return { state: "paused", pausedSeconds: lockdown.pausedSeconds };
  return {
    state: lockdown.enforced ? "blocking" : "attention",
    pausedSeconds: 0,
  };
}

/** "4 min" or "45 s", rounded up. */
export function pauseLeft(seconds: number): string {
  return seconds >= 60 ? `${Math.ceil(seconds / 60)} min` : `${seconds} s`;
}

export function protectionLabel(
  snapshot?: Pick<ConnectionSnapshot, "protection"> | null,
): string {
  return snapshot ? protection[snapshot.protection] : "Protection unverified";
}

/** The state alone, for a row already titled "Traffic protection". */
export function protectionState(
  snapshot?: Pick<ConnectionSnapshot, "protection"> | null,
): string {
  if (!snapshot) return "No controller report";
  return {
    off: "Off",
    enforcing: "On",
    blocking: "Blocking traffic",
    degraded: "Needs attention",
  }[snapshot.protection];
}

export function failureLabel(code: FailureCode): string {
  return failures[code];
}

/** `systemClient` as in `usesSystemClient`. */
export function connectionFailure(
  snapshot?: ConnectionSnapshot | null,
  systemClient = false,
): string | null {
  if (
    cleanFailedAttempt(snapshot) &&
    snapshot?.failure === "cleanupIncomplete"
  ) {
    return "Connection setup could not finish. Check Diagnostics.";
  }
  const failure = snapshot?.failure;
  if (!failure) return null;
  return (
    (systemClient ? systemClientFailures[failure] : undefined) ??
    failures[failure]
  );
}

function cleanFailedAttempt(snapshot?: ConnectionSnapshot | null): boolean {
  return Boolean(
    snapshot?.session &&
    snapshot.phase === "failed" &&
    !snapshot.cleanupRequired &&
    snapshot.protection === "off",
  );
}

/** Empty while idle or connected: the status line already says it. */
export function connectionDescription(
  status: RuntimeStatus | null,
  systemClient = false,
): string {
  if (cleanFailedAttempt(status?.connection)) {
    return "The controller confirmed that no tunnel or traffic guard remains. Clear this attempt before trying again.";
  }
  const connection = status?.connection;
  const signIn = connection?.webSignIn;
  if (signIn)
    return signIn.needsApproval
      ? `While you sign in, every program can reach ${signIn.host} outside the VPN.`
      : "";
  // A failure that left only the traffic guard: the Blocking traffic tag and
  // the Restore networking button already say it, and no cleanup is pending.
  if (
    connection?.phase === "failed" &&
    !connection.cleanupRequired &&
    connection.protection === "blocking"
  )
    return "";
  if (!connection?.session) return "";
  if (systemClient && connection.phase === "preparing")
    return "Preparing the tunnel.";
  return sessionDescriptions[connection.phase];
}

/** Why the controller cannot run `protocol`, if it said. */
export function unavailableReason(
  status: RuntimeStatus | null | undefined,
  protocol: Protocol,
): UnavailableReason | undefined {
  return status?.unavailableProtocols?.find(
    (item) => item.protocol === protocol,
  )?.reason;
}

function unavailableNote(status: RuntimeStatus, protocol: Protocol): string {
  const reason = unavailableReason(status, protocol);
  return reason
    ? unavailableText(protocol, reason)
    : `The connected controller does not support ${protocol}.`;
}

/** A tag for a protocol the controller cannot run. */
export function unavailableTag(reason: UnavailableReason | undefined): string {
  switch (reason?.kind) {
    case "missingPackages":
      return "Not installed";
    case "notInBuild":
      return "Not in this build";
    case "engineNotLoaded":
      return "Engine not loaded";
    case "untrustedHelper":
      return "Unsafe permissions";
    case "unsuitableHelper":
      return "Unsuitable version";
    case "missingCapabilities":
      return "Missing privileges";
    case "needsSystemVersion":
      return `Needs Android ${reason.version}`;
    case "notOnThisDevice":
      return "Not on this device";
    default:
      return "Unavailable";
  }
}

/** One sentence, for places with no tag beside it (tray, connect errors). */
export function unavailableText(
  protocol: Protocol,
  reason: UnavailableReason,
): string {
  switch (reason.kind) {
    case "missingPackages":
      return `${protocol} needs ${reason.packages.join(", ")}.`;
    case "untrustedHelper":
      return untrustedText(reason.path);
    case "unsuitableHelper":
      return unsuitableText(reason.path);
    case "missingCapabilities":
      return `${protocol} needs ${reason.capabilities.join(", ")}.`;
    case "notInBuild":
      return `${protocol} is not in this build.`;
    case "engineNotLoaded":
      return `The ${protocol} engine did not load. Reinstall Pyxis.`;
    case "needsSystemVersion":
      return `${protocol} needs Android ${reason.version}.`;
    case "notOnThisDevice":
      return `${protocol} is not available on this device.`;
  }
}

const untrustedText = (path: string) =>
  `${path} must be owned by root and not writable by others.`;

const unsuitableText = (path: string) =>
  `${path} must be version 9.1 or newer, built with GnuTLS.`;

/**
 * What to do, beside a tag that already names the state: nothing for missing
 * packages (their command is shown) or a build without the protocol.
 */
export function unavailableRemedy(
  reason: UnavailableReason | undefined,
): string | undefined {
  switch (reason?.kind) {
    case "untrustedHelper":
      return untrustedText(reason.path);
    case "unsuitableHelper":
      return unsuitableText(reason.path);
    case "missingCapabilities":
      return reason.capabilities.join(", ");
    case "engineNotLoaded":
      return "Reinstall Pyxis.";
    default:
      return undefined;
  }
}

/**
 * The system services these packages start on install; Pyxis runs its
 * own. Unit names without `.service`, which systemctl assumes.
 */
const packageServices: Record<string, string> = {
  "charon-systemd": "strongswan",
  xl2tpd: "xl2tpd",
};

export type InstallPlan = {
  packages: string[];
  /** The system services the command stops and disables. */
  services: string[];
  /** One line each; each but the last ends in `&&` or `;`, so lines pasted as shown still run. */
  steps: string[];
  /** The steps on one line, as copied. */
  command: string;
};

/**
 * Installs the missing packages, then stops and disables the system services
 * they start, since Pyxis runs private copies. Only services of packages
 * it installs, so an existing strongSwan setup is left alone.
 */
export function installPlan(
  reason: UnavailableReason | undefined,
): InstallPlan | undefined {
  if (reason?.kind !== "missingPackages") return undefined;
  const packages = reason.packages;
  const install = `sudo apt install ${packages.join(" ")}`;
  const services = packages.flatMap((name) =>
    packageServices[name] ? [packageServices[name]] : [],
  );
  // xl2tpd exits 1 on SIGTERM, which leaves its unit "failed"; strongswan
  // stops cleanly and is unloaded, so resetting it would fail the command.
  const failing = services.filter((name) => name === "xl2tpd");
  const steps = services.length
    ? [
        `${install} &&`,
        `sudo systemctl disable --now ${services.join(" ")}${failing.length ? " &&" : ""}`,
        ...(failing.length
          ? [`sudo systemctl reset-failed ${failing.join(" ")}`]
          : []),
      ]
    : [install];
  return { packages, services, steps, command: steps.join(" ") };
}

export const installCommand = (reason: UnavailableReason | undefined) =>
  installPlan(reason)?.command;

export function connectionControl(
  status: RuntimeStatus | null,
  hasProfile: boolean,
  pending: boolean,
  protocol: Protocol = "WireGuard",
  session: SessionIdentity | null = null,
) {
  const snapshot = status?.connection;
  // The session may have ended; the controller then refuses its ID.
  if (!snapshot && session)
    return {
      label: pending ? "Sending request…" : "Disconnect",
      action: "disconnect" as const,
      disabled: pending,
      reason: "",
    };
  const active = Boolean(snapshot?.session);
  const label = cleanFailedAttempt(snapshot)
    ? "Clear failed attempt"
    : snapshot?.session
      ? sessionControls[snapshot.phase]
      : "Connect";
  const reason = !snapshot
    ? "Controller status is unavailable."
    : !status?.controllerAvailable
      ? "Connection controls are unavailable in this build or controller."
      : !active && hasProfile && !status.supportedProtocols.includes(protocol)
        ? unavailableNote(status, protocol)
        : snapshot.phase === "disconnecting"
          ? "Waiting for the controller to finish cleanup."
          : !active && !hasProfile
            ? "Select a saved profile to connect."
            : "";
  return {
    label: pending ? "Sending request…" : label,
    action: active ? ("disconnect" as const) : ("connect" as const),
    disabled: pending || Boolean(reason),
    reason,
  };
}
