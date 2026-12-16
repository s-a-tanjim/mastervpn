import type {
  ConnectionPhase,
  ControllerFeature,
  ConnectionSnapshot,
  FailureCode,
  ProtectionState,
  RuntimeStatus,
  Protocol,
} from "./bindings/models";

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
  certificateRejected: "Certificate verification failed.",
  engineFailed:
    "The VPN engine failed. Disconnect, then try again or export diagnostics.",
  unsupportedConfiguration:
    "The VPN engine or profile settings are unavailable. Check Diagnostics.",
  policyVerificationFailed:
    "Routing, DNS, IPv6, or traffic protection could not be verified.",
  dnsMissing:
    "The server assigned no DNS server. Add DNS servers for this profile.",
  protectionLost: "Traffic protection could not be confirmed.",
  cleanupIncomplete:
    "Networking cleanup is incomplete. Restore networking before reconnecting.",
  controllerStopped:
    "The connection controller stopped. Check networking recovery.",
};

export function connectionLabel(
  snapshot?: Pick<ConnectionSnapshot, "phase"> | null,
): string {
  return snapshot ? phases[snapshot.phase] : "Controller unavailable";
}

export const ALL_FEATURES: ControllerFeature[] = [
  "nameRules",
  "splitDns",
  "blockAppDns",
  "dnsServers",
];

/**
 * What the connected controller builds. Unknown while it is unreachable:
 * everything stays shown then, and Connect is disabled anyway.
 */
export function supportedFeatures(
  status: RuntimeStatus | null,
): ControllerFeature[] {
  return status?.controllerReachable ? status.supportedFeatures : ALL_FEATURES;
}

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

export function connectionFailure(
  snapshot?: ConnectionSnapshot | null,
): string | null {
  if (
    cleanFailedAttempt(snapshot) &&
    snapshot?.failure === "cleanupIncomplete"
  ) {
    return "Connection setup could not finish. Check Diagnostics.";
  }
  return snapshot?.failure ? failures[snapshot.failure] : null;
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
export function connectionDescription(status: RuntimeStatus | null): string {
  if (cleanFailedAttempt(status?.connection)) {
    return "The controller confirmed that no tunnel or traffic guard remains. Clear this attempt before trying again.";
  }
  const connection = status?.connection;
  // A failure that left only the traffic guard: the Blocking traffic tag and
  // the Restore networking button already say it, and no cleanup is pending.
  if (
    connection?.phase === "failed" &&
    !connection.cleanupRequired &&
    connection.protection === "blocking"
  )
    return "";
  return connection?.session ? sessionDescriptions[connection.phase] : "";
}

export function connectionControl(
  status: RuntimeStatus | null,
  hasProfile: boolean,
  pending: boolean,
  protocol: Protocol = "WireGuard",
) {
  const snapshot = status?.connection;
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
        ? `The connected controller does not support ${protocol}.`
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
