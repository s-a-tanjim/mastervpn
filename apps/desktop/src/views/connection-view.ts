import type {
  ProfileRecord,
  RuntimeStatus,
  SessionIdentity,
} from "../bindings/models";
import {
  connectionControl,
  connectionDescription,
  connectionFailure,
  installPlan,
  unavailableReason,
  unavailableRemedy,
  usesSystemClient,
} from "../connection";

/** Why the controller cannot run a profile, or nothing if it can. */
export function protocolBlock(
  status: RuntimeStatus | null,
  { summary }: ProfileRecord,
) {
  return status?.connection &&
    status.controllerAvailable &&
    !status.supportedProtocols.includes(summary.protocol)
    ? { reason: unavailableReason(status, summary.protocol) }
    : undefined;
}

/**
 * What the page with the Connect button says of the connection, and what the
 * button does. The desktop's Overview and a phone's Home both draw this.
 */
export function connectionView({
  status,
  session,
  selected,
  activeProfile,
  pending,
  phone,
}: {
  status: RuntimeStatus | null;
  /** The session last reported, also while the status cannot be read. */
  session: SessionIdentity | null;
  selected?: ProfileRecord;
  activeProfile?: ProfileRecord;
  pending: boolean;
  phone: boolean;
}) {
  const connection = status?.connection;
  const active = Boolean(connection ? connection.session : session);
  const needsAttention = Boolean(
    active ||
    (connection &&
      (connection.phase !== "disconnected" ||
        connection.protection !== "off" ||
        connection.cleanupRequired)),
  );
  // A protocol the controller cannot run: its state is a tag beside the
  // protocol, and the note says only what to do about it.
  const blocked =
    !active && selected ? protocolBlock(status, selected) : undefined;
  const plan = installPlan(blocked?.reason);
  const displayed = active ? activeProfile : selected;
  const systemClient = usesSystemClient(displayed?.summary.protocol, phone);
  const newerSettings = Boolean(
    connection?.session &&
    displayed &&
    displayed.revision !== connection.session.profileRevision,
  );
  const control = connectionControl(
    status,
    Boolean(selected),
    pending,
    selected?.summary.protocol,
    session,
  );
  const controllable = Boolean(selected || active);
  // One line under the status: why the button is disabled, else what to do.
  // Without a controller report the status itself is the reason.
  const note = !connection
    ? ""
    : blocked?.reason
      ? (unavailableRemedy(blocked.reason) ?? "")
      : controllable
        ? control.reason || connectionDescription(status, systemClient)
        : "The controller has not confirmed an idle connection.";
  /** The ids of what says why the button is disabled. */
  const describedBy = blocked
    ? plan || note
      ? "protocol-state connection-note"
      : "protocol-state"
    : !control.reason
      ? undefined
      : connection
        ? "connection-note"
        : "connection-status";
  return {
    active,
    needsAttention,
    blocked,
    plan,
    displayed,
    newerSettings,
    control,
    controllable,
    note,
    describedBy,
    failure: connectionFailure(connection, systemClient),
  };
}
