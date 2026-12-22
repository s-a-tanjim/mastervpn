import { useEffect, useId, useState } from "react";
import { Network } from "lucide-react";
import { backend } from "../bridge";
import type { OtherVpn } from "../other-vpns";
import { Switch } from "@/components/ui/switch";
import { Chips } from "@/components/app/chips";
import type { Path } from "./RoutingNodes";

export const BLOCKED_WHILE_CONNECTED = "Blocked while connected";

const listed = (values: string[]) =>
  `${values.slice(0, 2).join(", ")}${values.length > 2 ? ` +${values.length - 2}` : ""}`;

/** What another program's VPN takes, before any destination of the map. */
export function OtherVpnRow({
  vpn,
  path,
  via,
  lit,
  open,
  onToggle,
}: {
  vpn: OtherVpn;
  /** What becomes of its networks, as a wire and in words. */
  path: Path;
  via: string;
  /** It decides what was asked in "Where does this go?". */
  lit: boolean;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <li
      className="routing-node routing-rule routing-automatic"
      data-exit={vpn.id}
      data-path={path}
      data-lit={lit ? "" : undefined}
      data-open={open ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${vpn.id}`}
      />
      <button
        className="routing-node-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="routing-node-text">
          <strong>{vpn.name}</strong>
          <small className="network-value">{listed(vpn.destinations)}</small>
        </span>
        <span className="routing-via">{via}</span>
      </button>
      {open && (
        <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
          <Chips values={vpn.destinations} />
        </div>
      )}
      <span
        className="routing-port routing-port-out"
        data-port={`out:${vpn.id}`}
        aria-hidden="true"
      />
    </li>
  );
}

/**
 * Records that the user has seen this VPN and its switch; true when that is
 * new. Until then an automatic connection blocks it.
 */
function useFirstShown(vpn: OtherVpn, offered: boolean): boolean {
  const [isNew, setIsNew] = useState(false);
  const { program, interface: name, wanted } = vpn;
  useEffect(() => {
    if (!offered) return;
    const note = async () => {
      if (await backend.windowHidden()) return;
      const seen = { program, interface: name, reachable: wanted };
      const added = await backend.noteOtherVpns([seen]);
      if (added.length > 0) setIsNew(true);
    };
    const shown = () => void note().catch(() => {});
    shown();
    window.addEventListener("focus", shown);
    return () => window.removeEventListener("focus", shown);
  }, [offered, program, name, wanted]);
  return isNew;
}

/** Another program's VPN as an exit: read-only but for one switch. */
export function OtherVpnExit({
  vpn,
  names,
  lit,
  connected,
  onReachable,
}: {
  vpn: OtherVpn;
  /** The names its DNS answers. */
  names: string[];
  lit: boolean;
  connected: boolean;
  /** Absent when the controller cannot keep it reachable. */
  onReachable?: (reachable: boolean) => void;
}) {
  const id = useId();
  const isNew = useFirstShown(vpn, onReachable !== undefined);
  // A session keeps what it pinned when it connected.
  const stale = connected && (vpn.changed || vpn.wanted !== vpn.reachable);
  return (
    <div
      className="routing-node routing-exit"
      data-exit={vpn.id}
      data-path={vpn.reachable ? "other" : "blocked"}
      data-lit={lit ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`exit:${vpn.id}`}
      />
      <div className="routing-node-face">
        <Network size={16} />
        <span className="routing-node-text">
          <strong title={vpn.name}>{vpn.name}</strong>
          <small>{vpn.managedBy}</small>
        </span>
      </div>
      {names.length > 0 && (
        <dl className="routing-facts">
          <div title={names.slice(0, 40).join(", ")}>
            <dt>Names</dt>
            <dd>{listed(names)}</dd>
          </div>
        </dl>
      )}
      {onReachable && (
        <div className="routing-exit-line justify-between">
          <label htmlFor={id}>Reachable while connected</label>
          <Switch id={id} checked={vpn.wanted} onCheckedChange={onReachable} />
        </div>
      )}
      {(isNew || !vpn.reachable || vpn.changed || stale) && (
        <p className="routing-exit-line routing-tagged">
          {isNew && <span className="routing-tag">New</span>}
          {!vpn.reachable && (
            <span className="routing-tag">{BLOCKED_WHILE_CONNECTED}</span>
          )}
          {vpn.changed && <span className="routing-tag">Routes changed</span>}
          {stale && <small>Reconnect to apply</small>}
        </p>
      )}
    </div>
  );
}
