import { useEffect, useRef, useState } from "react";
import { Modal } from "./Modal";
import { errorMessage } from "./bridge";
import { settingsList } from "./ProfileEditor";
import type {
  WireGuardConnectInput,
  WireGuardConnectionOptions,
} from "./bindings/models";

export function WireGuardConnect({
  options,
  unavailable,
  onClose,
  onConnect,
}: {
  options: WireGuardConnectionOptions;
  unavailable: string;
  onClose: () => void;
  onConnect: (input: WireGuardConnectInput) => Promise<string | null>;
}) {
  const [allowed, setAllowed] = useState(false);
  const [mode, setMode] = useState<"profile" | "selected">("profile");
  const [destinations, setDestinations] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const working = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return (
    <Modal
      title={`Connect ${options.profile.name}`}
      busy={busy}
      onClose={onClose}
    >
      <p className="modal-intro">
        Review routing and traffic protection for saved revision{" "}
        {options.profile.revision}. These choices apply to this connection and
        its retries. They do not change your saved profile or its peers'
        AllowedIPs.
      </p>
      <ul className="endpoint-chips">
        {options.profile.summary.endpoints.map((endpoint, index) => (
          <li key={index} className="network-value">
            {endpoint}
          </li>
        ))}
      </ul>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (
            (options.requiresBootstrapDns && !allowed) ||
            busy ||
            working.current ||
            unavailable
          )
            return;
          working.current = true;
          setBusy(true);
          setError("");
          void onConnect({
            expectedRevision: options.profile.revision,
            allowBootstrapDns: options.requiresBootstrapDns && allowed,
            destinations:
              mode === "selected" ? settingsList(destinations) : null,
          })
            .then((message) => {
              if (!mounted.current) return;
              if (message) setError(message);
              else onClose();
            })
            .catch((error) => {
              if (mounted.current) setError(errorMessage(error));
            })
            .finally(() => {
              working.current = false;
              if (mounted.current) setBusy(false);
            });
        }}
      >
        <div className="profile-settings-fields">
          <label className="field">
            Traffic to protect
            <select
              value={mode}
              disabled={busy || !!unavailable}
              onChange={(event) =>
                setMode(
                  event.target.value === "selected" ? "selected" : "profile",
                )
              }
            >
              <option value="profile">Profile destinations</option>
              <option value="selected">Selected destinations</option>
            </select>
          </label>
          <p className="field-help">
            Profile destinations:{" "}
            {options.profile.summary.routes.join(", ") || "None"}. Selected
            destinations must stay within these peer-authorized networks.
          </p>
          {mode === "selected" && (
            <label className="field">
              Protected destinations
              <textarea
                value={destinations}
                onChange={(event) => setDestinations(event.target.value)}
                rows={3}
                maxLength={16384}
                required
                disabled={busy || !!unavailable}
                spellCheck={false}
                placeholder="10.8.0.0/24, fd00::/64"
              />
            </label>
          )}
          <p className="field-help">
            Enter IPv4 or IPv6 CIDRs, separated by commas or lines. Destinations
            outside the selected routes use your ordinary connection, including
            local networks. Protected destinations stay blocked if the tunnel
            fails.
          </p>
          <p className="field-help">
            Profile DNS:{" "}
            {options.profile.summary.dnsServers.join(", ") || "None configured"}
            . Every DNS server must be inside the selected routes. System DNS
            goes through the VPN globally; this is not split DNS. Off-tunnel DNS
            stays blocked, but HTTPS-based DNS in bypassed traffic is not
            inspected.
          </p>
          {options.requiresBootstrapDns && (
            <>
              <p className="field-help">
                This profile uses server names. Your current system DNS may send
                these lookups outside the VPN. Traffic protection is off during
                this step. No profile keys are sent to the DNS resolver.
                Resolved addresses stay fixed for this session and its retries.
                Cancel and start a new connection to look up changed server
                addresses.
              </p>
              <label className="storage-choice">
                <input
                  type="checkbox"
                  checked={allowed}
                  disabled={busy || !!unavailable}
                  onChange={(event) => setAllowed(event.target.checked)}
                />
                <span>Allow system DNS lookup for this connection</span>
              </label>
            </>
          )}
        </div>
        {(error || unavailable) && (
          <p className="notice error" role="alert">
            {error || unavailable}
          </p>
        )}
        <div className="modal-footer">
          <button
            type="button"
            className="button secondary"
            disabled={busy}
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            className="button primary"
            disabled={
              (options.requiresBootstrapDns && !allowed) ||
              busy ||
              !!unavailable
            }
          >
            {busy ? "Starting…" : "Connect"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
