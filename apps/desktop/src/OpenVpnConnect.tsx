import { useEffect, useRef, useState } from "react";
import { LoaderCircle, Power } from "lucide-react";
import type {
  OpenVpnConnectInput,
  OpenVpnConnectionOptions,
} from "./bindings/models";
import { Modal } from "./Modal";
import { settingsList } from "./ProfileEditor";
import { errorMessage } from "./bridge";

export function OpenVpnConnect({
  options,
  unavailable,
  onClose,
  onConnect,
}: {
  options: OpenVpnConnectionOptions;
  unavailable: string;
  onClose: () => void;
  onConnect: (input: OpenVpnConnectInput) => Promise<string | null>;
}) {
  const [remote, setRemote] = useState(options.remotes.length ? 0 : -1);
  const [allowDns, setAllowDns] = useState(false);
  const selected = options.remotes[remote];
  const needsDns = selected?.requiresBootstrapDns ?? false;
  const [mode, setMode] = useState<"full" | "split">("full");
  const [destinations, setDestinations] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const username = useRef<HTMLInputElement>(null);
  const password = useRef<HTMLInputElement>(null);
  const response = useRef<HTMLInputElement>(null);
  const working = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function submit() {
    if (working.current || unavailable || !selected || (needsDns && !allowDns))
      return;
    working.current = true;
    setBusy(true);
    setError("");
    const input: OpenVpnConnectInput = {
      expectedRevision: options.profile.revision,
      remote,
      allowBootstrapDns: needsDns && allowDns,
      destinations:
        mode === "full" ? ["0.0.0.0/0", "::/0"] : settingsList(destinations),
      username: username.current?.value ?? "",
      password: password.current?.value ?? "",
      response: response.current?.value ?? "",
    };
    if (username.current) username.current.value = "";
    if (password.current) password.current.value = "";
    if (response.current) response.current.value = "";
    try {
      const result = await onConnect(input);
      if (mounted.current) {
        if (result) setError(result);
        else onClose();
      }
    } catch (error) {
      if (mounted.current) setError(errorMessage(error));
    } finally {
      input.username = "";
      input.password = "";
      input.response = "";
      working.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <Modal
      title={`Connect ${options.profile.name}`}
      busy={busy}
      onClose={onClose}
    >
      <p className="modal-intro">
        Review server and traffic protection for saved revision{" "}
        {options.profile.revision}. These choices apply to this connection.
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="profile-settings-fields">
          <label className="field">
            VPN server
            <select
              value={remote}
              disabled={busy}
              onChange={(event) => {
                setRemote(Number(event.target.value));
                setAllowDns(false);
              }}
            >
              {options.remotes.map((remote, index) => (
                <option key={index} value={index}>
                  {remote.endpoint} · {remote.transport}
                </option>
              ))}
            </select>
          </label>
          {needsDns && (
            <>
              <p className="field-help">
                This server name needs a system DNS lookup before protection
                starts. Your current DNS may send the lookup outside the VPN;
                traffic protection is off during this step. No credentials or
                profile keys are sent to the DNS resolver. The selected address
                stays fixed for this session, retries and authentication
                replies. Cancel and start a new connection to look up a changed
                address.
              </p>
              <label className="storage-choice">
                <input
                  type="checkbox"
                  checked={allowDns}
                  disabled={busy || !!unavailable}
                  onChange={(event) => setAllowDns(event.target.checked)}
                />
                <span>Allow system DNS lookup for this connection</span>
              </label>
            </>
          )}
          <label className="field">
            Traffic to protect
            <select
              value={mode}
              disabled={busy}
              onChange={(event) =>
                setMode(event.target.value === "split" ? "split" : "full")
              }
            >
              <option value="full">All IPv4 and IPv6 traffic</option>
              <option value="split">Selected destinations</option>
            </select>
          </label>
          {mode === "split" ? (
            <>
              <label className="field">
                Protected destinations
                <textarea
                  value={destinations}
                  onChange={(event) => setDestinations(event.target.value)}
                  rows={3}
                  maxLength={16384}
                  required
                  disabled={busy}
                  spellCheck={false}
                  placeholder="10.20.0.0/16, 2001:db8:20::/48"
                />
              </label>
              <p className="field-help">
                Enter IPv4 or IPv6 CIDRs, separated by commas or lines. Other
                destinations use your ordinary connection. The provider's tunnel
                networks and DNS servers must be inside these destinations.
              </p>
            </>
          ) : (
            <p className="field-help">
              Full tunnel requires server support for both IPv4 and IPv6. Server
              routes and DNS are checked against your selection before the
              connection is reported as active.
            </p>
          )}
          <p className="field-help">
            The controller activates protection before starting the tunnel.
            Selected traffic stays blocked after a failure. Use Cancel or
            Restore networking to release it after cleanup. Off-tunnel DNS stays
            blocked while protection is active.
          </p>
          {options.requiresPassword ? (
            <fieldset className="peer-settings" disabled={busy}>
              <legend>Session credentials</legend>
              <label className="field">
                Username
                <input
                  ref={username}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={4096}
                  required
                />
              </label>
              <label className="field">
                Password
                <input
                  ref={password}
                  type="password"
                  autoComplete="off"
                  maxLength={4096}
                  required
                />
              </label>
              <p className="field-help">
                Credentials are kept only for this session
                {options.staticChallenge ? "." : " and its retries."} They are
                not saved to the profile.
              </p>
            </fieldset>
          ) : (
            <p className="field-help">
              This profile uses its stored client certificate and private key.
            </p>
          )}
          {options.staticChallenge && (
            <fieldset className="peer-settings" disabled={busy}>
              <legend>Profile challenge</legend>
              <p className="field-help" id="challenge-source">
                This prompt comes from the imported profile. Only enter the
                response expected by your VPN provider.
              </p>
              <label className="field">
                {options.staticChallenge.prompt}
                <input
                  ref={response}
                  type={options.staticChallenge.echo ? "text" : "password"}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-describedby="challenge-source challenge-retry"
                  maxLength={4096}
                  required
                />
              </label>
              <p className="field-help" id="challenge-retry">
                The response is used once. Automatic retry is disabled for this
                session. After a failure, restore networking and connect again
                with a fresh response. If the server requests another response,
                use Answer challenge on the connection screen.
              </p>
            </fieldset>
          )}
        </div>
        {(error || unavailable) && (
          <p className="notice error" role="alert">
            {error || unavailable}
          </p>
        )}
        <footer className="modal-footer">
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
              busy ||
              Boolean(unavailable) ||
              !selected ||
              (needsDns && !allowDns)
            }
          >
            {busy ? (
              <LoaderCircle size={16} className="spin" />
            ) : (
              <Power size={16} />
            )}{" "}
            {busy ? "Sending request…" : "Connect"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
