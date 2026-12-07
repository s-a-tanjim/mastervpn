import { useEffect, useRef, useState } from "react";
import { ArrowLeft, Check, LoaderCircle } from "lucide-react";
import type {
  ProfileEditPreview,
  ProfileRecord,
  ProfileSettings,
} from "./bindings/models";
import { backend, errorMessage } from "./bridge";
import { Modal } from "./Modal";
import { OpenVpnFields } from "./OpenVpnFields";
import { ProfileDetails } from "./views/ProfileDetails";

/** Commas or lines separate list values; native validation remains authoritative. */
export function settingsList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((part) => part.trim())
    .filter(Boolean);
}

export function ProfileEditor({
  initial,
  active,
  onClose,
  onSaved,
  onStorageChange,
}: {
  initial: ProfileSettings;
  active: boolean;
  onClose: () => void;
  onSaved: (profile: ProfileRecord) => void;
  onStorageChange: () => void;
}) {
  const [settings, setSettings] = useState(initial.settings);
  const wireguard =
    initial.settings.protocol === "WireGuard" ? initial.settings : null;
  const [addresses, setAddresses] = useState(
    wireguard?.addresses.join("\n") ?? "",
  );
  const [dns, setDns] = useState(wireguard?.dnsServers.join("\n") ?? "");
  const [routes, setRoutes] = useState(
    wireguard?.peers.map((peer) => peer.allowedIps.join("\n")) ?? [],
  );
  const [preview, setPreview] = useState<ProfileEditPreview | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const working = useRef(false);
  const mounted = useRef(true);
  const token = useRef<string | null>(null);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (token.current) void backend.discard(token.current).catch(() => {});
    };
  }, []);

  function back() {
    if (token.current) void backend.discard(token.current).catch(() => {});
    token.current = null;
    setPreview(null);
    setError("");
  }

  async function submit() {
    if (working.current) return;
    working.current = true;
    setBusy(true);
    setError("");
    try {
      if (preview) {
        const record = await backend.saveEdit(preview.token);
        token.current = null;
        if (mounted.current) onSaved(record);
      } else {
        const result = await backend.previewEdit(
          initial.profile.id,
          initial.profile.revision,
          settings.protocol === "WireGuard"
            ? {
                ...settings,
                addresses: settingsList(addresses),
                dnsServers: settingsList(dns),
                peers: settings.peers.map((peer, index) => ({
                  ...peer,
                  allowedIps: settingsList(routes[index]),
                })),
              }
            : settings,
        );
        if (!mounted.current) {
          await backend.discard(result.token);
          return;
        }
        token.current = result.token;
        setPreview(result);
      }
    } catch (error) {
      if (mounted.current) setError(errorMessage(error));
    } finally {
      working.current = false;
      if (mounted.current) setBusy(false);
      onStorageChange();
    }
  }

  return (
    <Modal title={`Edit ${initial.profile.name}`} busy={busy} onClose={onClose}>
      <p className="modal-intro">
        {active
          ? "The active session keeps its current settings. Disconnect and reconnect to apply saved changes."
          : "Changes apply the next time this profile connects."}{" "}
        {settings.protocol === "WireGuard"
          ? "Authentication keys stay in native storage. Import a new profile to change keys or add/remove peers."
          : "Certificates and keys stay in native storage. Import a new profile to change authentication or TLS settings."}
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        {preview ? (
          <>
            <h3>Review the effective settings</h3>
            <ProfileDetails
              profile={{
                ...initial.profile,
                summary: preview.summary,
                revision: initial.profile.revision + 1,
              }}
            />
            {preview.settings.protocol === "WireGuard" ? (
              <dl className="profile-details">
                <div>
                  <dt>MTU</dt>
                  <dd>{preview.settings.mtu ?? "Automatic"}</dd>
                </div>
                <div>
                  <dt>Listen port</dt>
                  <dd>{preview.settings.listenPort ?? "Automatic"}</dd>
                </div>
                {preview.settings.peers.map((peer, index) => (
                  <div key={index}>
                    <dt>Peer {index + 1}</dt>
                    <dd>
                      {peer.endpoint}
                      <br />
                      Routes: {peer.allowedIps.join(", ")}
                      <br />
                      Keepalive:{" "}
                      {peer.persistentKeepalive === null
                        ? "Not configured"
                        : `${peer.persistentKeepalive} seconds`}
                    </dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="field-help">
                Tunnel addresses, routes, and DNS are proposed by the server and
                must be checked against the selected connection policy.
              </p>
            )}
            <p className="modal-intro">
              Saving creates revision {initial.profile.revision + 1}. The
              profile text is normalized and comments are removed. Storage
              remains{" "}
              {initial.profile.storage === "session"
                ? "session only"
                : "in the system keychain"}
              .
            </p>
            <button
              type="button"
              className="text-button"
              disabled={busy}
              onClick={back}
            >
              <ArrowLeft size={15} /> Back to settings
            </button>
          </>
        ) : settings.protocol === "OpenVPN" ? (
          <OpenVpnFields
            settings={settings}
            busy={busy}
            onChange={(next) => setSettings({ protocol: "OpenVPN", ...next })}
          />
        ) : (
          <div className="profile-settings-fields">
            <label className="field">
              Tunnel addresses
              <textarea
                value={addresses}
                onChange={(event) => setAddresses(event.target.value)}
                maxLength={16384}
                rows={2}
                required
                disabled={busy}
                spellCheck={false}
              />
            </label>
            <label className="field">
              DNS servers
              <textarea
                value={dns}
                onChange={(event) => setDns(event.target.value)}
                maxLength={16384}
                rows={2}
                disabled={busy}
                spellCheck={false}
              />
            </label>
            <p className="field-help">
              Use IP addresses for DNS and CIDR notation for tunnel addresses
              and routes, separated by commas or lines. Leaving DNS empty does
              not choose another resolver; the Linux lab requires DNS servers
              within the tunnel routes.
            </p>
            <div className="settings-number-row">
              <label className="field">
                MTU
                <input
                  type="number"
                  min={576}
                  max={9000}
                  step={1}
                  value={settings.mtu ?? ""}
                  placeholder="Automatic"
                  disabled={busy}
                  onChange={(event) =>
                    setSettings({
                      ...settings,
                      mtu:
                        event.target.value === ""
                          ? null
                          : Number(event.target.value),
                    })
                  }
                />
              </label>
              <label className="field">
                Listen port
                <input
                  type="number"
                  min={0}
                  max={65535}
                  step={1}
                  value={settings.listenPort ?? ""}
                  placeholder="Automatic"
                  disabled={busy}
                  onChange={(event) =>
                    setSettings({
                      ...settings,
                      listenPort:
                        event.target.value === ""
                          ? null
                          : Number(event.target.value),
                    })
                  }
                />
              </label>
            </div>
            {settings.peers.map((peer, index) => (
              <fieldset className="peer-settings" key={index} disabled={busy}>
                <legend>Peer {index + 1}</legend>
                <label className="field">
                  Server endpoint
                  <input
                    value={peer.endpoint}
                    maxLength={300}
                    required
                    spellCheck={false}
                    onChange={(event) =>
                      setSettings({
                        ...settings,
                        peers: settings.peers.map((p, i) =>
                          i === index
                            ? { ...p, endpoint: event.target.value }
                            : p,
                        ),
                      })
                    }
                  />
                </label>
                <label className="field">
                  Allowed tunnel routes
                  <textarea
                    value={routes[index]}
                    maxLength={65536}
                    required
                    rows={3}
                    spellCheck={false}
                    onChange={(event) =>
                      setRoutes(
                        routes.map((r, i) =>
                          i === index ? event.target.value : r,
                        ),
                      )
                    }
                  />
                </label>
                <label className="field">
                  Keepalive interval (seconds)
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    step={1}
                    value={peer.persistentKeepalive ?? ""}
                    placeholder="Not configured"
                    onChange={(event) =>
                      setSettings({
                        ...settings,
                        peers: settings.peers.map((p, i) =>
                          i === index
                            ? {
                                ...p,
                                persistentKeepalive:
                                  event.target.value === ""
                                    ? null
                                    : Number(event.target.value),
                              }
                            : p,
                        ),
                      })
                    }
                  />
                </label>
              </fieldset>
            ))}
            <p className="field-help">
              The experimental Linux controller accepts numeric endpoints only.
              Route, DNS, MTU, and protection compatibility are checked again
              before connection.
            </p>
          </div>
        )}
        {error && (
          <p className="notice error" role="alert">
            {error}
          </p>
        )}
        <footer className="modal-footer">
          <button
            type="button"
            className="button secondary"
            onClick={onClose}
            disabled={busy}
          >
            Cancel
          </button>
          <button className="button primary" disabled={busy}>
            {busy ? (
              <LoaderCircle size={16} className="spin" />
            ) : (
              <Check size={16} />
            )}
            {preview ? "Save settings" : "Review changes"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
