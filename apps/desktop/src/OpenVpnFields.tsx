import { Plus, Trash2 } from "lucide-react";
import type { OpenVpnSettings } from "./bindings/models";

export function OpenVpnFields({
  settings,
  busy,
  onChange,
}: {
  settings: OpenVpnSettings;
  busy: boolean;
  onChange: (settings: OpenVpnSettings) => void;
}) {
  return (
    <div className="profile-settings-fields">
      <p className="field-help">
        Configure up to eight servers. Include the port in each endpoint; use
        brackets around IPv6 addresses, such as [2001:db8::1]:1194. Changes take
        effect on the next connection.
      </p>
      {settings.remotes.map((remote, index) => (
        <fieldset className="peer-settings" key={index} disabled={busy}>
          <legend>Server {index + 1}</legend>
          <label className="field">
            Server endpoint
            <input
              value={remote.endpoint}
              maxLength={300}
              required
              spellCheck={false}
              onChange={(event) =>
                onChange({
                  remotes: settings.remotes.map((r, i) =>
                    i === index ? { ...r, endpoint: event.target.value } : r,
                  ),
                })
              }
            />
          </label>
          <label className="field">
            Transport
            <select
              value={remote.transport}
              onChange={(event) =>
                onChange({
                  remotes: settings.remotes.map((r, i) =>
                    i === index ? { ...r, transport: event.target.value } : r,
                  ),
                })
              }
            >
              <option value="udp">UDP</option>
              <option value="udp4">UDP · IPv4</option>
              <option value="udp6">UDP · IPv6</option>
              <option value="tcp-client">TCP</option>
              <option value="tcp4-client">TCP · IPv4</option>
              <option value="tcp6-client">TCP · IPv6</option>
            </select>
          </label>
          <button
            type="button"
            className="text-button"
            disabled={settings.remotes.length === 1}
            aria-label={`Remove server ${index + 1}`}
            onClick={() =>
              onChange({
                remotes: settings.remotes.filter((_, i) => i !== index),
              })
            }
          >
            <Trash2 size={15} /> Remove server
          </button>
        </fieldset>
      ))}
      <button
        type="button"
        className="button secondary"
        disabled={busy || settings.remotes.length >= 8}
        onClick={() =>
          onChange({
            remotes: [...settings.remotes, { endpoint: "", transport: "udp" }],
          })
        }
      >
        <Plus size={16} /> Add server
      </button>
      <p className="field-help">
        The transport must match the provider's server. Importing or editing a
        server does not verify its identity or establish a connection.
      </p>
    </div>
  );
}
