import { useState } from "react";
import type { RemoteAccessSettings } from "./bindings/models";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { FormField } from "@/components/app/form-field";
import { cn } from "@/lib/utils";
import { OpenConnectFields } from "./OpenConnectFields";
import { usesSystemClient } from "./connection";
import { usePhone } from "./platform";
import { isOpenConnect } from "./profile";

/** Plain remote-access settings; secrets and sign-in stay as added. */
export function RemoteAccessFields({
  settings,
  dns,
  busy,
  dtls,
  onChange,
  onDns,
}: {
  settings: RemoteAccessSettings;
  /** DNS servers as typed, one per line or comma-separated. */
  dns: string;
  busy: boolean;
  /** Whether this system can use DTLS. */
  dtls: boolean;
  onChange: (settings: RemoteAccessSettings) => void;
  onDns: (dns: string) => void;
}) {
  const systemClient = usesSystemClient(settings.remoteProtocol, usePhone());
  // It takes none, so one from an import can only be removed.
  const [showsDns] = useState(!systemClient || dns !== "");
  return (
    <div className="grid gap-4">
      <div
        className={cn(
          "grid gap-4",
          settings.port === null
            ? "sm:grid-cols-2"
            : "sm:grid-cols-[minmax(0,1fr)_6rem_8rem]",
        )}
      >
        <FormField label="Server">
          {(id) => (
            <Input
              id={id}
              className="font-mono text-[13px]"
              value={settings.server}
              maxLength={253}
              required
              spellCheck={false}
              disabled={busy}
              onChange={(event) =>
                onChange({ ...settings, server: event.target.value })
              }
            />
          )}
        </FormField>
        {settings.port !== null && (
          <FormField label="Port">
            {(id) => (
              <Input
                id={id}
                type="number"
                min={1}
                max={65535}
                value={settings.port || ""}
                required
                disabled={busy}
                onChange={(event) =>
                  onChange({ ...settings, port: Number(event.target.value) })
                }
              />
            )}
          </FormField>
        )}
        <FormField label="MTU">
          {(id) => (
            <Input
              id={id}
              type="number"
              min={systemClient ? 1280 : 576}
              max={1500}
              value={settings.mtu ?? ""}
              placeholder="Automatic"
              disabled={busy}
              onChange={(event) =>
                onChange({
                  ...settings,
                  mtu:
                    event.target.value === ""
                      ? null
                      : Number(event.target.value),
                })
              }
            />
          )}
        </FormField>
      </div>
      {settings.remoteProtocol === "IKEv2" && (
        <FormField label="Server identity">
          {(id) => (
            <Input
              id={id}
              value={settings.remoteId ?? ""}
              placeholder={settings.server || "Same as server"}
              maxLength={255}
              spellCheck={false}
              disabled={busy}
              onChange={(event) =>
                onChange({
                  ...settings,
                  remoteId: event.target.value || null,
                })
              }
            />
          )}
        </FormField>
      )}
      {settings.remoteProtocol === "SSTP" && (
        <FormField label="Certificate SHA-256">
          {(id) => (
            <Input
              id={id}
              className="font-mono text-[13px]"
              value={settings.certificateSha256 ?? ""}
              placeholder="Any trusted"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={128}
              disabled={busy}
              onChange={(event) =>
                onChange({
                  ...settings,
                  certificateSha256: event.target.value || null,
                })
              }
            />
          )}
        </FormField>
      )}
      {settings.openconnect && isOpenConnect(settings.remoteProtocol) && (
        <OpenConnectFields
          protocol={settings.remoteProtocol}
          settings={settings.openconnect}
          busy={busy}
          signInTag="Untested"
          dtls={dtls}
          onChange={(openconnect) => onChange({ ...settings, openconnect })}
        />
      )}
      {showsDns && (
        <FormField label="DNS servers">
          {(id) => (
            <Textarea
              id={id}
              className="min-h-16 font-mono text-[13px]"
              value={dns}
              onChange={(event) => onDns(event.target.value)}
              placeholder="Assigned by the server"
              maxLength={4096}
              rows={2}
              disabled={busy}
              spellCheck={false}
            />
          )}
        </FormField>
      )}
    </div>
  );
}
