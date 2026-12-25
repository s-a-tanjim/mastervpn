import { useState } from "react";
import type { OpenConnectSettings } from "./bindings/models";
import { Input } from "@/components/ui/input";
import { CheckboxCard, FormField } from "@/components/app/form-field";
import { settingsList } from "./ProfileEditor";
import type { OpenConnectProtocol } from "./profile";

/** What the add form and the editor share for the openconnect protocols. */
export function OpenConnectFields({
  protocol,
  settings,
  busy,
  ownCa = false,
  signInTag,
  dtls,
  onChange,
}: {
  protocol: OpenConnectProtocol;
  settings: OpenConnectSettings;
  busy: boolean;
  /** The profile brings a CA certificate, which rules out a pin. */
  ownCa?: boolean;
  /** Said of the browser sign-in where the way to sign in is not a choice. */
  signInTag?: string;
  /** Whether this system can use DTLS. */
  dtls: boolean;
  onChange: (settings: OpenConnectSettings) => void;
}) {
  const [sites, setSites] = useState(settings.signInSites.join(", "));
  const set = (next: Partial<OpenConnectSettings>) =>
    onChange({ ...settings, ...next });
  return (
    <>
      {protocol === "AnyConnect" && (
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Group">
            {(id) => (
              <Input
                id={id}
                value={settings.authGroup ?? ""}
                placeholder="Only if the server asks"
                maxLength={255}
                spellCheck={false}
                disabled={busy}
                onChange={(event) =>
                  set({ authGroup: event.target.value || null })
                }
              />
            )}
          </FormField>
          <FormField label="Path">
            {(id) => (
              <Input
                id={id}
                className="font-mono text-[13px]"
                value={settings.path ?? ""}
                placeholder="None"
                autoCapitalize="none"
                maxLength={255}
                spellCheck={false}
                disabled={busy}
                onChange={(event) => set({ path: event.target.value || null })}
              />
            )}
          </FormField>
        </div>
      )}
      {settings.signIn === "browser" && (
        <FormField
          label="Sign-in sites"
          tag={signInTag}
          description="While you sign in, every program can reach these sites outside the VPN."
        >
          {(id) => (
            <Input
              id={id}
              className="font-mono text-[13px]"
              value={sites}
              placeholder="example.com, *.example.com"
              autoCapitalize="none"
              maxLength={4096}
              spellCheck={false}
              disabled={busy}
              onChange={(event) => {
                setSites(event.target.value);
                set({ signInSites: settingsList(event.target.value) });
              }}
            />
          )}
        </FormField>
      )}
      <FormField label="Public key pin">
        {(id) => (
          <Input
            id={id}
            className="font-mono text-[13px]"
            value={settings.publicKeyPin ?? ""}
            placeholder="pin-sha256:…"
            autoCapitalize="none"
            maxLength={128}
            spellCheck={false}
            disabled={busy || ownCa}
            onChange={(event) =>
              set({ publicKeyPin: event.target.value || null })
            }
          />
        )}
      </FormField>
      {protocol === "AnyConnect" && dtls && (
        <CheckboxCard
          checked={settings.dtls}
          onCheckedChange={(dtls) => set({ dtls })}
          disabled={busy}
          title="DTLS"
          description="The server may choose AES-CBC with SHA-1."
        />
      )}
    </>
  );
}
