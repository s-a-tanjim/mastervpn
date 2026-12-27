import { Plus, Trash2 } from "lucide-react";
import type { OpenVpnSettings } from "./bindings/models";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { FormField, HelpText } from "@/components/app/form-field";
import { OpenVpnAdvancedFields } from "./OpenVpnAdvancedFields";
import { fieldKey, type SettingsErrors } from "./openvpn-settings";

export function OpenVpnFields({
  settings,
  legacyCrypto,
  webSignIn,
  busy,
  errors,
  refusal,
  onChange,
}: {
  settings: OpenVpnSettings;
  legacyCrypto: boolean;
  /** Offers the web sign-in setting. */
  webSignIn: boolean;
  busy: boolean;
  errors: SettingsErrors;
  /** Why the profile as a whole was refused. */
  refusal?: string;
  onChange: (settings: OpenVpnSettings) => void;
}) {
  const advancedErrors = Object.fromEntries(
    Object.entries(errors).filter(([key]) => !key.startsWith("remote")),
  );
  return (
    <div className="grid gap-4">
      <HelpText>
        Include the port. IPv6 needs brackets: [2001:db8::1]:1194.
      </HelpText>
      {settings.remotes.map((remote, index) => (
        <FieldSet
          className="gap-4 rounded-lg border p-4"
          key={index}
          disabled={busy}
        >
          <FieldLegend className="mb-0 px-1 text-sm">
            Server {index + 1}
          </FieldLegend>
          <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_10rem]">
            <FormField
              label="Server endpoint"
              error={errors[fieldKey({ server: index })]}
            >
              {(id, refused) => (
                <Input
                  id={id}
                  {...refused}
                  className="font-mono text-[13px]"
                  value={remote.endpoint}
                  maxLength={300}
                  spellCheck={false}
                  onChange={(event) =>
                    onChange({
                      ...settings,
                      remotes: settings.remotes.map((r, i) =>
                        i === index
                          ? { ...r, endpoint: event.target.value }
                          : r,
                      ),
                    })
                  }
                />
              )}
            </FormField>
            <FormField label="Transport">
              {(id) => (
                <NativeSelect
                  id={id}
                  className="w-full"
                  value={remote.transport}
                  onChange={(event) =>
                    onChange({
                      ...settings,
                      remotes: settings.remotes.map((r, i) =>
                        i === index
                          ? { ...r, transport: event.target.value }
                          : r,
                      ),
                    })
                  }
                >
                  <NativeSelectOption value="udp">UDP</NativeSelectOption>
                  <NativeSelectOption value="udp4">
                    UDP · IPv4
                  </NativeSelectOption>
                  <NativeSelectOption value="udp6">
                    UDP · IPv6
                  </NativeSelectOption>
                  <NativeSelectOption value="tcp-client">
                    TCP
                  </NativeSelectOption>
                  <NativeSelectOption value="tcp4-client">
                    TCP · IPv4
                  </NativeSelectOption>
                  <NativeSelectOption value="tcp6-client">
                    TCP · IPv6
                  </NativeSelectOption>
                </NativeSelect>
              )}
            </FormField>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="self-start text-destructive hover:bg-destructive-soft hover:text-destructive"
            disabled={settings.remotes.length === 1}
            aria-label={`Remove server ${index + 1}`}
            onClick={() =>
              onChange({
                ...settings,
                remotes: settings.remotes.filter((_, i) => i !== index),
              })
            }
          >
            <Trash2 /> Remove server
          </Button>
        </FieldSet>
      ))}
      <div className="flex items-center gap-2">
        <Button
          type="button"
          variant="outline"
          disabled={busy || settings.remotes.length >= 8}
          onClick={() =>
            onChange({
              ...settings,
              remotes: [
                ...settings.remotes,
                { endpoint: "", transport: "udp" },
              ],
            })
          }
        >
          <Plus /> Add server
        </Button>
        {settings.remotes.length >= 8 && (
          <Badge variant="secondary">Up to 8 servers</Badge>
        )}
      </div>
      <OpenVpnAdvancedFields
        settings={settings.advanced}
        legacyCrypto={legacyCrypto}
        webSignIn={webSignIn}
        servers={settings.remotes.length}
        busy={busy}
        errors={advancedErrors}
        refusal={refusal}
        onChange={(advanced) => onChange({ ...settings, advanced })}
      />
    </div>
  );
}
