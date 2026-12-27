import { useEffect, useRef, useState } from "react";
import { ArrowLeft, Check } from "lucide-react";
import type {
  EditRefusal,
  ProfileEditPreview,
  ProfileRecord,
  ProfileSettings,
} from "./bindings/models";
import { backend, editRefusal, errorMessage } from "./bridge";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { FormError, FormField, HelpText } from "@/components/app/form-field";
import { OpenVpnChanges } from "./OpenVpnChanges";
import { OpenVpnFields } from "./OpenVpnFields";
import {
  blankServers,
  fieldKey,
  numberErrors,
  settingsChanges,
  type SettingsErrors,
} from "./openvpn-settings";
import { usePhone } from "./platform";
import { RemoteAccessFields } from "./RemoteAccessFields";
import { Detail, ProfileDetails } from "./views/ProfileDetails";

/** Commas or lines separate list values; native validation remains authoritative. */
export function settingsList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((part) => part.trim())
    .filter(Boolean);
}

export function ProfileEditor({
  initial,
  webSignIn,
  dtls,
  active,
  onClose,
  onSaved,
  onStorageChange,
}: {
  initial: ProfileSettings;
  /** The controller can run a web sign-in. */
  webSignIn: boolean;
  /** Whether this system can use DTLS. */
  dtls: boolean;
  active: boolean;
  onClose: () => void;
  onSaved: (profile: ProfileRecord) => void;
  onStorageChange: () => void;
}) {
  const phone = usePhone();
  const [settings, setSettings] = useState(initial.settings);
  const wireguard =
    initial.settings.protocol === "WireGuard" ? initial.settings : null;
  const [addresses, setAddresses] = useState(
    wireguard?.addresses.join("\n") ?? "",
  );
  const remote =
    initial.settings.protocol === "RemoteAccess" ? initial.settings : null;
  const [dns, setDns] = useState(
    (wireguard?.dnsServers ?? remote?.dnsServers ?? []).join("\n"),
  );
  const [routes, setRoutes] = useState(
    wireguard?.peers.map((peer) => peer.allowedIps.join("\n")) ?? [],
  );
  const [preview, setPreview] = useState<ProfileEditPreview | null>(null);
  const [error, setError] = useState("");
  // OpenVPN refusals show at their field, or at the top of its Advanced section.
  const [refusal, setRefusal] = useState<EditRefusal | null>(null);
  const [blanks, setBlanks] = useState<SettingsErrors>({});
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus();
  }, [refusal, blanks]);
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

  const openvpn = settings.protocol === "OpenVPN" ? settings : null;
  const errors: SettingsErrors = openvpn
    ? {
        ...blanks,
        ...(refusal?.field && { [fieldKey(refusal.field)]: refusal.message }),
        ...numberErrors(openvpn.advanced),
      }
    : {};
  const changes =
    preview?.settings.protocol === "OpenVPN" &&
    initial.settings.protocol === "OpenVPN"
      ? settingsChanges(initial.settings, preview.settings)
      : null;

  async function submit() {
    if (working.current) return;
    if (openvpn && !preview) {
      const blank = blankServers(openvpn);
      if (Object.keys(blank).length > 0) return setBlanks(blank);
    }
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
            : settings.protocol === "RemoteAccess"
              ? { ...settings, dnsServers: settingsList(dns) }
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
      if (!mounted.current) return;
      if (openvpn && !preview) setRefusal(editRefusal(error));
      else setError(errorMessage(error));
    } finally {
      working.current = false;
      if (mounted.current) setBusy(false);
      onStorageChange();
    }
  }

  const number = (value: string) => (value === "" ? null : Number(value));
  return (
    <Modal
      title={`Edit ${initial.profile.name}`}
      busy={busy}
      onClose={onClose}
      className="max-w-2xl"
    >
      <ModalDescription>
        {active
          ? "The active session keeps its current settings. Disconnect and reconnect to apply saved changes."
          : "Changes apply on the next connection."}{" "}
        {settings.protocol === "WireGuard"
          ? "Import a new profile to change keys or add/remove peers."
          : settings.protocol === "RemoteAccess"
            ? "Add a new profile to change the type, sign-in or keys."
            : "Import a new profile to change certificates or keys."}
      </ModalDescription>
      <form
        ref={form}
        className="flex flex-col gap-4"
        noValidate={!!openvpn}
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        {preview ? (
          <>
            {changes ? (
              <OpenVpnChanges changes={changes} />
            ) : (
              <>
                <h3 className="text-sm font-semibold">
                  Review the effective settings
                </h3>
                <ProfileDetails
                  profile={{
                    ...initial.profile,
                    summary: preview.summary,
                    revision: initial.profile.revision + 1,
                  }}
                />
              </>
            )}
            {preview.settings.protocol === "WireGuard" ? (
              <dl className="grid gap-x-6 gap-y-4 rounded-lg border p-4 sm:grid-cols-2">
                <Detail label="MTU">
                  {preview.settings.mtu ?? "Automatic"}
                </Detail>
                <Detail label="Listen port">
                  {preview.settings.listenPort ?? "Automatic"}
                </Detail>
                {preview.settings.peers.map((peer, index) => (
                  <Detail key={index} label={`Peer ${index + 1}`}>
                    <span className="network-value">{peer.endpoint}</span>
                    <br />
                    Routes: {peer.allowedIps.join(", ")}
                    <br />
                    Keepalive:{" "}
                    {peer.persistentKeepalive === null
                      ? "Not configured"
                      : `${peer.persistentKeepalive} seconds`}
                  </Detail>
                ))}
              </dl>
            ) : (
              !changes && (
                <HelpText>
                  Tunnel addresses, routes, and DNS are proposed by the server
                  and must be checked against the selected connection policy.
                </HelpText>
              )
            )}
            <ModalDescription>
              Saving creates revision {initial.profile.revision + 1}. The
              profile text is normalized and comments are removed. Storage
              remains{" "}
              {initial.profile.storage === "session"
                ? "session only"
                : phone
                  ? "on this device"
                  : "in the system keychain"}
              .
            </ModalDescription>
            <Button
              type="button"
              variant="link"
              className="h-auto self-start p-0"
              disabled={busy}
              onClick={back}
            >
              <ArrowLeft /> Back to settings
            </Button>
          </>
        ) : settings.protocol === "RemoteAccess" ? (
          <RemoteAccessFields
            settings={settings}
            dns={dns}
            busy={busy}
            dtls={dtls}
            onDns={setDns}
            onChange={(next) =>
              setSettings({
                ...next,
                protocol: "RemoteAccess",
              } as typeof settings)
            }
          />
        ) : settings.protocol === "OpenVPN" ? (
          <OpenVpnFields
            settings={settings}
            legacyCrypto={initial.profile.summary.legacyCrypto}
            webSignIn={
              webSignIn || initial.profile.summary.webSignIn !== undefined
            }
            busy={busy}
            errors={errors}
            refusal={refusal && !refusal.field ? refusal.message : undefined}
            onChange={(next) => {
              setSettings({ protocol: "OpenVPN", ...next });
              setRefusal(null);
              setBlanks({});
            }}
          />
        ) : (
          <div className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Tunnel addresses">
                {(id) => (
                  <Textarea
                    id={id}
                    className="min-h-16 font-mono text-[13px]"
                    value={addresses}
                    onChange={(event) => setAddresses(event.target.value)}
                    maxLength={16384}
                    rows={2}
                    required
                    disabled={busy}
                    spellCheck={false}
                  />
                )}
              </FormField>
              <FormField label="DNS servers">
                {(id) => (
                  <Textarea
                    id={id}
                    className="min-h-16 font-mono text-[13px]"
                    value={dns}
                    onChange={(event) => setDns(event.target.value)}
                    maxLength={16384}
                    rows={2}
                    disabled={busy}
                    spellCheck={false}
                  />
                )}
              </FormField>
            </div>
            <HelpText>
              Use IP addresses for DNS and CIDR notation for tunnel addresses
              and routes, separated by commas or lines. Leaving DNS empty does
              not choose another resolver; the Linux lab requires DNS servers
              within the tunnel routes.
            </HelpText>
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="MTU">
                {(id) => (
                  <Input
                    id={id}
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
                        mtu: number(event.target.value),
                      })
                    }
                  />
                )}
              </FormField>
              <FormField label="Listen port">
                {(id) => (
                  <Input
                    id={id}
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
                        listenPort: number(event.target.value),
                      })
                    }
                  />
                )}
              </FormField>
            </div>
            {settings.peers.map((peer, index) => (
              <FieldSet
                className="peer-settings gap-4 rounded-lg border p-4"
                key={index}
                disabled={busy}
              >
                <FieldLegend className="mb-0 px-1 text-sm">
                  Peer {index + 1}
                </FieldLegend>
                <FormField label="Server endpoint">
                  {(id) => (
                    <Input
                      id={id}
                      className="font-mono text-[13px]"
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
                  )}
                </FormField>
                <FormField label="Allowed tunnel routes">
                  {(id) => (
                    <Textarea
                      id={id}
                      className="font-mono text-[13px]"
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
                  )}
                </FormField>
                <FormField label="Keepalive interval (seconds)">
                  {(id) => (
                    <Input
                      id={id}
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
                                  persistentKeepalive: number(
                                    event.target.value,
                                  ),
                                }
                              : p,
                          ),
                        })
                      }
                    />
                  )}
                </FormField>
              </FieldSet>
            ))}
            <HelpText>
              The experimental Linux controller accepts numeric endpoints only.
              Route, DNS, MTU, and protection compatibility are checked again
              before connection.
            </HelpText>
          </div>
        )}
        {error && <FormError>{error}</FormError>}
        <ModalFooter>
          <Button
            type="button"
            variant="outline"
            onClick={onClose}
            disabled={busy}
          >
            Cancel
          </Button>
          <Button
            disabled={
              busy ||
              (preview
                ? changes?.length === 0
                : Object.values(errors).some(Boolean))
            }
          >
            {busy ? <Spinner /> : <Check />}
            {preview ? "Save settings" : "Review changes"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
