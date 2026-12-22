import { useEffect, useId, useRef, useState } from "react";
import { Eye, EyeOff, Power } from "lucide-react";
import type {
  DnsChoice,
  OpenVpnConnectInput,
  OpenVpnConnectionOptions,
} from "./bindings/models";
import { Modal, ModalFooter } from "./Modal";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import {
  CheckboxCard,
  FormError,
  FormField,
  HelpText,
} from "@/components/app/form-field";
import { settingsList } from "./ProfileEditor";
import { errorMessage } from "./bridge";
import { loadTrafficChoice, storeTrafficChoice } from "./traffic-choice";
import { transportLabel } from "./profile";
import { RoutingMapReview } from "./RoutingMapReview";
import {
  LAN_ACCESS_DESCRIPTION,
  LAN_ACCESS_TITLE,
  loadAllowLan,
  storeAllowLan,
} from "./lan-access";
import type { ConnectRouting } from "./routing-plan";

export function OpenVpnConnect({
  options,
  routing = null,
  dns,
  otherVpns,
  unavailable,
  onClose,
  onConnect,
}: {
  options: OpenVpnConnectionOptions;
  /** What the saved routing map offers this profile, when it is on the map. */
  routing?: ConnectRouting | null;
  /** The DNS choices from Routing and Settings, sent with every connection. */
  dns: DnsChoice;
  /** Interfaces of other VPN software to keep reachable. */
  otherVpns: string[];
  unavailable: string;
  onClose: () => void;
  onConnect: (input: OpenVpnConnectInput) => Promise<string | null>;
}) {
  const [remote, setRemote] = useState(options.remotes.length ? 0 : -1);
  // Ticked to begin with: a server named by hostname cannot connect without it.
  const [allowDns, setAllowDns] = useState(true);
  const selected = options.remotes[remote];
  const needsDns = selected?.requiresBootstrapDns ?? false;
  const mapped = routing?.destinations ?? null;
  const onMap = mapped !== null || routing?.unsupported !== undefined;
  // Without a routing map, the choice this profile last connected with.
  const [last] = useState(() =>
    loadTrafficChoice(options.profile.id, ["full", "ipv4", "split"] as const),
  );
  const [mode, setMode] = useState<"full" | "ipv4" | "split" | "map">(
    onMap ? "map" : (last?.mode ?? "full"),
  );
  const unsent = mode === "map" && !mapped;
  const [destinations, setDestinations] = useState(last?.destinations ?? "");
  const [allowLan, setAllowLan] = useState(() =>
    loadAllowLan(options.profile.id),
  );
  const savedUsername = options.savedUsername ?? null;
  const canRemember = options.profile.storage === "keychain";
  const [remember, setRemember] = useState(savedUsername !== null);
  const rememberId = useId();
  const [showPassword, setShowPassword] = useState(false);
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
    if (working.current || unavailable || unsent) return;
    if (!selected || (needsDns && !allowDns)) return;
    working.current = true;
    setBusy(true);
    setError("");
    const input: OpenVpnConnectInput = {
      expectedRevision: options.profile.revision,
      remote,
      allowBootstrapDns: needsDns && allowDns,
      allowLan,
      otherVpns,
      destinations:
        mode === "map" && mapped
          ? mapped
          : mode === "split"
            ? settingsList(destinations)
            : mode === "ipv4"
              ? ["0.0.0.0/0"]
              : ["0.0.0.0/0", "::/0"],
      domains: mode === "map" && mapped ? (routing?.domains ?? null) : null,
      dns: {
        ...dns,
        ...(mode === "map" && mapped ? routing?.lookups : null),
        servers: [...dns.servers],
      },
      username: username.current?.value ?? "",
      password: password.current?.value ?? "",
      response: response.current?.value ?? "",
      rememberCredentials: options.requiresPassword && canRemember && remember,
    };
    if (username.current) username.current.value = "";
    if (password.current) password.current.value = "";
    setShowPassword(false);
    if (response.current) response.current.value = "";
    try {
      const result = await onConnect(input);
      // Kept once a connection is accepted with it, not for a rejected one.
      if (!result && mode !== "map")
        storeTrafficChoice(
          options.profile.id,
          mode,
          mode === "split" ? destinations : "",
        );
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
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{options.profile.summary.protocol}</Badge>
        {options.remotes.length === 1 && selected && (
          <>
            <span className="network-value text-sm [overflow-wrap:anywhere]">
              {selected.endpoint}
            </span>
            <Badge variant="outline">
              {transportLabel(selected.transport)}
            </Badge>
          </>
        )}
        {options.profile.summary.legacyCrypto && (
          <Badge
            variant="outline"
            className="border-warning-border bg-warning-soft text-warning-foreground"
            title="The server may use AES-CBC, which protects traffic less well than modern ciphers."
          >
            Legacy encryption
          </Badge>
        )}
      </div>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        {options.remotes.length > 1 && (
          <FormField label="VPN server">
            {(id) => (
              <NativeSelect
                id={id}
                className="w-full font-mono text-[13px]"
                value={remote}
                disabled={busy}
                onChange={(event) => {
                  setRemote(Number(event.target.value));
                  setAllowDns(true);
                }}
              >
                {options.remotes.map((remote, index) => (
                  <NativeSelectOption key={index} value={index}>
                    {remote.endpoint} · {transportLabel(remote.transport)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            )}
          </FormField>
        )}
        {needsDns && (
          <CheckboxCard
            consent
            checked={allowDns}
            disabled={busy || !!unavailable}
            onCheckedChange={setAllowDns}
            title="Allow system DNS lookup for this connection"
            description="The server name is looked up outside the VPN while traffic protection is off. The address stays fixed for this session, retries and authentication replies."
          />
        )}
        <FormField label="Traffic to protect">
          {(id) => (
            <NativeSelect
              id={id}
              className="w-full"
              value={mode}
              disabled={busy}
              onChange={(event) =>
                setMode(
                  event.target.value === "map" && onMap
                    ? "map"
                    : event.target.value === "split"
                      ? "split"
                      : event.target.value === "ipv4"
                        ? "ipv4"
                        : "full",
                )
              }
            >
              {onMap && (
                <NativeSelectOption value="map">
                  Saved routing map
                </NativeSelectOption>
              )}
              <NativeSelectOption value="full">
                All IPv4 and IPv6 traffic
              </NativeSelectOption>
              <NativeSelectOption value="ipv4">
                All IPv4 traffic
              </NativeSelectOption>
              <NativeSelectOption value="split">
                Selected destinations
              </NativeSelectOption>
            </NativeSelect>
          )}
        </FormField>
        <RoutingMapReview routing={routing} active={mode === "map"} />
        {mode === "map" ? null : mode === "split" ? (
          <>
            <FormField
              label="Protected destinations"
              description="CIDRs, separated by commas or lines. Everything else uses your ordinary connection."
            >
              {(id) => (
                <Textarea
                  id={id}
                  className="font-mono text-[13px]"
                  value={destinations}
                  onChange={(event) => setDestinations(event.target.value)}
                  rows={3}
                  maxLength={16384}
                  required
                  disabled={busy}
                  spellCheck={false}
                  placeholder="10.20.0.0/16, 2001:db8:20::/48"
                />
              )}
            </FormField>
          </>
        ) : mode === "ipv4" ? (
          <HelpText>
            For servers that assign only an IPv4 address. IPv6 is blocked while
            connected.
          </HelpText>
        ) : (
          <HelpText>
            Needs a server that assigns both IPv4 and IPv6 addresses. If yours
            assigns only IPv4, choose All IPv4 traffic.
          </HelpText>
        )}
        <CheckboxCard
          checked={allowLan}
          disabled={busy || !!unavailable}
          onCheckedChange={(value) => {
            setAllowLan(value);
            storeAllowLan(options.profile.id, value);
          }}
          title={LAN_ACCESS_TITLE}
          description={LAN_ACCESS_DESCRIPTION}
        />
        {options.requiresPassword ? (
          <FieldSet className="gap-4 rounded-lg border p-4" disabled={busy}>
            <FieldLegend className="mb-0 px-1 text-sm">Credentials</FieldLegend>
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Username">
                {(id) => (
                  <Input
                    id={id}
                    ref={username}
                    defaultValue={savedUsername ?? undefined}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={4096}
                    required
                  />
                )}
              </FormField>
              <FormField label="Password">
                {(id) => (
                  <div className="relative">
                    <Input
                      id={id}
                      className="pr-9"
                      ref={password}
                      type={showPassword ? "text" : "password"}
                      autoComplete="off"
                      maxLength={4096}
                      placeholder={savedUsername !== null ? "Saved" : undefined}
                      required={savedUsername === null}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      className="absolute top-1/2 right-0.5 -translate-y-1/2 text-muted-foreground"
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                      aria-pressed={showPassword}
                      onClick={() => setShowPassword((shown) => !shown)}
                    >
                      {showPassword ? <EyeOff /> : <Eye />}
                    </Button>
                  </div>
                )}
              </FormField>
            </div>
            {canRemember ? (
              <div className="flex items-center gap-2">
                <Checkbox
                  id={rememberId}
                  checked={remember}
                  onCheckedChange={(value) => setRemember(value === true)}
                />
                <Label htmlFor={rememberId} className="font-normal">
                  Remember username and password
                </Label>
              </div>
            ) : (
              <HelpText className="text-xs">
                Used for this session
                {options.staticChallenge ? "" : " and its retries"}, not saved
                to the profile.
              </HelpText>
            )}
          </FieldSet>
        ) : null}
        {options.staticChallenge && (
          <FieldSet className="gap-4 rounded-lg border p-4" disabled={busy}>
            <FieldLegend className="mb-0 px-1 text-sm">
              Profile challenge
            </FieldLegend>
            <HelpText className="text-xs" id="challenge-source">
              This prompt comes from the imported profile. Only enter the
              response expected by your VPN provider.
            </HelpText>
            <FormField label={options.staticChallenge.prompt}>
              {(id) => (
                <Input
                  id={id}
                  ref={response}
                  type={options.staticChallenge!.echo ? "text" : "password"}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-describedby="challenge-source challenge-retry"
                  maxLength={4096}
                  required
                />
              )}
            </FormField>
            <HelpText className="text-xs" id="challenge-retry">
              Used once. Automatic retry is disabled for this session; after a
              failure, connect again with a fresh response.
            </HelpText>
          </FieldSet>
        )}
        {(error || unavailable) && (
          <FormError>{error || unavailable}</FormError>
        )}
        <ModalFooter className="sm:items-center">
          <HelpText className="min-w-0 flex-1 text-xs leading-snug">
            If the tunnel fails, protected traffic stays blocked until you
            cancel or restore networking.
          </HelpText>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={onClose}
          >
            Cancel
          </Button>
          <Button
            disabled={
              busy ||
              Boolean(unavailable) ||
              unsent ||
              !selected ||
              (needsDns && !allowDns)
            }
          >
            {busy ? <Spinner /> : <Power />}
            {busy ? "Sending request…" : "Connect"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
