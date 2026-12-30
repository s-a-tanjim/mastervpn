import { useEffect, useId, useRef, useState } from "react";
import { Eye, EyeOff, Power } from "lucide-react";
import type {
  ControllerFeature,
  DnsChoice,
  RemoteAccessConnectInput,
  RemoteAccessConnectionOptions,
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
} from "@/components/app/form-field";
import { settingsList } from "./ProfileEditor";
import { errorMessage } from "./bridge";
import { IncomingConnections } from "./IncomingConnections";
import { incomingAllowed } from "./incoming-access";
import { loadTrafficChoice, storeTrafficChoice } from "./traffic-choice";
import { RoutingMapReview } from "./RoutingMapReview";
import {
  LAN_ACCESS_DESCRIPTION,
  LAN_ACCESS_TITLE,
  loadAllowLan,
  storeAllowLan,
} from "./lan-access";
import { offersMap, type ConnectRouting } from "./routing-plan";
import { carriesIpv6, protocolTags } from "./profile";

type Mode = "full" | "ipv4" | "split" | "map";

/** The destinations a mode sends. */
export function remoteDestinations(
  mode: Mode,
  ipv6: boolean,
  mapped: string[] | null,
  typed: string,
): string[] {
  // A map without destinations gives chosen apps the whole VPN.
  if (mode === "map" && mapped) return mapped;
  if (mode === "split") return settingsList(typed);
  return mode === "full" && ipv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"];
}

export function RemoteAccessConnect({
  options,
  routing = null,
  dns,
  otherVpns,
  features,
  unavailable,
  onClose,
  onConnect,
}: {
  options: RemoteAccessConnectionOptions;
  routing?: ConnectRouting | null;
  dns: DnsChoice;
  /** Interfaces of other VPN software to keep reachable. */
  otherVpns: string[];
  features: ControllerFeature[];
  unavailable: string;
  onClose: () => void;
  onConnect: (input: RemoteAccessConnectInput) => Promise<string | null>;
}) {
  const summary = options.profile.summary;
  const ipv6 = carriesIpv6(summary.protocol);
  const blocked = options.unavailable ?? unavailable;
  const needsDns = options.requiresBootstrapDns;
  // Ticked to begin with: a server named by hostname cannot connect without it.
  const [allowDns, setAllowDns] = useState(true);
  const mapped = routing?.destinations ?? null;
  const offered = offersMap(routing);
  const onMap = offered || routing?.unsupported !== undefined;
  // Without a routing map, the choice this profile last connected with.
  const [last] = useState(() =>
    loadTrafficChoice(
      options.profile.id,
      ipv6
        ? (["full", "ipv4", "split"] as const)
        : (["ipv4", "split"] as const),
    ),
  );
  const [mode, setMode] = useState<Mode>(
    onMap ? "map" : (last?.mode ?? (ipv6 ? "full" : "ipv4")),
  );
  const unsent = mode === "map" && !offered;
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
  const code = useRef<HTMLInputElement>(null);
  const working = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function submit() {
    if (working.current || blocked || unsent || (needsDns && !allowDns)) return;
    working.current = true;
    setBusy(true);
    setError("");
    const input: RemoteAccessConnectInput = {
      expectedRevision: options.profile.revision,
      allowBootstrapDns: needsDns && allowDns,
      allowLan,
      allowIncoming: incomingAllowed(options.profile.id, features),
      otherVpns,
      destinations: remoteDestinations(mode, ipv6, mapped, destinations),
      domains: mode === "map" ? (routing?.domains ?? null) : null,
      appRules: mode === "map" ? (routing?.appRules ?? null) : null,
      ...(mode === "map" && routing?.apps ? { apps: routing.apps } : {}),
      dns: {
        ...dns,
        ...(mode === "map" ? routing?.lookups : null),
        servers: [...dns.servers],
      },
      username: username.current?.value ?? "",
      password: password.current?.value ?? "",
      code: code.current?.value ?? "",
      rememberCredentials: options.requiresPassword && canRemember && remember,
    };
    if (username.current) username.current.value = "";
    if (password.current) password.current.value = "";
    if (code.current) code.current.value = "";
    setShowPassword(false);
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
      input.code = "";
      working.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  const tags = protocolTags(summary);
  return (
    <Modal
      title={`Connect ${options.profile.name}`}
      busy={busy}
      onClose={onClose}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{summary.protocol}</Badge>
        <span className="network-value text-sm">{summary.endpoints[0]}</span>
        {tags.map((tag) => (
          <Badge key={tag} variant="secondary">
            {tag}
          </Badge>
        ))}
      </div>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        {needsDns && (
          <CheckboxCard
            consent
            checked={allowDns}
            disabled={busy || !!blocked}
            onCheckedChange={setAllowDns}
            title="Allow system DNS lookup for this connection"
            description="The server name is looked up outside the VPN once; the address stays fixed for this session."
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
                      : event.target.value === "full" && ipv6
                        ? "full"
                        : "ipv4",
                )
              }
            >
              {onMap && (
                <NativeSelectOption value="map">
                  Saved routing map
                </NativeSelectOption>
              )}
              {ipv6 && (
                <NativeSelectOption value="full">
                  All IPv4 and IPv6 traffic
                </NativeSelectOption>
              )}
              <NativeSelectOption value="ipv4">
                {ipv6 ? "All IPv4 traffic" : "All traffic (IPv6 blocked)"}
              </NativeSelectOption>
              <NativeSelectOption value="split">
                Selected destinations
              </NativeSelectOption>
            </NativeSelect>
          )}
        </FormField>
        <RoutingMapReview routing={routing} active={mode === "map"} />
        {mode === "split" && (
          <FormField
            label="Protected destinations"
            description="CIDRs, separated by commas or lines."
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
                placeholder={
                  ipv6 ? "10.20.0.0/16, 2001:db8:20::/48" : "10.20.0.0/16"
                }
              />
            )}
          </FormField>
        )}
        <CheckboxCard
          checked={allowLan}
          disabled={busy || !!blocked}
          onCheckedChange={(value) => {
            setAllowLan(value);
            storeAllowLan(options.profile.id, value);
          }}
          title={LAN_ACCESS_TITLE}
          description={LAN_ACCESS_DESCRIPTION}
        />
        {features.includes("incomingConnections") && (
          <IncomingConnections
            profileId={options.profile.id}
            disabled={busy || !!blocked}
          />
        )}
        {options.requiresPassword && (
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
                    maxLength={255}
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
                      maxLength={255}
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
              {options.requiresCode && (
                <FormField label="One-time code">
                  {(id) => (
                    <Input
                      id={id}
                      ref={code}
                      autoComplete="one-time-code"
                      autoCapitalize="none"
                      spellCheck={false}
                      maxLength={255}
                      required
                    />
                  )}
                </FormField>
              )}
            </div>
            {canRemember && (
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
            )}
          </FieldSet>
        )}
        {(error || blocked) && <FormError>{error || blocked}</FormError>}
        <ModalFooter>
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
              busy || Boolean(blocked) || unsent || (needsDns && !allowDns)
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
