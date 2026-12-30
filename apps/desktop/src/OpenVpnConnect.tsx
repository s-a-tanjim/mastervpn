import {
  Fragment,
  useEffect,
  useId,
  useRef,
  useState,
  type RefObject,
} from "react";
import { Eye, EyeOff, Power } from "lucide-react";
import type {
  ControllerFeature,
  DnsChoice,
  OpenVpnConnectInput,
  OpenVpnConnectionOptions,
} from "./bindings/models";
import { Modal, ModalFooter } from "./Modal";
import { ProxyTag, WarningTag } from "@/components/app/tags";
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
import { remoteDestinations } from "./RemoteAccessConnect";
import { errorMessage } from "./bridge";
import { IncomingConnections } from "./IncomingConnections";
import { incomingAllowed } from "./incoming-access";
import { loadTrafficChoice, storeTrafficChoice } from "./traffic-choice";
import { protocolTags, transportLabel } from "./profile";
import { RoutingMapReview } from "./RoutingMapReview";
import {
  LAN_ACCESS_DESCRIPTION,
  LAN_ACCESS_TITLE,
  loadAllowLan,
  storeAllowLan,
} from "./lan-access";
import { offersMap, type ConnectRouting } from "./routing-plan";

export function OpenVpnConnect({
  options,
  routing = null,
  dns,
  otherVpns,
  features,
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
  features: ControllerFeature[];
  unavailable: string;
  onClose: () => void;
  onConnect: (input: OpenVpnConnectInput) => Promise<string | null>;
}) {
  const { proxy } = options;
  const random =
    options.profile.summary.randomServer === true && options.remotes.length > 1;
  /** Null: the controller picks one at random. */
  const [remote, setRemote] = useState(random ? null : 0);
  // Ticked to begin with: a server named by hostname cannot connect without it.
  const [allowDns, setAllowDns] = useState(true);
  const possible =
    remote === null
      ? options.remotes
      : options.remotes.slice(remote, remote + 1);
  const needsDns = [...possible, proxy].some(
    (contact) => contact?.requiresBootstrapDns,
  );
  const mapped = routing?.destinations ?? null;
  const offered = offersMap(routing);
  const onMap = offered || routing?.unsupported !== undefined;
  // Without a routing map, the choice this profile last connected with.
  const [last] = useState(() =>
    loadTrafficChoice(options.profile.id, ["full", "ipv4", "split"] as const),
  );
  const [mode, setMode] = useState<"full" | "ipv4" | "split" | "map">(
    onMap ? "map" : (last?.mode ?? "full"),
  );
  const unsent = mode === "map" && !offered;
  const [destinations, setDestinations] = useState(last?.destinations ?? "");
  const [allowLan, setAllowLan] = useState(() =>
    loadAllowLan(options.profile.id),
  );
  const savedUsername = options.savedUsername ?? null;
  const savedProxyUsername = proxy?.savedUsername ?? null;
  const requiresPassword =
    options.requiresPassword || proxy?.requiresPassword === true;
  const canRemember = options.profile.storage === "keychain";
  const [remember, setRemember] = useState(
    savedUsername !== null || savedProxyUsername !== null,
  );
  const rememberId = useId();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const username = useRef<HTMLInputElement>(null);
  const password = useRef<HTMLInputElement>(null);
  const proxyUsername = useRef<HTMLInputElement>(null);
  const proxyPassword = useRef<HTMLInputElement>(null);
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
    if (!possible.length || (needsDns && !allowDns)) return;
    working.current = true;
    setBusy(true);
    setError("");
    const input: OpenVpnConnectInput = {
      expectedRevision: options.profile.revision,
      remote,
      allowBootstrapDns: needsDns && allowDns,
      allowLan,
      allowIncoming: incomingAllowed(options.profile.id, features),
      otherVpns,
      destinations: remoteDestinations(mode, true, mapped, destinations),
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
      response: response.current?.value ?? "",
      proxyUsername: proxyUsername.current?.value ?? "",
      proxyPassword: proxyPassword.current?.value ?? "",
      rememberCredentials: requiresPassword && canRemember && remember,
    };
    for (const field of [
      username,
      password,
      proxyUsername,
      proxyPassword,
      response,
    ])
      if (field.current) field.current.value = "";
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
      input.proxyUsername = "";
      input.proxyPassword = "";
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
        {options.remotes.length === 1 &&
          options.remotes.map(({ endpoint, transport }) => (
            <Fragment key={endpoint}>
              <span className="network-value text-sm [overflow-wrap:anywhere]">
                {endpoint}
              </span>
              <Badge variant="outline">{transportLabel(transport)}</Badge>
            </Fragment>
          ))}
        {proxy && <ProxyTag endpoint={proxy.endpoint} />}
        {protocolTags(options.profile.summary).map((tag) => (
          <WarningTag key={tag}>{tag}</WarningTag>
        ))}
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
        className="flex flex-col gap-4"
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
                value={remote ?? "random"}
                disabled={busy}
                onChange={(event) => {
                  const { value } = event.target;
                  setRemote(value === "random" ? null : Number(value));
                  setAllowDns(true);
                }}
              >
                {random && (
                  <NativeSelectOption value="random">Random</NativeSelectOption>
                )}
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
            description={`The ${proxy ? "proxy" : "server"} name is looked up outside the VPN while traffic protection is off. The address stays fixed for this session, retries and authentication replies.`}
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
        {features.includes("incomingConnections") && (
          <IncomingConnections
            profileId={options.profile.id}
            disabled={busy || !!unavailable}
          />
        )}
        {requiresPassword ? (
          <FieldSet className="gap-4 rounded-lg border p-4" disabled={busy}>
            <FieldLegend className="mb-0 px-1 text-sm">Credentials</FieldLegend>
            {options.requiresPassword && (
              <SignIn
                labels={["Username", "Password"]}
                saved={savedUsername}
                username={username}
                password={password}
                busy={busy}
                maxLength={4096}
              />
            )}
            {proxy?.requiresPassword && (
              <SignIn
                labels={["Proxy username", "Proxy password"]}
                saved={savedProxyUsername}
                username={proxyUsername}
                password={proxyPassword}
                busy={busy}
                maxLength={255}
              />
            )}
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
              !possible.length ||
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

/** One username and password; the password can be a saved one, left blank. */
function SignIn({
  labels: [usernameLabel, passwordLabel],
  saved,
  username,
  password,
  busy,
  maxLength,
}: {
  labels: [username: string, password: string];
  saved: string | null;
  username: RefObject<HTMLInputElement | null>;
  password: RefObject<HTMLInputElement | null>;
  busy: boolean;
  maxLength: number;
}) {
  const [shown, setShown] = useState(false);
  // Submitting hides what was typed.
  useEffect(() => {
    if (busy) setShown(false);
  }, [busy]);
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <FormField label={usernameLabel}>
        {(id) => (
          <Input
            id={id}
            ref={username}
            defaultValue={saved ?? undefined}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={maxLength}
            required
          />
        )}
      </FormField>
      <FormField label={passwordLabel}>
        {(id) => (
          <div className="relative">
            <Input
              id={id}
              className="pr-9"
              ref={password}
              type={shown ? "text" : "password"}
              autoComplete="off"
              maxLength={maxLength}
              placeholder={saved !== null ? "Saved" : undefined}
              required={saved === null}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="absolute top-1/2 right-0.5 -translate-y-1/2 text-muted-foreground"
              aria-label={`${shown ? "Hide" : "Show"} ${passwordLabel.toLowerCase()}`}
              aria-pressed={shown}
              onClick={() => setShown((shown) => !shown)}
            >
              {shown ? <EyeOff /> : <Eye />}
            </Button>
          </div>
        )}
      </FormField>
    </div>
  );
}
