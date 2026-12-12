import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";
import type {
  DnsChoice,
  OpenVpnConnectInput,
  OpenVpnConnectionOptions,
} from "./bindings/models";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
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
  FormWarning,
  HelpText,
} from "@/components/app/form-field";
import { settingsList } from "./ProfileEditor";
import { errorMessage } from "./bridge";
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
  unavailable,
  onClose,
  onConnect,
}: {
  options: OpenVpnConnectionOptions;
  /** What the saved routing map offers this profile, when it is on the map. */
  routing?: ConnectRouting | null;
  /** The DNS choices from Routing and Settings, sent with every connection. */
  dns: DnsChoice;
  unavailable: string;
  onClose: () => void;
  onConnect: (input: OpenVpnConnectInput) => Promise<string | null>;
}) {
  const [remote, setRemote] = useState(options.remotes.length ? 0 : -1);
  const [allowDns, setAllowDns] = useState(false);
  const selected = options.remotes[remote];
  const needsDns = selected?.requiresBootstrapDns ?? false;
  const mapped = routing?.destinations ?? null;
  const [mode, setMode] = useState<"full" | "ipv4" | "split" | "map">(
    mapped ? "map" : "full",
  );
  const [destinations, setDestinations] = useState("");
  const [allowLan, setAllowLan] = useState(() =>
    loadAllowLan(options.profile.id),
  );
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
      allowLan,
      destinations:
        mode === "map" && mapped
          ? mapped
          : mode === "split"
            ? settingsList(destinations)
            : mode === "ipv4"
              ? ["0.0.0.0/0"]
              : ["0.0.0.0/0", "::/0"],
      domains: mode === "map" && mapped ? (routing?.domains ?? null) : null,
      dns: { ...dns, servers: [...dns.servers] },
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
      <ModalDescription>
        Review server and traffic protection for saved revision{" "}
        {options.profile.revision}. These choices apply to this connection.
      </ModalDescription>
      {options.profile.summary.legacyCrypto && (
        <FormWarning>
          Legacy encryption is allowed for this profile. The server may use
          AES-CBC, which protects traffic less well than modern ciphers.
        </FormWarning>
      )}
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <FormField label="VPN server">
          {(id) => (
            <NativeSelect
              id={id}
              className="w-full font-mono text-[13px]"
              value={remote}
              disabled={busy}
              onChange={(event) => {
                setRemote(Number(event.target.value));
                setAllowDns(false);
              }}
            >
              {options.remotes.map((remote, index) => (
                <NativeSelectOption key={index} value={index}>
                  {remote.endpoint} · {remote.transport}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          )}
        </FormField>
        {needsDns && (
          <>
            <HelpText className="rounded-lg border border-warning-border bg-warning-soft px-3.5 py-2.5 text-warning-foreground">
              This server name needs a system DNS lookup before protection
              starts. Your current DNS may send the lookup outside the VPN;
              traffic protection is off during this step. No credentials or
              profile keys are sent to the DNS resolver. The selected address
              stays fixed for this session, retries and authentication replies.
              Cancel and start a new connection to look up a changed address.
            </HelpText>
            <CheckboxCard
              checked={allowDns}
              disabled={busy || !!unavailable}
              onCheckedChange={setAllowDns}
              title="Allow system DNS lookup for this connection"
            />
          </>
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
                  event.target.value === "map" && mapped
                    ? "map"
                    : event.target.value === "split"
                      ? "split"
                      : event.target.value === "ipv4"
                        ? "ipv4"
                        : "full",
                )
              }
            >
              {mapped && (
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
            <FormField label="Protected destinations">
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
            <HelpText>
              Enter IPv4 or IPv6 CIDRs, separated by commas or lines. Other
              destinations use your ordinary connection. Each must be inside the
              networks the server routes.
            </HelpText>
          </>
        ) : mode === "ipv4" ? (
          <HelpText>
            For servers that assign only an IPv4 address. IPv6 is blocked while
            connected, so nothing bypasses the VPN; apps fall back to IPv4.
            Server routes are checked against your selection before the
            connection is reported as active.
          </HelpText>
        ) : (
          <HelpText>
            Full tunnel requires server support for both IPv4 and IPv6. If the
            server assigns only an IPv4 address, choose All IPv4 traffic. Server
            routes are checked against your selection before the connection is
            reported as active.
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
        <HelpText>
          The controller activates protection before starting the tunnel.
          Selected traffic stays blocked after a failure. Use Cancel or Restore
          networking to release it after cleanup. Off-tunnel DNS stays blocked
          while protection is active.
        </HelpText>
        {options.requiresPassword ? (
          <FieldSet className="gap-4 rounded-lg border p-4" disabled={busy}>
            <FieldLegend className="mb-0 px-1 text-sm">
              Session credentials
            </FieldLegend>
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Username">
                {(id) => (
                  <Input
                    id={id}
                    ref={username}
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
                  <Input
                    id={id}
                    ref={password}
                    type="password"
                    autoComplete="off"
                    maxLength={4096}
                    required
                  />
                )}
              </FormField>
            </div>
            <HelpText className="text-xs">
              Credentials are kept only for this session
              {options.staticChallenge ? "." : " and its retries."} They are not
              saved to the profile.
            </HelpText>
          </FieldSet>
        ) : (
          <HelpText>
            This profile uses its stored client certificate and private key.
          </HelpText>
        )}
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
              The response is used once. Automatic retry is disabled for this
              session. After a failure, restore networking and connect again
              with a fresh response. If the server requests another response,
              use Answer challenge on the connection screen.
            </HelpText>
          </FieldSet>
        )}
        {(error || unavailable) && (
          <FormError>{error || unavailable}</FormError>
        )}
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
              busy ||
              Boolean(unavailable) ||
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
