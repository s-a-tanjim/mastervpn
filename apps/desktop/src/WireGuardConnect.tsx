import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { Button } from "@/components/ui/button";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { Chips } from "@/components/app/chips";
import {
  CheckboxCard,
  FormError,
  FormField,
  HelpText,
} from "@/components/app/form-field";
import { errorMessage } from "./bridge";
import { settingsList } from "./ProfileEditor";
import { RoutingMapReview } from "./RoutingMapReview";
import type { ConnectRouting } from "./routing-plan";
import {
  LAN_ACCESS_DESCRIPTION,
  LAN_ACCESS_TITLE,
  loadAllowLan,
  storeAllowLan,
} from "./lan-access";
import type {
  WireGuardConnectInput,
  WireGuardConnectionOptions,
} from "./bindings/models";

export function WireGuardConnect({
  options,
  routing = null,
  unavailable,
  onClose,
  onConnect,
}: {
  options: WireGuardConnectionOptions;
  /** What the saved routing map offers this profile, when it is on the map. */
  routing?: ConnectRouting | null;
  unavailable: string;
  onClose: () => void;
  onConnect: (input: WireGuardConnectInput) => Promise<string | null>;
}) {
  const [allowed, setAllowed] = useState(false);
  const [allowLan, setAllowLan] = useState(() =>
    loadAllowLan(options.profile.id),
  );
  const mapped = routing?.destinations ?? null;
  const [mode, setMode] = useState<"profile" | "selected" | "map">(
    mapped ? "map" : "profile",
  );
  const [destinations, setDestinations] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const working = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return (
    <Modal
      title={`Connect ${options.profile.name}`}
      busy={busy}
      onClose={onClose}
    >
      <ModalDescription>
        Review routing and traffic protection for saved revision{" "}
        {options.profile.revision}. These choices apply to this connection and
        its retries. They do not change your saved profile or its peers'
        AllowedIPs.
      </ModalDescription>
      <Chips values={options.profile.summary.endpoints} />
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          if (
            (options.requiresBootstrapDns && !allowed) ||
            busy ||
            working.current ||
            unavailable
          )
            return;
          working.current = true;
          setBusy(true);
          setError("");
          void onConnect({
            expectedRevision: options.profile.revision,
            allowBootstrapDns: options.requiresBootstrapDns && allowed,
            allowLan,
            destinations:
              mode === "map"
                ? mapped
                : mode === "selected"
                  ? settingsList(destinations)
                  : null,
            domains: mode === "map" ? (routing?.domains ?? null) : null,
          })
            .then((message) => {
              if (!mounted.current) return;
              if (message) setError(message);
              else onClose();
            })
            .catch((error) => {
              if (mounted.current) setError(errorMessage(error));
            })
            .finally(() => {
              working.current = false;
              if (mounted.current) setBusy(false);
            });
        }}
      >
        <FormField label="Traffic to protect">
          {(id) => (
            <NativeSelect
              id={id}
              className="w-full"
              value={mode}
              disabled={busy || !!unavailable}
              onChange={(event) =>
                setMode(
                  event.target.value === "map" && mapped
                    ? "map"
                    : event.target.value === "selected"
                      ? "selected"
                      : "profile",
                )
              }
            >
              {mapped && (
                <NativeSelectOption value="map">
                  Saved routing map
                </NativeSelectOption>
              )}
              <NativeSelectOption value="profile">
                Profile destinations
              </NativeSelectOption>
              <NativeSelectOption value="selected">
                Selected destinations
              </NativeSelectOption>
            </NativeSelect>
          )}
        </FormField>
        <RoutingMapReview routing={routing} active={mode === "map"} />
        <HelpText>
          Profile destinations:{" "}
          <span className="network-value text-foreground">
            {options.profile.summary.routes.join(", ") || "None"}
          </span>
          . Selected destinations must stay within these peer-authorized
          networks.
        </HelpText>
        {mode === "selected" && (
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
                disabled={busy || !!unavailable}
                spellCheck={false}
                placeholder="10.8.0.0/24, fd00::/64"
              />
            )}
          </FormField>
        )}
        <HelpText>
          Enter IPv4 or IPv6 CIDRs, separated by commas or lines. Destinations
          outside the selected routes use your ordinary connection, including
          local networks. Protected destinations stay blocked if the tunnel
          fails.
        </HelpText>
        <HelpText>
          Profile DNS:{" "}
          {options.profile.summary.dnsServers.join(", ") || "None configured"}.
          Every DNS server must be inside the selected routes. System DNS goes
          through the VPN globally; this is not split DNS. Off-tunnel DNS stays
          blocked, but HTTPS-based DNS in bypassed traffic is not inspected.
        </HelpText>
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
        {options.requiresBootstrapDns && (
          <>
            <HelpText className="rounded-lg border border-warning-border bg-warning-soft px-3.5 py-2.5 text-warning-foreground">
              This profile uses server names. Your current system DNS may send
              these lookups outside the VPN. Traffic protection is off during
              this step. No profile keys are sent to the DNS resolver. Resolved
              addresses stay fixed for this session and its retries. Cancel and
              start a new connection to look up changed server addresses.
            </HelpText>
            <CheckboxCard
              checked={allowed}
              disabled={busy || !!unavailable}
              onCheckedChange={setAllowed}
              title="Allow system DNS lookup for this connection"
            />
          </>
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
              (options.requiresBootstrapDns && !allowed) ||
              busy ||
              !!unavailable
            }
          >
            {busy ? <Spinner /> : <Power />}
            {busy ? "Starting…" : "Connect"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
