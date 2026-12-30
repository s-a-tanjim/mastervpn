import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";
import { Modal, ModalFooter } from "./Modal";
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
import { IncomingConnections } from "./IncomingConnections";
import { incomingAllowed } from "./incoming-access";
import { loadTrafficChoice, storeTrafficChoice } from "./traffic-choice";
import { settingsList } from "./ProfileEditor";
import { RoutingMapReview } from "./RoutingMapReview";
import { offersMap, type ConnectRouting } from "./routing-plan";
import {
  LAN_ACCESS_DESCRIPTION,
  LAN_ACCESS_TITLE,
  loadAllowLan,
  storeAllowLan,
} from "./lan-access";
import type {
  ControllerFeature,
  DnsChoice,
  WireGuardConnectInput,
  WireGuardConnectionOptions,
} from "./bindings/models";

export function WireGuardConnect({
  options,
  routing = null,
  dns,
  otherVpns,
  features,
  unavailable,
  onClose,
  onConnect,
}: {
  options: WireGuardConnectionOptions;
  /** What the saved routing map offers this profile, when it is on the map. */
  routing?: ConnectRouting | null;
  /** The DNS choices from Routing and Settings, sent with every connection. */
  dns: DnsChoice;
  /** Interfaces of other VPN software to keep reachable. */
  otherVpns: string[];
  features: ControllerFeature[];
  unavailable: string;
  onClose: () => void;
  onConnect: (input: WireGuardConnectInput) => Promise<string | null>;
}) {
  // Ticked to begin with: a server named by hostname cannot connect without it.
  const [allowed, setAllowed] = useState(true);
  const [allowLan, setAllowLan] = useState(() =>
    loadAllowLan(options.profile.id),
  );
  const mapped = routing?.destinations ?? null;
  const offered = offersMap(routing);
  const onMap = offered || routing?.unsupported !== undefined;
  // Without a routing map, the choice this profile last connected with.
  const [last] = useState(() =>
    loadTrafficChoice(options.profile.id, ["profile", "selected"] as const),
  );
  const [mode, setMode] = useState<"profile" | "selected" | "map">(
    onMap ? "map" : (last?.mode ?? "profile"),
  );
  const unsent = mode === "map" && !offered;
  const [destinations, setDestinations] = useState(last?.destinations ?? "");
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
      <dl className="grid gap-2.5 text-sm">
        <Fact label="Server" values={options.profile.summary.endpoints} />
        <Fact label="Peers allow" values={options.profile.summary.routes} />
        <Fact label="DNS" values={options.profile.summary.dnsServers} />
      </dl>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          if (
            (options.requiresBootstrapDns && !allowed) ||
            busy ||
            working.current ||
            unsent ||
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
            allowIncoming: incomingAllowed(options.profile.id, features),
            otherVpns,
            destinations:
              mode === "map"
                ? mapped
                : mode === "selected"
                  ? settingsList(destinations)
                  : null,
            domains: mode === "map" ? (routing?.domains ?? null) : null,
            appRules: mode === "map" ? (routing?.appRules ?? null) : null,
            ...(mode === "map" && routing?.apps ? { apps: routing.apps } : {}),
            dns: {
              ...dns,
              ...(mode === "map" ? routing?.lookups : null),
              servers: [],
            },
          })
            .then((message) => {
              // Kept once a connection is accepted with it, not for a rejected one.
              if (!message && mode !== "map")
                storeTrafficChoice(
                  options.profile.id,
                  mode,
                  mode === "selected" ? destinations : "",
                );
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
                  event.target.value === "map" && onMap
                    ? "map"
                    : event.target.value === "selected"
                      ? "selected"
                      : "profile",
                )
              }
            >
              {onMap && (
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
        {mode === "selected" && (
          <FormField
            label="Protected destinations"
            description="CIDRs within what the peers allow, separated by commas or lines. Everything else uses your ordinary connection."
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
                disabled={busy || !!unavailable}
                spellCheck={false}
                placeholder="10.8.0.0/24, fd00::/64"
              />
            )}
          </FormField>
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
        {options.requiresBootstrapDns && (
          <CheckboxCard
            consent
            checked={allowed}
            disabled={busy || !!unavailable}
            onCheckedChange={setAllowed}
            title="Allow system DNS lookup for this connection"
            description="The server name is looked up outside the VPN while traffic protection is off. The address stays fixed for this session and its retries."
          />
        )}
        {(error || unavailable) && (
          <FormError>{error || unavailable}</FormError>
        )}
        <ModalFooter className="sm:items-center">
          <HelpText className="min-w-0 flex-1 text-xs leading-snug">
            Protected destinations stay blocked if the tunnel fails.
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
              (options.requiresBootstrapDns && !allowed) ||
              busy ||
              unsent ||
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

/** A fact the profile fixes, its values as chips. */
function Fact({ label, values }: { label: string; values: string[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
      <dt className="w-24 shrink-0 text-muted-foreground">{label}</dt>
      <dd className="min-w-0">
        {values.length > 0 ? <Chips values={values} /> : "None"}
      </dd>
    </div>
  );
}
