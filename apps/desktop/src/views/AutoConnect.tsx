import { useId, type RefObject } from "react";
import { X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import type {
  AutoConnectSettings,
  AutoConnectTraffic,
  NetworkState,
} from "../bindings/models";
import { trustBlockTag } from "../auto-connect";

/** Networks without automatic connections; a phone cannot tell them. */
type TrustedNetworksView = {
  network: NetworkState | null;
  /** Lockdown is on: it is always-on, so no network is exempt. */
  lockdown: boolean;
  onStayOff: (enabled: boolean) => void;
  onTrust: () => void;
  onForget: (id: number) => void;
};

export type AutoConnectView = {
  /** What the system calls it, where the system connects. */
  label?: string;
  settings: AutoConnectSettings | null;
  /** Every profile; a tag says why one cannot connect without the user. */
  candidates: Array<{ id: string; name: string; tag: string | null }>;
  traffic: Array<{ value: AutoConnectTraffic; label: string }>;
  /** Why the marked profile does not connect on its own right now. */
  problem: string | null;
  /** The user stopped it until they connect again. */
  paused?: boolean;
  trusted?: TrustedNetworksView;
  pending: boolean;
  onProfile: (id: string | null) => void;
  onTraffic: (traffic: AutoConnectTraffic) => void;
  onAllowLan: (allowLan: boolean) => void;
  onApproveLookup: () => void;
};

export function AutoConnect({
  view,
  pickerRef,
}: {
  view: AutoConnectView;
  pickerRef: RefObject<HTMLSelectElement | null>;
}) {
  const pickerId = useId();
  const trafficId = useId();
  const lanId = useId();
  const { settings, pending } = view;
  const unapproved =
    settings !== null &&
    settings.serverNames.length > 0 &&
    !settings.lookupApproved;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Label htmlFor={pickerId}>
            {view.label ?? "Connect automatically"}
          </Label>
          {view.problem && !unapproved && (
            <Badge variant="destructive">{view.problem}</Badge>
          )}
          {view.paused && !view.problem && !unapproved && (
            <Badge variant="secondary">Paused</Badge>
          )}
        </div>
        <NativeSelect
          id={pickerId}
          ref={pickerRef}
          size="sm"
          value={settings?.profileId ?? ""}
          disabled={pending}
          onChange={(event) => view.onProfile(event.target.value || null)}
        >
          <NativeSelectOption value="">Off</NativeSelectOption>
          {view.candidates.map(({ id, name, tag }) => (
            <NativeSelectOption key={id} value={id} disabled={tag !== null}>
              {tag ? `${name} · ${tag}` : name}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </div>
      {settings && (
        <>
          {settings.serverNames.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 pl-4 text-sm">
              <div className="grid gap-1">
                <span className="network-value">
                  {settings.serverNames.join(", ")}
                </span>
                {unapproved && (
                  <p className="text-xs text-muted-foreground">
                    Each connection looks this name up outside the VPN once.
                  </p>
                )}
              </div>
              {unapproved ? (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={pending}
                  onClick={view.onApproveLookup}
                >
                  Allow lookup
                </Button>
              ) : (
                <Badge variant="secondary">Lookup approved</Badge>
              )}
            </div>
          )}
          <div className="flex items-center justify-between gap-4 pl-4">
            <Label htmlFor={trafficId} className="font-normal">
              Traffic
            </Label>
            <NativeSelect
              id={trafficId}
              size="sm"
              value={settings.traffic}
              disabled={pending}
              onChange={(event) =>
                view.onTraffic(event.target.value as AutoConnectTraffic)
              }
            >
              {view.traffic.map(({ value, label }) => (
                <NativeSelectOption key={value} value={value}>
                  {label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex items-center justify-between gap-4 pl-4">
            <Label htmlFor={lanId} className="font-normal">
              Local network access
            </Label>
            <Switch
              id={lanId}
              checked={settings.allowLan}
              disabled={pending}
              onCheckedChange={view.onAllowLan}
            />
          </div>
          {view.trusted && (
            <TrustedNetworks
              view={view.trusted}
              settings={settings}
              pending={pending}
            />
          )}
        </>
      )}
    </>
  );
}

function TrustedNetworks({
  view,
  settings,
  pending,
}: {
  view: TrustedNetworksView;
  settings: AutoConnectSettings;
  pending: boolean;
}) {
  const id = useId();
  const { network } = view;
  const shown = settings.stayOffTrusted && !view.lockdown;
  return (
    <>
      <div className="flex items-center justify-between gap-4 pl-4">
        <div className="grid gap-1">
          <div className="flex items-center gap-2">
            <Label htmlFor={id} className="font-normal">
              Stay off on trusted networks
            </Label>
            {view.lockdown && <Badge variant="secondary">Always-on</Badge>}
          </div>
          {shown && (
            <p id={`${id}-hint`} className="text-xs text-muted-foreground">
              A wired network is recognised by its router's hardware address,
              which can be copied.
            </p>
          )}
        </div>
        <Switch
          id={id}
          aria-describedby={shown ? `${id}-hint` : undefined}
          checked={shown}
          disabled={pending || view.lockdown}
          onCheckedChange={view.onStayOff}
        />
      </div>
      {shown && network && (
        <>
          {network.trustedNetworks.length > 0 && (
            <ul aria-label="Trusted networks" className="grid gap-1 pl-8">
              {network.trustedNetworks.map(({ id, name }) => (
                <li
                  key={id}
                  className="flex items-center justify-between gap-4 text-sm"
                >
                  <span className="min-w-0 truncate">{name}</span>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove ${name}`}
                    disabled={pending}
                    onClick={() => view.onForget(id)}
                  >
                    <X />
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {network.name !== null && !network.trusted && (
            <div className="flex items-center justify-between gap-4 pl-8 text-sm">
              <div className="flex min-w-0 items-center gap-2">
                <span className="truncate">{network.name}</span>
                {network.trustBlock && (
                  <Badge variant="secondary">
                    {trustBlockTag[network.trustBlock]}
                  </Badge>
                )}
              </div>
              <Button
                variant="outline"
                size="sm"
                disabled={pending || network.trustBlock !== null}
                onClick={view.onTrust}
              >
                Trust this network
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}
