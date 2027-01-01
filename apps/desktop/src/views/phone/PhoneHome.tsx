import type { ReactNode } from "react";
import { usePhone } from "../../platform";
import { connectionView } from "../connection-view";
import type { OverviewProps } from "../Overview";
import { ProfilesLoading } from "../ProfilesLoading";
import { ConnectionFacts } from "./ConnectionFacts";
import { HomeActions } from "./HomeActions";
import { HomeStatus } from "./HomeStatus";
import { PhoneDock } from "./PhoneDock";
import { PhoneFirstRun } from "./PhoneFirstRun";
import { MOST_ROWS, OtherProfiles, ProfileSelect } from "./ProfileChoice";
import { SessionTraffic } from "./SessionTraffic";
import { FormWarning } from "@/components/app/form-field";

/**
 * The desktop's Overview as a readout: the state in large type, then the
 * figures of the session or, without any, of the connection itself.
 */
export function PhoneHome({
  profiles = [],
  selected,
  onSelect,
  activeProfile,
  status,
  session = null,
  pending,
  history = { points: [], now: 0 },
  profileLoadState,
  onRetryProfiles,
  onDiagnostics,
  onConnect,
  onDisconnect,
  onPauseLockdown,
  onSignIn,
  onImport,
  routing,
  onAppSettings,
}: OverviewProps & {
  /** What the routing map does, in short; opens its page. */
  routing: ReactNode;
  /** Opens the system's page of this app. */
  onAppSettings: () => void;
}) {
  const view = connectionView({
    status,
    session,
    selected,
    activeProfile,
    pending,
    phone: usePhone(),
  });
  if (!selected && !view.needsAttention)
    return profileLoadState === "ready" ? (
      <PhoneFirstRun
        status={status}
        pending={pending}
        onImport={onImport}
        onDiagnostics={onDiagnostics}
      />
    ) : (
      <ProfilesLoading
        state={profileLoadState}
        pending={pending}
        onRetry={onRetryProfiles}
      />
    );
  const statistics = status?.connection?.statistics;
  const choice = !view.active &&
    selected &&
    onSelect &&
    profiles.length > 1 && { profiles, selected, disabled: pending, onSelect };
  const inRows = profiles.length <= MOST_ROWS;
  return (
    <div className="flex flex-1 flex-col gap-6 px-1 pt-4">
      <HomeStatus
        status={status}
        session={session}
        view={view}
        chooser={choice && !inRows ? <ProfileSelect {...choice} /> : undefined}
        onAppSettings={onAppSettings}
      />
      {view.newerSettings && (
        <FormWarning>
          Connected with older settings. Reconnect to apply the saved ones.
        </FormWarning>
      )}
      {statistics ? (
        <SessionTraffic statistics={statistics} history={history} />
      ) : (
        // The saved profile is not what a session with older settings runs.
        view.displayed &&
        !view.newerSettings && (
          <>
            <Slack />
            <ConnectionFacts profile={view.displayed} />
          </>
        )
      )}
      {choice && inRows && (
        <>
          <Slack />
          <OtherProfiles {...choice} status={status} />
        </>
      )}
      <div className="mt-auto">{routing}</div>
      <PhoneDock>
        <HomeActions
          status={status}
          view={view}
          pending={pending}
          onConnect={onConnect}
          onDisconnect={onDisconnect}
          onDiagnostics={onDiagnostics}
          onPauseLockdown={onPauseLockdown}
          onSignIn={onSignIn}
        />
      </PhoneDock>
    </div>
  );
}

/** Widens the gap it is in where the screen is taller than the page. */
function Slack() {
  return <div className="-mt-6 max-h-8 grow" />;
}
