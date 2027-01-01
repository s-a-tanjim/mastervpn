import { useEffect, useState } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import type {
  DirectNetwork,
  LatencyStatistics,
  ProfileRecord,
  TrafficStatistics,
} from "../bindings/models";
import { backend } from "../bridge";
import { onDesktopChange } from "../desktop-changes";
import { useDirectStatistics } from "../direct-statistics";
import { readEndpoint } from "../profile";
import type { ProfileUse } from "../routing-plan";
import { formatLatency, formatRate } from "../traffic";

/** What a profile's tunnel can carry, as far as the profile says. */
export function ProfileFacts({ profile }: { profile: ProfileRecord }) {
  return (
    <dl className="routing-facts">
      {profile.summary.endpoints.length > 0 && (
        <div>
          <dt>Server</dt>
          <dd className="routing-tagged">
            {profile.summary.endpoints.slice(0, 3).map((value, index) => {
              const { address, transport } = readEndpoint(value);
              return (
                <span key={`${value}:${index}`}>
                  <span className="network-value">{address}</span>
                  {transport && (
                    <span className="routing-tag">{transport}</span>
                  )}
                </span>
              );
            })}
            {profile.summary.endpoints.length > 3 &&
              `+${profile.summary.endpoints.length - 3}`}
          </dd>
        </div>
      )}
      {profile.summary.protocol === "WireGuard" ? (
        <Fact label="Peers allow" values={profile.summary.routes} />
      ) : (
        <div>
          <dt>Routes</dt>
          <dd>Assigned by the server, checked when you connect</dd>
        </div>
      )}
    </dl>
  );
}

/** What the Tunnel exit leads to, and how the session does. */
export function TunnelFacts({
  single,
  followers,
  statistics,
}: {
  /** The one profile, when the exit is simply that. */
  single?: ProfileRecord;
  /** The profiles that take the exit's wires. */
  followers: ProfileRecord[];
  statistics?: TrafficStatistics | null;
}) {
  return (
    <>
      {single ? (
        <ProfileFacts profile={single} />
      ) : (
        followers.length > 0 && (
          <p className="routing-exit-line">
            Used by
            {followers.map((profile) => (
              <span key={profile.id} className="routing-tag">
                {profile.name}
              </span>
            ))}
          </p>
        )
      )}
      {statistics?.current && (
        <LiveFacts
          download={statistics.downloadBytesPerSecond}
          upload={statistics.uploadBytesPerSecond}
          latency={statistics.latency}
          latencyTitle="Round trip to the tunnel's DNS server"
        />
      )}
    </>
  );
}

/** How a profile with an exit of its own uses the map. */
export function ProfileExitFacts({
  profile,
  use,
}: {
  profile: ProfileRecord;
  use?: ProfileUse;
}) {
  return (
    <>
      <p className="routing-exit-line">
        {use?.kind !== "map" ? (
          <span className="routing-tag">Own routing</span>
        ) : !use.compiled.valid ? (
          <>
            <span className="routing-tag" data-tone="danger">
              Does not fit
            </span>
            <span className="routing-tag">Own routing</span>
          </>
        ) : use.via === "profile" ? (
          <span className="routing-tag" data-tone="brand">
            Only what is wired here
          </span>
        ) : (
          <span className="routing-tag" data-tone="brand">
            Follows Tunnel
          </span>
        )}
      </p>
      {use?.kind === "map" && use.via === "profile" && (
        <ProfileFacts profile={profile} />
      )}
    </>
  );
}

/** This computer's address and gateway on the ordinary connection. */
export function DirectFacts() {
  const [network, setNetwork] = useState<DirectNetwork | null>(null);
  const measured = useDirectStatistics();
  // Readings of another interface than the one shown are not this card's.
  const statistics =
    measured && measured.interface === network?.interface ? measured : null;
  useEffect(() => {
    let current = true;
    const read = () =>
      void backend
        .directNetwork()
        .then((value) => {
          if (current) setNetwork(value);
        })
        .catch(() => {});
    const unlisten = onDesktopChange(read);
    read();
    return () => {
      current = false;
      unlisten();
    };
  }, []);
  if (!network?.address && !network?.gateway && !statistics) return null;
  return (
    <dl className="routing-facts">
      {network?.address && (
        <div>
          <dt>Address</dt>
          <dd className="routing-tagged">
            <span>
              <span className="network-value">{network.address}</span>
              <span className="routing-tag">{network.interface}</span>
            </span>
          </dd>
        </div>
      )}
      {network?.gateway && <Fact label="Gateway" values={[network.gateway]} />}
      {statistics && (
        <LiveFacts
          download={statistics.downloadBytesPerSecond}
          upload={statistics.uploadBytesPerSecond}
          latency={statistics.latency}
          rateTitle={`Everything on ${statistics.interface}, the tunnel's own packets included`}
          latencyTitle="Round trip to the gateway"
          inline
        />
      )}
    </dl>
  );
}

/**
 * An exit's speed and latency right now; each line only once measured.
 * `inline` puts the lines in the caller's own list.
 */
export function LiveFacts({
  download,
  upload,
  latency,
  rateTitle,
  latencyTitle,
  inline,
}: {
  download: string | null;
  upload: string | null;
  latency?: LatencyStatistics;
  rateTitle?: string;
  latencyTitle: string;
  inline?: boolean;
}) {
  const facts = (
    <>
      {(download !== null || upload !== null) && (
        <div title={rateTitle}>
          <dt>Speed</dt>
          <dd className="routing-speed">
            <span>
              <ArrowDown size={12} aria-label="Download" />
              {formatRate(download)}
            </span>
            <span>
              <ArrowUp size={12} aria-label="Upload" />
              {formatRate(upload)}
            </span>
          </dd>
        </div>
      )}
      {latency && (
        <div title={latencyTitle}>
          <dt>Latency</dt>
          <dd className="network-value">
            {formatLatency(latency.roundTripMicros)}
          </dd>
        </div>
      )}
    </>
  );
  if (inline) return facts;
  if (download === null && upload === null && !latency) return null;
  return <dl className="routing-facts routing-live">{facts}</dl>;
}

function Fact({ label, values }: { label: string; values: string[] }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className="network-value">
        {values.slice(0, 3).join(", ") || "None"}
        {values.length > 3 && ` +${values.length - 3}`}
      </dd>
    </div>
  );
}
