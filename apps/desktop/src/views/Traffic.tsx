import { useId } from "react";
import { ArrowDown, ArrowUp, Clock3 } from "lucide-react";
import type { TrafficStatistics } from "../bindings/models";
import {
  chartPaths,
  formatBytes,
  formatDuration,
  formatRate,
  handshakeTime,
  type TrafficHistory,
} from "../traffic";

export function Traffic({
  statistics,
  history,
}: {
  statistics: TrafficStatistics | null;
  history: TrafficHistory;
}) {
  const title = useId();
  const paths = chartPaths(history);
  const current = statistics?.current;
  const hasRates = history.points.some(
    (point) => point.download !== null || point.upload !== null,
  );
  return (
    <>
      <section className="statistics" aria-label="Connection statistics">
        <div className="stat-card stat-download">
          <div className="stat-header">
            <ArrowDown className="stat-icon" size={16} />
            <span>Download</span>
          </div>
          <strong>
            {formatRate(current ? statistics.downloadBytesPerSecond : null)}
          </strong>
          <p>
            {statistics
              ? `${formatBytes(statistics.receivedBytes)} received`
              : "Not measured"}
          </p>
        </div>
        <div className="stat-card stat-upload">
          <div className="stat-header">
            <ArrowUp className="stat-icon" size={16} />
            <span>Upload</span>
          </div>
          <strong>
            {formatRate(current ? statistics.uploadBytesPerSecond : null)}
          </strong>
          <p>
            {statistics
              ? `${formatBytes(statistics.sentBytes)} sent`
              : "Not measured"}
          </p>
        </div>
        <div className="stat-card stat-duration">
          <div className="stat-header">
            <Clock3 className="stat-icon" size={16} />
            <span>Connected time</span>
          </div>
          <strong>{formatDuration(statistics?.connectedMillis ?? null)}</strong>
          <p>{statistics ? "Excludes reconnection time" : "Not measured"}</p>
        </div>
      </section>
      {statistics && (
        <section className="traffic-panel" aria-label="Traffic history">
          <div className="section-heading">
            <h2>Transfer activity</h2>
            <span className="traffic-window">Last 5 minutes</span>
          </div>
          <div className="traffic-legend">
            <span className="traffic-download">
              <ArrowDown size={14} /> Download
            </span>
            <span className="traffic-upload">
              <ArrowUp size={14} /> Upload
            </span>
            {hasRates && (
              <span className="traffic-scale">
                Scale: {formatRate(paths.peak || 1n)}
              </span>
            )}
          </div>
          {hasRates ? (
            <div className="traffic-chart-wrap">
              <svg
                className="traffic-chart"
                viewBox="0 0 600 120"
                role="img"
                aria-labelledby={title}
              >
                <title id={title}>
                  Download and upload rates collected in this window over the
                  last five minutes. Gaps indicate unavailable measurements.
                </title>
                <path
                  className="traffic-grid"
                  d="M0,10 H600 M0,60 H600 M0,110 H600"
                />
                <path className="traffic-download" d={paths.download} />
                <path className="traffic-upload" d={paths.upload} />
              </svg>
              <div className="traffic-axis">
                <span>5 min ago</span>
                <span>Now</span>
              </div>
            </div>
          ) : (
            <p className="traffic-empty">
              {current
                ? "Collecting samples for the chart…"
                : "No recent rate samples."}
            </p>
          )}
          <div className="traffic-notes">
            <p className="traffic-note">
              {current
                ? "Measured by the VPN engine. Chart history is kept only in this window."
                : "Measurements are paused or unavailable. Totals show the last observation."}
            </p>
            {!statistics.totalsComplete && (
              <p className="traffic-note">
                Observed totals may omit traffic during an interruption or
                counter reset.
              </p>
            )}
            {statistics.handshake && (
              <p className="traffic-note">
                Peers with a recorded handshake:{" "}
                {statistics.handshake.handshakenPeers} of{" "}
                {statistics.handshake.peerCount}.
                {statistics.handshake.latestUnixSeconds && (
                  <>
                    {" "}
                    Latest:{" "}
                    <time>
                      {handshakeTime(statistics.handshake.latestUnixSeconds)}
                    </time>
                    .
                  </>
                )}{" "}
                A past handshake does not establish current reachability.
              </p>
            )}
          </div>
        </section>
      )}
    </>
  );
}
