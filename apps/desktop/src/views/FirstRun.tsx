import {
  FilePlus2,
  Radio,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import type { RuntimeStatus } from "../bindings/models";
import { isDesktop } from "../bridge";
import { connectionLabel, protectionLabel } from "../connection";
import { ReadinessRow } from "../ReadinessRow";

export type ProfileLoadState = "loading" | "ready" | "failed";

export function FirstRun({
  status,
  pending,
  onImport,
  onDiagnostics,
}: {
  status: RuntimeStatus | null;
  pending: boolean;
  onImport: () => void;
  onDiagnostics: () => void;
}) {
  const desktop = isDesktop();
  const controller = status?.checks.find((check) => check.id === "controller");
  const startupBlock = status?.checks.find(
    (check) => check.id === "controller-startup" && check.state === "blocked",
  );
  const checks =
    status?.checks.filter(
      (check) =>
        check.id !== "controller" &&
        check.id !== "desktop-tray" &&
        check !== startupBlock,
    ) ?? [];
  const protection = status?.connection?.protection;
  const ProtectionIcon =
    protection === "off"
      ? ShieldOff
      : protection === "degraded"
        ? ShieldAlert
        : status?.connection
          ? ShieldCheck
          : Shield;
  return (
    <section className="first-run-grid" aria-label="Getting started">
      <div className="details-panel first-run">
        <div className="first-run-banner" aria-hidden="true">
          <svg
            className="first-run-schematic"
            viewBox="0 0 360 56"
            width="360"
            height="56"
          >
            <rect
              className="schematic-box"
              x="2"
              y="10"
              width="76"
              height="36"
              rx="7"
            />
            <path className="schematic-line" d="M18 24h28M18 32h42" />
            <path
              className="schematic-track"
              d="M84 28h50"
              strokeDasharray="4 4"
            />
            <rect
              className="schematic-box schematic-box-accent"
              x="140"
              y="10"
              width="80"
              height="36"
              rx="7"
            />
            <circle className="schematic-node" cx="164" cy="28" r="4" />
            <circle className="schematic-node" cx="196" cy="28" r="4" />
            <path className="schematic-bridge" d="M168 28h24" />
            <path
              className="schematic-track"
              d="M226 28h50"
              strokeDasharray="4 4"
            />
            <rect
              className="schematic-box"
              x="282"
              y="10"
              width="76"
              height="36"
              rx="7"
            />
            <path className="schematic-guard" d="M298 28h44" />
          </svg>
        </div>
        <h2>Add your first connection</h2>
        <p className="first-run-intro">
          MasterVPN connects to your VPN provider or workplace. Bring a
          configuration file; no MasterVPN account is required.
        </p>
        <ol className="setup-steps">
          <li>
            <h3>Get a configuration file</h3>
            <p>
              Ask your provider or network administrator for a WireGuard .conf
              or OpenVPN .ovpn file and any separate certificates it needs.
            </p>
          </li>
          <li>
            <h3>Review and save your profile</h3>
            <p>
              Check the server and routing settings before saving. Keep
              configuration secrets in your system keychain, or use session-only
              storage to remove the profile when you quit.
            </p>
          </li>
          <li>
            <h3>Connect when controls are available</h3>
            <p>
              Importing does not connect or change your network. Check
              connection and traffic protection separately after you connect.
            </p>
          </li>
        </ol>
        <div className="first-run-actions">
          <button
            className="button primary"
            onClick={onImport}
            disabled={!desktop || pending}
            aria-describedby={!desktop ? "first-run-preview" : undefined}
          >
            <FilePlus2 size={17} aria-hidden="true" />
            Add a connection
          </button>
          <button className="button secondary" onClick={onDiagnostics}>
            View setup checks
          </button>
        </div>
        {!desktop && (
          <p id="first-run-preview" className="preview-hint">
            This is a browser preview. Open the desktop app to import profiles
            and check system access.
          </p>
        )}
      </div>

      <div className="first-run-aside">
        <div
          className="details-panel setup-status"
          role="status"
          aria-label="Current connection status"
          data-phase={status?.connection?.phase ?? "unknown"}
          data-protection={protection ?? "unknown"}
        >
          <div className="status-row">
            <span className="status-row-icon" aria-hidden="true">
              <Radio size={15} />
            </span>
            <div>
              <span className="status-row-label">Connection</span>
              <strong>{connectionLabel(status?.connection)}</strong>
            </div>
          </div>
          <div className="status-row">
            <span className="status-row-icon" aria-hidden="true">
              <ProtectionIcon size={15} />
            </span>
            <div>
              <span className="status-row-label">Protection</span>
              <strong>{protectionLabel(status?.connection)}</strong>
            </div>
          </div>
        </div>

        <div className="details-panel setup-readiness">
          <h3>Before you connect</h3>
          <p className="section-description">
            {!desktop
              ? "Installation and permissions cannot be checked in this preview."
              : !status || !status.controllerReachable
                ? "Controller status is unavailable. An earlier session may still be active. Open setup checks to inspect access and retry."
                : !status.controllerAvailable
                  ? "You can prepare profiles, but connection controls are unavailable in this build or controller."
                  : "Experimental connection controls are available. Live VPN and traffic protection testing is still required."}
          </p>
          {desktop && (
            <div className="setup-readiness-list">
              <ReadinessRow
                title="VPN controller"
                state={controller?.state ?? "unverified"}
                detail={
                  controller?.detail ??
                  "Controller access has not been verified. Open setup checks to refresh its status."
                }
              />
              {startupBlock && (
                <ReadinessRow
                  title={startupBlock.label}
                  detail={startupBlock.detail}
                  state={startupBlock.state}
                />
              )}
              <details className="setup-checks">
                <summary>Installation and permission checks</summary>
                <div className="setup-checks-body">
                  {checks.length ? (
                    checks.map((check) => (
                      <ReadinessRow
                        key={check.id}
                        title={check.label}
                        detail={check.detail}
                        state={check.state}
                      />
                    ))
                  ) : (
                    <p className="section-description">
                      System access has not been verified. View setup checks to
                      refresh the available information.
                    </p>
                  )}
                  <p className="section-description">
                    Detected prerequisites do not confirm networking permissions
                    or working traffic protection. These checks do not install
                    software or request privileges.
                  </p>
                </div>
              </details>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
