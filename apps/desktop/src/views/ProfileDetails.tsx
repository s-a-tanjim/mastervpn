import { LockKeyhole } from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { routingLabel } from "../profile";

export function ProfileDetails({ profile }: { profile: ProfileRecord }) {
  return (
    <>
      <dl className="profile-details">
        <div className="detail-item">
          <dt>Server endpoint</dt>
          <dd className="network-value">
            {profile.summary.endpoints.join(", ")}
          </dd>
        </div>
        <div className="detail-item">
          <dt>Routing</dt>
          <dd>{routingLabel[profile.summary.routing]}</dd>
        </div>
        <div className="detail-item">
          <dt>Tunnel addresses</dt>
          <dd
            className={
              profile.summary.addresses.length ? "network-value" : undefined
            }
          >
            {profile.summary.addresses.join(", ") || "Assigned on connection"}
          </dd>
        </div>
        <div className="detail-item">
          <dt>DNS servers</dt>
          <dd
            className={
              profile.summary.dnsServers.length ? "network-value" : undefined
            }
          >
            {profile.summary.dnsServers.join(", ") ||
              (profile.summary.protocol === "OpenVPN"
                ? "Proposed by the server"
                : "Not specified")}
          </dd>
        </div>
        <div className="detail-item">
          <dt>Credentials</dt>
          <dd>
            <LockKeyhole size={14} />
            {profile.storage === "keychain"
              ? "System keychain"
              : "Session only"}
          </dd>
        </div>
        <div className="detail-item">
          <dt>Saved revision</dt>
          <dd className="network-value">{profile.revision}</dd>
        </div>
      </dl>
      {profile.summary.warnings.map((warning) => (
        <p key={warning} className="notice warning">
          {warning}
        </p>
      ))}
    </>
  );
}
