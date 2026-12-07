import {
  Activity,
  LayoutDashboard,
  Network,
  Settings2,
  Plus,
  LockKeyhole,
} from "lucide-react";
import type { ProfileRecord, RuntimeStatus } from "../bindings/models";
export type Page = "overview" | "profiles" | "diagnostics" | "settings";
export const navigation = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "profiles", label: "Connections", icon: Network },
  { id: "diagnostics", label: "Diagnostics", icon: Activity },
  { id: "settings", label: "Settings", icon: Settings2 },
] as const;

export function Sidebar({
  page,
  profiles,
  selected,
  status,
  onNavigate,
  onSelect,
  onImport,
}: {
  page: Page;
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  status: RuntimeStatus | null;
  onNavigate: (page: Page) => void;
  onSelect: (id: string) => void;
  onImport: () => void;
}) {
  return (
    <aside className="sidebar">
      <div className="sidebar-inner">
        <div className="sidebar-head">
          <a
            className="brand"
            href="#overview"
            onClick={(e) => {
              e.preventDefault();
              onNavigate("overview");
            }}
            aria-label="MasterVPN overview"
          >
            <span className="brand-badge" aria-hidden="true">
              <svg
                className="brand-mark"
                viewBox="0 0 28 28"
                width="28"
                height="28"
              >
                <rect
                  className="brand-plate"
                  x="1"
                  y="1"
                  width="26"
                  height="26"
                  rx="7"
                />
                <circle className="brand-node" cx="8.5" cy="11" r="2.2" />
                <circle className="brand-node" cx="19.5" cy="11" r="2.2" />
                <path className="brand-tunnel" d="M10.7 11h6.6" />
                <path className="brand-guard" d="M7.5 17.5h13" />
              </svg>
            </span>
            <span className="brand-text">
              <strong>MasterVPN</strong>
            </span>
          </a>
        </div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {navigation.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => onNavigate(id)}
              className={`nav-item ${page === id ? "active" : ""}`}
              aria-current={page === id ? "page" : undefined}
              aria-label={label}
            >
              <Icon size={17} />
              <span className="nav-label">{label}</span>
              {id === "profiles" && profiles.length > 0 && (
                <span className="count">{profiles.length}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-connections">
          <div className="sidebar-label">
            <span>Your connections</span>
            <button
              className="icon-button"
              aria-label="Add connection"
              onClick={() => onImport()}
            >
              <Plus size={15} />
            </button>
          </div>
          {profiles.length ? (
            <div className="quick-profiles">
              {profiles.map((profile) => {
                const phase =
                  status?.connection?.session?.profileId === profile.id
                    ? status.connection.phase
                    : undefined;
                return (
                  <button
                    className={`quick-profile ${selected?.id === profile.id ? "selected" : ""}`}
                    key={profile.id}
                    onClick={() => {
                      onSelect(profile.id);
                      onNavigate("overview");
                    }}
                  >
                    <span className="profile-dot" data-phase={phase} />
                    <span className="quick-profile-name">{profile.name}</span>
                    <span className="quick-profile-proto">
                      {profile.summary.protocol === "WireGuard" ? "WG" : "OVPN"}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <p className="sidebar-empty">
              Imported profiles appear here for quick switching.
            </p>
          )}
        </div>
        <div className="sidebar-footer">
          <div className="sidebar-privacy">
            <LockKeyhole size={14} />
            <div>
              <strong>Local by design</strong>
              <p>Your profiles stay on this device.</p>
            </div>
          </div>
          <div className="version">
            <span>v{status?.version ?? "0.1.0"}</span>
            <span className="version-tag">Development</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
