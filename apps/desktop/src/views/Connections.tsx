import { useState } from "react";
import {
  ChevronRight,
  FolderOpen,
  LockKeyhole,
  Pencil,
  Plus,
  Search,
  Settings2,
  Trash2,
} from "lucide-react";
import type { ProfileRecord } from "../bindings/models";
import { ProfileDetails } from "./ProfileDetails";

export function Connections({
  profiles,
  selected,
  onSelect,
  onImport,
  onRename,
  onDelete,
  onEdit,
  busy = false,
}: {
  profiles: ProfileRecord[];
  selected?: ProfileRecord;
  onSelect: (id: string) => void;
  onImport: () => void;
  onRename: () => void;
  onDelete: () => void;
  onEdit: () => void;
  busy?: boolean;
}) {
  const [query, setQuery] = useState("");
  const filtered = profiles.filter((p) =>
    p.name.toLowerCase().includes(query.toLowerCase()),
  );
  return (
    <section className="profile-workspace">
      {profiles.length === 0 ? (
        <EmptyState onImport={onImport} />
      ) : (
        <div className="profiles-layout">
          <div className="details-panel profile-list-pane">
            <label className="search-field">
              <Search size={15} />
              <input
                aria-label="Search connections"
                placeholder="Search connections"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <span className="count">{filtered.length}</span>
            </label>
            <div className="profile-list">
              {filtered.map((profile) => (
                <button
                  key={profile.id}
                  className={`profile-row ${selected?.id === profile.id ? "selected" : ""}`}
                  onClick={() => onSelect(profile.id)}
                >
                  <span className="profile-emblem" aria-hidden="true">
                    {profile.summary.protocol === "WireGuard" ? "WG" : "OVPN"}
                  </span>
                  <span className="profile-row-meta">
                    <strong>{profile.name}</strong>
                    <small>
                      {profile.summary.protocol} ·{" "}
                      {profile.storage === "session"
                        ? "Session only"
                        : "System keychain"}
                    </small>
                  </span>
                  <ChevronRight size={15} className="profile-row-chevron" />
                </button>
              ))}
              {filtered.length === 0 && (
                <p className="no-results">No connections match “{query}”.</p>
              )}
            </div>
          </div>
          {selected && (
            <div className="profile-inspector">
              <div className="inspector-header">
                <div>
                  <h2>{selected.name}</h2>
                  <p className="inspector-subtitle">
                    <LockKeyhole size={13} />
                    Stored{" "}
                    {selected.storage === "session"
                      ? "for this session only"
                      : "in the system keychain"}
                  </p>
                </div>
                <span className="protocol-pill">
                  {selected.summary.protocol}
                </span>
              </div>
              <ProfileDetails profile={selected} />
              <div className="profile-actions">
                <button
                  className="button secondary small"
                  onClick={onEdit}
                  disabled={busy}
                >
                  <Settings2 size={15} />
                  Edit settings
                </button>
                <button className="button secondary small" onClick={onRename}>
                  <Pencil size={15} />
                  Rename
                </button>
                <button
                  className="button danger-subtle small"
                  onClick={onDelete}
                >
                  <Trash2 size={15} />
                  Delete
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

function EmptyState({ onImport }: { onImport: () => void }) {
  return (
    <div className="empty-state">
      <div className="file-emblem">
        <FolderOpen size={26} />
      </div>
      <h2>No connections yet</h2>
      <p>
        Import a WireGuard .conf or OpenVPN .ovpn file from your VPN provider or
        workplace.
      </p>
      <button className="button primary" onClick={onImport}>
        <Plus size={16} />
        Import your first profile
      </button>
    </div>
  );
}
