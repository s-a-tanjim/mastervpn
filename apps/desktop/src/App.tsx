import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Info, Plus, LockKeyhole } from "lucide-react";
import { backend, errorMessage } from "./bridge";
import {
  authenticationSession,
  connectionControl,
  connectionLabel,
} from "./connection";
import { AuthenticationDialog } from "./AuthenticationDialog";
import { ControllerState } from "./controller";
import type {
  OpenVpnConnectionOptions,
  WireGuardConnectionOptions,
  ProfileRecord,
  ProfileSettings,
} from "./bindings/models";
import { OpenVpnConnect } from "./OpenVpnConnect";
import { WireGuardConnect } from "./WireGuardConnect";
import { ProfileEditor } from "./ProfileEditor";
import { ImportDialog } from "./ImportDialog";
import { Modal } from "./Modal";
import { QuitManager } from "./QuitDialog";
import { desktopQuit } from "./quit";
import { watchTray, validateTrayAction } from "./tray";
import type { TrayAction } from "./bindings/models";
import { Sidebar, navigation, type Page } from "./views/Sidebar";
import { Overview } from "./views/Overview";
import type { ProfileLoadState } from "./views/FirstRun";
import { Connections } from "./views/Connections";
import { Diagnostics } from "./views/Diagnostics";
import { Settings, type Theme } from "./views/Settings";

function initialTheme(): Theme {
  try {
    const value = localStorage.getItem("mastervpn-theme");
    return value === "light" || value === "dark" ? value : "system";
  } catch {
    return "system";
  }
}

export function App() {
  const [page, setPage] = useState<Page>("overview");
  const [profiles, setProfiles] = useState<ProfileRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [controller] = useState(() => new ControllerState(backend));
  const {
    status,
    history,
    pending: connecting,
    loading: statusLoading,
    error: connectionError,
  } = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );
  const [importing, setImporting] = useState(false);
  const [editing, setEditing] = useState<"rename" | "delete" | null>(null);
  const [settings, setSettings] = useState<ProfileSettings | null>(null);
  const [openVpn, setOpenVpn] = useState<OpenVpnConnectionOptions | null>(null);
  const [wireguard, setWireguard] = useState<WireGuardConnectionOptions | null>(
    null,
  );
  const [authentication, setAuthentication] = useState<{
    sessionId: string;
    sequence: string;
  } | null>(null);
  const openingConnection = useRef(false);
  const [credentialCleanup, setCredentialCleanup] = useState(false);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [profileLoadState, setProfileLoadState] =
    useState<ProfileLoadState>("loading");
  const [busy, setBusy] = useState(false);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [quitToken, setQuitToken] = useState<string | null>(null);
  const selected = profiles.find((p) => p.id === selectedId) ?? profiles[0];
  const waitingSession = authenticationSession(status);
  const trayHandler = useRef<(action: TrayAction) => void>(() => {});
  useEffect(
    () =>
      watchTray(
        (action) => trayHandler.current(action),
        () =>
          setError(
            "The tray action could not be read. Use the main window's connection controls.",
          ),
      ),
    [],
  );

  useEffect(() => {
    if (status?.connection?.session) {
      setOpenVpn(null);
      setWireguard(null);
    }
  }, [status?.connection?.session]);

  async function connect(profile = selected) {
    if (!profile || openingConnection.current || connecting) return;
    openingConnection.current = true;
    setBusy(true);
    setError("");
    controller.clearError();
    try {
      await controller.refresh();
      validateTrayAction(
        {
          type: "connect",
          profileId: profile.id,
          profileRevision: profile.revision,
        },
        controller.getSnapshot().status,
        [profile],
      );
      if (profile.summary.protocol === "WireGuard") {
        const options = await backend.wireguardOptions(
          profile.id,
          profile.revision,
        );
        if (controller.getSnapshot().status?.connection?.session) return;
        setWireguard(options);
        return;
      }
      const options = await backend.openVpnOptions(
        profile.id,
        profile.revision,
      );
      if (!controller.getSnapshot().status?.connection?.session)
        setOpenVpn(options);
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      openingConnection.current = false;
      setBusy(false);
    }
  }

  trayHandler.current = (action) => {
    // A tray click never waits behind an unrelated form and executes later.
    if (
      openingConnection.current ||
      busy ||
      connecting ||
      quitToken ||
      document.querySelector("dialog[open]")
    ) {
      setError(
        "Finish or close the current operation, then choose the tray action again.",
      );
      return;
    }
    openingConnection.current = true;
    setBusy(true);
    setError("");
    void (async () => {
      try {
        await controller.refresh();
        const current = controller.getSnapshot().status;
        const records =
          action.type === "connect" ? await backend.profiles() : profiles;
        validateTrayAction(action, current, records);
        setPage("overview");
        if (action.type === "connect") {
          setProfiles(records);
          setProfileLoadState("ready");
          setSelectedId(action.profileId);
          const profile = records.find((p) => p.id === action.profileId)!;
          // The same entry path owns WireGuard submission and OpenVPN review.
          openingConnection.current = false;
          await connect(profile);
        } else if (action.type === "disconnect") {
          await controller.disconnect(action.sessionId);
        } else {
          setAuthentication({
            sessionId: action.sessionId,
            sequence: current!.connection!.sequence,
          });
        }
      } catch (error) {
        setError(errorMessage(error));
      } finally {
        openingConnection.current = false;
        setBusy(false);
      }
    })();
  };

  useEffect(() => {
    let cancelled = false;
    backend
      .storageStatus()
      .then((required) => {
        if (!cancelled) setCredentialCleanup(required);
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      });
    backend
      .profiles()
      .then((records) => {
        if (!cancelled) {
          setProfiles(records);
          setProfileLoadState("ready");
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setProfileLoadState("failed");
          setError(errorMessage(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("mastervpn-theme", theme);
    } catch {
      /* Appearance can remain session-only. */
    }
  }, [theme]);

  function saved(profile: ProfileRecord) {
    setProfileLoadState("ready");
    setProfiles((current) =>
      [...current, profile].sort((a, b) => a.name.localeCompare(b.name)),
    );
    setSelectedId(profile.id);
    setImporting(false);
    setPage("overview");
    setMessage(`${profile.name} added.`);
    void refreshStorage();
  }

  async function refreshStorage() {
    try {
      setCredentialCleanup(await backend.storageStatus());
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function refreshProfiles() {
    try {
      setProfiles(await backend.profiles());
      setProfileLoadState("ready");
    } catch (err) {
      setProfileLoadState("failed");
      setError(errorMessage(err));
    }
    await refreshStorage();
  }

  async function openSettings() {
    if (!selected || busy) return;
    setBusy(true);
    setError("");
    try {
      setSettings(await backend.settings(selected.id));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function cleanupCredentials() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await backend.cleanupCredentials();
      setMessage("Unused profile credentials removed.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      await refreshStorage();
      setBusy(false);
    }
  }

  async function editProfile() {
    if (!selected || busy) return;
    setBusy(true);
    setError("");
    try {
      if (editing === "delete") {
        await backend.delete(selected.id);
        setProfiles((current) => current.filter((p) => p.id !== selected.id));
        setSelectedId(null);
        setMessage("Local profile and stored credentials removed.");
      } else {
        await backend.rename(selected.id, name.trim());
        setProfiles((current) =>
          current.map((p) =>
            p.id === selected.id ? { ...p, name: name.trim() } : p,
          ),
        );
        setMessage("Connection renamed.");
      }
      setEditing(null);
    } catch (err) {
      setError(errorMessage(err));
      // Deletion may commit metadata removal before keychain cleanup fails.
      if (editing === "delete") setEditing(null);
      try {
        setProfiles(await backend.profiles());
        setProfileLoadState("ready");
      } catch {
        setProfileLoadState("failed");
        /* Keep the original operation error. */
      }
    } finally {
      await refreshStorage();
      setBusy(false);
    }
  }

  async function refresh() {
    setBusy(true);
    setProfileLoadState("loading");
    setError("");
    try {
      const [, records] = await Promise.all([
        controller.refresh(),
        backend.profiles(),
      ]);
      setProfiles(records);
      setProfileLoadState("ready");
      await refreshStorage();
      setMessage("Status refreshed.");
    } catch (err) {
      setProfileLoadState("failed");
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="app-shell">
      <QuitManager
        token={quitToken}
        onRequest={setQuitToken}
        onCancel={() => setQuitToken(null)}
        onError={setError}
        status={status}
        busy={busy || connecting}
        refresh={controller.refresh}
      />
      <Sidebar
        page={page}
        profiles={profiles}
        selected={selected}
        status={status}
        onNavigate={setPage}
        onSelect={setSelectedId}
        onImport={() => setImporting(true)}
      />

      <main className="main-content">
        <header className="page-header">
          <div className="page-heading">
            <h1>{navigation.find((item) => item.id === page)?.label}</h1>
            <p className="page-subtitle">
              {page === "overview"
                ? "Tunnel state, traffic protection, and live session telemetry."
                : page === "profiles"
                  ? "Profiles you have imported, and where their keys are kept."
                  : page === "diagnostics"
                    ? "What this computer has ready for VPN connections."
                    : "Appearance, privacy boundaries, and quitting the desktop app."}
            </p>
          </div>
          <div className="page-header-actions">
            <button
              className="button secondary small"
              onClick={() => setImporting(true)}
            >
              <Plus size={16} />
              Import profile
            </button>
          </div>
        </header>
        <div className="page-body">
          <div className="build-notice">
            <Info size={15} />
            <p>
              {status?.message ??
                (profileLoadState === "loading" || statusLoading
                  ? "Checking app status…"
                  : "App status is unavailable. Open Diagnostics to retry.")}
            </p>
          </div>
          {(error || connectionError) && !editing && (
            <div className="notice error" role="alert">
              <span className="notice-text">{error || connectionError}</span>
              <button
                className="text-button"
                onClick={() => {
                  setError("");
                  controller.clearError();
                }}
              >
                Dismiss
              </button>
            </div>
          )}
          <p className="visually-hidden" role="status">
            {message}
          </p>
          {waitingSession && (
            <div className="notice warning authentication-notice">
              <p role="status">
                Your VPN server needs an authentication response. Selected
                traffic remains blocked.
              </p>
              <button
                className="button secondary small"
                disabled={
                  connecting ||
                  busy ||
                  importing ||
                  Boolean(editing || settings || openVpn || wireguard)
                }
                onClick={() =>
                  setAuthentication({
                    sessionId: waitingSession,
                    sequence: status!.connection!.sequence,
                  })
                }
              >
                Answer challenge
              </button>
            </div>
          )}
          {credentialCleanup && (
            <div className="notice warning credential-cleanup" role="status">
              <p>
                An earlier profile change left unused keychain entries. Unlock
                your keychain, then retry cleanup. Current saved credentials
                will be kept.
              </p>
              <button
                className="button secondary small"
                disabled={busy}
                onClick={() => void cleanupCredentials()}
              >
                Retry credential cleanup
              </button>
            </div>
          )}

          {page === "overview" && (
            <Overview
              profileLoadState={profileLoadState}
              onRetryProfiles={() => void refresh()}
              onDiagnostics={() => setPage("diagnostics")}
              selected={selected}
              activeProfile={profiles.find(
                (profile) =>
                  profile.id === status?.connection?.session?.profileId,
              )}
              status={status}
              history={history}
              pending={connecting || busy}
              onConnect={() => void connect()}
              onDisconnect={() => {
                const session = status?.connection?.session;
                if (session) void controller.disconnect(session.id);
              }}
              onImport={() => setImporting(true)}
              onManage={(id) => {
                setSelectedId(id);
                setPage("profiles");
              }}
            />
          )}

          {page === "profiles" && (
            <Connections
              busy={busy}
              onEdit={() => void openSettings()}
              profiles={profiles}
              selected={selected}
              onSelect={setSelectedId}
              onImport={() => setImporting(true)}
              onRename={() => {
                setName(selected?.name ?? "");
                setError("");
                setEditing("rename");
              }}
              onDelete={() => {
                setError("");
                setEditing("delete");
              }}
            />
          )}

          {page === "diagnostics" && (
            <Diagnostics
              status={status}
              busy={busy || connecting}
              onRefresh={() => void refresh()}
            />
          )}

          {page === "settings" && (
            <Settings
              theme={theme}
              setTheme={setTheme}
              onQuit={() => {
                void desktopQuit
                  .request()
                  .then(setQuitToken)
                  .catch((error) => setError(errorMessage(error)));
              }}
            />
          )}
        </div>
        <footer className="page-footer">
          <span className="footer-status">
            <span
              className="status-dot"
              data-phase={status?.connection?.phase ?? "unknown"}
            />
            {connectionLabel(status?.connection)}
          </span>
          <span className="footer-privacy">
            <LockKeyhole size={12} />
            No account required
          </span>
        </footer>
      </main>
      {importing && (
        <ImportDialog
          onClose={() => {
            setImporting(false);
            void refreshProfiles();
          }}
          onSave={saved}
        />
      )}
      {settings && (
        <ProfileEditor
          initial={settings}
          active={
            status?.connection?.session?.profileId === settings.profile.id
          }
          onStorageChange={() => void refreshStorage()}
          onClose={() => {
            setSettings(null);
            void refreshProfiles();
          }}
          onSaved={(profile) => {
            setProfiles((current) =>
              current.map((p) => (p.id === profile.id ? profile : p)),
            );
            setSettings(null);
            setMessage(
              `Settings saved for ${profile.name}. They apply on the next connection.`,
            );
          }}
        />
      )}
      {wireguard && (
        <WireGuardConnect
          options={wireguard}
          unavailable={
            connectionControl(status, true, false, "WireGuard").reason
          }
          onClose={() => setWireguard(null)}
          onConnect={async (input) => {
            await controller.connect(wireguard.profile.id, input);
            const current = controller.getSnapshot();
            if (current.status?.connection?.session) return null;
            return (
              current.error ||
              "The controller has not confirmed a session. Check its status before trying again."
            );
          }}
        />
      )}
      {openVpn && (
        <OpenVpnConnect
          options={openVpn}
          unavailable={connectionControl(status, true, false, "OpenVPN").reason}
          onClose={() => setOpenVpn(null)}
          onConnect={async (input) => {
            await controller.connect(openVpn.profile.id, input);
            const current = controller.getSnapshot();
            if (current.status?.connection?.session) {
              setOpenVpn(null);
              return null;
            }
            return (
              current.error ||
              "The controller has not confirmed a session. Check its status before trying again."
            );
          }}
        />
      )}
      {authentication &&
        waitingSession === authentication.sessionId &&
        status?.connection?.sequence === authentication.sequence && (
          <AuthenticationDialog
            key={`${authentication.sessionId}:${authentication.sequence}`}
            sessionId={authentication.sessionId}
            controller={controller}
            busy={connecting}
            onClose={() => setAuthentication(null)}
          />
        )}
      {editing && selected && (
        <Modal
          title={
            editing === "delete"
              ? "Delete this connection?"
              : "Rename connection"
          }
          busy={busy}
          onClose={() => {
            setEditing(null);
            setError("");
          }}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void editProfile();
            }}
          >
            {editing === "delete" ? (
              <p className="modal-intro">
                Remove <strong>{selected.name}</strong> and its stored
                credentials from MasterVPN? Your original configuration file is
                kept.
                {status?.connection?.session?.profileId === selected.id &&
                  " The active VPN session will continue. Use Disconnect on Overview to end it."}
              </p>
            ) : (
              <label className="field">
                Connection name
                <input
                  data-autofocus
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={80}
                  required
                  disabled={busy}
                />
              </label>
            )}
            {error && (
              <p className="notice error" role="alert">
                {error}
              </p>
            )}
            <footer className="modal-footer">
              <button
                type="button"
                className="button secondary"
                onClick={() => setEditing(null)}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                className={`button ${editing === "delete" ? "danger" : "primary"}`}
                disabled={busy || (editing === "rename" && !name.trim())}
              >
                {editing === "delete" ? "Delete connection" : "Save name"}
              </button>
            </footer>
          </form>
        </Modal>
      )}
    </div>
  );
}
