import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  AutoConnectCandidate,
  AutoConnectInput,
  AutoConnectNotice,
  AutoConnectSettings,
  FailureCode,
  NetworkState,
  ImportPreview,
  ImportStep,
  ImportMaterial,
  ProfileRecord,
  RuntimeStatus,
  ProfileSettings,
  ProfileEditPreview,
  EditableSettings,
  EditRefusal,
  OpenVpnConnectionOptions,
  OpenVpnConnectInput,
  RemoteAccessConnectInput,
  RemoteAccessConnectionOptions,
  WireGuardConnectInput,
  WireGuardConnectionOptions,
  AuthenticationPrompt,
  AuthenticationResponse,
  DirectNetwork,
  DirectStatistics,
  AppMode,
  InstalledApp,
  HostConnectionChange,
  HostEditPreview,
  HostEditState,
  HostNetwork,
  KnownVpn,
  LogBatch,
} from "./bindings/models";

/** What Connect sends: OpenVPN has `remote`, remote access `username`. */
export type ConnectInput =
  OpenVpnConnectInput | RemoteAccessConnectInput | WireGuardConnectInput;

/** Android's "Always-on VPN"; "blocking" with "Block connections without VPN". */
/** Why a phone's system does not connect the profile chosen for it. */
export type SystemStart = {
  /** The server refused the sign-in, and is not asked again. */
  refused: FailureCode | null;
  /** iOS: "Connect On Demand" is off. */
  paused: boolean;
};

export type AlwaysOnVpn = "unknown" | "off" | "on" | "blocking";

/** Of `saved-settings.ts`, by key. */
export type SavedSettings = {
  revision: number;
  values: Record<string, string>;
};

export const isDesktop = () => isTauri();
const desktopOnly = () =>
  Promise.reject(
    new Error("Open the Pyxis desktop app to manage your profiles."),
  );

export const backend = {
  settings: (id: string): Promise<ProfileSettings> =>
    isDesktop() ? invoke("profile_settings", { id }) : desktopOnly(),
  previewEdit: (
    id: string,
    expectedRevision: number,
    settings: EditableSettings,
  ): Promise<ProfileEditPreview> =>
    isDesktop()
      ? invoke("preview_profile_edit", { id, expectedRevision, settings })
      : desktopOnly(),
  saveEdit: (token: string): Promise<ProfileRecord> =>
    isDesktop() ? invoke("save_profile_edit", { token }) : desktopOnly(),
  storageStatus: (): Promise<boolean> =>
    isDesktop() ? invoke("profile_storage_status") : Promise.resolve(false),
  cleanupCredentials: (): Promise<void> =>
    isDesktop() ? invoke("cleanup_profile_credentials") : desktopOnly(),
  /** The controller's log after `after`, a decimal sequence. */
  controllerLogs: (after: string | null): Promise<LogBatch> =>
    isDesktop() ? invoke("controller_logs", { after }) : desktopOnly(),
  /** A phone's copy of the window's settings; null when there is none. */
  savedSettings: (): Promise<SavedSettings | null> =>
    isDesktop() ? invoke("saved_settings") : Promise.resolve(null),
  saveSettings: (
    revision: number,
    values: Record<string, string>,
  ): Promise<void> =>
    isDesktop() ? invoke("save_settings", { revision, values }) : desktopOnly(),
  /** Null when no tray icon can bring a hidden window back. */
  closeToTray: (): Promise<boolean | null> =>
    isDesktop() ? invoke("close_to_tray") : Promise.resolve(null),
  setCloseToTray: (enabled: boolean): Promise<void> =>
    isDesktop() ? invoke("set_close_to_tray", { enabled }) : desktopOnly(),
  /** Null outside the desktop app. */
  openAtLogin: (): Promise<boolean | null> =>
    isDesktop() ? invoke("open_at_login") : Promise.resolve(null),
  setOpenAtLogin: (enabled: boolean): Promise<void> =>
    isDesktop() ? invoke("set_open_at_login", { enabled }) : desktopOnly(),
  /** Null where the system has no such setting that an app can read. */
  alwaysOnVpn: (): Promise<AlwaysOnVpn | null> =>
    isDesktop() ? invoke("always_on_vpn") : Promise.resolve(null),
  /** The system's page of VPNs, the only place to change it. */
  openVpnSettings: (): Promise<void> =>
    isDesktop() ? invoke("open_vpn_settings") : desktopOnly(),
  openAppSettings: (): Promise<void> =>
    isDesktop() ? invoke("open_app_settings") : desktopOnly(),
  /** Null where the system starts no VPN by itself. */
  systemStart: (): Promise<SystemStart | null> =>
    isDesktop() ? invoke("system_start") : Promise.resolve(null),
  /** Null when the routing map no longer fits the profile. */
  prepareSystemStart: (
    profileId: string,
    input: ConnectInput | null,
  ): Promise<void> =>
    isDesktop()
      ? invoke("prepare_system_start", { profileId, input })
      : desktopOnly(),
  /** Deletes what a phone's system kept of the images that the user chose. */
  discardPhotos: (): Promise<void> =>
    isDesktop() ? invoke("discard_photos") : Promise.resolve(),
  autoConnectSettings: (): Promise<AutoConnectSettings | null> =>
    isDesktop() ? invoke("auto_connect_settings") : Promise.resolve(null),
  autoConnectCandidates: (): Promise<AutoConnectCandidate[]> =>
    isDesktop() ? invoke("auto_connect_candidates") : Promise.resolve([]),
  /** Null turns auto-connect off. */
  setAutoConnect: (
    input: AutoConnectInput | null,
  ): Promise<AutoConnectSettings | null> =>
    isDesktop() ? invoke("set_auto_connect", { input }) : desktopOnly(),
  /** `names` as shown; refused when the profile has others by now. */
  approveAutoConnectLookup: (
    profileId: string,
    names: string[],
  ): Promise<AutoConnectSettings | null> =>
    isDesktop()
      ? invoke("approve_auto_connect_lookup", { profileId, names })
      : desktopOnly(),
  setStayOffTrusted: (enabled: boolean): Promise<AutoConnectSettings | null> =>
    isDesktop() ? invoke("set_stay_off_trusted", { enabled }) : desktopOnly(),
  networkState: (): Promise<NetworkState> =>
    isDesktop() ? invoke("network_state") : desktopOnly(),
  trustCurrentNetwork: (): Promise<NetworkState> =>
    isDesktop() ? invoke("trust_current_network") : desktopOnly(),
  forgetNetwork: (id: number): Promise<NetworkState> =>
    isDesktop() ? invoke("forget_network", { id }) : desktopOnly(),
  /** One system notification, unless the window is in front. */
  notifyAutoConnect: (notice: AutoConnectNotice): Promise<void> =>
    isDesktop() ? invoke("notify_auto_connect", { notice }) : desktopOnly(),
  windowHidden: (): Promise<boolean> =>
    isDesktop() ? invoke("window_hidden") : Promise.resolve(false),
  /** Records VPNs the window shows; returns those it had never shown. */
  noteOtherVpns: (vpns: KnownVpn[]): Promise<KnownVpn[]> =>
    isDesktop() ? invoke("note_other_vpns", { vpns }) : Promise.resolve([]),
  /** Whether automatic connections leave this VPN reachable. */
  setOtherVpn: (vpn: KnownVpn): Promise<void> =>
    isDesktop() ? invoke("set_other_vpn", { vpn }) : Promise.resolve(),
  /** Brings the window up, even one hidden to the tray. */
  surfaceWindow: (): Promise<void> =>
    isDesktop() ? invoke("surface_window") : desktopOnly(),
  diagnosticsReport: (): Promise<string> =>
    isDesktop() ? invoke("diagnostics_report") : desktopOnly(),
  status: (): Promise<RuntimeStatus> =>
    isDesktop()
      ? invoke("runtime_status")
      : Promise.resolve({
          platform: "browser",
          version: "0.1.0",
          controllerAvailable: false,
          supportedProtocols: [],
          unavailableProtocols: [],
          supportedFeatures: [],
          controllerReachable: false,
          connection: null,
          lockdown: null,
          appRules: null,
          checks: [],
          message:
            "This is a preview. Open the desktop app to import and securely store profiles.",
        }),
  /** The ordinary connection, read from this computer; null when unknown. */
  directNetwork: (): Promise<DirectNetwork | null> =>
    isDesktop() ? invoke("direct_network") : Promise.resolve(null),
  /** This computer's routes, policy rules and DNS; null when unreadable. */
  hostNetwork: (): Promise<HostNetwork | null> =>
    isDesktop() ? invoke("host_network") : Promise.resolve(null),
  /** Null while editing this computer's connections is locked. */
  hostEditState: (): Promise<HostEditState | null> =>
    isDesktop() ? invoke("host_network_state") : Promise.resolve(null),
  /** Asks for an administrator's password; null when that is dismissed. */
  unlockHostNetwork: (): Promise<HostEditState | null> =>
    isDesktop() ? invoke("unlock_host_network") : desktopOnly(),
  lockHostNetwork: (): Promise<void> =>
    isDesktop() ? invoke("lock_host_network") : desktopOnly(),
  previewHostNetwork: (
    connections: HostConnectionChange[],
  ): Promise<HostEditPreview | null> =>
    isDesktop()
      ? invoke("preview_host_network", { connections })
      : desktopOnly(),
  /** Applies a preview's review, which reverts unless it is kept. */
  applyHostNetwork: (review: string): Promise<HostEditState | null> =>
    isDesktop() ? invoke("apply_host_network", { review }) : desktopOnly(),
  keepHostNetwork: (change: string): Promise<HostEditState | null> =>
    isDesktop() ? invoke("keep_host_network", { change }) : desktopOnly(),
  revertHostNetwork: (change: string): Promise<HostEditState | null> =>
    isDesktop() ? invoke("revert_host_network", { change }) : desktopOnly(),
  restoreHostNetwork: (): Promise<HostEditState | null> =>
    isDesktop() ? invoke("restore_host_network") : desktopOnly(),
  /** Live rates and gateway latency of that connection; null when unknown. */
  directStatistics: (): Promise<DirectStatistics | null> =>
    isDesktop() ? invoke("direct_statistics") : Promise.resolve(null),
  /** The apps installed for this user, by name. */
  apps: (): Promise<InstalledApp[]> =>
    isDesktop() ? invoke("list_apps") : Promise.resolve([]),
  /** A data URL. */
  appIcon: (id: string): Promise<string | null> =>
    isDesktop() ? invoke("app_icon", { id }) : Promise.resolve(null),
  /** Those of `ids` that were not started with an exit of their own. */
  appsOutside: (ids: string[], mode: AppMode): Promise<string[]> =>
    isDesktop() ? invoke("apps_outside", { ids, mode }) : Promise.resolve([]),
  /** The saved map's apps; Flatpak and Snap ones start apart from now on. */
  placeApps: (ids: string[], mode: AppMode): Promise<void> =>
    isDesktop() ? invoke("place_apps", { ids, mode }) : Promise.resolve(),
  /** Has the controller find the apps' slice again. */
  holdApps: (mode: AppMode): Promise<void> =>
    isDesktop() ? invoke("hold_apps", { mode }) : Promise.resolve(),
  openApp: (id: string, mode: AppMode): Promise<void> =>
    isDesktop() ? invoke("open_app", { id, mode }) : desktopOnly(),
  profiles: (): Promise<ProfileRecord[]> =>
    isDesktop() ? invoke("list_profiles") : Promise.resolve([]),
  openVpnOptions: (
    id: string,
    expectedRevision: number,
  ): Promise<OpenVpnConnectionOptions> =>
    isDesktop()
      ? invoke("openvpn_connection_options", { id, expectedRevision })
      : desktopOnly(),
  remoteAccessOptions: (
    id: string,
    expectedRevision: number,
  ): Promise<RemoteAccessConnectionOptions> =>
    isDesktop()
      ? invoke("remote_access_connection_options", { id, expectedRevision })
      : desktopOnly(),
  wireguardOptions: (
    id: string,
    expectedRevision: number,
  ): Promise<WireGuardConnectionOptions> =>
    isDesktop()
      ? invoke("wireguard_connection_options", { id, expectedRevision })
      : desktopOnly(),
  connect: (id: string, input?: ConnectInput): Promise<RuntimeStatus> =>
    isDesktop()
      ? input && "remote" in input
        ? invoke("connect_openvpn_profile", { id, input })
        : input && "username" in input
          ? invoke("connect_remote_access_profile", { id, input })
          : invoke("connect_profile", { id, input })
      : desktopOnly(),
  disconnect: (sessionId: string): Promise<RuntimeStatus> =>
    isDesktop() ? invoke("disconnect_session", { sessionId }) : desktopOnly(),
  setLockdown: (enabled: boolean, allowLan: boolean): Promise<RuntimeStatus> =>
    isDesktop() ? invoke("set_lockdown", { enabled, allowLan }) : desktopOnly(),
  /** 0 blocks again at once. */
  pauseLockdown: (seconds: number): Promise<RuntimeStatus> =>
    isDesktop() ? invoke("pause_lockdown", { seconds }) : desktopOnly(),
  authentication: (sessionId: string): Promise<AuthenticationPrompt> =>
    isDesktop()
      ? invoke("authentication_prompt", { sessionId })
      : desktopOnly(),
  answerAuthentication: (
    input: AuthenticationResponse,
  ): Promise<RuntimeStatus> =>
    isDesktop() ? invoke("answer_authentication", { input }) : desktopOnly(),
  /** Opens the waiting sign-in page in the browser; `approve` keeps its host. */
  openSignIn: (
    sessionId: string,
    host: string,
    approve: boolean,
  ): Promise<void> =>
    isDesktop()
      ? invoke("open_sign_in", { sessionId, host, approve })
      : desktopOnly(),
  preview: (content: string, allowLegacyCrypto = false): Promise<ImportStep> =>
    isDesktop()
      ? invoke("preview_import", { content, allowLegacyCrypto })
      : desktopOnly(),
  completeImport: (
    token: string,
    materials: ImportMaterial[],
  ): Promise<ImportPreview> =>
    isDesktop()
      ? invoke("complete_import", { token, materials })
      : desktopOnly(),
  completeImportFiles: (
    token: string,
    contents: string[],
  ): Promise<ImportPreview> =>
    isDesktop()
      ? invoke("complete_import_files", { token, contents })
      : desktopOnly(),
  discard: (token: string): Promise<void> =>
    isDesktop() ? invoke("discard_import", { token }) : desktopOnly(),
  save: (
    token: string,
    name: string,
    remember: boolean,
  ): Promise<ProfileRecord> =>
    isDesktop()
      ? invoke("save_import", { token, name, remember })
      : desktopOnly(),
  rename: (id: string, name: string): Promise<void> =>
    isDesktop() ? invoke("rename_profile", { id, name }) : desktopOnly(),
  delete: (id: string): Promise<void> =>
    isDesktop() ? invoke("delete_profile", { id }) : desktopOnly(),
};

/** Why an edit was refused; without a field, for the profile as a whole. */
export function editRefusal(error: unknown): EditRefusal {
  return typeof error === "object" && error !== null && "field" in error
    ? (error as EditRefusal)
    : { message: errorMessage(error), field: null };
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return typeof error === "string"
    ? error
    : "The operation could not finish. Please try again.";
}
