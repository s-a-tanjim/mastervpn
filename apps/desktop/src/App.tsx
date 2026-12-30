import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { CircleAlert, Info, KeyRound, Plus, TriangleAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
} from "@/components/ui/breadcrumb";
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import { FormError, FormField } from "@/components/app/form-field";
import { Input } from "@/components/ui/input";
import { backStack, visit } from "./back-stack";
import { backend, errorMessage, isDesktop, type AlwaysOnVpn } from "./bridge";
import { onDesktopChange } from "./desktop-changes";
import {
  incomingAllowed,
  loadIncomingEnabled,
  storeIncomingEnabled,
  storeProfileIncoming,
} from "./incoming-access";
import { loadLockdownAllowLan, storeLockdownAllowLan } from "./lan-access";
import {
  authenticationSession,
  connectionControl,
  failureLabel,
  offersDtls,
  profileFeatures,
  supportedFeatures,
  usesSystemClient,
} from "./connection";
import { AuthenticationDialog } from "./AuthenticationDialog";
import {
  autoConnectInput,
  autoConnectProblem,
  candidateTag,
  firstChoice,
  mapFits,
  rejectionTag,
  trafficOptions,
  typedDestinations,
} from "./auto-connect";
import { AutoConnectRunner, type AutoConnectHost } from "./auto-connect-runner";
import { ControllerState } from "./controller";
import { useSystemStart } from "./use-system-start";
import { useHostNetwork } from "./host-network";
import {
  loadBlockedVpns,
  otherVpns,
  storeReachable,
  vpnConflict,
  wantedVpns,
  wantedUnattended,
} from "./other-vpns";
import { directMonitor } from "./direct-statistics";
import type {
  AppMode,
  AutoConnectCandidate,
  AutoConnectInput,
  DnsChoice,
  OpenVpnConnectionOptions,
  RemoteAccessConnectionOptions,
  WireGuardConnectionOptions,
  ProfileRecord,
  ProfileSettings,
  WebSignInStatus,
} from "./bindings/models";
import { OpenVpnConnect } from "./OpenVpnConnect";
import { RemoteAccessConnect } from "./RemoteAccessConnect";
import { PhoneContext, isPhonePlatform, looksLikePhone } from "./platform";
import { isRemoteAccess } from "./profile";
import { WireGuardConnect } from "./WireGuardConnect";
import { ProfileEditor } from "./ProfileEditor";
import { ImportDialog } from "./ImportDialog";
import { Modal, ModalDescription, ModalFooter } from "./Modal";
import { QuitManager } from "./QuitDialog";
import { desktopQuit } from "./quit";
import { watchTray, validateTrayAction, type PauseAction } from "./tray";
import { AllowTraffic } from "./AllowTraffic";
import type { TrayAction } from "./bindings/models";
import { Sidebar, navigation, type Page } from "./views/Sidebar";
import { Overview } from "./views/Overview";
import type { ProfileLoadState } from "./views/FirstRun";
import { Connections } from "./views/Connections";
import { Diagnostics } from "./views/Diagnostics";
import { Settings, type Theme } from "./views/Settings";
import { Routing } from "./views/Routing";
import {
  TUNNEL,
  appMode,
  appliedLookups,
  connectRouting,
  loadApplied,
  type ConnectRouting,
  storeApplied,
  storeMap,
  withoutProfile,
  type RoutingMap,
} from "./routing-plan";
import {
  dnsChoice,
  forgetTunnelStored,
  loadDns,
  loadRouting,
  storeDns,
  withServers,
  type DnsSettings,
} from "./dns-settings";
import { saveSettings } from "./saved-settings";

function initialTheme(): Theme {
  try {
    const value = localStorage.getItem("mastervpn-theme");
    return value === "light" || value === "dark" ? value : "system";
  } catch {
    return "system";
  }
}

const SELECTED_KEY = "mastervpn-selected-profile";
function loadSelected(): string | null {
  try {
    return localStorage.getItem(SELECTED_KEY);
  } catch {
    return null;
  }
}

export function App() {
  /** The pages behind the one shown and itself; Overview is under them all. */
  const [trail, setTrail] = useState<Page[]>([]);
  const page = trail.at(-1) ?? "overview";
  const setPage = (next: Page) =>
    setTrail((current) => visit(current, next, "overview"));
  const [profiles, setProfiles] = useState<ProfileRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(loadSelected);
  const [managedId, setManagedId] = useState<string | null>(null);
  const [controller] = useState(() => new ControllerState(backend));
  const {
    status,
    history,
    pending: connecting,
    session,
    loading: statusLoading,
    error: connectionError,
  } = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );
  const phone = status
    ? isPhonePlatform(status.platform)
    : looksLikePhone(navigator);
  useEffect(() => (phone ? backStack.start() : undefined), [phone]);
  // One is left if the app or its window ended before the import read it.
  useEffect(() => {
    if (phone) void backend.discardPhotos().catch(() => {});
  }, [phone]);
  useLayoutEffect(
    () =>
      backStack.setPages(trail.length, () =>
        setTrail((current) => current.slice(0, -1)),
      ),
    [trail.length],
  );
  const [autoConnect] = useState(() => new AutoConnectRunner(controller));
  const automatic = useSyncExternalStore(
    autoConnect.subscribe,
    autoConnect.getSnapshot,
    autoConnect.getSnapshot,
  );
  const [candidates, setCandidates] = useState<AutoConnectCandidate[]>([]);
  const [openAtLogin, setOpenAtLogin] = useState<boolean | null>(null);
  /** The open OpenVPN dialog was opened by auto-connect for a one-time code. */
  const openedAutomatically = useRef(false);
  const [importing, setImporting] = useState(false);
  const [editing, setEditing] = useState<"rename" | "delete" | null>(null);
  const [settings, setSettings] = useState<ProfileSettings | null>(null);
  const [openVpn, setOpenVpn] = useState<OpenVpnConnectionOptions | null>(null);
  const [remoteAccess, setRemoteAccess] =
    useState<RemoteAccessConnectionOptions | null>(null);
  const [wireguard, setWireguard] = useState<WireGuardConnectionOptions | null>(
    null,
  );
  const [authentication, setAuthentication] = useState<{
    sessionId: string;
    sequence: string;
  } | null>(null);
  /** The tray's pause of the blocking, until the user confirms it here. */
  const [allowingTraffic, setAllowingTraffic] = useState<PauseAction | null>(
    null,
  );
  const openingConnection = useRef(false);
  const [credentialCleanup, setCredentialCleanup] = useState(false);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [signingIn, setSigningIn] = useState(false);
  const [message, setMessage] = useState("");
  const [profileLoadState, setProfileLoadState] =
    useState<ProfileLoadState>("loading");
  const [busy, setBusy] = useState(false);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [quitToken, setQuitToken] = useState<string | null>(null);
  const [stored] = useState(loadRouting);
  const [routingMap, setRoutingMap] = useState(stored.map);
  // The old DNS choice, until a map is saved or removed.
  const [oldTunnelDns, setOldTunnelDns] = useState(stored.tunnelDns);
  const [routingDraft, setRoutingDraft] = useState<RoutingMap | null>(null);
  const [appliedRouting, setAppliedRouting] = useState(loadApplied);
  const [changedDns, setChangedDns] = useState<DnsSettings | null>(null);
  const dnsSettings = useMemo(
    () => changedDns ?? loadDns(phone),
    [changedDns, phone],
  );
  const hostNetwork = useHostNetwork();
  const [blockedVpns, setBlockedVpns] = useState(loadBlockedVpns);
  const [closeToTray, setCloseToTray] = useState<boolean | null>(null);
  const [alwaysOn, setAlwaysOn] = useState<AlwaysOnVpn | null>(null);
  const selected = profiles.find((p) => p.id === selectedId) ?? profiles[0];
  // Connections manages a profile without changing what Connect starts.
  const managed = profiles.find((p) => p.id === managedId) ?? selected;
  useEffect(() => {
    try {
      if (selectedId) saveSettings({ [SELECTED_KEY]: selectedId });
    } catch {
      /* The choice is a convenience; losing it is harmless. */
    }
  }, [selectedId]);
  // The traffic chart keeps its Direct samples while another page shows.
  const measured = Boolean(status?.connection?.statistics);
  useEffect(
    () => (measured ? directMonitor.subscribe(() => {}) : undefined),
    [measured],
  );
  const waitingSession = authenticationSession(status);
  const features = supportedFeatures(status);
  /** What a connection sends for DNS beside what the map decides. */
  const dnsFor = (profile: ProfileRecord, current = features) =>
    dnsChoice(
      dnsSettings,
      profile,
      current,
      phone ||
        (routingMap ? routingMap.fallbackResolver === TUNNEL : oldTunnelDns),
    );
  // Flatpak and Snap start their apps themselves, so they are told apart
  // before one starts.
  const setsAppsApart =
    Boolean(status?.controllerReachable) && features.includes("appRules");
  useEffect(() => {
    if (!setsAppsApart) return;
    const ids = routingMap?.apps?.map(({ id }) => id) ?? [];
    backend
      .placeApps(ids, routingMap ? appMode(routingMap) : "direct")
      .catch((err) => setError(errorMessage(err)));
  }, [setsAppsApart, routingMap]);
  // The slice is gone after signing in again. It is put back at once; only
  // where that does not help does the Routing page say so.
  const detachedApps =
    status?.appRules && !status.appRules.attached ? status.appRules.mode : null;
  const [appsLost, setAppsLost] = useState(false);
  useEffect(() => {
    if (!detachedApps) return;
    let left = false;
    const hold = () =>
      void backend.holdApps(detachedApps).catch(() => {
        if (!left) setAppsLost(true);
      });
    hold();
    const timer = setInterval(() => {
      setAppsLost(true);
      hold();
    }, 5000);
    return () => {
      left = true;
      clearInterval(timer);
      setAppsLost(false);
    };
  }, [detachedApps]);
  const connection = status?.connection;
  const sessionVpns = connection?.session
    ? connection.routing?.otherVpns
    : undefined;
  const others = otherVpns(
    hostNetwork,
    blockedVpns,
    features.includes("otherVpns"),
    sessionVpns,
  );
  const [incomingEnabled, setIncomingEnabled] = useState(loadIncomingEnabled);
  // The guard of a session stays as it was made.
  const incomingStale =
    !!connection?.session &&
    !!connection.routing &&
    connection.routing.incomingAllowed !==
      incomingAllowed(connection.session.profileId, features);
  const conflicting = vpnConflict(hostNetwork, features.includes("otherVpns"));
  const conflict = conflicting ? failureLabel(conflicting) : "";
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
      setRemoteAccess(null);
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
      if (isRemoteAccess(profile.summary.protocol)) {
        const options = await backend.remoteAccessOptions(
          profile.id,
          profile.revision,
        );
        if (!controller.getSnapshot().status?.connection?.session)
          setRemoteAccess(options);
        return;
      }
      const options = await backend.openVpnOptions(
        profile.id,
        profile.revision,
      );
      if (!controller.getSnapshot().status?.connection?.session) {
        openedAutomatically.current = false;
        setOpenVpn(options);
      }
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
        } else if (action.type === "pauseLockdown") {
          // To block again needs no question.
          if (action.seconds > 0) setAllowingTraffic(action);
          else await controller.pauseLockdown(0);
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

  const routingFor = (profile: ProfileRecord, current = status) =>
    connectRouting(
      routingMap,
      profile,
      profileFeatures(
        supportedFeatures(current),
        profile.summary.protocol,
        phone,
      ),
      phone,
    );

  const host: AutoConnectHost = {
    busy: (hidden) =>
      openingConnection.current ||
      busy ||
      controller.getSnapshot().pending ||
      Boolean(quitToken) ||
      document.querySelector(
        // One left open when the window was closed to the tray waits for the
        // user, unless it is at work.
        hidden ? 'dialog[open][aria-busy="true"]' : "dialog[open]",
      ) !== null,
    problem: (settings, profile, current) =>
      autoConnectProblem(
        settings,
        profile,
        profile ? routingFor(profile, current) : null,
        current,
        conflicting,
      ),
    connect: async (settings, profile) => {
      // Newer than this render's when the app has just started.
      const { status } = controller.getSnapshot();
      const { id, revision, summary } = profile;
      let requiresPassword = false;
      let passwordMissing = false;
      if (summary.protocol === "OpenVPN") {
        const options = await backend.openVpnOptions(id, revision);
        if (options.staticChallenge) {
          await backend.surfaceWindow();
          openedAutomatically.current = true;
          setPage("overview");
          setOpenVpn(options);
          return "prompt";
        }
        const signIns = [options, options.proxy].filter(
          (signIn) => signIn?.requiresPassword,
        );
        requiresPassword = signIns.length > 0;
        passwordMissing = signIns.some(
          (signIn) => signIn?.savedUsername === null,
        );
      } else if (isRemoteAccess(summary.protocol)) {
        const options = await backend.remoteAccessOptions(id, revision);
        if (options.unavailable) throw new Error(options.unavailable);
        requiresPassword = options.requiresPassword;
        passwordMissing = requiresPassword && options.savedUsername === null;
      }
      if (passwordMissing)
        throw new Error(
          "The saved password could not be read. Unlock your keychain.",
        );
      const input = autoConnectInput(
        settings,
        profile,
        requiresPassword,
        routingFor(profile, status),
        dnsFor(profile, supportedFeatures(status)),
        wantedUnattended(
          await backend.hostNetwork().catch(() => null),
          blockedVpns,
          settings.knownVpns,
          supportedFeatures(status).includes("otherVpns"),
        ),
        incomingAllowed(id, supportedFeatures(status)),
      );
      const applied = {
        destinations: input.destinations,
        domains: input.domains,
        dns: input.dns,
        appRules: input.appRules,
      };
      await autoConnect.send(id, input);
      const current = controller.getSnapshot();
      const session = current.status?.connection?.session;
      if (!session)
        throw new Error(
          current.error || "The controller has not confirmed a session.",
        );
      noteRouting(session.id, applied);
      return "started";
    },
    authenticate: (sessionId, sequence) => {
      void backend.surfaceWindow().catch(() => {});
      setPage("overview");
      setAuthentication({ sessionId, sequence });
    },
    failed: (error) => setError(errorMessage(error)),
  };
  // The runner outlives a render and must see this one's state.
  useLayoutEffect(() => autoConnect.setHost(host));
  // On a phone the system does, with what this window leaves it.
  const autoConnects = isDesktop() && !phone;
  useEffect(
    () => (autoConnects ? autoConnect.start() : undefined),
    [autoConnect, autoConnects],
  );

  const systemStart = useSystemStart(
    isDesktop() && phone,
    (settings) => {
      const profile = profiles.find((p) => p.id === settings.profileId);
      if (!profile || !status?.controllerReachable) return undefined;
      const routing = routingFor(profile);
      if (settings.traffic === "map" && !mapFits(routing)) return null;
      // The saved sign-in is added where it is kept.
      return autoConnectInput(
        settings,
        profile,
        false,
        routing,
        dnsFor(profile),
        [],
        incomingAllowed(profile.id, features),
      );
    },
    (error) => setError(errorMessage(error)),
  );

  const changeAutoConnect = (change: Promise<void>) => {
    setError("");
    change.catch((err) => setError(errorMessage(err)));
  };
  const changeOpenAtLogin = (enabled: boolean) => {
    setOpenAtLogin(enabled);
    void backend.setOpenAtLogin(enabled).catch((err) => {
      setOpenAtLogin(!enabled);
      setError(errorMessage(err));
    });
  };
  const choice = phone ? systemStart.settings : automatic.settings;
  const refused = phone
    ? (systemStart.state?.refused ?? null)
    : automatic.rejected;
  const marked = profiles.find((p) => p.id === choice?.profileId);
  const storeAutoConnect = (input: AutoConnectInput | null) =>
    changeAutoConnect(
      phone
        ? systemStart.change(backend.setAutoConnect(input))
        : autoConnect.save(input),
    );
  const saveAutoConnect = (patch: Partial<AutoConnectInput>) => {
    if (!choice) return;
    const { profileId, traffic, destinations, allowLan } = choice;
    storeAutoConnect({
      profileId,
      traffic,
      destinations,
      allowLan,
      ...patch,
    });
  };

  useEffect(() => {
    if (page !== "settings") return;
    let cancelled = false;
    backend
      .autoConnectCandidates()
      .then((value) => {
        if (!cancelled) setCandidates(value);
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [page]);
  // Read on each visit: on Linux a tray host can appear or go away, and the
  // login entry can be changed outside the app.
  useEffect(() => {
    // Nothing here is a phone's: no tray, no login, no trusted networks.
    if (page !== "settings" || phone) return;
    let cancelled = false;
    backend
      .openAtLogin()
      .then((value) => {
        if (!cancelled) setOpenAtLogin(value);
      })
      .catch(() => {
        if (!cancelled) setOpenAtLogin(null);
      });
    // Settings stay readable without a network reading.
    if (isDesktop())
      void Promise.allSettled([
        autoConnect.reload(),
        autoConnect.readNetwork(),
      ]);
    backend
      .closeToTray()
      .then((value) => {
        if (!cancelled) setCloseToTray(value);
      })
      .catch(() => {
        if (!cancelled) setCloseToTray(null);
      });
    return () => {
      cancelled = true;
    };
  }, [page, phone, autoConnect]);

  const { readState: readSystemStart } = systemStart;
  // The user changes it in the system's settings, and it can be read only
  // while the VPN runs: read again on the way back and with every change.
  useEffect(() => {
    if (page !== "settings" || !phone) return;
    let cancelled = false;
    const read = () =>
      backend
        .alwaysOnVpn()
        .catch(() => null)
        .then((value) => {
          if (!cancelled) setAlwaysOn(value);
        })
        .then(readSystemStart);
    void read();
    const unlisten = onDesktopChange(() => void read());
    return () => {
      cancelled = true;
      unlisten();
    };
  }, [page, phone, readSystemStart]);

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
    const root = document.documentElement;
    root.dataset.theme = theme;
    const media = window.matchMedia?.("(prefers-color-scheme: dark)");
    const apply = () =>
      root.classList.toggle(
        "dark",
        theme === "dark" || (theme === "system" && Boolean(media?.matches)),
      );
    apply();
    media?.addEventListener("change", apply);
    try {
      saveSettings({ "mastervpn-theme": theme });
    } catch {
      /* Appearance can remain session-only. */
    }
    return () => media?.removeEventListener("change", apply);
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

  /** The saved map lives beside the theme preference; it holds no profile secrets. */
  function storeRouting(map: RoutingMap | null) {
    setRoutingMap(map);
    setOldTunnelDns(false);
    if (storeMap(map)) forgetTunnelStored();
    else
      setError(
        "The routing map could not be stored on this device. It applies until you quit MasterVPN.",
      );
  }

  /** DNS choices apply from the next connection, without saving the map. */
  function changeDns(next: DnsSettings) {
    setChangedDns(next);
    if (!storeDns(next))
      setError(
        "DNS settings could not be stored on this device. They apply until you quit MasterVPN.",
      );
  }

  /** Remembers what a new session was started with, for the Routing page. */
  function noteRouting(
    session: string,
    input: Omit<ConnectRouting, "appRules"> & {
      dns: DnsChoice | null;
      appRules: AppMode | null;
    },
  ) {
    const applied = {
      session,
      destinations: input.destinations,
      domains: input.domains,
      ...appliedLookups(input.dns, features, phone),
      ...(input.appRules ? { appRules: input.appRules } : {}),
      ...(input.apps ? { apps: input.apps } : {}),
    };
    setAppliedRouting(applied);
    storeApplied(applied);
  }

  function saveRouting(map: RoutingMap | null) {
    storeRouting(map);
    setRoutingDraft(null);
  }

  async function refreshStorage() {
    try {
      setCredentialCleanup(await backend.storageStatus());
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function openSignIn({ host, needsApproval }: WebSignInStatus) {
    const session = status?.connection?.session;
    if (!session || signingIn) return;
    setSigningIn(true);
    setError("");
    try {
      await backend.openSignIn(session.id, host, needsApproval);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSigningIn(false);
    }
    void controller.refresh();
    // The profile now lists an approved host.
    if (needsApproval) await refreshProfiles();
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

  async function openSettings(profile = managed) {
    if (!profile || busy) return;
    setBusy(true);
    setError("");
    try {
      setSettings(await backend.settings(profile.id));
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
    if (!managed || busy) return;
    setBusy(true);
    setError("");
    try {
      if (editing === "delete") {
        const id = managed.id;
        await backend.delete(id);
        setProfiles((current) => current.filter((p) => p.id !== id));
        if (selectedId === id) setSelectedId(null);
        setManagedId(null);
        setRoutingDraft((draft) => draft && withoutProfile(draft, id));
        if (routingMap && withoutProfile(routingMap, id) !== routingMap)
          storeRouting(withoutProfile(routingMap, id));
        if (dnsSettings.servers[id])
          changeDns(withServers(dnsSettings, id, []));
        storeProfileIncoming(id, false);
        setMessage("Local profile and stored credentials removed.");
      } else {
        await backend.rename(managed.id, name.trim());
        setProfiles((current) =>
          current.map((p) =>
            p.id === managed.id ? { ...p, name: name.trim() } : p,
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
      void (phone ? systemStart : autoConnect).reload().catch(() => {});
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

  const pageInfo = navigation.find((item) => item.id === page);
  const activeProfile = profiles.find(
    (profile) => profile.id === session?.profileId,
  );

  const shell = (
    <SidebarProvider className="h-svh overflow-hidden">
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
        version={status?.version}
        onNavigate={setPage}
        onQuit={() => {
          void desktopQuit
            .request()
            .then(setQuitToken)
            .catch((error) => setError(errorMessage(error)));
        }}
      />

      <SidebarInset className="min-w-0 overflow-hidden">
        <header className="flex h-[calc(3.5rem+var(--inset-top))] shrink-0 items-center gap-2 border-b px-4 pt-(--inset-top) lg:px-6">
          <SidebarTrigger className="-ml-1" />
          <Separator
            orientation="vertical"
            className="mx-2 data-[orientation=vertical]:h-4"
          />
          <h1 className="sr-only">{pageInfo?.label}</h1>
          <Breadcrumb className="min-w-0 flex-1">
            <BreadcrumbList>
              <BreadcrumbItem>
                <BreadcrumbPage>{pageInfo?.label}</BreadcrumbPage>
              </BreadcrumbItem>
            </BreadcrumbList>
          </Breadcrumb>
          {page === "profiles" && profiles.length > 0 && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setImporting(true)}
            >
              <Plus />
              Import profile
            </Button>
          )}
        </header>

        <main className="@container/main flex-1 overflow-y-auto pb-(--inset-bottom)">
          <div className="mx-auto flex w-full max-w-6xl flex-col gap-4 p-4 lg:p-6">
            {!status && !(session && page === "overview") && (
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <Info className="size-3.5 shrink-0" />
                <p>
                  {profileLoadState === "loading" || statusLoading
                    ? "Checking app status…"
                    : "App status is unavailable. Open Diagnostics to retry."}
                </p>
              </div>
            )}
            {(error || connectionError) && !editing && (
              <Alert
                variant="destructive"
                role="alert"
                className="flex items-center gap-3"
              >
                <CircleAlert className="size-4 shrink-0" />
                <span className="flex-1">{error || connectionError}</span>
                <Button
                  variant="ghost"
                  size="sm"
                  className="-my-1 text-destructive hover:bg-destructive/10 hover:text-destructive"
                  onClick={() => {
                    setError("");
                    controller.clearError();
                  }}
                >
                  Dismiss
                </Button>
              </Alert>
            )}
            <p className="sr-only" role="status">
              {message}
            </p>
            {waitingSession && (
              <Alert variant="warning" className="flex items-center gap-3">
                <KeyRound className="size-4 shrink-0" />
                <p role="status" className="flex-1">
                  Your VPN server needs an authentication response. Selected
                  traffic remains blocked.
                </p>
                <Button
                  variant="outline"
                  size="sm"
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
                </Button>
              </Alert>
            )}
            {credentialCleanup && (
              <Alert
                variant="warning"
                role="status"
                className="flex items-center gap-3"
              >
                <TriangleAlert className="size-4 shrink-0" />
                <p className="flex-1">
                  An earlier profile change left unused{" "}
                  {phone
                    ? "credentials. Retry"
                    : "keychain entries. Unlock your keychain, then retry"}{" "}
                  cleanup. Current saved credentials will be kept.
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => void cleanupCredentials()}
                >
                  Retry credential cleanup
                </Button>
              </Alert>
            )}

            {page === "overview" && (
              <Overview
                profileLoadState={profileLoadState}
                onRetryProfiles={() => void refresh()}
                onDiagnostics={() => setPage("diagnostics")}
                profiles={profiles}
                selected={selected}
                onSelect={setSelectedId}
                activeProfile={activeProfile}
                status={status}
                session={session}
                history={history}
                pending={connecting || busy || signingIn}
                onConnect={() => void connect()}
                onDisconnect={() => {
                  if (session) void controller.disconnect(session.id);
                }}
                onPauseLockdown={(seconds) =>
                  void controller.pauseLockdown(seconds)
                }
                onSignIn={(signIn) => void openSignIn(signIn)}
                onImport={() => setImporting(true)}
              />
            )}

            {page === "profiles" && (
              <Connections
                busy={busy}
                onEdit={(profile) => {
                  setManagedId(profile.id);
                  void openSettings(profile);
                }}
                supported={
                  status?.controllerReachable
                    ? status.supportedProtocols
                    : undefined
                }
                unavailable={status?.unavailableProtocols}
                profiles={profiles}
                activeId={status?.connection?.session?.profileId}
                phase={status?.connection?.phase}
                onImport={() => setImporting(true)}
                onRename={(profile) => {
                  setManagedId(profile.id);
                  setName(profile.name);
                  setError("");
                  setEditing("rename");
                }}
                onDelete={(profile) => {
                  setManagedId(profile.id);
                  setError("");
                  setEditing("delete");
                }}
              />
            )}

            {page === "routing" && (
              <Routing
                profiles={profiles}
                selected={selected}
                saved={routingMap ?? undefined}
                tunnelDns={oldTunnelDns}
                draft={routingDraft ?? undefined}
                connectedId={status?.connection?.session?.profileId}
                live={
                  appliedRouting?.session === status?.connection?.session?.id
                    ? appliedRouting
                    : null
                }
                onSelect={setSelectedId}
                onImport={() => setImporting(true)}
                onDraft={setRoutingDraft}
                onSave={saveRouting}
                dns={dnsSettings}
                onDns={changeDns}
                features={features}
                appsDetached={appsLost}
                session={
                  status?.connection?.session
                    ? {
                        dns: status.connection.routing?.dns,
                        localNetworksExcluded:
                          status.connection.routing?.localNetworksExcluded,
                        reconnecting:
                          status.connection.phase === "reconnecting",
                        statistics: status.connection.statistics,
                      }
                    : undefined
                }
                host={hostNetwork}
                others={others}
                onReachable={(vpn, reachable) => {
                  setBlockedVpns(storeReachable(vpn, reachable, others));
                  const { program, interface: name } = vpn;
                  void backend
                    .setOtherVpn({ program, interface: name, reachable })
                    .catch((err) => setError(errorMessage(err)));
                }}
                onEditProfile={(id) => {
                  const profile = profiles.find((p) => p.id === id);
                  if (profile) void openSettings(profile);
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
                openAtLogin={openAtLogin ?? undefined}
                onOpenAtLogin={changeOpenAtLogin}
                alwaysOn={alwaysOn}
                onVpnSettings={() =>
                  void backend
                    .openVpnSettings()
                    .catch((err) => setError(errorMessage(err)))
                }
                autoConnect={
                  isDesktop()
                    ? {
                        label: phone
                          ? status?.platform === "ios"
                            ? "Connect On Demand"
                            : "Always-on profile"
                          : undefined,
                        settings: choice,
                        candidates: profiles.map((profile) => ({
                          id: profile.id,
                          name: profile.name,
                          tag: candidateTag(
                            candidates.find((c) => c.profileId === profile.id)
                              ?.block ?? null,
                            profile.summary.protocol,
                            status,
                          ),
                        })),
                        traffic: marked
                          ? trafficOptions(
                              marked,
                              mapFits(routingFor(marked)),
                              choice ?? undefined,
                            )
                          : [],
                        problem:
                          choice &&
                          (refused
                            ? rejectionTag(refused)
                            : autoConnectProblem(
                                choice,
                                marked,
                                marked ? routingFor(marked) : null,
                                status,
                                phone ? null : conflicting,
                              )),
                        paused: phone && systemStart.state?.paused,
                        pending: connecting || busy,
                        onProfile: (id) => {
                          const profile = profiles.find((p) => p.id === id);
                          storeAutoConnect(
                            profile
                              ? firstChoice(
                                  profile,
                                  mapFits(routingFor(profile)),
                                )
                              : null,
                          );
                          // Only the open app connects, so it opens at login.
                          if (profile && openAtLogin === false)
                            changeOpenAtLogin(true);
                        },
                        onTraffic: (traffic) =>
                          saveAutoConnect({
                            traffic,
                            destinations:
                              traffic === "selected" && marked
                                ? typedDestinations(marked)
                                : [],
                          }),
                        onAllowLan: (allowLan) => saveAutoConnect({ allowLan }),
                        onApproveLookup: () => {
                          if (!choice) return;
                          changeAutoConnect(
                            phone
                              ? systemStart.change(
                                  backend.approveAutoConnectLookup(
                                    choice.profileId,
                                    choice.serverNames,
                                  ),
                                )
                              : autoConnect.approveLookup(choice),
                          );
                        },
                        trusted: phone
                          ? undefined
                          : {
                              network: automatic.network,
                              lockdown: status?.lockdown?.enabled === true,
                              onStayOff: (enabled) =>
                                changeAutoConnect(
                                  autoConnect.setStayOffTrusted(enabled),
                                ),
                              onTrust: () =>
                                changeAutoConnect(autoConnect.trustNetwork()),
                              onForget: (id) =>
                                changeAutoConnect(
                                  autoConnect.forgetNetwork(id),
                                ),
                            },
                      }
                    : undefined
                }
                lockdown={
                  status?.controllerReachable && !phone
                    ? (status.lockdown ?? null)
                    : undefined
                }
                lockdownPending={connecting || busy}
                onLockdown={(enabled) =>
                  void controller.setLockdown(enabled, loadLockdownAllowLan())
                }
                onLockdownLan={(allowLan) => {
                  storeLockdownAllowLan(allowLan);
                  void controller.setLockdown(true, allowLan);
                }}
                incoming={
                  features.includes("incomingConnections")
                    ? { enabled: incomingEnabled, stale: incomingStale }
                    : undefined
                }
                onIncoming={(enabled) => {
                  try {
                    storeIncomingEnabled(enabled);
                    setIncomingEnabled(enabled);
                  } catch (err) {
                    setError(errorMessage(err));
                  }
                }}
                closeToTray={closeToTray ?? undefined}
                trayName={status?.platform === "macos" ? "menu bar" : "tray"}
                onCloseToTray={(enabled) => {
                  setCloseToTray(enabled);
                  void backend.setCloseToTray(enabled).catch((err) => {
                    setCloseToTray(!enabled);
                    setError(errorMessage(err));
                  });
                }}
              />
            )}
          </div>
        </main>
      </SidebarInset>
      {importing && (
        <ImportDialog
          onClose={() => {
            setImporting(false);
            void refreshProfiles();
          }}
          onSave={saved}
          openVpnAvailable={Boolean(
            status?.controllerAvailable &&
            status.supportedProtocols.includes("OpenVPN"),
          )}
          supported={status?.supportedProtocols}
          unavailable={
            status?.controllerReachable
              ? status.unavailableProtocols
              : undefined
          }
          dtls={offersDtls(status)}
        />
      )}
      {settings && (
        <ProfileEditor
          initial={settings}
          webSignIn={features.includes("webSignIn")}
          dtls={offersDtls(status)}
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
            void (phone ? systemStart : autoConnect).reload().catch(() => {});
            setMessage(
              `Settings saved for ${profile.name}. They apply on the next connection.`,
            );
          }}
        />
      )}
      {wireguard && (
        <WireGuardConnect
          options={wireguard}
          routing={connectRouting(
            routingMap,
            wireguard.profile,
            features,
            phone,
          )}
          dns={dnsFor(wireguard.profile)}
          otherVpns={wantedVpns(others)}
          features={features}
          unavailable={
            connectionControl(status, true, false, "WireGuard").reason ||
            conflict
          }
          onClose={() => setWireguard(null)}
          onConnect={async (input) => {
            await controller.connect(wireguard.profile.id, input);
            const current = controller.getSnapshot();
            const session = current.status?.connection?.session;
            if (session) {
              noteRouting(session.id, input);
              return null;
            }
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
          routing={connectRouting(routingMap, openVpn.profile, features, phone)}
          dns={dnsFor(openVpn.profile)}
          otherVpns={wantedVpns(others)}
          features={features}
          unavailable={
            connectionControl(status, true, false, "OpenVPN").reason || conflict
          }
          onClose={() => setOpenVpn(null)}
          onConnect={async (input) => {
            const { id } = openVpn.profile;
            await (openedAutomatically.current
              ? autoConnect.send(id, input)
              : controller.connect(id, input));
            const current = controller.getSnapshot();
            const session = current.status?.connection?.session;
            if (session) {
              noteRouting(session.id, input);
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
      {remoteAccess && (
        <RemoteAccessConnect
          options={remoteAccess}
          routing={routingFor(remoteAccess.profile)}
          dns={dnsFor(remoteAccess.profile)}
          otherVpns={wantedVpns(others)}
          features={features}
          unavailable={
            connectionControl(
              status,
              true,
              false,
              remoteAccess.profile.summary.protocol,
            ).reason ||
            conflict ||
            (usesSystemClient(remoteAccess.profile.summary.protocol, phone) &&
            dnsFor(remoteAccess.profile).blockAppDns
              ? "IKEv2 cannot block app DNS. Allow it on the Routing page to connect."
              : "")
          }
          onClose={() => setRemoteAccess(null)}
          onConnect={async (input) => {
            await controller.connect(remoteAccess.profile.id, input);
            const current = controller.getSnapshot();
            const session = current.status?.connection?.session;
            if (session) {
              noteRouting(session.id, input);
              setRemoteAccess(null);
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
      {allowingTraffic && (
        <AllowTraffic
          action={allowingTraffic}
          controller={controller}
          onClose={() => setAllowingTraffic(null)}
        />
      )}
      {editing && managed && (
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
            className="grid gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              void editProfile();
            }}
          >
            {editing === "delete" ? (
              <ModalDescription>
                Remove{" "}
                <strong className="font-semibold text-foreground">
                  {managed.name}
                </strong>{" "}
                and its stored credentials from MasterVPN? Your original
                configuration file is kept.
                {status?.connection?.session?.profileId === managed.id &&
                  " The active VPN session will continue. Use Disconnect on Overview to end it."}
              </ModalDescription>
            ) : (
              <FormField label="Connection name">
                {(id) => (
                  <Input
                    id={id}
                    data-autofocus
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    maxLength={80}
                    required
                    disabled={busy}
                  />
                )}
              </FormField>
            )}
            {error && <FormError>{error}</FormError>}
            <ModalFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setEditing(null)}
                disabled={busy}
              >
                Cancel
              </Button>
              <Button
                variant={editing === "delete" ? "destructive" : "default"}
                disabled={busy || (editing === "rename" && !name.trim())}
              >
                {editing === "delete" ? "Delete connection" : "Save name"}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
    </SidebarProvider>
  );
  return <PhoneContext value={phone}>{shell}</PhoneContext>;
}
