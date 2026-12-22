import { listen } from "@tauri-apps/api/event";
import type {
  AutoConnectInput,
  AutoConnectSettings,
  NetworkState,
  ProfileRecord,
  RuntimeStatus,
} from "./bindings/models";
import {
  attemptFailed,
  decide,
  failureNotice,
  freshMemory,
  observeNetwork,
  observeStatus,
  type Memory,
} from "./auto-connect";
import { backend, isDesktop } from "./bridge";
import { authenticationSession } from "./connection";
import type { ControllerState } from "./controller";

/** The part of the app that connections go through. */
export type AutoConnectHost = {
  busy: () => boolean;
  problem: (
    settings: AutoConnectSettings,
    profile: ProfileRecord | undefined,
    status: RuntimeStatus | null,
  ) => string | null;
  /** Throws when no session started. "prompt": a dialog asks the user. */
  connect: (
    settings: AutoConnectSettings,
    profile: ProfileRecord,
  ) => Promise<"started" | "prompt">;
  /** The server asks the automatic session for a response. */
  authenticate: (sessionId: string, sequence: string) => void;
  failed: (error: unknown) => void;
};

export type AutoConnectState = {
  settings: AutoConnectSettings | null;
  network: NetworkState | null;
};

const SESSION_KEY = "mastervpn.autoSession";
function loadSession(): string | null {
  try {
    return localStorage.getItem(SESSION_KEY);
  } catch {
    return null;
  }
}
function storeSession(id: string) {
  try {
    localStorage.setItem(SESSION_KEY, id);
  } catch {
    // Without it a restarted app treats the session as the user's.
  }
}

/**
 * Gathers the facts for `decide` and carries out its answer. It has no timer:
 * the desktop wakes it on every relevant change and every 30 seconds, also
 * while the window is hidden.
 */
export class AutoConnectRunner {
  private state: AutoConnectState = { settings: null, network: null };
  private memory: Memory = freshMemory(loadSession());
  private listeners = new Set<() => void>();
  private host: AutoConnectHost | null = null;
  private loaded = false;
  private running = false;
  private again = false;
  private asked: string | null = null;

  constructor(private readonly controller: ControllerState) {
    controller.onUserDisconnect = () => this.stop();
  }

  getSnapshot = () => this.state;
  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => void this.listeners.delete(listener);
  };
  private update(patch: Partial<AutoConnectState>) {
    this.state = { ...this.state, ...patch };
    this.listeners.forEach((listener) => listener());
  }

  setHost(host: AutoConnectHost) {
    this.host = host;
  }

  start(): () => void {
    if (!isDesktop()) return () => {};
    const wake = () => void this.wake();
    const unwatch = this.controller.subscribe(this.observe);
    window.addEventListener("focus", wake);
    const listening = listen("desktop-auto-connect", wake, {
      target: { kind: "WebviewWindow", label: "main" },
    });
    // Without events, focus and start still wake it.
    listening.catch(() => {});
    wake();
    return () => {
      unwatch();
      window.removeEventListener("focus", wake);
      listening.then((unlisten) => unlisten()).catch(() => {});
    };
  }

  private observe = () => {
    const { status, loading } = this.controller.getSnapshot();
    if (loading) return;
    this.memory = observeStatus(this.memory, status, Date.now());
    if (this.memory.session?.auto) storeSession(this.memory.session.id);
  };

  private stop() {
    this.memory = { ...this.memory, stopped: true };
  }

  /** Runs once more when woken during a run, so no change is missed. */
  async wake(): Promise<void> {
    if (this.running) {
      this.again = true;
      return;
    }
    this.running = true;
    try {
      do {
        this.again = false;
        await this.run();
      } while (this.again);
    } catch {
      // Unreadable settings or profiles: the next wake-up tries again.
    } finally {
      this.running = false;
    }
  }

  private async run() {
    const host = this.host;
    if (!host) return;
    if (!this.loaded) await this.reload();
    if (!this.state.settings) return;
    await this.controller.refresh();
    this.observe();
    const generation = this.memory.generation;
    await this.readNetwork();
    // The password may have been saved since; reading it again asks nothing.
    if (
      this.state.settings.block === "passwordNotSaved" ||
      generation !== this.memory.generation
    )
      await this.reload();
    const settings = this.state.settings;
    if (!settings) return;
    const profile = (await backend.profiles()).find(
      (record) => record.id === settings.profileId,
    );
    const { status } = this.controller.getSnapshot();
    const decision = decide({
      settings,
      problem: host.problem(settings, profile, status),
      network: this.state.network,
      status,
      memory: this.memory,
      busy: host.busy(),
      now: Date.now(),
    });
    const { memory, notice } = failureNotice(this.memory, decision, status);
    this.memory = memory;
    if (notice)
      void backend.notifyAutoConnectFailed(notice.blocking).catch(() => {});
    const { action } = decision;
    if (action === "disconnect") {
      const id = status!.connection!.session!.id;
      this.memory = { ...this.memory, ending: id };
      await this.controller.endAutomatic(id);
      this.again = true;
    } else if (action === "connect") await this.connect(host, profile!);
    this.askIfNeeded(host);
  }

  private async connect(host: AutoConnectHost, profile: ProfileRecord) {
    // Read after the profile: an edit that dropped the lookup approval shows
    // here, and a later one is refused by the profile's revision.
    await this.reload();
    const { settings } = this.state;
    const { status } = this.controller.getSnapshot();
    if (
      settings?.profileId !== profile.id ||
      host.problem(settings, profile, status)
    )
      return;
    try {
      const result = await this.starting(() => host.connect(settings, profile));
      // The user answers or closes the dialog; it is not opened twice.
      if (result === "prompt") this.stop();
    } catch (error) {
      this.memory = attemptFailed(this.memory, Date.now());
      host.failed(error);
    }
  }

  /** A session that starts during `work` counts as automatic. */
  async starting<T>(work: () => Promise<T>): Promise<T> {
    this.memory = { ...this.memory, starting: true };
    try {
      return await work();
    } finally {
      this.observe();
      this.memory = { ...this.memory, starting: false };
    }
  }

  private askIfNeeded(host: AutoConnectHost) {
    const { status } = this.controller.getSnapshot();
    const waiting = authenticationSession(status);
    if (
      !waiting ||
      this.asked === waiting ||
      !this.memory.session?.auto ||
      this.memory.session.id !== waiting ||
      host.busy()
    )
      return;
    this.asked = waiting;
    host.authenticate(waiting, status!.connection!.sequence);
  }

  /** Reads the settings again, after a profile was edited or deleted. */
  async reload(): Promise<void> {
    this.update({ settings: await backend.autoConnectSettings() });
    this.loaded = true;
  }

  async readNetwork(): Promise<void> {
    const network = await backend.networkState().catch(() => null);
    this.memory = observeNetwork(this.memory, network);
    this.update({ network });
  }

  /** A changed setting never starts a connection by itself. */
  private async change(work: () => Promise<Partial<AutoConnectState>>) {
    if (!this.memory.session) this.stop();
    this.update(await work());
    this.loaded = true;
    void this.wake();
  }

  save = (input: AutoConnectInput | null) =>
    this.change(async () => ({
      settings: await backend.setAutoConnect(input),
    }));
  approveLookup = (settings: AutoConnectSettings) =>
    this.change(async () => ({
      settings: await backend.approveAutoConnectLookup(
        settings.profileId,
        settings.serverNames,
      ),
    }));
  setStayOffTrusted = (enabled: boolean) =>
    this.change(async () => ({
      settings: await backend.setStayOffTrusted(enabled),
    }));
  trustNetwork = () =>
    this.change(async () => ({ network: await backend.trustCurrentNetwork() }));
  forgetNetwork = (id: number) =>
    this.change(async () => ({ network: await backend.forgetNetwork(id) }));
}
