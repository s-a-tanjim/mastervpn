import type {
  AutoConnectInput,
  AutoConnectNotice,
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
  isStuck,
  observeNetwork,
  observeStatus,
  staysOff,
  stuckNotice,
  type Memory,
} from "./auto-connect";
import { backend, isDesktop } from "./bridge";
import { authenticationSession } from "./connection";
import type { ControllerState } from "./controller";
import { onDesktopChange } from "./desktop-changes";

/** The part of the app that connections go through. */
export type AutoConnectHost = {
  /** `hidden`: nobody works in a dialog left open in the window. */
  busy: (hidden: boolean) => boolean;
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
  /** The session a trusted network is ending. */
  private endingOnTrusted: string | null = null;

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
    const unlisten = onDesktopChange(wake);
    wake();
    return () => {
      unwatch();
      unlisten();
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
    } catch (error) {
      // Unreadable settings or profiles: the next wake-up tries again.
      await this.controller.refresh();
      await this.readNetwork();
      const { settings, network } = this.state;
      const { status } = this.controller.getSnapshot();
      const { stopped, online } = this.memory;
      const stuck =
        !stopped &&
        online !== false &&
        !status?.connection?.session &&
        !(settings && staysOff(settings, network, status));
      if (this.noteStuck(stuck)) this.host?.failed(error);
    } finally {
      this.running = false;
    }
  }

  private async run() {
    const host = this.host;
    if (!host) return;
    if (!this.loaded) await this.reload();
    if (!this.state.settings) {
      this.noteStuck(false);
      return;
    }
    await this.controller.refresh();
    this.observe();
    this.noteTrusted();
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
    const hidden = await backend.windowHidden().catch(() => false);
    const { status } = this.controller.getSnapshot();
    const facts = {
      settings,
      problem: host.problem(settings, profile, status),
      network: this.state.network,
      status,
      memory: this.memory,
      busy: host.busy(hidden),
      now: Date.now(),
    };
    const decision = decide(facts);
    const { memory, notice } = failureNotice(this.memory, decision, status);
    this.memory = memory;
    if (notice) this.notify(notice);
    this.noteStuck(isStuck(facts, decision));
    const { action } = decision;
    if (action === "disconnect") {
      const id = status!.connection!.session!.id;
      this.memory = { ...this.memory, ending: id };
      await this.controller.endAutomatic(id);
      if (decision.reason === "trusted") this.endingOnTrusted = id;
      this.again = true;
    } else if (action === "connect") await this.connect(host, profile!);
    this.askIfNeeded(host, hidden);
  }

  /** Tells that a trusted network ended the session, once it is gone. */
  private noteTrusted() {
    const connection = this.controller.getSnapshot().status?.connection;
    if (
      !this.endingOnTrusted ||
      !connection ||
      connection.session?.id === this.endingOnTrusted
    )
      return;
    this.endingOnTrusted = null;
    this.notify("trusted");
  }

  private notify(notice: AutoConnectNotice) {
    void backend.notifyAutoConnect(notice).catch(() => {});
  }

  /** Returns whether the user was notified now. */
  private noteStuck(stuck: boolean): boolean {
    const { memory, notice } = stuckNotice(this.memory, stuck, Date.now());
    this.memory = memory;
    if (notice) this.notify(notice);
    return notice !== null;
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
      // Every further read could ask for the keychain password again.
      if (settings.block === "keychainLocked")
        throw new Error("The profile could not be read. Unlock your keychain.");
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

  private askIfNeeded(host: AutoConnectHost, hidden: boolean) {
    const { status } = this.controller.getSnapshot();
    const waiting = authenticationSession(status);
    if (
      !waiting ||
      this.asked === waiting ||
      !this.memory.session?.auto ||
      this.memory.session.id !== waiting ||
      host.busy(hidden)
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
