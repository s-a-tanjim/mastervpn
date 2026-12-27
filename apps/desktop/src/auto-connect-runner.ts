import type {
  AutoConnectInput,
  AutoConnectNotice,
  AutoConnectSettings,
  FailureCode,
  NetworkState,
  ProfileRecord,
  RuntimeStatus,
} from "./bindings/models";
import {
  attemptFailed,
  attemptStarted,
  claimSession,
  connectedByHand,
  currentSignIns,
  decide,
  failureNotice,
  freshMemory,
  isStuck,
  madeSession,
  observeNetwork,
  observeStatus,
  parseSignIns,
  staysOff,
  stuckNotice,
  type Memory,
  type SignIns,
} from "./auto-connect";
import { backend, isDesktop, type ConnectInput } from "./bridge";
import { authenticationSession } from "./connection";
import type { ControllerState } from "./controller";
import { onDesktopChange } from "./desktop-changes";
import { saveSettings } from "./saved-settings";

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
  /** The refusal that stopped the marked profile, here or everywhere. */
  rejected: FailureCode | null;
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
    saveSettings({ [SESSION_KEY]: id });
  } catch {
    // Without it a restarted app treats the session as the user's.
  }
}

const SIGN_INS_KEY = "mastervpn.autoSignIns";
function loadSignIns(): SignIns {
  try {
    return parseSignIns(localStorage.getItem(SIGN_INS_KEY));
  } catch {
    return parseSignIns(null);
  }
}

/**
 * Gathers the facts for `decide` and carries out its answer. It has no timer:
 * the desktop wakes it on every relevant change and every 30 seconds, also
 * while the window is hidden.
 */
export class AutoConnectRunner {
  private state: AutoConnectState = {
    settings: null,
    network: null,
    rejected: null,
  };
  private memory: Memory = freshMemory(loadSession(), loadSignIns());
  private storedSignIns = JSON.stringify(this.memory.signIns);
  private listeners = new Set<() => void>();
  private host: AutoConnectHost | null = null;
  private loaded = false;
  private running = false;
  private again = false;
  private asked: string | null = null;
  /** Auto-connect's Connect is under way, and the user asked for one too. */
  private sending = false;
  private joined = false;
  /** The session a trusted network is ending. */
  private endingOnTrusted: string | null = null;

  constructor(private readonly controller: ControllerState) {
    controller.onUserDisconnect = () => this.stop();
    controller.onUserConnect = (profileId, reply, loginSaved) => {
      // The session both asked for is the user's.
      if (this.sending) this.joined = true;
      const id = madeSession(reply);
      if (!id) return;
      this.memory = connectedByHand(this.memory, profileId, id, loginSaved);
      this.keepSignIns();
      this.observe();
    };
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
    this.keepSignIns();
  };

  /** Stores the sign-ins when they changed, and shows a refusal. */
  private keepSignIns() {
    const { signIns } = this.memory;
    const text = JSON.stringify(signIns);
    if (text !== this.storedSignIns) {
      this.storedSignIns = text;
      try {
        saveSettings({ [SIGN_INS_KEY]: text });
      } catch {
        // They hold until the app quits.
      }
    }
    const id = this.state.settings?.profileId;
    const rejected = (id && signIns.rejected[id]?.failure) || null;
    if (rejected !== this.state.rejected) this.update({ rejected });
  }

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
    const profiles = await backend.profiles();
    const profile = profiles.find(({ id }) => id === settings.profileId);
    this.memory = {
      ...this.memory,
      protocols: Object.fromEntries(
        profiles.map(({ id, summary }) => [id, summary.protocol]),
      ),
    };
    // A refusal seen before its profile's protocol was known counts now.
    this.observe();
    this.memory = {
      ...this.memory,
      signIns: currentSignIns(this.memory.signIns, profiles, Date.now()),
    };
    this.keepSignIns();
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
      const result = await host.connect(settings, profile);
      // The user answers or closes the dialog; it is not opened twice.
      if (result === "prompt") this.stop();
    } catch (error) {
      this.memory = attemptFailed(this.memory, Date.now());
      host.failed(error);
    }
  }

  /**
   * Asks for a session on auto-connect's behalf. It is auto-connect's own only
   * if this very request made it: one the user, another program or another
   * user started meanwhile stays theirs.
   */
  async send(profileId: string, input: ConnectInput): Promise<void> {
    // Stored first, so that quitting the app does not forget an attempt.
    this.memory = attemptStarted(this.memory, profileId, Date.now());
    this.keepSignIns();
    const earlier = this.memory.session?.id;
    this.sending = true;
    this.joined = false;
    try {
      const reply = await this.controller.startAutomatic(profileId, input);
      const id = madeSession(reply);
      if (id && id !== earlier) {
        this.observe();
        this.memory = this.joined
          ? connectedByHand(this.memory, profileId, id, false)
          : claimSession(this.memory, id);
      }
    } finally {
      this.sending = false;
      this.observe();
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
    this.keepSignIns();
  }

  async readNetwork(): Promise<void> {
    const network = await backend.networkState().catch(() => null);
    this.memory = observeNetwork(this.memory, network, Date.now());
    this.update({ network });
  }

  /** A changed setting never starts a connection by itself. */
  private async change(work: () => Promise<Partial<AutoConnectState>>) {
    if (!this.memory.session) this.stop();
    this.update(await work());
    this.loaded = true;
    this.keepSignIns();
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
