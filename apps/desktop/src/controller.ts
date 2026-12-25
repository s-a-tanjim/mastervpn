import type {
  DnsChoice,
  DomainRulesInput,
  RuntimeStatus,
  SessionIdentity,
  AuthenticationPrompt,
  AuthenticationResponse,
} from "./bindings/models";
import { errorMessage, type ConnectInput } from "./bridge";
import { authenticationSession } from "./connection";
import { TrafficRecorder, type TrafficHistory } from "./traffic";

const copyDomains = (domains: DomainRulesInput | null) =>
  domains && {
    tunnel: [...domains.tunnel],
    direct: [...domains.direct],
    fixed: [...domains.fixed],
  };
const copyDns = (dns: DnsChoice | null) =>
  dns && {
    ...dns,
    servers: [...dns.servers],
    resolvers: dns.resolvers.map((resolver) => ({
      ...resolver,
      addresses: [...resolver.addresses],
    })),
    assignments: dns.assignments.map((assignment) => ({
      ...assignment,
      patterns: [...assignment.patterns],
    })),
  };
/** Drop application references to secrets; strings cannot be reliably wiped. */
const wipe = (input: {
  username: string;
  password: string;
  response?: string;
}) => {
  input.username = "";
  input.password = "";
  if ("response" in input) input.response = "";
};

type Transport = {
  status: () => Promise<RuntimeStatus>;
  connect: (id: string, input?: ConnectInput) => Promise<RuntimeStatus>;
  disconnect: (id: string) => Promise<RuntimeStatus>;
  setLockdown: (enabled: boolean, allowLan: boolean) => Promise<RuntimeStatus>;
  pauseLockdown: (seconds: number) => Promise<RuntimeStatus>;
  authentication: (id: string) => Promise<AuthenticationPrompt>;
  answerAuthentication: (
    input: AuthenticationResponse,
  ) => Promise<RuntimeStatus>;
};

type State = {
  status: RuntimeStatus | null;
  /**
   * The session last reported. Kept while the status cannot be read: it may
   * still run, or its guard block traffic, and Disconnect needs its ID.
   */
  session: SessionIdentity | null;
  loading: boolean;
  pending: boolean;
  error: string;
  history: TrafficHistory;
};

/** Poll cadence while a session or command may still change state. */
export const ACTIVE_POLL_MILLIS = 1000;
/** Poll cadence with no session and nothing pending. */
export const IDLE_POLL_MILLIS = 5000;
/** How long after a command the active cadence continues regardless of state. */
const SETTLE_MILLIS = 5000;

const hidden = () => typeof document !== "undefined" && document.hidden;

/** Whether a request has the backend save a password that was typed. */
const savesLogin = (input: ConnectInput | undefined): boolean =>
  input !== undefined &&
  "rememberCredentials" in input &&
  input.rememberCredentials &&
  Boolean(input.password || ("proxyPassword" in input && input.proxyPassword));

/** Serializes UI requests and ignores status reads begun before a command. */
export class ControllerState {
  private state: State = {
    status: null,
    session: null,
    loading: true,
    pending: false,
    error: "",
    history: { points: [], now: 0 },
  };
  private traffic = new TrafficRecorder();
  private listeners = new Set<() => void>();
  private revision = 0;
  private reading: Promise<void> | null = null;
  private polling = false;
  /** A poll was asked for while one ran; its answer may be discarded. */
  private pollAgain = false;
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** Serialized last accepted status; equal reads do not notify listeners. */
  private statusKey = "null";
  private settleUntil = 0;

  constructor(private readonly transport: Transport) {}

  getSnapshot = () => this.state;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    if (this.listeners.size === 1) {
      if (typeof document !== "undefined")
        document.addEventListener("visibilitychange", this.visibilityChanged);
      void this.poll();
    }
    return () => {
      this.listeners.delete(listener);
      if (!this.listeners.size) {
        if (typeof document !== "undefined")
          document.removeEventListener(
            "visibilitychange",
            this.visibilityChanged,
          );
        clearTimeout(this.timer);
        this.timer = undefined;
        this.revision += 1;
      }
    };
  };

  private visibilityChanged = () => {
    if (hidden()) {
      clearTimeout(this.timer);
      this.timer = undefined;
    } else void this.poll();
  };

  private update(patch: Partial<State>) {
    this.state = { ...this.state, ...patch };
    this.listeners.forEach((listener) => listener());
  }

  /** Records traffic for every read but notifies only when something shown changed. */
  private accept(status: RuntimeStatus | null, patch?: Partial<State>) {
    const key = JSON.stringify(status);
    const history = this.traffic.record(status?.connection ?? null);
    if (
      !patch &&
      key === this.statusKey &&
      !this.state.loading &&
      // A non-empty chart scrolls with time even when the status is unchanged.
      !history.points.length &&
      !this.state.history.points.length
    )
      return;
    this.statusKey = key;
    const session = status?.connection
      ? status.connection.session
      : this.state.session;
    this.update({ ...patch, status, session, loading: false, history });
  }

  /** A session, enforced or blocking protection, or a recent command may still move. */
  private active() {
    const connection = this.state.status?.connection;
    return (
      this.state.pending ||
      Date.now() < this.settleUntil ||
      (!!connection &&
        (connection.phase !== "disconnected" ||
          !!connection.session ||
          connection.protection !== "off" ||
          connection.cleanupRequired))
    );
  }

  private schedule() {
    clearTimeout(this.timer);
    this.timer = undefined;
    if (this.polling || !this.listeners.size || hidden()) return;
    this.timer = setTimeout(
      () => void this.poll(),
      this.active() ? ACTIVE_POLL_MILLIS : IDLE_POLL_MILLIS,
    );
  }

  private async poll() {
    if (this.polling) {
      // A new subscriber discards the read in flight, so read once more
      // after it instead of waiting a whole interval.
      this.pollAgain = true;
      return;
    }
    clearTimeout(this.timer);
    this.timer = undefined;
    this.polling = true;
    try {
      do {
        this.pollAgain = false;
        await this.refresh();
      } while (this.pollAgain && this.listeners.size && !hidden());
    } finally {
      this.polling = false;
    }
    this.schedule();
  }

  refresh = async (): Promise<void> => {
    if (this.state.pending) return;
    if (this.reading) return this.reading;
    const revision = this.revision;
    this.reading = (async () => {
      try {
        const status = await this.transport.status();
        if (revision === this.revision) this.accept(status);
      } catch {
        if (revision === this.revision) this.accept(null);
      }
    })();
    try {
      await this.reading;
    } finally {
      this.reading = null;
    }
  };

  /**
   * Told after every connection the user asks for, with the controller's
   * answer: null when none came or another command was under way.
   */
  onUserConnect: (
    profileId: string,
    reply: RuntimeStatus | null,
    loginSaved: boolean,
  ) => void = () => {};
  connect = async (id: string, input?: ConnectInput): Promise<void> => {
    const loginSaved = savesLogin(input);
    const reply = await this.startAutomatic(id, input);
    this.onUserConnect(id, reply, loginSaved);
  };
  /** Starts a session for auto-connect. Returns the controller's answer. */
  startAutomatic = async (
    id: string,
    input?: ConnectInput,
  ): Promise<RuntimeStatus | null> => {
    const request: ConnectInput | undefined = input
      ? "username" in input
        ? {
            ...input,
            destinations: [...input.destinations],
            otherVpns: [...input.otherVpns],
            domains: copyDomains(input.domains),
            dns: copyDns(input.dns),
          }
        : {
            ...input,
            destinations: input.destinations ? [...input.destinations] : null,
            otherVpns: [...input.otherVpns],
            domains: copyDomains(input.domains),
            dns: copyDns(input.dns),
          }
      : undefined;
    if (input && "username" in input) wipe(input);
    try {
      return await this.command(() =>
        request
          ? this.transport.connect(id, request)
          : this.transport.connect(id),
      );
    } finally {
      // Remove application references; JavaScript strings cannot be reliably wiped.
      if (request && "username" in request) wipe(request);
    }
  };
  /** Told before every disconnect the user asks for. */
  onUserDisconnect: () => void = () => {};
  disconnect = (id: string) => {
    this.onUserDisconnect();
    return this.endAutomatic(id);
  };
  /** Ends a session auto-connect started, by its own rules. */
  endAutomatic = async (id: string): Promise<void> => {
    await this.command(() => this.transport.disconnect(id));
  };
  setLockdown = async (enabled: boolean, allowLan: boolean): Promise<void> => {
    await this.command(() => this.transport.setLockdown(enabled, allowLan));
  };
  pauseLockdown = async (seconds: number): Promise<void> => {
    await this.command(() => this.transport.pauseLockdown(seconds));
  };

  authentication = async (sessionId: string): Promise<AuthenticationPrompt> => {
    const revision = this.revision;
    const sequence = this.state.status?.connection?.sequence;
    const current = () =>
      !this.state.pending &&
      revision === this.revision &&
      sequence === this.state.status?.connection?.sequence &&
      authenticationSession(this.state.status) === sessionId;
    if (!current())
      throw new Error(
        "The authentication session changed. Check its current status.",
      );
    const prompt = await this.transport.authentication(sessionId);
    if (!current() || prompt.sessionId !== sessionId)
      throw new Error(
        "The authentication session changed. Check its current status.",
      );
    return prompt;
  };

  answerAuthentication = async (
    input: AuthenticationResponse,
  ): Promise<void> => {
    const request = { ...input };
    input.response = "";
    try {
      if (this.state.pending) return;
      if (authenticationSession(this.state.status) !== request.sessionId)
        throw new Error(
          "The authentication session changed. Check its current status.",
        );
      const encoded = new TextEncoder().encode(request.response);
      const tooLong = encoded.length > 4096;
      encoded.fill(0);
      if (tooLong || request.response.includes("\0"))
        throw new Error(
          "The response is too long or contains an unsupported character.",
        );
      await this.command(() => this.transport.answerAuthentication(request));
    } finally {
      request.response = "";
    }
  };
  clearError = () => this.update({ error: "" });

  /** Returns the answer to this very command, or null without one. */
  private async command(
    send: () => Promise<RuntimeStatus>,
  ): Promise<RuntimeStatus | null> {
    if (this.state.pending) return null;
    let reply: RuntimeStatus | null = null;
    this.revision += 1;
    this.update({ pending: true, error: "" });
    try {
      reply = await send();
      this.accept(reply);
    } catch (error) {
      // An interrupted reply does not prove whether the controller accepted work.
      this.accept(null, { error: errorMessage(error) });
    } finally {
      this.settleUntil = Date.now() + SETTLE_MILLIS;
      this.update({ pending: false });
    }
    // Wait out any older read before fetching an authoritative current snapshot.
    await this.reading;
    await this.refresh();
    // Resume the active cadence now rather than after an idle wait.
    this.schedule();
    return reply;
  }
}
