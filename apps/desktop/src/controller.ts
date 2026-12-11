import type {
  DomainRulesInput,
  RuntimeStatus,
  OpenVpnConnectInput,
  WireGuardConnectInput,
  AuthenticationPrompt,
  AuthenticationResponse,
} from "./bindings/models";
import { errorMessage } from "./bridge";
import { authenticationSession } from "./connection";
import { TrafficRecorder, type TrafficHistory } from "./traffic";

const copyDomains = (domains: DomainRulesInput | null) =>
  domains && {
    tunnel: [...domains.tunnel],
    direct: [...domains.direct],
    fixed: [...domains.fixed],
  };

type Transport = {
  status: () => Promise<RuntimeStatus>;
  connect: (
    id: string,
    input?: OpenVpnConnectInput | WireGuardConnectInput,
  ) => Promise<RuntimeStatus>;
  disconnect: (id: string) => Promise<RuntimeStatus>;
  authentication: (id: string) => Promise<AuthenticationPrompt>;
  answerAuthentication: (
    input: AuthenticationResponse,
  ) => Promise<RuntimeStatus>;
};

type State = {
  status: RuntimeStatus | null;
  loading: boolean;
  pending: boolean;
  error: string;
  history: TrafficHistory;
};

/** Serializes UI requests and ignores status reads begun before a command. */
export class ControllerState {
  private state: State = {
    status: null,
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
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly transport: Transport) {}

  getSnapshot = () => this.state;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    if (this.listeners.size === 1) void this.poll();
    return () => {
      this.listeners.delete(listener);
      if (!this.listeners.size) {
        clearTimeout(this.timer);
        this.revision += 1;
      }
    };
  };

  private update(patch: Partial<State>) {
    if ("status" in patch)
      patch.history = this.traffic.record(patch.status?.connection ?? null);
    this.state = { ...this.state, ...patch };
    this.listeners.forEach((listener) => listener());
  }

  private async poll() {
    if (this.polling) return;
    this.polling = true;
    await this.refresh();
    this.polling = false;
    if (this.listeners.size)
      this.timer = setTimeout(() => void this.poll(), 1000);
  }

  refresh = async (): Promise<void> => {
    if (this.state.pending) return;
    if (this.reading) return this.reading;
    const revision = this.revision;
    this.reading = (async () => {
      try {
        const status = await this.transport.status();
        if (revision === this.revision) this.update({ status, loading: false });
      } catch {
        if (revision === this.revision)
          this.update({ status: null, loading: false });
      }
    })();
    try {
      await this.reading;
    } finally {
      this.reading = null;
    }
  };

  connect = async (
    id: string,
    input?: OpenVpnConnectInput | WireGuardConnectInput,
  ) => {
    const request = input
      ? "remote" in input
        ? {
            ...input,
            destinations: [...input.destinations],
            domains: copyDomains(input.domains),
          }
        : {
            ...input,
            destinations: input.destinations ? [...input.destinations] : null,
            domains: copyDomains(input.domains),
          }
      : undefined;
    if (input && "remote" in input) {
      input.username = "";
      input.password = "";
      input.response = "";
    }
    try {
      await this.command(() =>
        request
          ? this.transport.connect(id, request)
          : this.transport.connect(id),
      );
    } finally {
      // Remove application references; JavaScript strings cannot be reliably wiped.
      if (request && "remote" in request) {
        request.username = "";
        request.password = "";
        request.response = "";
      }
    }
  };
  disconnect = (id: string) =>
    this.command(() => this.transport.disconnect(id));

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

  private async command(send: () => Promise<RuntimeStatus>) {
    if (this.state.pending) return;
    this.revision += 1;
    this.update({ pending: true, error: "" });
    try {
      this.update({ status: await send(), loading: false });
    } catch (error) {
      // An interrupted reply does not prove whether the controller accepted work.
      this.update({ status: null, loading: false, error: errorMessage(error) });
    } finally {
      this.update({ pending: false });
    }
    // Wait out any older read before fetching an authoritative current snapshot.
    await this.reading;
    await this.refresh();
  }
}
