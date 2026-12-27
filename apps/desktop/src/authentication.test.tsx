import { describe, expect, it, vi } from "vitest";
import { buttonTag } from "./test-markup";
import { renderToStaticMarkup } from "react-dom/server";
import { AuthenticationForm } from "./AuthenticationDialog";
import { ControllerState } from "./controller";
import { authenticationSession } from "./connection";
import type {
  AuthenticationPrompt,
  AuthenticationResponse,
  ConnectionPhase,
  RuntimeStatus,
} from "./bindings/models";

const SESSION = "22222222-2222-4222-8222-222222222222";
const TOKEN = "33333333-3333-4333-8333-333333333333";
function prompt(): AuthenticationPrompt {
  return {
    sessionId: SESSION,
    challengeId: TOKEN,
    prompt: '<a href="https://invalid">Private prompt</a>',
    echo: false,
    responseRequired: true,
    expiresInMillis: 120_000,
  };
}
function runtime(
  phase: ConnectionPhase = "awaitingAuthentication",
  sequence = "1",
): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerAvailable: true,
    controllerReachable: true,
    supportedProtocols: ["OpenVPN"],
    unavailableProtocols: [],
    supportedFeatures: ["nameRules", "splitDns", "blockAppDns", "dnsServers"],
    appRules: null,
    checks: [],
    lockdown: null,
    message: "Lab",
    connection: {
      phase,
      sequence,
      session:
        phase === "disconnected"
          ? null
          : { id: SESSION, profileId: "deleted-profile", profileRevision: 1 },
      protection: "blocking",
      cleanupRequired: false,
      routing: null,
      history: { events: [], truncated: false },
      retryCount: 0,
      failure: null,
      statistics: null,
    },
  };
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
function transport() {
  return {
    status: vi.fn().mockResolvedValue(runtime()),
    connect: vi.fn(),
    disconnect: vi.fn().mockResolvedValue(runtime("disconnected", "2")),
    setLockdown: vi.fn(),
    pauseLockdown: vi.fn(),
    authentication: vi.fn().mockResolvedValue(prompt()),
    answerAuthentication: vi.fn(),
  };
}
function input(response = "synthetic-answer"): AuthenticationResponse {
  return { sessionId: SESSION, challengeId: TOKEN, response };
}

describe("private authentication flow", () => {
  it("reads only an active protected OpenVPN session and never puts its prompt or token in status", async () => {
    const client = transport();
    const controller = new ControllerState(client);
    await controller.refresh();
    expect(authenticationSession(controller.getSnapshot().status)).toBe(
      SESSION,
    );
    expect((await controller.authentication(SESSION)).prompt).toContain(
      "Private prompt",
    );
    expect(JSON.stringify(controller.getSnapshot())).not.toContain(
      "Private prompt",
    );
    expect(JSON.stringify(controller.getSnapshot())).not.toContain(TOKEN);
    expect(client.authentication).toHaveBeenCalledTimes(1);
    for (const change of [
      (s: RuntimeStatus) => {
        s.controllerAvailable = false;
      },
      (s: RuntimeStatus) => {
        s.controllerReachable = false;
      },
      (s: RuntimeStatus) => {
        s.supportedProtocols = ["WireGuard"];
      },
      (s: RuntimeStatus) => {
        s.connection!.protection = "degraded";
      },
      (s: RuntimeStatus) => {
        s.connection!.cleanupRequired = true;
      },
      (s: RuntimeStatus) => {
        s.connection!.phase = "connected";
      },
      (s: RuntimeStatus) => {
        s.connection!.session = null;
      },
    ]) {
      const status = runtime();
      change(status);
      client.status.mockResolvedValue(status);
      await controller.refresh();
      expect(authenticationSession(status)).toBeNull();
      await expect(controller.authentication(SESSION)).rejects.toThrow(
        "session changed",
      );
    }
    expect(client.authentication).toHaveBeenCalledTimes(1);
  });

  it("drops a late prompt after cancellation or a new waiting generation", async () => {
    for (const cancel of [false, true]) {
      const query = deferred<AuthenticationPrompt>();
      const client = transport();
      client.authentication.mockReturnValue(query.promise);
      const controller = new ControllerState(client);
      await controller.refresh();
      const reading = controller.authentication(SESSION);
      const rejected = expect(reading).rejects.toThrow("session changed");
      client.status.mockResolvedValue(
        runtime(cancel ? "disconnected" : "awaitingAuthentication", "2"),
      );
      if (cancel) await controller.disconnect(SESSION);
      else await controller.refresh();
      query.resolve(prompt());
      await rejected;
      expect(JSON.stringify(controller.getSnapshot())).not.toContain(
        "Private prompt",
      );
      expect(client.answerAuthentication).not.toHaveBeenCalled();
    }
  });

  it("clears caller and private response references, sends once, and recovers a lost acknowledgement without replay", async () => {
    const reply = deferred<RuntimeStatus>();
    const client = transport();
    let sent = "";
    client.answerAuthentication.mockImplementation(
      (value: AuthenticationResponse) => {
        sent = value.response;
        return reply.promise;
      },
    );
    const controller = new ControllerState(client);
    await controller.refresh();
    const value = input();
    const responding = controller.answerAuthentication(value);
    expect(value.response).toBe("");
    expect(sent).toBe("synthetic-answer");
    const duplicate = input("duplicate-response");
    await controller.answerAuthentication(duplicate);
    expect(duplicate.response).toBe("");
    await expect(controller.authentication(SESSION)).rejects.toThrow(
      "session changed",
    );
    expect(client.authentication).not.toHaveBeenCalled();
    expect(JSON.stringify(controller.getSnapshot())).not.toContain("synthetic");
    client.status.mockResolvedValue(runtime("authenticating", "2"));
    reply.reject(new Error("Acknowledgement lost"));
    await responding;
    expect(client.answerAuthentication).toHaveBeenCalledTimes(1);
    expect(client.answerAuthentication.mock.calls[0][0].response).toBe("");
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "authenticating",
    );
    expect(controller.getSnapshot().error).toBe("Acknowledgement lost");
    expect(JSON.stringify(controller.getSnapshot())).not.toContain(TOKEN);
    expect(client.connect).not.toHaveBeenCalled();
    const late = input();
    await expect(controller.answerAuthentication(late)).rejects.toThrow(
      "session changed",
    );
    expect(late.response).toBe("");
    expect(client.answerAuthentication).toHaveBeenCalledTimes(1);
  });

  it("requires fresh input after an unaccepted reply and rejects oversized or NUL responses before sending", async () => {
    const client = transport();
    client.answerAuthentication.mockRejectedValue(
      new Error("Controller did not accept this reply"),
    );
    const controller = new ControllerState(client);
    await controller.refresh();
    const value = input();
    await controller.answerAuthentication(value);
    expect(value.response).toBe("");
    expect(client.answerAuthentication).toHaveBeenCalledTimes(1);
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "awaitingAuthentication",
    );
    for (const response of ["é".repeat(2049), "code\0suffix"]) {
      const value = input(response);
      await expect(controller.answerAuthentication(value)).rejects.toThrow(
        "response is too long or contains an unsupported character",
      );
      expect(value.response).toBe("");
    }
    expect(client.answerAuthentication).toHaveBeenCalledTimes(1);
    expect(client.answerAuthentication.mock.calls[0][0].response).toBe("");
  });

  it("renders untrusted prompts as labelled text, masks responses unless echo is requested, and supports acknowledgement-only prompts", () => {
    for (const echo of [false, true]) {
      const html = renderToStaticMarkup(
        <AuthenticationForm
          prompt={{ ...prompt(), echo }}
          remainingSeconds={92}
          busy={false}
          onAnswer={async () => {}}
          onCancel={() => {}}
        />,
      );
      expect(html).toContain("Message from your VPN server");
      expect(html).toContain("&lt;a href=");
      expect(html).not.toContain('<a href="https://invalid">');
      expect(html).toContain(`type="${echo ? "text" : "password"}"`);
      expect(html).toContain('required=""');
      expect(html).toContain('autoComplete="off"');
      expect(html).toContain("Time remaining: 1:32");
      expect(html).not.toContain(TOKEN);
      expect(html).not.toContain(SESSION);
    }
    const html = renderToStaticMarkup(
      <AuthenticationForm
        prompt={{ ...prompt(), responseRequired: false }}
        remainingSeconds={60}
        busy={false}
        onAnswer={async () => {}}
        onCancel={() => {}}
      />,
    );
    expect(html).not.toContain("<input");
    expect(html).toContain("only needs your acknowledgement");
    expect(html).toContain(">Continue</button>");
  });

  it("disables expired responses while retaining cancellation and does not call expiry a server rejection", () => {
    const html = renderToStaticMarkup(
      <AuthenticationForm
        prompt={prompt()}
        remainingSeconds={0}
        busy={false}
        onAnswer={async () => {}}
        onCancel={() => {}}
      />,
    );
    expect(html).toMatch(/<fieldset\b[^>]*\bdisabled=""/);
    const send = buttonTag(html, "Send response");
    expect(send).toContain('data-variant="default"');
    expect(send).toContain('type="submit" disabled=""');
    const cancel = buttonTag(html, "Cancel connection");
    expect(cancel).toContain('type="button"');
    expect(cancel).not.toContain('disabled=""');
    expect(html).toContain("response time has elapsed");
    expect(html).not.toContain("rejected authentication");
  });
});
