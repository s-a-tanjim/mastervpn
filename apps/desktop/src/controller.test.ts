import { afterEach, describe, expect, it, vi } from "vitest";
import type { ConnectionSnapshot, RuntimeStatus } from "./bindings/models";
import { ControllerState } from "./controller";

function runtime(
  phase: ConnectionSnapshot["phase"],
  sequence = "1",
): RuntimeStatus {
  return {
    platform: "linux",
    version: "test",
    controllerAvailable: true,
    supportedProtocols: ["WireGuard"],
    controllerReachable: true,
    checks: [],
    message: "Lab",
    connection: {
      phase,
      sequence,
      session:
        phase === "disconnected"
          ? null
          : { id: "session", profileId: "profile", profileRevision: 1 },
      protection: phase === "connected" ? "enforcing" : "off",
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
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

afterEach(() => vi.useRealTimers());

describe("controller snapshot ownership", () => {
  it("copies one reviewed WireGuard DNS approval and never resubmits it after a lost reply", async () => {
    const reply = deferred<RuntimeStatus>();
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      disconnect: vi.fn(),
      status: vi.fn().mockResolvedValue(runtime("preparing")),
      connect: vi.fn().mockReturnValue(reply.promise),
    };
    const controller = new ControllerState(transport);
    const input = {
      expectedRevision: 3,
      allowBootstrapDns: true,
      allowLan: false,
      destinations: ["10.8.0.0/24"],
      domains: { tunnel: ["example.com"], direct: [], fixed: ["10.8.0.0/24"] },
    };
    const command = controller.connect("profile", input);
    input.allowBootstrapDns = false;
    input.destinations[0] = "0.0.0.0/0";
    input.domains.tunnel[0] = "example.org";
    await controller.connect("profile", input);
    expect(transport.connect).toHaveBeenCalledTimes(1);
    expect(transport.connect).toHaveBeenCalledWith("profile", {
      expectedRevision: 3,
      allowBootstrapDns: true,
      allowLan: false,
      destinations: ["10.8.0.0/24"],
      domains: { tunnel: ["example.com"], direct: [], fixed: ["10.8.0.0/24"] },
    });
    reply.reject(new Error("Lost acknowledgement"));
    await command;
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "preparing",
    );
    expect(transport.connect).toHaveBeenCalledTimes(1);
  });
  it("sends one OpenVPN request, clears credential references, and recovers status after a lost reply", async () => {
    const reply = deferred<RuntimeStatus>();
    let delivered = "";
    let deliveredResponse = "";
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi.fn().mockResolvedValue({
        ...runtime("preparing"),
        supportedProtocols: ["OpenVPN"],
      }),
      connect: vi.fn(
        (
          _id: string,
          input?:
            | import("./bindings/models").OpenVpnConnectInput
            | import("./bindings/models").WireGuardConnectInput,
        ) => {
          delivered = input && "remote" in input ? input.password : "";
          deliveredResponse = input && "remote" in input ? input.response : "";
          return reply.promise;
        },
      ),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    const input = {
      expectedRevision: 1,
      remote: 0,
      allowBootstrapDns: true,
      allowLan: false,
      destinations: ["0.0.0.0/0", "::/0"],
      domains: null,
      username: "synthetic-user",
      password: "synthetic-password",
      response: "synthetic-code",
    };
    const request = controller.connect("profile", input);
    input.allowBootstrapDns = false;
    const duplicate = { ...input, password: "duplicate-password" };
    await controller.connect("profile", duplicate);
    expect(duplicate.password).toBe("");
    expect(transport.connect).toHaveBeenCalledTimes(1);
    expect(delivered).toBe("synthetic-password");
    expect(deliveredResponse).toBe("synthetic-code");
    expect(JSON.stringify(controller.getSnapshot())).not.toContain("synthetic");
    reply.reject(new Error("Reply lost"));
    await request;
    expect(input.username).toBe("");
    expect(input.password).toBe("");
    expect(input.response).toBe("");
    const sent = transport.connect.mock.calls[0][1];
    expect(sent?.allowBootstrapDns).toBe(true);
    expect(sent && "remote" in sent ? sent.response : undefined).toBe("");
    expect(
      controller.getSnapshot().status?.connection?.session?.profileId,
    ).toBe("profile");
    expect(controller.getSnapshot().error).toBe("Reply lost");
    expect(transport.connect).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(controller.getSnapshot())).not.toContain("synthetic");
  });
  it("records only accepted measurements and clears them when the controller becomes unknown", async () => {
    const measured = (sequence: string, download: string): RuntimeStatus => {
      const status = runtime("connected", sequence);
      status.connection!.statistics = {
        sequence,
        elapsedMillis: sequence,
        connectedMillis: sequence,
        receivedBytes: "2000",
        sentBytes: "1000",
        downloadBytesPerSecond: download,
        uploadBytesPerSecond: "0",
        totalsComplete: true,
        current: true,
        handshake: null,
      };
      return status;
    };
    const old = deferred<RuntimeStatus>();
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi
        .fn()
        .mockReturnValueOnce(old.promise)
        .mockResolvedValue(measured("3", "200")),
      connect: vi.fn().mockResolvedValue(measured("2", "100")),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    const reading = controller.refresh();
    const connecting = controller.connect("profile");
    await Promise.resolve();
    old.resolve(measured("1", "9999"));
    await Promise.all([reading, connecting]);
    expect(
      controller.getSnapshot().history.points.map((point) => point.download),
    ).toEqual([100n, 200n]);
    await controller.refresh();
    expect(controller.getSnapshot().history.points).toHaveLength(2);
    transport.status.mockRejectedValue(new Error("unavailable"));
    await controller.refresh();
    expect(controller.getSnapshot().history.points).toHaveLength(0);
    expect(controller.getSnapshot().status).toBeNull();
  });

  it("ignores an old poll after Connect and accepts a fresh lower sequence after restart", async () => {
    vi.useFakeTimers();
    const old = deferred<RuntimeStatus>();
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi
        .fn()
        .mockReturnValueOnce(old.promise)
        .mockResolvedValue(runtime("connected", "100")),
      connect: vi.fn().mockResolvedValue(runtime("preparing")),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    const phases: Array<string | null> = [];
    const stop = controller.subscribe(() =>
      phases.push(controller.getSnapshot().status?.connection?.phase ?? null),
    );
    const connecting = controller.connect("profile");
    await Promise.resolve();
    old.resolve(runtime("disconnected"));
    await connecting;
    expect(phases).not.toContain("disconnected");
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "connected",
    );
    transport.status.mockResolvedValue(runtime("failed", "1"));
    await controller.refresh();
    expect(controller.getSnapshot().status?.connection?.phase).toBe("failed");
    stop();
  });

  it("deduplicates pending commands and resynchronizes after a lost reply", async () => {
    vi.useFakeTimers();
    const reply = deferred<RuntimeStatus>();
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi.fn().mockResolvedValue(runtime("connected")),
      connect: vi.fn(),
      disconnect: vi.fn().mockReturnValue(reply.promise),
    };
    const controller = new ControllerState(transport);
    const states: Array<RuntimeStatus | null> = [];
    const stop = controller.subscribe(() =>
      states.push(controller.getSnapshot().status),
    );
    await controller.refresh();
    const disconnecting = controller.disconnect("session");
    await controller.disconnect("session");
    await controller.refresh();
    expect(transport.disconnect).toHaveBeenCalledTimes(1);
    expect(transport.status).toHaveBeenCalledTimes(1);
    transport.status.mockResolvedValue(runtime("disconnected"));
    reply.reject(new Error("The controller did not respond in time."));
    await disconnecting;
    expect(states).toContain(null);
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "disconnected",
    );
    expect(controller.getSnapshot().error).toContain("did not respond");
    expect(controller.getSnapshot().pending).toBe(false);
    controller.clearError();
    expect(controller.getSnapshot().error).toBe("");
    stop();
  });

  it("does not overlap polls or retain a result across unmount, and stops its timer", async () => {
    vi.useFakeTimers();
    const old = deferred<RuntimeStatus>();
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi
        .fn()
        .mockReturnValueOnce(old.promise)
        .mockResolvedValue(runtime("disconnected")),
      connect: vi.fn(),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    const stopFirst = controller.subscribe(() => {});
    await vi.advanceTimersByTimeAsync(5000);
    expect(transport.status).toHaveBeenCalledTimes(1);
    stopFirst();
    const stopSecond = controller.subscribe(() => {});
    old.resolve(runtime("connected"));
    await vi.advanceTimersByTimeAsync(0);
    expect(controller.getSnapshot().status).toBeNull();
    await vi.advanceTimersByTimeAsync(1000);
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "disconnected",
    );
    stopSecond();
    await vi.advanceTimersByTimeAsync(5000);
    expect(transport.status).toHaveBeenCalledTimes(2);
  });

  it("drops stale connection claims when a status read fails", async () => {
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi
        .fn()
        .mockResolvedValueOnce(runtime("connected"))
        .mockRejectedValue(new Error("unreachable")),
      connect: vi.fn(),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    await controller.refresh();
    await controller.refresh();
    expect(controller.getSnapshot().status).toBeNull();
    expect(controller.getSnapshot().loading).toBe(false);
  });

  it("can refresh again when the desktop bridge throws before returning a promise", async () => {
    const transport = {
      authentication: vi.fn(),
      answerAuthentication: vi.fn(),
      status: vi
        .fn()
        .mockImplementationOnce(() => {
          throw new Error("Bridge unavailable");
        })
        .mockResolvedValue(runtime("disconnected")),
      connect: vi.fn(),
      disconnect: vi.fn(),
    };
    const controller = new ControllerState(transport);
    await controller.refresh();
    expect(controller.getSnapshot().status).toBeNull();
    await controller.refresh();
    expect(controller.getSnapshot().status?.connection?.phase).toBe(
      "disconnected",
    );
  });
});
