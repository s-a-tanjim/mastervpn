"""Bounded authenticated IPC client for isolated Linux qualification scripts."""
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time

SOCKET = Path("/run/mastervpn/control.sock")
# crates/ipc/src/lib.rs
PROTOCOL_VERSION = 41
# crates/ipc/src/frame.rs: MAX_REPLY_BYTES, and MAX_LOG_BYTES for logs.
MAX_REPLY, MAX_LOGS = 128 * 1024, 256 * 1024


class Reply(dict):
    """What came of a request: {"response": ...}, or {"closed": why} if no usable answer came. Asking the
    latter for its response raises that reason."""

    def __missing__(self, key):
        raise RuntimeError(f"The controller gave no {key}: {self.get('closed')}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exact(stream, size):
    result = b""
    while len(result) < size:
        chunk = stream.recv(size - len(result))
        require(chunk, "Unexpected IPC end of stream.")
        result += chunk
    return result


def request(uid, command):
    """Drop all credentials before opening IPC; only responses return to root."""
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(6)
                stream.connect(str(SOCKET))
                credentials = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                require(struct.unpack("3i", credentials)[1] == 0, "Untrusted controller.")
                body = json.dumps({"protocolVersion": PROTOCOL_VERSION, "requestId": 19, "command": command}).encode()
                stream.sendall(struct.pack(">I", len(body)) + body)
                length = struct.unpack(">I", exact(stream, 4))[0]
                limit = MAX_LOGS if command["type"] == "logs" else MAX_REPLY
                require(0 < length <= limit, f"A response of {length} bytes; the limit is {limit}.")
                response = json.loads(exact(stream, length))
                require(response["protocolVersion"] == PROTOCOL_VERSION and response["requestId"] == 19, "Invalid response identity.")
                result = response["result"]
                if "Ok" in result:
                    expected = {"authentication": "authentication", "logs": "logs",
                                "hostNetwork": "hostNetwork", "openSignIn": "signIn"}.get(command["type"], "status")
                    if command.get("request", {}).get("type") == "preview":
                        expected = "hostPreview"
                    require(result["Ok"]["type"] == expected, "Unexpected IPC reply type.")
                    result = {"Ok": result["Ok"]["data"]}
                output = {"response": result}
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            output = {"closed": f"{type(error).__name__}: {error}"}
        with os.fdopen(writer, "w") as pipe:
            json.dump(output, pipe)
        os._exit(0)
    os.close(writer)
    with os.fdopen(reader) as pipe:
        output = Reply(json.load(pipe))
    _, status = os.waitpid(pid, 0)
    require(os.waitstatus_to_exitcode(status) == 0, "IPC child failed.")
    return output


def missing(status, protocol):
    """What this computer lacks for the controller to run `protocol`, or None when it lacks nothing.
    Any other reason the controller has not to offer it is an error."""
    if protocol in status["supportedProtocols"]:
        return None
    reason = next((entry["reason"] for entry in status["unavailableProtocols"] if entry["protocol"] == protocol), {})
    if reason.get("kind") == "missingPackages":
        return f"{protocol} needs {', '.join(reason['packages'])}"
    if reason.get("kind") == "unsuitableHelper":
        return f"{protocol} needs a newer {reason['path']}"
    raise RuntimeError(f"The controller does not offer {protocol}: {reason or 'no reason given'}")


def request_connect(uid, command):
    """`request` for a Connect, of which the controller takes one per 500 ms."""
    for _ in range(4):
        reply = request(uid, command)
        if reply.get("response") != {"Err": "rateLimited"}:
            break
        time.sleep(0.5)
    return reply


if __name__ == "__main__":
    sys.exit("This is a module. To ask the controller: mastervpn-service status")
