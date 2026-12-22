"""Bounded authenticated IPC client for isolated Linux qualification scripts."""
import json
import os
from pathlib import Path
import socket
import struct

SOCKET = Path("/run/mastervpn/control.sock")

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
                body = json.dumps({"protocolVersion": 30, "requestId": 19, "command": command}).encode()
                stream.sendall(struct.pack(">I", len(body)) + body)
                length = struct.unpack(">I", exact(stream, 4))[0]
                require(0 < length <= 131072, "Oversized response.")
                response = json.loads(exact(stream, length))
                require(response["protocolVersion"] == 30 and response["requestId"] == 19, "Invalid response identity.")
                result = response["result"]
                if "Ok" in result:
                    expected = {"authentication": "authentication", "logs": "logs",
                                "hostNetwork": "hostNetwork"}.get(command["type"], "status")
                    if command.get("request", {}).get("type") == "preview":
                        expected = "hostPreview"
                    require(result["Ok"]["type"] == expected, "Unexpected IPC reply type.")
                    result = {"Ok": result["Ok"]["data"]}
                output = {"response": result}
        except (OSError, RuntimeError, ValueError, KeyError):
            output = {"closed": True}
        with os.fdopen(writer, "w") as pipe:
            json.dump(output, pipe)
        os._exit(0)
    os.close(writer)
    with os.fdopen(reader) as pipe:
        output = json.load(pipe)
    _, status = os.waitpid(pid, 0)
    require(os.waitstatus_to_exitcode(status) == 0, "IPC child failed.")
    return output


