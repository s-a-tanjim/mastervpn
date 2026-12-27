#!/usr/bin/env python3
"""Real Linux IPC qualification in a private /run mount; no network changes."""
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time

from ipc_client import PROTOCOL_VERSION
import lab_machine

SOCKET = Path("/run/mastervpn/control.sock")
ALLOWED_UID = 65534
OTHER_UID = 65533


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for_socket(process):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(process.poll() is None, "Controller exited before listening.")
        if SOCKET.is_socket():
            return
        time.sleep(0.02)
    raise RuntimeError("Controller did not create its socket.")


def as_user(uid, function):
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            function()
        except Exception as error:
            print(f"IPC child failed: {error}", file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(child, 0)
    require(os.waitstatus_to_exitcode(status) == 0, "IPC child assertion failed.")


def exact(stream, size):
    result = b""
    while len(result) < size:
        part = stream.recv(size - len(result))
        require(bool(part), "Unexpected end of response.")
        result += part
    return result


def malformed_messages():
    bodies = [json.dumps({"protocolVersion": PROTOCOL_VERSION, "requestId": 1, "command": command}).encode()
              for command in ({"type": "shell"}, {"type": "status", "uid": 0})]
    messages = [struct.pack(">I", len(body)) + body for body in bodies]
    messages += [struct.pack(">I", 0), struct.pack(">I", 16385), struct.pack(">I", 0xFFFFFFFF)]
    for message in messages:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(3)
            stream.connect(str(SOCKET))
            stream.sendall(message)
            try:
                require(stream.recv(1) == b"", "Malformed request received a response.")
            except ConnectionResetError:
                pass
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(3)
        stream.connect(str(SOCKET))
        body = b'{"protocolVersion":999,"requestId":42,"command":{"type":"status"}}'
        stream.sendall(struct.pack(">I", len(body)) + body)
        length = struct.unpack(">I", exact(stream, 4))[0]
        require(0 < length <= 131072, "Response exceeds the protocol bound.")
        response = json.loads(exact(stream, length))
        require(response["requestId"] == 42, "Request ID not preserved.")
        require(response["result"] == {"Err": "unsupportedVersion"}, "Version mismatch was accepted.")
    for command in [
        {"type": "connect", "profileId": "invalid", "profileRevision": 0, "source": "synthetic-test"},
        {"type": "disconnect", "sessionId": "invalid"},
    ]:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(3)
            stream.connect(str(SOCKET))
            body = json.dumps({"protocolVersion": PROTOCOL_VERSION, "requestId": 43, "command": command}).encode()
            stream.sendall(struct.pack(">I", len(body)) + body)
            length = struct.unpack(">I", exact(stream, 4))[0]
            require(0 < length <= 131072, "Response exceeds the protocol bound.")
            response = json.loads(exact(stream, length))
            require(response["result"] == {"Err": "networkingUnavailable"}, "Read-only service accepted a networking command.")


def isolated_test(source):
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "mastervpn-ipc-lab", "/run"], check=True)
    binary = Path("/run/mastervpn-service-test")
    shutil.copyfile(source, binary)
    binary.chmod(0o755)
    maintenance = (Path(__file__).resolve().parents[2] / 'packaging/linux/maintenance.sh').read_text()

    def package_step(action):
        require(action in ('begin_maintenance', 'finish_maintenance'), 'Invalid maintenance fixture.')
        return subprocess.run(['sh', '-eu', '-c', maintenance + '\n' + action + ' /run'],
                              capture_output=True, text=True, timeout=15)

    def status(uid):
        return subprocess.run([str(binary), "status"], user=uid, group=uid,
                              extra_groups=[], capture_output=True, text=True, timeout=5)

    process = subprocess.Popen([str(binary), "serve", "--allow-uid", str(ALLOWED_UID)], umask=0o077)
    try:
        wait_for_socket(process)
        result = status(ALLOWED_UID)
        require(result.returncode == 0, result.stderr)
        require(json.loads(result.stdout)["tunnelAvailable"] is False, "Diagnostics claimed a tunnel.")
        snapshot = json.loads(result.stdout)["connection"]
        require(snapshot["phase"] == "disconnected" and snapshot["protection"] == "off", "Unexpected initial connection state.")
        require(snapshot["session"] is None, "Read-only controller created an active session.")
        require(status(OTHER_UID).returncode != 0, "Unauthorized user was accepted.")
        require(status(0).returncode != 0, "Root bypassed the explicit desktop-user policy.")
        as_user(ALLOWED_UID, malformed_messages)
        duplicate = subprocess.run([str(binary), "serve", "--allow-uid", str(ALLOWED_UID)],
                                   capture_output=True, timeout=5)
        require(duplicate.returncode != 0, "A second controller replaced the listener.")
        require(status(ALLOWED_UID).returncode == 0, "Original controller lost its socket.")
        busy = package_step('begin_maintenance')
        require(busy.returncode != 0 and 'holds the startup lock' in busy.stderr,
                'Package maintenance did not refuse a live controller lease.')
        require(not (SOCKET.parent / 'package-maintenance').exists(), 'Busy package preflight installed a marker.')
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise RuntimeError("Controller did not stop on SIGTERM.")
    require(process.returncode == 0, "Controller shutdown failed.")
    require(not SOCKET.exists(), "Controller left a socket after shutdown.")
    identity = (SOCKET.parent / 'startup.lock').stat().st_ino
    require(package_step('begin_maintenance').returncode == 0, 'Stopped controller did not permit package maintenance.')
    for _ in range(2):
        blocked = subprocess.run([str(binary), 'serve', '--allow-uid', str(ALLOWED_UID)],
                                 capture_output=True, text=True, timeout=5)
        require(blocked.returncode != 0 and 'maintenance is pending' in blocked.stderr and not SOCKET.exists(),
                'Controller started between package scripts.')
    require(package_step('finish_maintenance').returncode == 0, 'Finished package maintenance did not reopen startup.')
    process = subprocess.Popen([str(binary), 'serve', '--allow-uid', str(ALLOWED_UID)], umask=0o077)
    try:
        wait_for_socket(process)
        require(status(ALLOWED_UID).returncode == 0, 'Controller failed after package maintenance.')
        require((SOCKET.parent / 'startup.lock').stat().st_ino == identity, 'Maintenance replaced the shared lock inode.')
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise RuntimeError('Controller did not stop after maintenance.')
    require(process.returncode == 0 and not SOCKET.exists(), 'Post-maintenance shutdown failed.')

    # A non-root listener cannot impersonate the system controller, even when it
    # can place a socket at the expected path in this deliberately weakened lab.
    os.chown(SOCKET.parent, ALLOWED_UID, ALLOWED_UID)

    def impersonate():
        with socket.socket(socket.AF_UNIX) as server:
            server.settimeout(5)
            server.bind(str(SOCKET))
            server.listen(1)
            result = subprocess.Popen([str(binary), "status"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            with server.accept()[0] as stream:
                stream.settimeout(3)
                require(stream.recv(1) == b"", "Client sent data to a non-root controller.")
            _, stderr = result.communicate(timeout=5)
            require(result.returncode != 0 and b"not the installed MasterVPN service" in stderr, "Controller impersonation was not rejected.")

    as_user(ALLOWED_UID, impersonate)
    print("PASS: OS peer authorization, malformed frames, version mismatch, listener ownership, package maintenance, shutdown, and impersonation rejection.")


def main():
    if sys.argv[1:] == ["--help"]:
        print("Usage: sudo python3 scripts/linux/controller-smoke.py target/debug/mastervpn-service\nRun only on a disposable Linux VM; /run is replaced inside a private mount namespace.")
        return
    lab_machine.require_vm(__file__)
    require(sys.platform == "linux" and os.geteuid() == 0, "Run as root on a disposable Linux VM.")
    if len(sys.argv) == 2:
        source = str(Path(sys.argv[1]).resolve(strict=True))
        parent_mount = os.readlink("/proc/self/ns/mnt")
        command = ["unshare", "--mount", "--propagation", "private", "--fork", sys.executable,
                   str(Path(__file__).resolve()), source, "--isolated", parent_mount]
        os.execvp(command[0], command)
    require(len(sys.argv) == 4 and sys.argv[2] == "--isolated", "Invalid arguments. See --help.")
    current = os.readlink("/proc/self/ns/mnt")
    require(current != sys.argv[3] and current != os.readlink("/proc/1/ns/mnt"), "Mount namespace isolation failed.")
    isolated_test(sys.argv[1])


if __name__ == "__main__":
    main()
