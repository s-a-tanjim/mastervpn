"""This computer's side of smoke.py: the WireGuard server and the listener that must hear nothing."""
import json
from pathlib import Path
import queue
import socket
import subprocess
import threading

ICMP, TCP = 1, 6
READY_SECONDS = 15
ANSWER_SECONDS = 5


class PeerError(Exception):
    """The server did not start or stopped answering."""


class WireGuardPeer:
    """The program crates/service/examples/smoke_peer. The keys stay in the directory, so that a server
    which was stopped comes back as the same one."""

    def __init__(self, program, directory, port, endpoint):
        self.command = [str(program), str(directory), str(port), endpoint]
        self.directory, self.process = Path(directory), None

    def start(self):
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lines = queue.Queue()
        threading.Thread(target=self._read, args=(self.process.stdout, self.lines), daemon=True).start()
        try:
            if self._line(READY_SECONDS) != "ready":
                raise PeerError("The WireGuard server did not start.")
        except PeerError:
            self.stop()
            raise

    @staticmethod
    def _read(output, lines):
        with output:
            for line in output:
                lines.put(line.strip())
        lines.put(None)

    def _line(self, seconds):
        try:
            return self.lines.get(timeout=seconds)
        except queue.Empty:
            raise PeerError(f"The WireGuard server did not answer within {seconds} s.") from None

    def profile(self):
        """The client's, with its private key: for the app alone, never for a log."""
        return (self.directory / "client.conf").read_text()

    def arrived(self):
        """How many packets came through the tunnel since the start, by destination and protocol number."""
        try:
            self.process.stdin.write("\n")
            self.process.stdin.flush()
        except OSError:
            raise PeerError("The WireGuard server has ended.") from None
        line = self._line(ANSWER_SECONDS)
        if line is None:
            raise PeerError("The WireGuard server has ended.")
        return {(one["to"], one["protocol"]): one["packets"] for one in json.loads(line)}

    def stop(self):
        """It ends with its input."""
        process, self.process = self.process, None
        if process is None:
            return
        try:
            process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(ANSWER_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Listener:
    """Accepts TCP connections at an address of this computer, answers each and remembers what it said."""

    def __init__(self, address, port=0):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.socket = socket.create_server((address, port), family=family)
        self.port, self.heard, self.lock = self.socket.getsockname()[1], [], threading.Lock()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            # Counted before anything is read: that it arrived at all is what matters.
            entry = [""]
            with self.lock:
                self.heard.append(entry)
            with connection:
                connection.settimeout(2)
                try:
                    entry[0] = connection.recv(256).decode(errors="replace").strip()
                    connection.sendall(b"heard\n")
                except OSError:
                    pass

    def take(self):
        """What was heard since the last time."""
        with self.lock:
            heard, self.heard = self.heard, []
        return [entry[0] for entry in heard]

    def close(self):
        # Wakes the thread, which `close` alone does not.
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()
        self.thread.join(5)


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("", 0))
        return probe.getsockname()[1]
