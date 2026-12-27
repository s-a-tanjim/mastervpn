#!/usr/bin/env python3
"""The flood of local-attacks-smoke.py's case pipe-flood, which starts it as an ordinary user.

    python pipe_flood.py PIPE SECONDS

Keeps opening the pipe without ever sending a byte, up to WANTED connections at a time, and looks which
of them the service closes at once. It writes nothing: the exit status says what the user got, see
`told`. Needs tokens.py beside it."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tokens  # noqa: E402

WANTED = 32
# The service gives a silent connection it took one second, and closes one it refuses at once.
TAKEN_AFTER = 0.5
PAUSE = 0.01
# Above the statuses that Python and Windows end a program with by themselves.
MARK, MOST_REFUSED = 1_000_000, 9_999


def status(held, refused):
    return MARK + held * 10_000 + min(refused, MOST_REFUSED)


def told(code):
    """(the most connections held at once, those closed at once) of an exit status, or None if it is
    no result of a flood."""
    if code is None or not MARK <= code < 2 * MARK:
        return None
    return divmod(code - MARK, 10_000)


def is_open(pipe):
    kernel = tokens.library("kernel32")
    kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD] + [ctypes.c_void_p] * 3
    return bool(kernel.PeekNamedPipe(pipe, None, 0, None, None, None))


def flood(path, seconds):
    held, refused, connections = 0, 0, {}
    end = time.monotonic() + seconds
    while (now := time.monotonic()) < end:
        for pipe, opened in list(connections.items()):
            if not is_open(pipe):
                refused += now - opened < TAKEN_AFTER
                del connections[pipe]
                tokens.close(pipe)
        held = max(held, sum(now - opened >= TAKEN_AFTER for opened in connections.values()))
        while len(connections) < WANTED:
            try:
                pipe = tokens.open_pipe(path)
            except OSError as error:
                if error.winerror != tokens.PIPE_BUSY:
                    raise
                break
            connections[pipe] = time.monotonic()
        time.sleep(PAUSE)
    for pipe in connections:
        tokens.close(pipe)
    return held, refused


if __name__ == "__main__":
    sys.exit(status(*flood(sys.argv[1], float(sys.argv[2]))))
