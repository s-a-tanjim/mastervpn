"""reach.c for anyconnect_cases.py: compiles it, and reads its exit status.

The compiler is the one packaging/windows/build-openconnect.ps1 unpacks, below its checkout in
C:\\src\\mastervpn. MASTERVPN_LAB_GCC names another."""
import os
from pathlib import Path
import subprocess

SOURCE = Path(__file__).resolve().with_name("reach.c")
TOOLS, COMPILER = Path(r"C:\src\mastervpn\target\openconnect-windows"), "winlibs-*/mingw64/bin/x86_64-w64-mingw32-gcc.exe"
STARTED = 0x100


def compiler():
    if named := os.environ.get("MASTERVPN_LAB_GCC"):
        return Path(named)
    found = sorted(TOOLS.glob(COMPILER))
    if not found:
        raise RuntimeError(f"reach.c needs a compiler, and there is no {TOOLS / COMPILER}: run build-openconnect.ps1 or set MASTERVPN_LAB_GCC")
    return found[-1]


def command(gcc, output):
    return [str(gcc), "-static", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-D_WIN32_WINNT=0x0A00", "-o", str(output), str(SOURCE), "-lws2_32"]


def program():
    """reach.exe beside its source, compiled if it is missing or older."""
    built = SOURCE.with_suffix(".exe")
    if not built.exists() or built.stat().st_mtime < SOURCE.stat().st_mtime:
        gcc = compiler()
        done = subprocess.run(command(gcc, built), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
                              env={**os.environ, "PATH": os.pathsep.join((str(gcc.parent), os.environ.get("PATH", "")))})
        if done.returncode:
            raise RuntimeError(f"reach.c does not compile: {(done.stdout + done.stderr).strip()[:600]}")
    return built


def outcome(status, targets):
    """What the exit status says: {target: reached}; None if the program did not run to its end."""
    if status is None or status >> 9 or not status & STARTED:
        return None
    return {name: bool(status >> bit & 1) for bit, name in enumerate(targets)}
