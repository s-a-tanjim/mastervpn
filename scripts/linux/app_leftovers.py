"""What app rules leave behind when a session does not end cleanly: policy rules, the
table of tunnel-only apps and the marking programs. Needs root."""
import ctypes
import json
import os
from pathlib import Path
import platform
import struct
import subprocess

PRIORITIES = {9990, 9991, 9992}
TUNNEL_ONLY_TABLE = 0x6E000002
SLICES = "user.slice/user-*.slice/user@*.service/mastervpn.slice/mastervpn-*.slice"
BPF = {"x86_64": 321, "aarch64": 280}
PROG_QUERY, SOCK_CREATE = 16, 2


def listed(*command):
    done = subprocess.run(["ip", "-j", *map(str, command)], capture_output=True, text=True)
    # Some versions still print half a list for a table that is not there.
    if "FIB table does not exist" in done.stderr:
        return []
    if done.returncode:
        raise RuntimeError(f"ip {' '.join(map(str, command))}: {done.stderr.strip()}")
    return json.loads(done.stdout or "[]")


def attached(cgroup):
    """How many programs mark the sockets made in `cgroup`."""
    libc = ctypes.CDLL(None, use_errno=True)
    directory = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # target_fd, attach_type, query_flags, attach_flags, prog_ids, prog_count
        query = ctypes.create_string_buffer(struct.pack("=IIIIQI", directory, SOCK_CREATE, 0, 0, 0, 0), 64)
        if libc.syscall(ctypes.c_long(BPF[platform.machine()]), ctypes.c_int(PROG_QUERY), query, ctypes.c_uint(64)):
            error = ctypes.get_errno()
            raise OSError(error, f"BPF_PROG_QUERY: {os.strerror(error)}")
        return struct.unpack_from("=I", query, 24)[0]
    finally:
        os.close(directory)


def found():
    problems = []
    for family in ("-4", "-6"):
        problems += [f"app rule {family}: {rule}" for rule in listed(family, "rule", "show") if rule["priority"] in PRIORITIES]
        problems += [f"app route {family}: {route}" for route in
                     listed(family, "route", "show", "table", TUNNEL_ONLY_TABLE)]
    problems += [f"app program on {slice}" for slice in sorted(Path("/sys/fs/cgroup").glob(SLICES)) if attached(slice)]
    return problems
