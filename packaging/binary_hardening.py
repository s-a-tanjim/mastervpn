#!/usr/bin/env python3
"""Refuses a program or library of ours that lacks its system's hardening, before it is packaged.

    binary_hardening.py FILE...

Linux: position independent, full RELRO, a stack protector, no executable stack and no text relocations.
Windows: ASLR with high entropy, DEP and Control Flow Guard. The OpenConnect helper is not for this check: its
compiler, GCC, has no Control Flow Guard, and openconnect_payload.py checks the rest.
"""
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from openconnect_payload import HARDENING, Refused, read_pe  # noqa: E402

CONTROL_FLOW_GUARD = {0x4000: "Control Flow Guard"}


def readelf(option, path):
    return subprocess.run(["readelf", "-W", option, str(path)], check=True, text=True, capture_output=True,
                          timeout=60, env={**os.environ, "LC_ALL": "C"}).stdout


def missing_from_elf(path):
    header, segments, dynamic, symbols = (readelf(option, path) for option in ("-h", "-l", "-d", "--dyn-syms"))
    stack = re.search(r"^\s*GNU_STACK\s.*0x[0-9a-f]+ ([RWE ]{3}) (?:0x|0$)", segments, re.MULTILINE)
    checks = {
        "position independence": re.search(r"Type:\s+DYN\b", header),
        "RELRO": "GNU_RELRO" in segments,
        "binding of all symbols at the start": re.search(r"\(BIND_NOW\)|\(FLAGS\).*\bBIND_NOW\b|\(FLAGS_1\).*\bNOW\b", dynamic),
        "a stack that is not executable": stack and "E" not in stack[1],
        "code without relocations": not re.search(r"\(TEXTREL\)|\(FLAGS\).*\bTEXTREL\b", dynamic),
        "a stack protector": "__stack_chk_fail" in symbols,
    }
    return [name for name, present in checks.items() if not present]


def missing_from_pe(data):
    flags = read_pe(data)[1]
    return [name for flag, name in {**HARDENING, **CONTROL_FLOW_GUARD}.items() if not flags & flag]


def check(path):
    data = Path(path).read_bytes()
    if data[:4] == b"\x7fELF":
        missing = missing_from_elf(path)
    elif data[:2] == b"MZ":
        missing = missing_from_pe(data)
    else:
        raise Refused(f"{path}: neither a Linux nor a Windows program")
    if missing:
        raise Refused(f"{path}: built without {', '.join(missing)}")


def main(paths):
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for path in paths:
        try:
            check(path)
            print(f"{path}: hardened")
        except (Refused, OSError, subprocess.SubprocessError) as error:
            print(error, file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
