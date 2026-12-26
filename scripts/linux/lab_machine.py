#!/usr/bin/env python3
"""Keeps root's lab scripts off a computer somebody uses. Python scripts call `require_vm`, shell scripts run

    python3 lab_machine.py SCRIPT [DIRECTORY...]

which also refuses a DIRECTORY of the script's that another user could have prepared."""
import os
from pathlib import Path
import subprocess
import sys

OVERRIDE = "MASTERVPN_LAB_ON_THIS_MACHINE"


def require_vm(script):
    """Ends the program unless this is a virtual machine. A container is none: it shares its host's kernel."""
    if os.environ.get(OVERRIDE) == "yes":
        return
    try:
        result = subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True, timeout=10)
        status, found = result.returncode, result.stdout.strip()
    except (OSError, subprocess.SubprocessError) as error:
        status, found = 1, str(error)
    if status or found in ("", "none"):
        sys.exit(f"{Path(script).name} changes the network, firewall and services of the whole computer, so it runs in a disposable "
                 f"virtual machine only. This is none (systemd-detect-virt --vm: {found or 'no answer'}). "
                 f"To run it here all the same: sudo env {OVERRIDE}=yes ...")


if __name__ == "__main__":
    require_vm(sys.argv[1])
    if sys.argv[2:]:
        import root_directory
        for directory in sys.argv[2:]:
            root_directory.claim(directory, create=False)
