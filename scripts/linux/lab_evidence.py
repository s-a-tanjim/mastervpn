"""What a lab looked like when a case failed, for the harnesses in this directory.

The session is still up then: afterwards its routes, guard and SAs are gone."""
import contextlib
from pathlib import Path
import re
import subprocess
import sys
import time

import root_directory

DIRECTORY = Path("/var/tmp/mastervpn-lab/logs")
LOOKS = [
    "ip -br addr", "ip -s -s neigh", "ip rule", "ip -6 rule", "ip route show table all", "ip -6 route show table all",
    "ip -s link", "ip -s xfrm state list nokeys", "ip -s xfrm policy", "nft list ruleset", "ss -anup",
]
# Kernel counters that are not zero, and the settings behind ARP and source checks.
COUNTERS = "nstat -asz"
SETTINGS = "sysctl -a -r net.ipv4.conf.*(arp_|rp_filter|src_valid_mark)"
CAPTURE_SECONDS = 6
LOG_BYTES = 40_000


@contextlib.contextmanager
def attempt():
    """Around everything that saves evidence: an error in it is printed and never hides the failure it is about."""
    try:
        yield
    except Exception as error:  # noqa: BLE001
        print(f"Saving the evidence failed: {error!r}", file=sys.stderr, flush=True)


def look(command, namespace=None):
    inside = ["ip", "netns", "exec", namespace] if namespace else []
    try:
        result = subprocess.run([*inside, *command.split()], capture_output=True, text=True, errors="replace", timeout=20)
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)
    return result.stdout + result.stderr


def interesting(counters):
    """The lines of `nstat` whose counter is not zero."""
    return "\n".join(line for line in counters.splitlines() if not re.match(r"\S+\s+0\s", line))


def directory():
    """DIRECTORY, made if it is missing. It lies where any user can make names."""
    root_directory.claim(DIRECTORY.parent)
    return root_directory.claim(DIRECTORY)


def save(label, namespaces, probes, logs):
    """Writes everything into one file and returns its path. `namespaces`: which ones, None being
    this one. `probes`: commands to run while each namespace's packets are captured. `logs`: files."""
    try:
        path = directory() / f"{label}-{time.strftime('%m%d-%H%M%S')}.txt"
    except SystemExit as error:  # `attempt` reports it, and the case goes on.
        raise RuntimeError(str(error)) from error
    with path.open("w", encoding="utf-8") as report:
        def add(title, text):
            report.write(f"\n##### {title}\n{text.rstrip()}\n")

        def state(when):
            for namespace in namespaces:
                where = namespace or "client"
                for command in LOOKS:
                    add(f"{where}, {when}: {command}", look(command, namespace))
                add(f"{where}, {when}: {COUNTERS}", interesting(look(COUNTERS, namespace)))

        state("before the probes")
        for namespace in namespaces:
            add(f"{namespace or 'client'}: {SETTINGS}", look(SETTINGS, namespace))
        captures = {}
        for namespace in namespaces:
            with contextlib.suppress(OSError):
                captures[namespace] = subprocess.Popen(
                    [*(["ip", "netns", "exec", namespace] if namespace else []), "timeout", str(CAPTURE_SECONDS),
                     "tcpdump", "-lnni", "any", "-c", "500"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        time.sleep(1)
        for probe in probes:
            add(f"probe: {probe}", look(probe))
        for namespace, capture in captures.items():
            add(f"{namespace or 'client'}: packets during the probes", capture.communicate()[0])
        state("after the probes")
        for log in logs:
            with contextlib.suppress(OSError):
                add(str(log), log.read_bytes()[-LOG_BYTES:].decode(errors="replace"))
        add("the controller's journal", look("journalctl -u mastervpn -n 400 -o short-precise --no-pager"))
    return path
