#!/usr/bin/env python3
"""Whether Windows forwards another machine's packets while MasterVPN blocks: under lockdown, in a
split and a full session, and once the service was killed.

Run as LocalSystem in the VM of remote-access-smoke.py, with its lab server up, the controller
installed and nothing connected. The lab arguments are that script's.

    python forward-smoke.py [--protocol wireguard]

IP forwarding is switched on for every interface of this computer and put back at the end. The lab
server plays a machine that has this computer as its gateway: it sends marked UDP packets to this
computer's network card, for addresses beyond the lab network, with a time to live of 64. A packet
that this computer forwarded comes by the server again with less, on the lab network or out of the
tunnel. Before and after everything else they must come by, or the rest proves nothing.
Prints PASS or FAIL. Hyper-V, WSL2 and Mobile hotspot have paths of their own, which this does not
test. Needs remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import base64
import importlib.util
import json
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
Failure, expect, powershell, wfp = smoke.Failure, smoke.expect, smoke.powershell, smoke.wfp

SERVER_CARD = "enp0s8"
# Unused addresses of the lab network: the machine behind this computer.
SOURCE, SOURCE6 = "172.31.1.50", "2001:db8:97::50"
# {what it is: (source, destination)}: one the uplink leads to in each family, and one in the tunnel's network.
PACKETS = {"internet": (SOURCE, "203.0.113.10"), "inside": (SOURCE, smoke.RESOLVER), "internet, IPv6": (SOURCE6, smoke.FAR6)}

# Runs on the lab server as root. Prints {label: [interfaces a forwarded copy came by on]}.
SENDER = r'''
import ipaddress, json, socket, struct, sys, time
card, target, packets = json.loads(sys.argv[1])
def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff
def packet(source, destination, mark):
    source, destination = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    size = 8 + len(mark)
    udp = struct.pack("!HHHH", 40404, 40404, size, 0) + mark
    if source.version == 4:
        head = lambda check: struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + size, 0, 0, 64, 17, check, source.packed, destination.packed)
        return 0x0800, head(checksum(head(0))) + udp
    head = struct.pack("!IHBB16s16s", 6 << 28, size, 17, 64, source.packed, destination.packed)
    pseudo = source.packed + destination.packed + struct.pack("!II", size, 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xffff) + mark
    return 0x86dd, head + udp
marks = {label: f"forwarded-{number}-{time.time_ns():020d}..".encode() for number, label in enumerate(packets)}
marks = {label: mark + b"." * (len(mark) % 2) for label, mark in marks.items()}
listener = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
listener.settimeout(0.2)
sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sender.bind((card, 0))
own = sender.getsockname()[4]
for _ in range(3):
    for label, (source, destination) in packets.items():
        kind, data = packet(source, destination, marks[label])
        sender.send(bytes.fromhex(target) + own + struct.pack("!H", kind) + data)
    time.sleep(0.2)
seen, end = {label: set() for label in packets}, time.time() + 3
while time.time() < end:
    try:
        data, where = listener.recvfrom(65535)
    except socket.timeout:
        continue
    if len(data) < 28 or data[0] >> 4 not in (4, 6):
        continue
    if data[8 if data[0] >> 4 == 4 else 7] < 64:
        for label, mark in marks.items():
            if mark in data:
                seen[label].add(where[0])
print(json.dumps({label: sorted(found) for label, found in seen.items()}))
'''


def forwarding_interfaces():
    """{(interface index, family)} that forward now."""
    text = powershell("Get-NetIPInterface | Where-Object { $_.Forwarding -eq 'Enabled' } | ForEach-Object { \"$($_.ifIndex) $($_.AddressFamily)\" }")
    return {tuple(line.split()) for line in text.splitlines() if len(line.split()) == 2 and line.split()[0].isdigit()}


def set_forwarding(state, interfaces=None):
    """On every interface there is, or on `interfaces`."""
    if interfaces is None:
        powershell(f"Get-NetIPInterface | Set-NetIPInterface -Forwarding {state} -ErrorAction SilentlyContinue")
        return
    for index, family in interfaces:
        powershell(f"Set-NetIPInterface -InterfaceIndex {index} -AddressFamily {family} -Forwarding {state} -ErrorAction SilentlyContinue")


def own_mac():
    mac = powershell(f"(Get-NetAdapter -Name '{smoke.LAB_CARD}').MacAddress").strip().replace("-", "")
    expect(len(mac) == 12, f"no adapter {smoke.LAB_CARD!r}: {mac[:200]}")
    return mac


def forwarded():
    """{label: where the lab server saw this computer forward the packet}."""
    # A session's interface came after the last time.
    set_forwarding("Enabled")
    program = base64.b64encode(SENDER.encode()).decode()
    arguments = base64.b64encode(json.dumps([SERVER_CARD, own_mac(), PACKETS]).encode()).decode()
    text = smoke.server(f"echo {program} | base64 -d > /tmp/ra-forward.py; sudo python3 /tmp/ra-forward.py \"$(echo {arguments} | base64 -d)\"", timeout=60)
    return json.loads(text)


def passes(when):
    seen = forwarded()
    print(f"    {when}: forwarded {seen}", flush=True)
    expect(seen["internet"], f"{when}: this computer forwards nothing, so the run proves nothing")
    if not seen["internet, IPv6"]:
        print("    IPv6 is not forwarded even then: nothing is shown for it", flush=True)


def held(when, provider):
    """Nothing comes by, and `provider`'s blocks are why."""
    found = wfp.forward_blocks(smoke.filters(), provider)
    expect(found == wfp.FORWARD_LAYERS, f"{when}: forwarding is blocked in {sorted(found)} alone")
    for _ in range(3):
        seen = forwarded()
        expect(not any(seen.values()), f"{when}: this computer forwarded {seen}")
    print(f"    {when}: nothing forwarded", flush=True)


def run(protocol):
    expect(not smoke.leftovers(), f"dirty before start: {smoke.leftovers()}")
    passes("without MasterVPN")
    lockdown = {"type": "setLockdown", "allowLan": True}
    smoke.request({**lockdown, "enabled": True})
    held("under lockdown", smoke.LOCKDOWN_PROVIDER)
    smoke.connected(protocol, smoke.everything_but_lan(), allow_lan=True)
    held("in a full session under lockdown", smoke.GUARD_PROVIDER)
    smoke.disconnect()
    held("under lockdown after Disconnect", smoke.LOCKDOWN_PROVIDER)
    smoke.request({**lockdown, "enabled": False})
    passes("with lockdown off")
    smoke.connected(protocol, ["10.200.0.0/24"], allow_lan=True)
    held("in a split session", smoke.GUARD_PROVIDER)
    smoke.run("taskkill", "/F", "/PID", str(smoke.service_pid()))
    held("after the service was killed", smoke.GUARD_PROVIDER)
    deadline = time.time() + 120
    while smoke.phase() is None:
        expect(time.time() < deadline, "the service did not start again")
        time.sleep(1)
    held("once the service runs again", smoke.GUARD_PROVIDER)
    smoke.disconnect()
    passes("after Disconnect")
    expect(not smoke.leftovers(), f"left behind: {smoke.leftovers()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--protocol", default="wireguard", choices=sorted(smoke.SUPPORTED))
    smoke.lab_arguments(parser)
    args = parser.parse_args()
    smoke.require_vm(__file__)
    smoke.prepare(args)
    before, result = forwarding_interfaces(), 1
    try:
        run(args.protocol)
        print("PASS forward", flush=True)
        result = 0
    except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
        print(f"FAIL forward: {error}", flush=True)
        smoke.open_network()
    finally:
        set_forwarding("Disabled")
        set_forwarding("Enabled", before)
        smoke.trust("off")
    return result


if __name__ == "__main__":
    sys.exit(main())
