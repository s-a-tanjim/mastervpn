#!/usr/bin/env python3
"""The servers of the other VPNs for scripts/windows/other-vpn-matrix.py, on the lab server VM.

Run as root on the VM where `RA_MODE=vm remote-access-peer.sh up` runs, which carries MasterVPN's own
server and the "internet" page. Needs lab-headscale.py, lab_machine.py and root_directory.py beside it:

    other-vpn-server.py up [DIRECTORY]       start everything, state in /var/tmp/other-vpn-lab
    other-vpn-server.py dns split|override   the tailnet's DNS answers its own names, or every name;
                                             restart the client's Tailscale service afterwards
    other-vpn-server.py status               what runs; exit 1 unless all of it does
    other-vpn-server.py down                 stop everything and remove what was added

`up` uses headscale's and Tailscale's Linux builds from DIRECTORY, under the names they are released
with, and downloads what is not there; either way only with the checksum in lab-headscale.py. It ends
with the one file that other-vpn-lab.py on Windows needs. That holds keys of this lab alone, new ones
after each `up`; the client can sign in with them for a day.

Topology (documentation ranges, so nothing counts as a local network):
  this VM: the client's default gateway; headscale and STUN on 198.51.100.2 (lo)
    --ovs0/ovs1-- ovpeer 198.51.100.6: the second tailnet node, with the subnet 192.0.2.0/25 (page and
                         DNS on 192.0.2.53) and an exit node; also the plain WireGuard server (192.0.2.129)
What ovpeer sends beyond this VM, the client's network and the tunnels of MasterVPN's own server is dropped,
and so is anything sent to it from elsewhere: in a full tunnel the client's packets to ovpeer come out of
those. RA_NIC (default enp0s8) is the client's network, as for remote-access-peer.sh.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time

import lab_machine
import root_directory

spec = importlib.util.spec_from_file_location("lab_headscale", Path(__file__).with_name("lab-headscale.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
STATE, run = lab.STATE, lab.run

NIC = os.environ.get("RA_NIC", "enp0s8")
SERVER, UPLINK, PEER = "198.51.100.2", "198.51.100.5", "198.51.100.6"
CLIENT_FILE = STATE / "windows-lab.json"
PROGRAMS = ("peer", "headscale", "serve-host", "serve-ovpeer")
FORWARDING = ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
# Where the client's packets arrive: the lab card, also for IKEv2, which has no interface, and the server's end
# of every other tunnel of remote-access-peer.sh. A name matches interfaces made later too, and * any ending.
CLIENT_LINKS = (NIC, "wg0", "ovpn0", "ovpn1", "oc*", "sso0", "ppp*")


def only_client_links(match):
    return "\n".join([*(f'  {match} "{link}" accept' for link in CLIENT_LINKS), "  drop"])


CONFINED = f"""table inet ov_lab {{
 chain from_ovpeer {{
{only_client_links("oifname")}
 }}
 chain to_ovpeer {{
{only_client_links("iifname")}
 }}
 chain forward {{
  type filter hook forward priority 0; policy accept;
  iifname "ovs0" jump from_ovpeer
  oifname "ovs0" jump to_ovpeer
 }}
}}"""


def carries(address):
    """Whether this VM has the address."""
    return any(entry["local"] == address for link in json.loads(run("ip", "-j", "-4", "address", "show")) for entry in link.get("addr_info", []))


def running(name):
    """Whether the program that `up` started still is that one."""
    try:
        pid, start = (STATE / f"{name}.pid").read_text().split()
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19] == start
    except (OSError, ValueError):
        return False


def network():
    # The remote-access lab sets the same; what was there before both is not known.
    before = {setting.split("=")[0]: run("sysctl", "-n", setting.split("=")[0]) for setting in FORWARDING}
    (STATE / "sysctl.json").write_text(json.dumps(before))
    run("nft", "-f", "-", stdin=CONFINED)
    run("ip", "netns", "add", "ovpeer")
    run("ip", "-n", "ovpeer", "link", "set", "lo", "up")
    for setting in FORWARDING:
        run("sysctl", "-qw", setting)
        run("ip", "netns", "exec", "ovpeer", "sysctl", "-qw", setting)
    run("ip", "link", "add", "ovs0", "type", "veth", "peer", "name", "ovs1", "netns", "ovpeer")
    run("ip", "address", "add", f"{UPLINK}/30", "dev", "ovs0")
    run("ip", "address", "add", f"{SERVER}/32", "dev", "lo")
    run("ip", "link", "set", "ovs0", "up")
    run("ip", "-n", "ovpeer", "address", "add", f"{PEER}/30", "dev", "ovs1")
    for address in ("192.0.2.53/32", "192.0.2.129/32"):
        run("ip", "-n", "ovpeer", "address", "add", address, "dev", "lo")
    run("ip", "-n", "ovpeer", "link", "set", "ovs1", "up")
    run("ip", "-n", "ovpeer", "route", "add", "default", "via", UPLINK)


def wireguard():
    """The plain WireGuard server; returns the client's configuration. It names no DNS server: WireGuard
    for Windows would answer every name with it."""
    keys = {}
    for name in ("server", "client"):
        private = run("wg", "genkey")
        keys[name] = private, run("wg", "pubkey", stdin=private)
    run("ip", "-n", "ovpeer", "link", "add", "ovplain", "type", "wireguard")
    run("ip", "netns", "exec", "ovpeer", "wg", "setconf", "ovplain", "/dev/stdin", stdin=f"""[Interface]
PrivateKey = {keys['server'][0]}
ListenPort = 51821
[Peer]
PublicKey = {keys['client'][1]}
AllowedIPs = 192.0.2.130/32
""")
    run("ip", "-n", "ovpeer", "link", "set", "ovplain", "up")
    run("ip", "-n", "ovpeer", "route", "add", "192.0.2.130/32", "dev", "ovplain", "src", "192.0.2.129")
    return f"""[Interface]
PrivateKey = {keys['client'][0]}
Address = 192.0.2.130/25
[Peer]
PublicKey = {keys['server'][1]}
Endpoint = {PEER}:51821
AllowedIPs = 192.0.2.128/25
PersistentKeepalive = 5
"""


def start_headscale():
    lab.spawn("headscale", STATE / "headscale", "-c", STATE / "headscale.json", "serve")
    lab.until("headscale", lambda: lab.headscale("users", "list", "-o", "json"))


def tailnet():
    """The tailnet with its second node; returns the client's key and the node's addresses."""
    lab.write_config("split")
    start_headscale()
    lab.headscale("users", "create", "lab")
    user = json.loads(lab.headscale("users", "list", "-o", "json"))[0]["id"]
    key = lab.headscale("preauthkeys", "create", "--user", user, "--reusable", "--expiration", "24h").splitlines()[-1]
    (STATE / "peer").mkdir(mode=0o700)
    lab.start_tailscaled("peer")
    lab.peer("up", f"--login-server={lab.CONTROL}", f"--authkey={key}", "--hostname=ovpeer", "--accept-dns=false",
             f"--advertise-routes={lab.SUBNET}", "--advertise-exit-node", "--timeout=60s")
    return key, [lab.peer("ip", "-4"), lab.peer("ip", "-6")]


def take(directory):
    """Puts the released files in `directory` where download() looks before it asks the network."""
    names = [url.rsplit("/", 1)[1] for downloads in lab.DOWNLOADS.values() for url in downloads]
    found = [Path(directory, name) for name in names if Path(directory, name).is_file()]
    if not found:
        raise RuntimeError(f"{directory} has none of {', '.join(names)}")
    (STATE / "downloads").mkdir(exist_ok=True)
    for path in found:
        shutil.copyfile(path, STATE / "downloads" / path.name)


def up(directory=None):
    if (STATE / "lab").exists():
        sys.exit("already up (or lab-headscale.py is); run down first")
    if not carries("203.0.113.10") or not Path("/sys/class/net", NIC).exists():
        sys.exit(f"the lab server is not up on {NIC}: run `RA_MODE=vm remote-access-peer.sh up` first")
    if Path("/sys/class/net/ovs0").exists() or carries(SERVER):
        sys.exit(f"ovs0 or {SERVER} exists: this VM is in use")
    root_directory.claim(STATE)
    (STATE / "lab").touch()
    try:
        if directory:
            take(directory)
        lab.download()
        network()
        tunnel = wireguard()
        lab.spawn("serve-host", sys.executable, Path(__file__).resolve(), "serve")
        lab.spawn("serve-ovpeer", sys.executable, Path(lab.__file__).resolve(), "serve", "ovpeer", netns="ovpeer")
        key, addresses = tailnet()
        lab.write_private(CLIENT_FILE.name, json.dumps({"control": lab.CONTROL, "authKey": key, "peer": addresses, "tunnel": tunnel}, indent=1))
        if missing := faults():
            raise RuntimeError(f"not running: {', '.join(missing)}. Logs are in {STATE}.")
    except BaseException:
        down()
        raise
    print(f"up. Copy to the Windows VM, for other-vpn-lab.py: {CLIENT_FILE}")


def dns(mode):
    if not (STATE / "lab").exists():
        sys.exit("not up")
    # A running tailscaled does not come back to a restarted headscale.
    for name in ("peer", "headscale"):
        lab.stop(name)
    lab.write_config(mode)
    start_headscale()
    lab.start_tailscaled("peer")
    print("now restart the Tailscale service on the client")


def faults():
    """What of the lab does not run."""
    return [name for name in PROGRAMS if not running(name)] + ([] if CLIENT_FILE.exists() else [CLIENT_FILE.name])


def status():
    missing = faults()
    for name in PROGRAMS:
        print(f"{name}: {'NOT RUNNING' if name in missing else 'running'}")
    print(f"for Windows: {CLIENT_FILE if CLIENT_FILE.exists() else 'nothing'}")
    if "headscale" not in missing:
        print(lab.headscale("nodes", "list"))
    return 1 if missing else 0


def down():
    """Leaves the logs and the downloads. Returns what could not be removed."""
    for name in PROGRAMS:
        lab.stop(name)
    for command in (["ip", "link", "delete", "ovs0"], ["ip", "netns", "delete", "ovpeer"],
                    ["ip", "address", "delete", f"{SERVER}/32", "dev", "lo"], ["nft", "delete", "table", "inet", "ov_lab"]):
        run(*command, check=False)
    before = STATE / "sysctl.json"
    if before.exists():
        for setting, value in json.loads(before.read_text()).items():
            run("sysctl", "-qw", f"{setting}={value}")
    left = [name for name in PROGRAMS if running(name)]
    left += [what for what, there in (("ovs0", Path("/sys/class/net/ovs0").exists()), ("ovpeer", Path("/run/netns/ovpeer").exists()),
                                      (SERVER, carries(SERVER))) if there]
    if STATE.exists():
        for path in STATE.iterdir():
            if path.name == "peer":
                shutil.rmtree(path)
            elif path.is_socket() or (path.is_file() and path.suffix != ".log" and (path.name != "lab" or not left)):
                path.unlink()
    return left


def serve():
    """Without an answer to STUN every tailscaled rebinds its sockets all the time."""
    threading.Thread(target=lab.serve_stun, args=(SERVER,), daemon=True).start()
    while True:
        time.sleep(3600)


def main():
    arguments = sys.argv[1:]
    if arguments not in (["up"], ["status"], ["down"], ["serve"], ["dns", "split"], ["dns", "override"]) and (
            len(arguments) != 2 or arguments[0] != "up"):
        sys.exit(__doc__)
    lab_machine.require_vm(__file__)
    if os.geteuid():
        sys.exit("run as root")
    root_directory.claim(STATE, create=False)
    if arguments[0] == "up":
        up(*arguments[1:])
    elif arguments[0] == "dns":
        dns(arguments[1])
    elif arguments[0] == "status":
        return status()
    elif arguments[0] == "down":
        if left := down():
            sys.exit(f"still there: {', '.join(left)}")
    else:
        serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
