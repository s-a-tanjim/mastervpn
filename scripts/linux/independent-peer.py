#!/usr/bin/env python3
"""The lab of remote-access-peer.sh with servers and routers that are not ours.

Run as root in the disposable VM (mvpn-lab), instead of remote-access-peer.sh:

    independent-peer.py up [--server chr] [--router openwrt]
    remote-access-smoke.py [--server chr] [--router openwrt] ...
    independent-peer.py down      stop everything, keep the downloaded images
    independent-peer.py clean     down, and remove the images and logs too

--server chr: MikroTik CHR takes the VPN servers' place, at their addresses. The "inside" stays in
the namespace rasrv, now on a network behind the CHR. --router openwrt: OpenWrt is the client's
router, and the lab's own becomes the provider behind it. Both run under QEMU, with KVM if there is
any, joined to the lab's namespaces by taps.

    main --ra0/ra1-- [lab CHR net] --rs0/rs1-- rainet      [inside], [management]: rasrv
    main --ru0/ru1-- [lan OpenWrt wan] -- rarouter -- [far CHR] and rainet

It takes every command of remote-access-peer.sh, and for the CHR also:
    select PROTOCOL CASE    make it the server of this protocol; its log starts afresh
    log, sessions           its log since then, and the PPP sessions it has
    certificate server|other-name, sstp-tls only-1.2|only-1.3, mppe 128|none
for OpenWrt:
    mss-clamping on|off, wan-mtu BYTES, udp-timeout SECONDS [STREAM], random-ports on|off, hairpin on|off, flows
and `serving`, which says what is up: `peer peer`, `chr openwrt` and so on, or `nothing`. `up` ends with SKIP and status 3 when something is missing.

RA_MODE=vm: on the server VM of the Windows lab, beside VirtualBox VMs of ../windows/router-vms.py.
There `up` configures the CHR, and `key` prints the SSH key to give to OpenWrt.

Packages: qemu-system-x86 freeradius openssh-client e2fsprogs wireguard-tools (RA_MODE=vm: without
QEMU). Estimates: 60 MB of downloads and 400 MB of disk for the images, up to 700 MB for QEMU,
700 MB of memory; 1 to 2 minutes to start with KVM, up to 10 without. The CHR's free licence sends
at most 1 Mbit/s on each card, so the large file is 1 MiB here and no case measures speed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import independent_servers as servers  # noqa: E402
import lab_machine  # noqa: E402
import root_directory  # noqa: E402

PEER, CACHE = Path("/var/tmp/ra-peer"), Path("/var/tmp/mastervpn-lab")
STATE = PEER / "independent"
NAMESPACE = Path("/run/netns/rasrv")
# ssh binds it under a name 17 characters longer first; a Unix socket's path has 107 at most.
CHR_SOCKET = PEER / "chr.mux"
SCRIPT = Path(__file__).resolve().parent / "remote-access-peer.sh"
NAME, USER, PASSWORD, PSK = "vpn.lab.test", "alice", "lab-password-1", "lab-shared-secret-1"
VM = os.environ.get("RA_MODE") == "vm"
NIC = os.environ.get("RA_NIC", "enp0s8")
BOOT_TIMEOUT, REKEY_TIMEOUT, CERTIFICATE_TIMEOUT = 600, 240, 60
BIG_FILE = 1 << 20
CHR_VERBS = {"outage", "select", "spis", "wg-peer", "certificate", "sstp-tls", "mppe", "sessions", "log"}
# The provider's end of OpenWrt's line. The same each time: OpenWrt would send to the former one for up to a minute.
PROVIDER_MAC = "52:54:00:4f:57:10"
OPENWRT_VERBS = {"mss-clamping", "wan-mtu", "udp-timeout", "random-ports", "hairpin", "flows"}


class Failed(RuntimeError):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def run(*command, check=True, timeout=120, **options):
    done = subprocess.run([str(part) for part in command], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=timeout, **{"stdin": subprocess.DEVNULL, **options})
    if check and done.returncode:
        raise Failed(f"{' '.join(map(str, command))[:200]}: {done.stdout.strip()[-400:]}", done.returncode)
    return done.stdout


def base(*arguments):
    """A command of remote-access-peer.sh. Its servers keep running, so they must not hold a pipe."""
    if subprocess.run(["bash", SCRIPT, *arguments], stdin=subprocess.DEVNULL).returncode:
        raise RuntimeError(f"remote-access-peer.sh {' '.join(arguments)} failed")


def ip(namespace, *lines):
    for line in lines:
        run("ip", "-n", namespace, *line.split())


def within(namespace, *command):
    return [*(() if VM else ("ip", "netns", "exec", namespace)), *command]


def private(path, text):
    path.touch(mode=0o600)
    path.write_text(text)
    return path


def state():
    try:
        return json.loads(STATE.read_text())
    except FileNotFoundError:
        return {"server": "peer", "router": "peer"}


# QEMU.

def tap(namespace, name, bridge=None, link_local=True):
    """Without `link_local` it has only the addresses it is given: the kernel would add its own once the
    VM is there, and prefer that one as the source."""
    ip(namespace, f"tuntap add dev {name} mode tap", *([] if link_local else [f"link set {name} addrgenmode none"]), f"link set {name} up")
    if bridge:
        ip(namespace, f"link set {name} master {bridge}")


def add_bridge(namespace, name, *members):
    """A plain Ethernet of `members`. It forwards IPv6's multicast unasked, and no firewall sees its frames."""
    ip(namespace, f"link add {name} type bridge mcast_snooping 0 stp_state 0", f"link set {name} up",
       *(command for member in members for command in (f"addr flush dev {member}", f"link set {member} master {name}")))


def boot(namespace, name, disk, cards, memory):
    """Starts a VM with [(tap, hardware address)]. What it writes to its disk is lost when it stops."""
    network = [part for number, (link, mac) in enumerate(cards) for part in (
        "-netdev", f"tap,id=n{number},ifname={link},script=no,downscript=no", "-device", f"virtio-net-pci,netdev=n{number},mac={mac}")]
    accelerator = ["-accel", "kvm", "-cpu", "host"] if os.access("/dev/kvm", os.R_OK | os.W_OK) else ["-accel", "tcg", "-cpu", "max"]
    run(*within(namespace, "qemu-system-x86_64", "-name", name, "-machine", "pc", *accelerator, "-m", str(memory),
                "-drive", f"file={disk},format=raw,if=virtio", "-snapshot", *network, "-display", "none", "-monitor", "none",
                "-serial", f"file:{PEER / name}.console", "-daemonize", "-pidfile", PEER / f"{name}.pid"),
        env={**os.environ, "TMPDIR": str(CACHE)})


# The CHR.

def chr_link():
    return NIC if VM else "tmanagement"


def chr_address():
    return servers.link_local(servers.MACS["lab" if VM else "management"])


def chr_options(shared):
    """OpenSSH's options. RouterOS refuses logins for minutes after some 20 close together, so all
    commands share the connection of the first, unless told to sign in by themselves. A connection
    to a CHR that went away ends after 15 s."""
    sharing = ["ControlMaster=auto", f"ControlPath={CHR_SOCKET}", "ControlPersist=900"] if shared else ["ControlPath=none"]
    options = ["ConnectTimeout=10", "PreferredAuthentications=password,keyboard-interactive", "PubkeyAuthentication=no",
               "NumberOfPasswordPrompts=1", "StrictHostKeyChecking=accept-new", f"UserKnownHostsFile={PEER / 'chr.known'}", "LogLevel=ERROR",
               "ServerAliveInterval=5", "ServerAliveCountMax=3", *sharing]
    return [part for option in options for part in ("-o", option)]


def chr_close():
    """Ends the shared connection, if there is one. A socket whose ssh was killed is only removed."""
    if CHR_SOCKET.exists():
        try:
            run("ssh", "-o", f"ControlPath={CHR_SOCKET}", "-O", "exit", "chr", check=False, timeout=10)
        except subprocess.TimeoutExpired:
            pass
        CHR_SOCKET.unlink(missing_ok=True)


def chr_login(password, *command, shared=True):
    """An OpenSSH command signed in as the CHR's admin. The password is read from a file. If the
    shared connection turns out to be lost, the command is sent once more over a new one."""
    ask = PEER / "chr.askpass"
    ask.write_text(f"#!/bin/sh\ncat {password}\n")
    ask.chmod(0o700)
    program, *rest = command
    signed_in = shared and CHR_SOCKET.exists()
    try:
        answer = run(*within("rasrv", program, *chr_options(shared), *rest),
                     env={**os.environ, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force"})
        # ssh says so when it replaced a lost connection by itself; it is no answer of RouterOS.
        return "".join(line for line in answer.splitlines(keepends=True) if not line.startswith("mux_client_"))
    except Failed as error:
        if "Permission denied" in str(error):
            raise Failed(f"{error} (RouterOS refuses logins that follow each other closely)", error.status) from error
        # ssh's own status, not the command's.
        if not signed_in or error.status != 255:
            raise
    chr_close()
    return chr_login(password, *command)


def chr_run(command, password=PEER / "chr.password", shared=True):
    return chr_login(password, "ssh", f"admin@{chr_address()}%{chr_link()}", command, shared=shared)


def chr_order(command):
    """A command that prints nothing unless RouterOS refused it."""
    if answer := chr_run(command).strip():
        raise RuntimeError(f"RouterOS on {command[:120]!r}: {answer[:400]}")


def chr_with_certificate(command):
    """A command that names an imported certificate, repeated until RouterOS knows it. One that is
    refused has changed nothing."""
    start = time.time()
    while True:
        try:
            chr_order(command)
        except RuntimeError as error:
            if servers.CERTIFICATE_UNKNOWN not in str(error):
                raise
            if time.time() - start > CERTIFICATE_TIMEOUT:
                raise RuntimeError(f"RouterOS still does not know the certificate after {CERTIFICATE_TIMEOUT} s: {command}: {error}") from error
            time.sleep(1)
        else:
            print(f"chr: {command.split()[0]} took its certificate after {time.time() - start:.0f} s")
            return


def chr_first_login():
    """Waits for a CHR nobody set up yet, and gives its admin a password at once. The logins without
    a password are not shared, so the first with it is a real one, and all later commands use it."""
    empty, password = private(PEER / "chr.empty", "\n"), private(PEER / "chr.password", secrets.token_hex(16) + "\n")
    deadline = time.time() + BOOT_TIMEOUT
    while True:
        try:
            if "ready" in (answer := chr_run(":put ready", empty, shared=False)):
                break
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            answer = str(error)
        if time.time() > deadline:
            raise RuntimeError(f"no login to a fresh CHR at {chr_address()}%{chr_link()} (see {PEER}/chr.console): {answer[-300:]}")
        time.sleep(3)
    if answer := chr_run(f'/user/set [find name=admin] password="{password.read_text().strip()}"', empty, shared=False).strip():
        raise RuntimeError(f"RouterOS refused the admin's password: {answer[:300]}")
    if "ready" not in chr_run(":put ready"):
        raise RuntimeError("the CHR does not take its new password")


def chr_configure():
    if VM:
        found = json.loads(run("ip", "-j", "-6", "addr", "show", "dev", NIC, "scope", "link"))
        site = servers.vm_site(next(address["local"] for link in found for address in link.get("addr_info", [])))
    else:
        site = servers.NAMESPACE_SITE
    chr_first_login()
    secret = secrets.token_hex(16)
    radius(secret, servers.VM_ADDRESS if VM else "10.200.0.1")
    text, with_certificate = servers.routeros_script(
        site, NAME, USER, PASSWORD, PSK, secret, (PEER / "wg-server.key").read_text().strip(), (PEER / "wg-client.pub").read_text().strip())
    script = private(PEER / "lab.rsc", text)
    files = [script, *(PEER / f"{name}.{kind}" for name, kinds in (("ca", ["pem"]), ("server", ["pem", "key"]), ("other-name", ["pem", "key"]))
                       for kind in kinds)]
    chr_login(PEER / "chr.password", "scp", *files, f"admin@[{chr_address()}%{chr_link()}]:/")
    answer = chr_run("/import file-name=lab.rsc")
    if "executed successfully" not in answer:
        raise RuntimeError(f"RouterOS refused lab.rsc: {servers.refusal(text, answer)}")
    for command in with_certificate:
        chr_with_certificate(command)
    (PEER / "chr.export").write_text(chr_run("/system/resource/print; /export"))
    # The client's profiles.
    address = servers.VM_ADDRESS if VM else "172.31.1.2"
    wireguard = PEER / "wg-client.conf"
    wireguard.write_text(wireguard.read_text().replace("Endpoint = 172.31.1.2:", f"Endpoint = {address}:"))
    for protocol, name in (("udp", "openvpn-client"), ("tcp", "openvpn-tcp-client")):
        (PEER / f"{name}.ovpn").write_text(servers.openvpn_profile(address, protocol, (PEER / "ca.pem").read_text()))
    body = os.urandom(BIG_FILE)
    (PEER / "www/big.bin").write_bytes(body)
    (PEER / "www/big.sha256").write_text(hashlib.sha256(body).hexdigest() + "\n")


def radius(secret, client):
    """FreeRADIUS on the inside, which signs IKEv2 users in: RouterOS passes EAP on to RADIUS only."""
    folder = PEER / "radius"
    folder.mkdir(mode=0o700)
    (folder / "dictionary").write_text("")
    private(folder / "radiusd.conf", f"""prefix = /usr
libdir = /usr/lib/freeradius
logdir = {PEER}
run_dir = {folder}
pidfile = {folder}/radiusd.pid
client chr {{
  ipaddr = {client}
  secret = {secret}
}}
modules {{
  mschap {{ }}
  eap {{
    default_eap_type = mschapv2
    mschapv2 {{ }}
  }}
}}
server lab {{
  listen {{
    type = auth
    ipaddr = 10.200.0.2
    port = 1812
  }}
  authorize {{
    if (&User-Name == "{USER}") {{
      update control {{
        &Cleartext-Password := "{PASSWORD}"
      }}
    }}
    eap
  }}
  authenticate {{
    Auth-Type MS-CHAP {{
      mschap
    }}
    eap
  }}
}}
""")
    run(*within("rasrv", "freeradius", "-d", folder, "-l", PEER / "radius.log"))


def chr_topology():
    """Our servers leave rasrv, which becomes the network inside the CHR."""
    for pid in run("ip", "netns", "pids", "rasrv").split():
        try:
            line = Path("/proc", pid, "cmdline").read_text()
            if "http.server" not in line and "dns-fixture.py" not in line:
                os.kill(int(pid), 15)
        except (FileNotFoundError, ProcessLookupError):
            pass
    time.sleep(2)
    run("ip", "-n", "rasrv", "link", "del", "wg0")
    for family in ("ip", "ip6"):
        run(*within("rasrv", "nft", "delete", "table", family, "lab_nat"))
    for prefix, routes in (("", ("default", "10.201.0.0/24")), ("-6 ", ("default", "fdc0:201::/64"))):
        ip("rasrv", *(f"{prefix}route del {route}" for route in routes))
    ip("rasrv", *(f"addr del {address} dev lo" for address in ("198.18.0.2/32", "2001:db8:98::2/128", "10.200.0.2/32", "fdc0:200::2/128")))
    for link, member in (("lab", "ra1"), ("net", "rs0"), ("far", None)):
        add_bridge("rasrv", f"b{link}", *([member] if member else []))
        tap("rasrv", f"t{link}", f"b{link}")
    tap("rasrv", "tinside")
    tap("rasrv", "tmanagement", link_local=False)
    ip("rasrv", "addr add 10.200.0.2/24 dev tinside", "-6 addr add fdc0:200::2/64 dev tinside nodad", "-6 addr add fe80::1/64 dev tmanagement nodad",
       "route add default via 10.200.0.1", "-6 route add default via fdc0:200::1")
    run("ip", "neigh", "flush", "dev", "ra0")
    ip("rainet", "neigh flush dev rs1")


def chr_rekey():
    """Waits until RouterOS has renewed phase 2 by itself."""
    before, deadline = servers.spis(chr_run(servers.routeros_command("spis"))), time.time() + REKEY_TIMEOUT
    while time.time() < deadline:
        time.sleep(5)
        if (now := servers.spis(chr_run(servers.routeros_command("spis")))) != before:
            return f"phase 2 was renewed: {before} -> {now}"
    raise RuntimeError(f"RouterOS kept its SAs for {REKEY_TIMEOUT} s although phase 2 lives 3 minutes")


# OpenWrt, in a namespace of its own that stays while the lab's router comes and goes.

def lab_key():
    key = CACHE / "id"
    if not key.exists():
        CACHE.mkdir(exist_ok=True)
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "mastervpn-lab", "-f", key)
    return key


def openwrt_run(command):
    address = servers.OPENWRT_VM["lan"][0] if VM else servers.OPENWRT_NAMESPACE["management"][1]
    return run(*within("raopenwrt", "ssh", "-i", lab_key(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
                       "-o", f"UserKnownHostsFile={PEER / 'openwrt.known'}", "-o", "LogLevel=ERROR", f"root@{address}", command))


def openwrt_wait():
    deadline = time.time() + BOOT_TIMEOUT
    while True:
        try:
            return openwrt_run("fw4 print >/dev/null && cat /etc/openwrt_release")
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            if time.time() > deadline:
                raise RuntimeError(f"OpenWrt does not answer (see {PEER}/openwrt.console): {error}") from error
            time.sleep(3)


def openwrt_start(image):
    disk = PEER / "openwrt.img"
    shutil.copyfile(image, disk)
    servers.put_files(disk, {"/etc/uci-defaults/99-lab": servers.openwrt_setup(servers.OPENWRT_NAMESPACE),
                             "/etc/dropbear/authorized_keys": Path(f"{lab_key()}.pub").read_text()})
    run("ip", "netns", "add", "raopenwrt")
    for link in ("lan", "lan2", "wan"):
        add_bridge("raopenwrt", f"b{link}")
        tap("raopenwrt", f"t{link}", f"b{link}")
    tap("raopenwrt", "tmanagement")
    ip("raopenwrt", "-6 addr add fdc0:99::1/64 dev tmanagement nodad")
    boot("raopenwrt", "openwrt", disk, [(f"t{link}", mac) for link, mac in servers.OPENWRT_MACS.items()], 256)


def openwrt_join():
    """Puts OpenWrt between the client's uplinks and the lab's own router, which stops translating."""
    run("ip", "netns", "exec", "rarouter", "nft", "delete", "table", "ip", "router")
    ip("rarouter", "link set ru1 netns raopenwrt", "link set rv1 netns raopenwrt", f"link add ry0 address {PROVIDER_MAC} type veth peer name ry1 netns raopenwrt",
       "addr add 172.31.9.1/24 dev ry0", "-6 addr add 2001:db8:9::1/64 dev ry0 nodad", "link set ry0 up",
       "-6 route add 2001:db8:5::/64 via 2001:db8:9::2", "-6 route add 2001:db8:6::/64 via 2001:db8:9::2")
    for link, bridge in (("ru1", "blan"), ("rv1", "blan2"), ("ry1", "bwan")):
        ip("raopenwrt", f"link set {link} master {bridge}", f"link set {link} up")
    ip("rainet", "route add 172.31.9.0/24 via 172.31.8.1")
    if state()["server"] == "peer":
        ip("rasrv", "route add 172.31.9.0/24 via 172.31.7.1")
    openwrt_run("echo f > /proc/net/nf_conntrack 2>/dev/null; true")


def openwrt_command(verb, argument):
    answer = openwrt_run(servers.openwrt_command(verb, argument))
    if verb == "wan-mtu" and not VM:
        # The provider's end of the same line.
        ip("rarouter", f"link set ry0 mtu {int(argument)}")
    if verb == "hairpin" and not VM:
        run("ip", "-n", "rasrv", "link", "del", "rh0", check=False)
        if argument == "on":
            ip("rasrv", "link add rh0 type veth peer name rh1 netns raopenwrt", f"addr add {servers.HAIRPIN_SERVER}/24 dev rh0", "link set rh0 up")
            ip("raopenwrt", "link set rh1 master blan", "link set rh1 up")
    return answer if verb == "flows" else ""


# The commands.

def router(switch):
    kinds = state()
    base("router", switch)
    if switch == "on" and kinds["server"] == "chr":
        ip("rasrv", "addr flush dev rw1", "link set rw1 master bfar")
    if switch == "on" and kinds["router"] == "openwrt":
        openwrt_join()


def up(server, router_kind):
    needed = ["ssh", "scp", *([] if VM else ["qemu-system-x86_64"]), *(["freeradius", "wg"] if server == "chr" else []),
              *(["ssh-keygen", "debugfs"] if router_kind == "openwrt" else [])]
    if missing := [program for program in needed if not shutil.which(program)]:
        raise servers.Unavailable(f"missing programs: {', '.join(missing)}")
    kinds = {"chr": server == "chr", "openwrt": router_kind == "openwrt"}
    root_directory.claim(CACHE)
    images = {} if VM else {kind: servers.fetch_image(kind, CACHE) for kind, wanted in kinds.items() if wanted}
    base("up")
    try:
        STATE.write_text(json.dumps({"server": server, "router": router_kind}))
        if kinds["openwrt"] and not VM:
            openwrt_start(images["openwrt"])
        if kinds["chr"]:
            if VM:
                run("sysctl", "-qw", "net.ipv4.conf.all.send_redirects=0", f"net.ipv4.conf.{NIC}.send_redirects=0")
                run("ip", "route", "replace", f"{servers.VM_FAR}/32", "via", servers.VM_ADDRESS)
            else:
                chr_topology()
                boot("rasrv", "chr", images["chr"], [(f"t{link}", servers.MACS[link]) for link in servers.NAMESPACE_SITE.links], 384)
            chr_configure()
        if kinds["openwrt"]:
            if VM:
                run("ip", "addr", "replace", "172.31.9.1/24", "dev", NIC)
            print(openwrt_wait().strip())
    except BaseException:
        for log in PEER.glob("*.console"):
            shutil.copy(log, CACHE)
        down()
        raise
    print(f"up: {serving()}")


def down():
    chr_close()
    if (pid := PEER / "radius/radiusd.pid").exists():
        run("kill", pid.read_text().strip(), check=False)
    if VM:
        run("ip", "route", "del", f"{servers.VM_FAR}/32", check=False)
        run("ip", "addr", "del", "172.31.9.1/24", "dev", NIC, check=False)
    elif "raopenwrt" in run("ip", "netns", "list"):
        for pid in run("ip", "netns", "pids", "raopenwrt").split():
            run("kill", pid, check=False)
        time.sleep(1)
        run("ip", "netns", "del", "raopenwrt")
    base("down")


def serving():
    """The server and the router that are up. The folder outlives a reboot of the VM, its namespaces do not."""
    if not PEER.exists() or not VM and not NAMESPACE.exists():
        return "nothing"
    kinds = state()
    return f"{kinds['server']} {kinds['router']}"


def main():
    parser = argparse.ArgumentParser(usage="independent-peer.py VERB [ARGUMENT...]; see the docstring")
    parser.add_argument("--server", choices=["peer", "chr"], default="peer")
    parser.add_argument("--router", choices=["peer", "openwrt"], default="peer")
    parser.add_argument("verb")
    parser.add_argument("arguments", nargs="*")
    args = parser.parse_args()
    verb, argument = args.verb, " ".join(args.arguments)
    lab_machine.require_vm(__file__)
    if os.geteuid():
        sys.exit("run as root")
    # Any user can make names in /var/tmp.
    for directory in (PEER, CACHE):
        root_directory.claim(directory, create=False)
    kinds, answer = state(), ""
    try:
        if verb == "up":
            up(args.server, args.router)
        elif verb == "down":
            down()
        elif verb == "clean":
            down()
            shutil.rmtree(CACHE, ignore_errors=True)
        elif verb == "serving":
            answer = serving()
        elif verb == "key":
            answer = Path(f"{lab_key()}.pub").read_text()
        elif verb == "router":
            router(argument)
        elif verb in OPENWRT_VERBS and kinds["router"] == "openwrt":
            answer = openwrt_command(verb, argument)
        elif kinds["server"] == "chr" and verb == "rekey":
            answer = chr_rekey()
        elif kinds["server"] == "chr" and verb in ("spis", "log", "sessions"):
            answer = chr_run(servers.routeros_command(verb))
            answer = {"spis": servers.spis, "log": servers.since_mark}.get(verb, str)(answer)
        elif kinds["server"] == "chr" and verb in CHR_VERBS:
            chr_order(servers.routeros_command(verb, argument))
        elif kinds["server"] == "chr" and verb == "nat":
            if argument != "off":
                raise RuntimeError("the CHR is behind a NAT router with `router on` only")
        else:
            base(verb, *args.arguments)
    except servers.Unavailable as reason:
        print(f"SKIP: {reason}")
        return 3
    except (RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"independent-peer.py {verb}: {error}")
    if answer:
        print(answer.rstrip("\n"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
