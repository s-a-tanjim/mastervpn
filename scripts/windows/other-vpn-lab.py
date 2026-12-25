#!/usr/bin/env python3
"""WireGuard for Windows and Tailscale beside MasterVPN, for other-vpn-matrix.py.

Run as LocalSystem or elevated in the disposable Windows VM, with an administrator signed in at its
screen, MasterVPN disconnected and lockdown off, and both labs up on the server VM: remote-access-peer.sh
and ../linux/other-vpn-server.py. The latter's `up` writes FILE.

    python other-vpn-lab.py up FILE --wireguard MSI --tailscale MSI
    python other-vpn-lab.py status       # what is there; changes nothing
    python other-vpn-lab.py down         # removes what `up` added, and says what it could not remove

It downloads nothing. The installers must be the ones pinned in INSTALLERS, by SHA-256, with a valid
Authenticode signature of that signer. `up` refuses a VM with a trace of either program, so that `down`
removes nothing of anybody else's, and takes back what it did if it fails. It ends with the tunnel
uninstalled and the Tailscale service stopped and manual, and writes to C:\\py\\lab\\other-vpn:

    unknown.json, tailscale.json   for other-vpn-matrix.py, which starts and stops the VPNs itself
    tailscale-ras.json             for its --probes: also dials PPTP with Windows' own client

Tailscale knows the lab's control server only: before it is installed its log upload is off, its
vendor's names lead nowhere (a marked section of the hosts file) and the policy LoginURL names the lab.
Until `down` the lab's default route is this computer's only one, which the matrix needs too: no
Internet, and SSH from the host still works. A DHCP renewal can bring the other route back; the matrix
then stops and names it. If the VM restarts meanwhile, the route is back as well.

Windows keeps one Tailscale profile per user, and LocalSystem cannot stop its own, so the matrix calls
`other-vpn-lab.py tailscale ...`, which has a scheduled task run tailscale.exe as the signed-in user.
Needs remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
Failure, expect, run_status, powershell = smoke.Failure, smoke.expect, smoke.run_status, smoke.powershell

# {program: (SHA-256 of the installer, its signer, what it is told)}
INSTALLERS = {
    # WireGuard for Windows 1.1.1, amd64
    "WireGuard": ("7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242", "WireGuard LLC", ["DO_NOT_LAUNCH=1"]),
    # Tailscale 1.106.6, amd64
    "Tailscale": ("9b7bef47bc3b6eb717118fc591413321eb0737c59b801c5347ec71dd25cab38b", "Tailscale Inc.", ["TS_NOLAUNCH=1"]),
}
LAB = Path(r"C:\py\lab\other-vpn")
RECORD, CONFIG = LAB / "added.json", LAB / "wglab0.conf"
REQUEST, REPLY = LAB / "request.json", LAB / "reply.json"
PROGRAMS = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
WIREGUARD, TAILSCALE = PROGRAMS / "WireGuard/wireguard.exe", PROGRAMS / "Tailscale/tailscale.exe"
TAILSCALE_DATA = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "Tailscale")
SERVICES = {"WireGuardTunnel$wglab0", "WireGuardManager", "Tailscale"}
POLICY = r"HKLM:\SOFTWARE\Policies\Tailscale"
NO_LOGS = "TS_NO_LOGS_NO_SUPPORT"
# MasterVPN refuses a request that names an interface starting with "mastervpn". An earlier lab's did.
TASK, RAS, OLD_RAS = "mastervpn-lab-tailscale", "othervpn-lab-pptp", "mastervpn-lab-pptp"
VENDOR = [*(f"{name}.tailscale.com" for name in ("controlplane", "login", "log", "api", "pkgs")), "tailscale.com", "log.tailscale.io"]
OURS = "# MasterVPN lab: other VPNs, begin", "# MasterVPN lab: other VPNs, end"
TAILSCALES = "# TailscaleHostsSectionStart", "# TailscaleHostsSectionEnd"
# The lab's control server and peers: scripts/linux/other-vpn-server.py.
SERVERS = ipaddress.ip_network("198.51.100.0/24")
OUTER = ["198.51.100.2", "198.51.100.6"]
PLAIN_ZONE, PLAIN_ADDRESS, CORP_ADDRESS = "plain.test", "192.0.2.129", "192.0.2.53"
PLAIN_PAGE, CORP_PAGE = f"http://{PLAIN_ADDRESS}:8000/", f"http://{CORP_ADDRESS}:8000/"


# The installers.

def installer_fault(program, digest, signed, signer):
    """Why this is not the pinned installer of `program`, or None."""
    wanted_digest, wanted_signer, _ = INSTALLERS[program]
    if digest != wanted_digest:
        return f"its SHA-256 is {digest}, not {wanted_digest}"
    if signed != "Valid":
        return f"its Authenticode signature is {signed or 'unreadable'}, not Valid"
    if signer != wanted_signer:
        return f"it is signed by {signer or 'nobody'}, not {wanted_signer}"
    return None


def check_installer(program, path):
    expect(path.is_file(), f"no installer of {program} at {path}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    said = powershell(f"$s = Get-AuthenticodeSignature -LiteralPath {quoted(path)}; \"$($s.Status)|\" + "
                      "$(if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo('SimpleName', $false) })").strip()
    signed, _, signer = said.partition("|")
    fault = installer_fault(program, digest, signed, signer)
    expect(not fault, f"{path} is not used: {fault}")


def quoted(text):
    """A PowerShell string."""
    return "'" + str(text).replace("'", "''") + "'"


def install(program, path, *more):
    code, text = run_status("msiexec", "/i", str(path), "/qn", "/norestart", *INSTALLERS[program][2], *more, timeout=600)
    expect(code in (0, 3010), f"installing {program}: exit {code}: {text.strip()[:200]}")
    print(f"installed {program}", flush=True)


def uninstall(program):
    """Every Windows Installer package of exactly this name."""
    listed = powershell("Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | "
                        f"Where-Object {{ $_.DisplayName -eq '{program}' -and $_.WindowsInstaller -eq 1 }} | ForEach-Object {{ $_.PSChildName }}")
    for product in re.findall(r"^\{[0-9A-Fa-f-]{36}\}\s*$", listed, re.MULTILINE):
        code, text = run_status("msiexec", "/x", product.strip(), "/qn", "/norestart", timeout=600)
        expect(code in (0, 3010), f"uninstalling {program}: exit {code}: {text.strip()[:200]}")


# The hosts file.

def without_section(text, marks):
    """The hosts file without the lines from the first mark to the second. ValueError if only one is there."""
    lines, (first, last) = text.splitlines(keepends=True), marks
    places = [index for index, line in enumerate(lines) if line.strip() in marks]
    if not places:
        return text
    if len(places) != 2 or [lines[place].strip() for place in places] != [first, last]:
        raise ValueError(f"the hosts file has not exactly one section from {first!r} to {last!r}: edit it by hand")
    return "".join(lines[:places[0]] + lines[places[1] + 1:])


def with_section(text):
    """The hosts file with the vendor's names leading nowhere, in a marked section at its end."""
    text = without_section(text, OURS)
    entries = [f"{nowhere} {name}" for name in VENDOR for nowhere in ("0.0.0.0", "::")]
    return text + ("" if not text or text.endswith("\n") else "\r\n") + "".join(f"{line}\r\n" for line in (OURS[0], *entries, OURS[1]))


def change_hosts(change):
    # Every byte outside the section stays as it is, whatever its encoding.
    before = smoke.HOSTS.read_bytes().decode("latin-1")
    after = change(before)
    if after != before:
        smoke.HOSTS.write_bytes(after.encode("latin-1"))
    smoke.run("ipconfig", "/flushdns")


# Tailscale as the signed-in user.

def up_arguments(prefs, control):
    """`tailscale up` refuses to run unless every setting that is not a default is said again."""
    arguments = ["up", f"--login-server={control}", "--accept-routes", "--unattended", "--hostname=winclient",
                 f"--accept-dns={str(bool(prefs['CorpDNS'])).lower()}", "--timeout=30s"]
    if prefs.get("ExitNodeID") or prefs.get("ExitNodeIP"):
        arguments += ["--exit-node=ovpeer", "--exit-node-allow-lan-access"]
    return arguments


def make_task(user):
    command = subprocess.list2cmdline([str(Path(__file__).resolve()), "as-user"])
    said = powershell("$ErrorActionPreference = 'Stop'; Register-ScheduledTask -Force "
                      f"-TaskName {TASK} -Action (New-ScheduledTaskAction -Execute {quoted(sys.executable)} -Argument {quoted(command)}) "
                      f"-Principal (New-ScheduledTaskPrincipal -UserId {quoted(user)} -LogonType Interactive -RunLevel Highest) "
                      # Another command may come before Windows has seen the last one end.
                      "-Settings (New-ScheduledTaskSettingsSet -MultipleInstances Parallel -AllowStartIfOnBatteries) | Out-Null; 'made'")
    expect(said.strip() == "made", f"no scheduled task for {user}: {said.strip()[:300]}")


def as_user(*arguments, patience=50):
    """Runs tailscale.exe through the task; its exit status and output."""
    number = uuid.uuid4().hex
    REPLY.unlink(missing_ok=True)
    REQUEST.write_text(json.dumps({"number": number, "arguments": arguments}))
    try:
        code, text = run_status("schtasks", "/run", "/tn", TASK)
        expect(code == 0, f"the task {TASK} did not start: {text.strip()[:200]}")
        deadline = time.monotonic() + patience
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError, ValueError):  # Not there yet, or being replaced.
                reply = json.loads(REPLY.read_text())
                if reply["number"] == number:
                    return reply["code"], reply["text"]
            time.sleep(0.2)
    finally:
        REQUEST.unlink(missing_ok=True)
    raise Failure(f"no answer from the task {TASK} in {patience} s: is its user signed in at the screen?")


def serve_request():
    """The task's side of `as_user`."""
    request = json.loads(REQUEST.read_text())
    code, text = run_status(str(TAILSCALE), *request["arguments"], timeout=45)
    unfinished = REPLY.with_suffix(".tmp")
    unfinished.write_text(json.dumps({"number": request["number"], "code": code, "text": text}))
    os.replace(unfinished, REPLY)


def preferences():
    code, text = as_user("debug", "prefs")
    expect(code == 0, f"tailscale debug prefs: exit {code}: {text.strip()[:200]}")
    return json.loads(text)


def tailscale(arguments):
    """What the matrix's lab files call."""
    if arguments == ["start"]:
        return 0, powershell("Start-Service Tailscale")
    if arguments == ["stop"]:
        return 0, powershell("Stop-Service Tailscale")
    if arguments == ["up"]:
        arguments = up_arguments(preferences(), json.loads(RECORD.read_text())["control"])
    return as_user(*arguments)


# The lab files.

def describe(peer):
    """{file name: what other-vpn-matrix.py needs to know}; `peer` holds the tailnet node's IPv4 address first."""
    common = {
        "profile": r"C:\py\lab\wg-client.conf",
        "transport": [[smoke.SERVER, "udp", 51820]],
        "tunnel": {"networks": ["10.200.0.0/24"], "page": smoke.INSIDE, "name": "probe.mastervpn.test", "address": smoke.RESOLVER},
        "internet": {"pages": [smoke.INTERNET], "directExits": [smoke.CLIENT], "tunnelExits": ["10.204.0.2"]},
    }
    outside = [urlsplit(smoke.INTERNET).hostname, 80]
    script = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]

    def ours(*arguments):
        return [sys.executable, str(Path(__file__).resolve()), "tailscale", *arguments]
    unknown = {
        **common, "kind": "unknown", "probes": {"outside": outside, "dialled": None}, "prepare": [ours("stop")],
        "other": {
            "interface": "wglab0", "networks": ["192.0.2.128/25"], "outer": OUTER[1:], "pages": [PLAIN_PAGE],
            "names": {f"app.{PLAIN_ZONE}": PLAIN_ADDRESS},
            "up": [[str(WIREGUARD), "/installtunnelservice", str(CONFIG)]],
            "down": [[str(WIREGUARD), "/uninstalltunnelservice", "wglab0"]],
            "dnsOn": [script + [f"Add-DnsClientNrptRule -Namespace '.{PLAIN_ZONE}' -NameServers {PLAIN_ADDRESS}"]],
            "dnsOff": [script + [NO_PLAIN_ZONE]]}}
    tail = {
        **common, "kind": "tailscale", "probes": {"outside": outside, "dialled": None}, "prepare": [ours("start")],
        "other": {
            "interface": "Tailscale", "networks": ["100.64.0.0/10", "192.0.2.0/25", "fd7a:115c:a1e0::/48"], "outer": OUTER,
            "pages": [f"http://{peer[0]}:8000/", CORP_PAGE], "names": {"ovpeer.tail.test": peer[0], "app.corp.test": CORP_ADDRESS},
            "up": [ours("up")], "down": [ours("down")],
            "dnsOn": [ours("set", "--accept-dns=true")], "dnsOff": [ours("set", "--accept-dns=false")],
            "exitOn": [ours("set", "--exit-node=ovpeer", "--exit-node-allow-lan-access")],
            "exitOff": [ours("set", "--exit-node=", "--exit-node-allow-lan-access=false")]}}
    dial = (f"Add-VpnConnection -Name {RAS} -ServerAddress {smoke.SERVER} -TunnelType Pptp -EncryptionLevel Required "
            "-AuthenticationMethod MSChapv2 -SplitTunneling -AllUserConnection -Force -ErrorAction SilentlyContinue; "
            f"rasdial {RAS} {smoke.USER} {smoke.PASSWORD}; exit $LASTEXITCODE")
    ras = {**tail, "probes": {"outside": outside, "dialled": RAS},
           "other": {**tail["other"], "up": [ours("up"), script + [dial]], "down": [script + [NO_RAS], ours("down")]}}
    return {"unknown.json": unknown, "tailscale.json": tail, "tailscale-ras.json": ras}


NO_PLAIN_ZONE = f"Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains '.{PLAIN_ZONE}' }} | Remove-DnsClientNrptRule -Force"
# Today's name last: the exit status is that of its removal.
NO_RAS = "; ".join(f"if (Get-VpnConnection -Name {name} -AllUserConnection -ErrorAction SilentlyContinue) "
                   f"{{ rasdial {name} /disconnect; Remove-VpnConnection -Name {name} -AllUserConnection -Force }}"
                   for name in (OLD_RAS, RAS))


def read_server_file(path):
    """What other-vpn-server.py wrote. Tailscale is never pointed at anything but the lab."""
    told = json.loads(path.read_text())
    control = urlsplit(told["control"])
    try:
        inside = control.scheme == "http" and ipaddress.ip_address(control.hostname or "") in SERVERS
    except ValueError:
        inside = False
    expect(inside, f"{told['control']} is not the lab's control server")
    expect(told["authKey"] and told["tunnel"].startswith("[Interface]"), f"{path} is not what other-vpn-server.py writes")
    ipaddress.IPv4Address(told["peer"][0])
    return told


# What is there.

def folders():
    """What the programs leave on the disk: their own directories, their data, and that of each user."""
    users = Path(os.environ.get("PUBLIC", r"C:\Users\Public")).parent
    return [path for path in (WIREGUARD.parent, TAILSCALE.parent, TAILSCALE_DATA, *sorted(users.glob("*/AppData/Local/Tailscale"))) if path.exists()]


def installed_service(name):
    return "1060" not in smoke.run("sc", "query", name)


def traces():
    """What of the two programs and of this lab is on this computer."""
    hosts = smoke.HOSTS.read_bytes().decode("latin-1")
    found = [f"service {name}" for name in sorted(SERVICES) if installed_service(name)]
    found += map(str, folders())
    found += [f"hosts: {line.strip()}" for line in hosts.splitlines() if "tailscale" in line.lower() or line.strip() in OURS]
    listed = powershell(
        f"if (Test-Path {quoted(POLICY)}) {{ 'policy {POLICY}' }}; "
        f"if ([Environment]::GetEnvironmentVariable('{NO_LOGS}', 'Machine')) {{ 'environment variable {NO_LOGS}' }}; "
        f"if (Get-ScheduledTask -TaskName {TASK} -ErrorAction SilentlyContinue) {{ 'task {TASK}' }}; "
        + "".join(f"if (Get-VpnConnection -Name {name} -AllUserConnection -ErrorAction SilentlyContinue) {{ 'RAS connection {name}' }}; "
                  for name in (OLD_RAS, RAS)) +
        f"if (Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains '.{PLAIN_ZONE}' }}) {{ 'name rule .{PLAIN_ZONE}' }}; "
        "Get-NetAdapter -IncludeHidden -Name wglab0, Tailscale -ErrorAction SilentlyContinue | ForEach-Object { 'adapter ' + $_.Name }; 'end'")
    lines = [line.strip() for line in listed.splitlines() if line.strip()]
    expect(lines and lines.pop() == "end", f"this computer could not be looked over: {listed.strip()[:300]}")
    return found + lines


def lab_route():
    return smoke.LAB_CARD, smoke.LAB_GATEWAY


def other_routes():
    """[store, card, gateway, metric] of each default route but the lab's."""
    return [[store, card, gateway, metric] for store in ("ActiveStore", "PersistentStore")
            for (card, gateway), (metric, _) in smoke.routes(store).items() if (card, gateway) != lab_route()]


# up and down.

def cut_off():
    """Leaves the lab's default route alone; nothing here reaches the Internet from then on."""
    for card, gateway in {(card, gateway) for _, card, gateway, _ in other_routes()}:
        powershell(f"Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias {quoted(card)} -NextHop {gateway} -Confirm:$false")
    expect(set(smoke.routes()) == {lab_route()}, f"the lab's default route is not the only one: {smoke.routes()}")
    page = smoke.fetch(smoke.INTERNET)
    expect(page == smoke.DIRECT_EXIT, f"{smoke.INTERNET} gave {page!r}: is remote-access-peer.sh up?")


def silence_vendor(control):
    """Before Tailscale is there: its service reads all of this when it starts."""
    TAILSCALE_DATA.mkdir()
    (TAILSCALE_DATA / "tailscaled-env.txt").write_text(f"{NO_LOGS}=true\n")
    change_hosts(with_section)
    said = powershell(f"$ErrorActionPreference = 'Stop'; [Environment]::SetEnvironmentVariable('{NO_LOGS}', 'true', 'Machine'); "
                      f"New-Item -Path {quoted(POLICY)} -Force | Out-Null; "
                      f"New-ItemProperty -Path {quoted(POLICY)} -Name LoginURL -Value {quoted(control)} | Out-Null; 'set'")
    expect(said.strip() == "set", f"Tailscale's policy was not set: {said.strip()[:300]}")


def reaches_pages(what, pages):
    deadline = time.monotonic() + 90
    while failed := [page for page in pages if not smoke.fetch(page, 4).startswith("exit=")]:
        expect(time.monotonic() < deadline, f"{what} is up, but these pages do not answer: {failed}")
        time.sleep(1)
    print(f"{what} reaches its pages", flush=True)


def try_wireguard():
    code, text = run_status(str(WIREGUARD), "/installtunnelservice", str(CONFIG), timeout=60)
    expect(code == 0, f"the tunnel was not installed: exit {code}: {text.strip()[:200]}")
    reaches_pages("wglab0", [PLAIN_PAGE])
    remove_tunnel()


def try_tailscale(told):
    prefs = preferences()
    expect(prefs["ControlURL"] == told["control"], f"Tailscale would ask {prefs['ControlURL']}, not the lab")
    code, text = as_user(*up_arguments({"CorpDNS": True}, told["control"]), f"--authkey={told['authKey']}")
    expect(code == 0, f"tailscale up: exit {code}: {text.replace(told['authKey'], '...').strip()[:300]}")
    reaches_pages("Tailscale", [f"http://{told['peer'][0]}:8000/", CORP_PAGE])
    code, text = as_user("down")
    expect(code == 0, f"tailscale down: exit {code}: {text.strip()[:200]}")


def up(server_file, installers):
    told = read_server_file(server_file)
    expect(not RECORD.exists(), "already up; run down first")
    found = traces()
    expect(not found, f"this computer has these already, and `down` could not tell them from the lab's: {'; '.join(found)}")
    for program, path in installers.items():
        check_installer(program, path)
    expect(lab_route() in smoke.routes(), f"no default route to {smoke.LAB_GATEWAY} on {smoke.LAB_CARD}, which the lab needs")
    user = powershell("(Get-CimInstance Win32_ComputerSystem).UserName").strip()
    expect(re.fullmatch(r"[^\\\r\n]+\\[^\\\r\n]+", user), "nobody is signed in at the VM's screen")
    LAB.mkdir(parents=True, exist_ok=True)
    # First, so that `down` knows of everything whatever happens.
    RECORD.write_text(json.dumps({"control": told["control"], "routes": other_routes()}, indent=1))
    try:
        cut_off()
        silence_vendor(told["control"])
        CONFIG.write_text(told["tunnel"])
        install("WireGuard", installers["WireGuard"])
        try_wireguard()
        install("Tailscale", installers["Tailscale"], f"TS_LOGINURL={told['control']}")
        make_task(user)
        try_tailscale(told)
        state = powershell("Stop-Service Tailscale; Set-Service Tailscale -StartupType Manual; "
                           "$s = Get-Service Tailscale; \"$($s.Status) $($s.StartType)\"").strip()
        expect(state == "Stopped Manual", f"the Tailscale service is {state[:200]}, not stopped and manual")
        for name, content in describe(told["peer"]).items():
            (LAB / name).write_text(json.dumps(content, indent=1))
    except BaseException:
        print("up failed: taking it back", flush=True)
        down()
        raise
    print(f"up: {', '.join(str(LAB / name) for name in describe(told['peer']))}")


def remove_tunnel():
    name = "WireGuardTunnel$wglab0"
    if installed_service(name):
        run_status(str(WIREGUARD), "/uninstalltunnelservice", "wglab0", timeout=60)
    deadline = time.monotonic() + 30
    while installed_service(name):
        expect(time.monotonic() < deadline, f"the service {name} stays")
        time.sleep(0.5)


def remove_policy():
    powershell(f"Remove-Item -Path {quoted(POLICY)} -Recurse -Force -ErrorAction SilentlyContinue; "
               f"[Environment]::SetEnvironmentVariable('{NO_LOGS}', $null, 'Machine')")


def restore_hosts():
    # Tailscale's own section holds the lab's peers, and only its service would remove it.
    change_hosts(lambda text: without_section(without_section(text, TAILSCALES), OURS))


def restore_routes(recorded):
    now = [route[:3] for route in other_routes()]
    for store, card, gateway, metric in recorded:
        if [store, card, gateway] not in now:
            powershell(f"New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias {quoted(card)} -NextHop {gateway} "
                       f"-RouteMetric {int(metric)} -PolicyStore {store} | Out-Null")
    now = [route[:3] for route in other_routes()]
    missing = [route for route in recorded if route[:3] not in now]
    expect(not missing, f"default routes that are not back: {missing}")


def delete_folders():
    for folder in folders():
        shutil.rmtree(folder)


def down():
    """Each step runs whatever became of the one before. Returns what could not be removed."""
    if not RECORD.exists():
        print("nothing to remove: `up` did not run here")
        return []
    record, problems = json.loads(RECORD.read_text()), []
    for step in (lambda: powershell(NO_RAS), lambda: powershell(NO_PLAIN_ZONE), remove_tunnel,
                 lambda: uninstall("Tailscale"), lambda: uninstall("WireGuard"), delete_folders, remove_policy, restore_hosts,
                 lambda: powershell(f"Unregister-ScheduledTask -TaskName {TASK} -Confirm:$false -ErrorAction SilentlyContinue"),
                 lambda: restore_routes(record["routes"])):
        try:
            step()
        except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
            problems.append(str(error))
    try:
        problems += traces()
    except (Failure, OSError) as error:
        problems.append(str(error))
    if problems:
        print("NOT REMOVED (run down again after looking at it):", *problems, sep="\n  ", flush=True)
    else:
        shutil.rmtree(LAB)
        print("down: everything `up` added is gone")
    return problems


def status():
    print(f"up ran here: {'yes' if RECORD.exists() else 'no'}")
    print("there is:", *(traces() or ["nothing of either program"]), sep="\n  ")
    if installed_service("Tailscale"):
        print("Tailscale service:", powershell("$s = Get-Service Tailscale; \"$($s.Status), $($s.StartType)\"").strip())
    routes = smoke.routes()
    print(f"default routes: {', '.join(f'{gateway} on {card}' for card, gateway in routes) or 'none'}"
          f"{'' if set(routes) == {lab_route()} else ' (the matrix needs the lab route alone)'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, metavar="up|down|status")
    start = commands.add_parser("up")
    start.add_argument("server_file", type=Path, metavar="FILE", help="windows-lab.json of other-vpn-server.py")
    start.add_argument("--wireguard", type=Path, required=True, metavar="MSI")
    start.add_argument("--tailscale", type=Path, required=True, metavar="MSI")
    commands.add_parser("down")
    commands.add_parser("status")
    commands.add_parser("as-user")
    # Not argparse's: what follows is for tailscale.exe, options too.
    if sys.argv[1:2] == ["tailscale"]:
        arguments = argparse.Namespace(command="tailscale", rest=sys.argv[2:])
    else:
        arguments = parser.parse_args()
    smoke.require_vm(__file__)
    try:
        if arguments.command == "tailscale":
            code, text = tailscale(arguments.rest)
            print(text.strip())
            return code
        if arguments.command == "as-user":
            serve_request()
        elif arguments.command == "up":
            up(arguments.server_file, {"WireGuard": arguments.wireguard.resolve(), "Tailscale": arguments.tailscale.resolve()})
        elif arguments.command == "status":
            status()
        elif down():
            return 1
    except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
        sys.exit(f"FAIL {arguments.command}: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
