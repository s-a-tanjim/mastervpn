#!/usr/bin/env python3
"""Edits of this computer's connections: unlock, apply, keep, revert, restore.

Run as root in a disposable VM with the installed controller, NetworkManager, a
seat (seat0 with virtual terminals) and an SSH server, disconnected:

    host-network-smoke.py run             # everything that needs no reboot
    host-network-smoke.py arm-reboot      # keeps one change, leaves one waiting, and resets the VM
    host-network-smoke.py after-reboot    # what the reset must have left, then cleans up
    host-network-smoke.py purge DEB       # removes, purges and installs DEB, purges again, then cleans up
    host-network-smoke.py clean           # after a failure

Only the connection `host-smoke` on its own veth pair is edited; the VM's other
connections are compared before and after. The far end answers in a namespace, so
"cut" means that link. The users hostsmoke1 and hostsmoke2 are made and removed.

A process must sit at the VM to unlock, so clients run in login sessions on
virtual terminals 7 and 8, and one over SSH. A polkit rule stands in for the
password; the first refusal is checked without it. The password dialog itself,
and polkit forgetting the entry, need a person at a desktop.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ipc_client import exact, require  # noqa: E402
import lab_machine  # noqa: E402

SERVICE = "/usr/lib/mastervpn/mastervpn-service"
CONTROL = "/run/mastervpn/control.sock"
STATE = Path("/var/lib/mastervpn/host-network")
WORK = Path("/run/host-network-smoke")
PROGRAM = Path("/usr/local/lib/host-network-smoke")
RULE = Path("/etc/polkit-1/rules.d/10-host-network-smoke.rules")
LINK_UNIT = Path("/etc/systemd/system/host-network-smoke-link.service")
SAVED = Path("/var/lib/host-network-smoke.json")
USERS = ("hostsmoke1", "hostsmoke2")
NAME, LINK, PEER, SPACE = "host-smoke", "hsmoke0", "hsmoke1", "hostsmoke"
UUID = "5d0c1c0e-52b5-4d0e-9a1b-7f6f2d9b3a10"
# Settings from before the first edit; `clean` deletes the test's own, so a phase starts without any.
ORIGINAL = STATE / "original.json"
PROFILE_ID = "2b0f6c1e-7a34-4c0a-8d52-91c3e6a4f708"
# Behind the far end; reached only through the static route the test edits.
FAR, FAR_NET, GATEWAY, DEAD = "198.51.100.1", "198.51.100.0/24", "192.0.2.1", "192.0.2.99"
KEEP_SECONDS = 30

LINK_SERVICE = f"""[Unit]
Description=Test link of host-network-smoke.py
After=NetworkManager.service
Before=mastervpn.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -ec 'ip netns add {SPACE}; ip link add {LINK} type veth peer name {PEER} netns {SPACE}; \\
  ip -n {SPACE} address add {GATEWAY}/24 dev {PEER}; ip -n {SPACE} address add {FAR}/24 dev lo; \\
  ip -n {SPACE} link set lo up; ip -n {SPACE} link set {PEER} up; ip link set {LINK} up; \\
  for try in 1 2 3 4 5 6 7 8 9 10; do nmcli device set {LINK} managed yes && exit 0; sleep 1; done; exit 1'
ExecStop=-/bin/sh -c 'ip link del {LINK}; ip netns del {SPACE}'

[Install]
WantedBy=multi-user.target
"""
RULE_TEXT = """polkit.addRule(function (action, subject) {
  if (action.id == "app.mastervpn.host-network" && subject.user.indexOf("hostsmoke") == 0) {
    return polkit.Result.YES;
  }
});
"""


def run(*command, check=True, stdin=None, timeout=60):
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def step(text):
    print(f"ok  {text}", flush=True)


def wait(done, seconds, what):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        found = done()
        if found:
            return found
        time.sleep(0.3)
    raise RuntimeError(f"{what}: not within {seconds} s")


# One process of a user, which sends what it is told until it is killed.

def ask(command):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(8)
        stream.connect(CONTROL)
        body = json.dumps({"protocolVersion": 39, "requestId": 7, "command": command}).encode()
        stream.sendall(struct.pack(">I", len(body)) + body)
        length = struct.unpack(">I", exact(stream, 4))[0]
        require(0 < length <= 131072, "Oversized response.")
        return json.loads(exact(stream, length))["result"]


def serve_client(path):
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        listener.listen(1)
        while True:
            stream, _ = listener.accept()
            with stream, stream.makefile("rw") as lines:
                command = json.loads(lines.readline())
                try:
                    answer = ask(command)
                except (OSError, RuntimeError, ValueError) as error:
                    answer = {"closed": str(error)}
                lines.write(json.dumps({"pid": os.getpid(), "answer": answer}) + "\n")


class Client:
    """`serve_client` as `user`, at a virtual terminal, over SSH, or in neither."""
    count = 0

    def __init__(self, user, terminal=None, ssh=False):
        Client.count += 1
        self.path = WORK / user / f"{Client.count}.sock"
        program = [sys.executable, "-I", str(PROGRAM / "host-network-smoke.py"), "client", str(self.path)]
        if terminal:
            run("systemd-run", "--quiet", "--collect", f"--uid={user}", "--property=PAMName=login",
                f"--property=TTYPath=/dev/tty{terminal}", "--property=StandardInput=tty-force",
                "--property=StandardOutput=journal", "--setenv=XDG_SESSION_TYPE=tty", *program)
        elif ssh:
            subprocess.Popen(["ssh", "-i", str(WORK / "key"), "-o", "StrictHostKeyChecking=no",
                              "-o", f"UserKnownHostsFile={WORK / 'known'}", "-o", "BatchMode=yes",
                              f"{user}@127.0.0.1", *program],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", *program])
        wait(self.path.exists, 20, f"The client of {user}")
        self.pid = None
        self.send({"type": "status"})

    def send(self, command):
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(15)
            stream.connect(str(self.path))
            with stream.makefile("rw") as lines:
                lines.write(json.dumps(command) + "\n")
                lines.flush()
                reply = json.loads(lines.readline())
        self.pid = reply["pid"]
        return reply["answer"]

    def host(self, kind, **fields):
        return self.send({"type": "hostNetwork", "request": {"type": kind, **fields}})

    def ok(self, kind, **fields):
        answer = self.host(kind, **fields)
        require("Ok" in answer, f"{kind} was refused: {answer}")
        return answer["Ok"]["data"]

    def refused(self, code, kind, **fields):
        answer = self.host(kind, **fields)
        require(answer == {"Err": code}, f"{kind}: expected {code}, got {answer}")

    def kill(self):
        os.kill(self.pid, signal.SIGKILL)

    def connection(self):
        found = [item for item in self.ok("state")["connections"] if item["id"] == UUID]
        require(len(found) == 1, "The test connection is not listed.")
        return found[0]

    def edited(self, **fields):
        values = self.connection()["ipv4"]["values"]
        return [{"id": UUID, "ipv4": {**values, **fields}, "ipv6": None}]

    def review(self, **fields):
        preview = self.ok("preview", connections=self.edited(**fields))
        require(preview["review"], f"No review: {preview['problems']}")
        return preview["review"]

    def apply(self, **fields):
        pending = self.ok("apply", review=self.review(**fields))["pending"]
        require(pending and 0 < pending["seconds"] <= KEEP_SECONDS, f"Not waiting to be kept: {pending}")
        return pending["id"]


# The test link.

def route(gateway=GATEWAY, metric=None):
    return {"destination": FAR_NET, "gateway": gateway, "metric": metric}


def reachable():
    return subprocess.run(["ping", "-c1", "-W1", FAR], stdout=subprocess.DEVNULL).returncode == 0


def saved_settings():
    keys = "ipv4.routes,ipv4.route-metric,ipv4.never-default,ipv4.dns,ipv4.dns-search,ipv4.ignore-auto-dns"
    return run("nmcli", "-g", keys, "connection", "show", UUID)


def other_connections():
    """Everything saved about the VM's own connections, without their secrets. One that NetworkManager
    made up for a card is none: it lies in /run and is another one after a reboot. netplan writes its own there."""
    listed = []
    for line in run("nmcli", "-g", "UUID,FILENAME", "connection", "show").splitlines():
        uuid, _, file = line.partition(":")
        if uuid != UUID and not (Path(file).is_relative_to("/run") and not Path(file).name.startswith("netplan-")):
            listed.append(uuid)
    stable = "connection,802-3-ethernet,ipv4,ipv6"
    return {uuid: "\n".join(line for line in run("nmcli", "-f", stable, "connection", "show", uuid).splitlines()
                            if not line.startswith("connection.timestamp")) for uuid in sorted(listed)}


def journal():
    return STATE / "pending.json"


def original_is_back(before, seconds, what):
    wait(lambda: not journal().exists() and saved_settings() == before and reachable(), seconds, what)


def private(path, mode):
    found = os.lstat(path)
    require(found.st_uid == 0 and stat.S_IMODE(found.st_mode) == mode, f"{path} is not root's alone.")


def prepare():
    require(os.geteuid() == 0, "Run as root in a disposable VM.")
    require(Path("/dev/tty7").exists(), "This VM has no virtual terminals.")
    require(status()["connection"]["phase"] == "disconnected", "Disconnect first.")
    require(not journal().exists(), "A change waits to be kept.")
    if ORIGINAL.exists():
        only_the_labs_originals()
        raise RuntimeError(f"{ORIGINAL} is left of an earlier run: `clean` deletes it.")
    require("hostNetwork" in status()["supportedFeatures"], "The controller does not offer hostNetwork.")
    WORK.mkdir(mode=0o755)
    PROGRAM.mkdir(parents=True)
    for name in ("host-network-smoke.py", "ipc_client.py", "lab_machine.py"):
        shutil.copyfile(Path(__file__).resolve().parent / name, PROGRAM / name)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(WORK / "key"))
    for user in USERS:
        run("useradd", "--create-home", "--shell", "/bin/bash", user)
        entry = pwd.getpwnam(user)
        (WORK / user).mkdir()
        os.chown(WORK / user, entry.pw_uid, entry.pw_gid)
        keys = Path(entry.pw_dir) / ".ssh"
        run("install", "-d", "-m0700", "-o", user, "-g", user, str(keys))
        run("install", "-m0600", "-o", user, "-g", user, str(WORK / "key.pub"), str(keys / "authorized_keys"))
    LINK_UNIT.write_text(LINK_SERVICE)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", LINK_UNIT.name)
    run("nmcli", "connection", "add", "type", "ethernet", "con-name", NAME, "ifname", LINK, "connection.uuid", UUID,
        "ipv4.method", "manual", "ipv4.addresses", "192.0.2.10/24", "ipv4.never-default", "yes",
        "ipv4.routes", f"{FAR_NET} {GATEWAY}", "ipv6.method", "disabled")
    run("nmcli", "connection", "up", UUID)
    wait(reachable, 15, "The test link")


def only_the_labs_originals():
    """The file is the only copy of what its connections were like: it is not the lab's to delete
    unless it holds the test connection alone."""
    if not ORIGINAL.exists():
        return
    try:
        saved = json.loads(ORIGINAL.read_text())["connections"]
        others = [f"{entry['name']} ({key})" for key, entry in saved.items() if (key, entry["name"]) != (UUID, NAME)]
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise RuntimeError(f"{ORIGINAL} cannot be read ({error!r}). Nothing was cleaned; look at it first.") from error
    require(not others, f"{ORIGINAL} holds the original settings of connections that are not this test's: {', '.join(others)}. "
                        f"Nothing was changed. Undo those edits with `{SERVICE} restore-host-network`.")


def clean():
    """Refuses while somebody else's originals are there. Then best effort: every step runs whatever
    the ones before it did."""
    only_the_labs_originals()
    for user in USERS:
        run("loginctl", "terminate-user", user, check=False)
        run("pkill", "-KILL", "-u", user, check=False)
    run("chvt", "1", check=False)
    run("nmcli", "connection", "delete", UUID, check=False)
    run("systemctl", "disable", "--now", LINK_UNIT.name, check=False)
    for path in (LINK_UNIT, RULE, SAVED, ORIGINAL):
        path.unlink(missing_ok=True)
    run("systemctl", "daemon-reload", check=False)
    for user in USERS:
        run("userdel", "--remove", user, check=False)
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(PROGRAM, ignore_errors=True)


def status():
    answer = ask({"type": "status"})
    require("Ok" in answer, f"Status: {answer}")
    return answer["Ok"]["data"]


def controller_is_back():
    def ready():
        try:
            return "hostNetwork" in status()["supportedFeatures"]
        except (OSError, RuntimeError):
            return False
    wait(ready, 30, "The controller")


def at_terminal(user, terminal):
    run("chvt", str(terminal))
    client = Client(user, terminal=terminal)
    # The login takes the terminal over; make sure that it is the active one.
    run("chvt", str(terminal))

    def seated():
        session = run("loginctl", "show-user", user, "--property=Display", "--value", check=False).strip()
        state = run("loginctl", "show-session", session, "-pActive", "-pRemote", "-pClass", check=False).split()
        return {"Active=yes", "Remote=no", "Class=user"} <= set(state)
    wait(seated, 10, f"An active local session of {user}")
    return client


# The checks.

def check_authorization():
    first = at_terminal(USERS[0], 7)
    first.refused("locked", "state")
    first.refused("locked", "preview", connections=[])
    first.refused("locked", "restoreOriginal")
    first.refused("administratorRequired", "unlock")
    step("refused without an unlock, and without an administrator")

    RULE.write_text(RULE_TEXT)
    RULE.chmod(0o644)
    time.sleep(2)  # polkit reads its rules again.
    over_ssh = Client(USERS[0], ssh=True)
    over_ssh.refused("administratorRequired", "unlock")
    over_ssh.kill()
    detached = Client(USERS[1])
    detached.refused("administratorRequired", "unlock")
    step("refused from SSH and without a session, although polkit says yes")

    require(first.ok("unlock")["unlockedSeconds"] == 300, "The unlock is not five minutes.")
    detached.refused("locked", "state")
    detached.kill()
    sibling = Client(USERS[0])
    sibling.refused("locked", "state")
    sibling.refused("locked", "keep", change=UUID)
    sibling.kill()
    step("an unlock serves neither a second user nor the same user's other process")

    second = at_terminal(USERS[1], 8)
    first.refused("locked", "state")
    second.refused("locked", "state")
    second.kill()
    run("chvt", "7")
    first.refused("locked", "state")
    step("leaving the session ends the unlock")

    first.ok("unlock")
    first.ok("lock")
    first.refused("locked", "state")
    first.ok("unlock")
    step("Lock ends it")
    return first


def check_validation(client):
    refused = {
        "invalid": [route("not-an-address")], "defaultRoute": [{**route(), "destination": "0.0.0.0/0"}],
        "reserved": [{**route(), "destination": "224.0.0.0/8"}], "notOnLink": [route("203.0.113.9")],
        "duplicate": [route(), route()],
    }
    for reason, routes in refused.items():
        preview = client.ok("preview", connections=client.edited(routes=routes))
        require(not preview["review"] and reason in [item["reason"] for item in preview["problems"]],
                f"Expected {reason}: {preview}")
    client.refused("staleReview", "apply", review=UUID)
    step("invalid routes and an unknown review are refused")


def check_changes(client, before):
    review = client.review(routes=[route(metric=77)])
    run("nmcli", "connection", "modify", UUID, "ipv4.dns-search", "example.test")
    client.refused("staleReview", "apply", review=review)
    client.refused("staleReview", "apply", review=review)
    run("nmcli", "connection", "modify", UUID, "ipv4.dns-search", "")
    require(saved_settings() == before, "The test connection was not put back.")
    step("a connection that changed after the review is left alone")

    change = client.apply(routes=[route(metric=77)], dnsServers=["203.0.113.53"], searchDomains=["example.com"])
    private(STATE, 0o700)
    private(journal(), 0o600)
    private(ORIGINAL, 0o600)
    require(list(json.loads(ORIGINAL.read_text())["connections"]) == [UUID], "The originals hold a connection nobody edited.")
    require("metric 77" in run("ip", "route", "show", FAR_NET), "The route is not in use.")
    require("203.0.113.53" in run("resolvectl", "dns", LINK), "The DNS server is not in use.")
    client.refused("hostChangePending", "apply", review=client.review(routes=[route(metric=78)]))
    client.refused("staleReview", "keep", change=UUID)
    client.ok("revert", change=change)
    original_is_back(before, 10, "Revert")
    wait(lambda: not ORIGINAL.exists(), 5, "Forgetting the originals of a reverted change")
    step("a change is in use at once, holds off a second one, and reverts on request")


def check_memory(client, before):
    """A user's changes in memory alone, which NetworkManager marks as unsaved, during the 30 s."""
    change = client.apply(routes=[route(metric=77)])
    run("nmcli", "connection", "modify", "--temporary", UUID, "ipv4.dhcp-timeout", "20")
    client.ok("revert", change=change)
    original_is_back(before, 10, "Revert with another setting changed in memory")
    require(client.ok("state")["notRestored"] == [], "A reverted connection was named as not restored.")
    run("nmcli", "connection", "modify", UUID, "ipv4.dhcp-timeout", "0")
    step("a change reverts though another setting was changed in memory")

    change = client.apply(routes=[route(metric=77)])
    run("nmcli", "connection", "modify", "--temporary", UUID, "ipv4.routes", f"{FAR_NET} {GATEWAY} 78")
    client.ok("revert", change=change)
    wait(lambda: not journal().exists(), 10, "The end of a change that cannot be reverted")
    state = client.ok("state")
    require(state["notRestored"] == [NAME] and state["pending"] is None, f"Not named as not restored: {state}")
    # Any change that is saved writes what memory holds to disk.
    run("nmcli", "connection", "modify", UUID, "ipv4.dhcp-timeout", "0")
    run(SERVICE, "restore-host-network")
    original_is_back(before, 5, "restore-host-network once the connection is saved")
    step("one whose settings were changed again in memory is named, and its original stays for a restore")


def check_cut(client, before):
    client.apply(routes=[route(DEAD)])
    require(not reachable(), "The change did not cut the test link.")
    started = time.monotonic()
    client.kill()
    original_is_back(before, KEEP_SECONDS + 15, "The revert after the app was killed")
    step(f"a cut link came back {time.monotonic() - started:.0f} s after the app was killed")

    client = at_terminal(USERS[0], 7)
    client.refused("locked", "state")
    for stop, how in ((("restart", "mastervpn"), "restart"),
                      (("kill", "--signal=KILL", "mastervpn"), "crash")):
        client.ok("unlock")
        client.apply(routes=[route(DEAD)])
        run("systemctl", *stop)
        controller_is_back()
        original_is_back(before, 20, f"The revert after a {how}")
        client.refused("locked", "state")
        step(f"a {how} in the 30 s reverts the change and ends the unlock")
    client.ok("unlock")
    return client


def check_session(client, before):
    key = run("wg", "genkey").strip()
    peer = run("wg", "pubkey", stdin=run("wg", "genkey")).strip()
    profile = (f"[Interface]\nPrivateKey = {key}\nAddress = 10.99.0.2/32\nDNS = 10.99.0.1\n\n[Peer]\nPublicKey = {peer}\n"
               "AllowedIPs = 10.99.0.0/24\nEndpoint = 203.0.113.7:51820\n")
    connect = {"type": "connect", "profileId": PROFILE_ID, "profileRevision": 1, "source": profile, "allowLan": True,
               "destinations": None, "otherVpns": [], "domains": None, "dns": None}
    change = client.apply(routes=[route(metric=77)])
    answer = ask(connect)
    require(answer == {"Err": "hostChangePending"}, f"Connect did not wait for the change: {answer}")
    client.ok("revert", change=change)
    wait(lambda: not journal().exists(), 10, "Revert")

    # A kept change, so that restoring the original has something to change.
    client.ok("keep", change=client.apply(metric=500))
    kept = saved_settings()
    review = client.review(routes=[route(metric=77)])
    time.sleep(0.6)  # The controller takes one Connect per 500 ms.
    answer = ask(connect)
    require("Ok" in answer, f"Connect: {answer}")
    try:
        wait(lambda: status()["connection"]["phase"] not in ("disconnected", "preparing"), 20, "Connect")
        client.refused("busy", "apply", review=review)
        client.refused("busy", "restoreOriginal")
        require(saved_settings() == kept, "A refused restore changed the connection.")
    finally:
        session = status()["connection"]["session"]
        if session:
            ask({"type": "disconnect", "sessionId": session["id"]})
        wait(lambda: status()["connection"]["phase"] == "disconnected", 60, "Disconnect")
    step("Connect waits for a change, and no change is made beside a session")

    client.ok("keep", change=client.ok("restoreOriginal")["pending"]["id"])
    require(saved_settings() == before, "The original was not restored after the session.")
    require(client.ok("restoreOriginal")["pending"] is None, "Restoring the original twice left a change waiting.")
    step("restoring what is already original changes nothing")


def check_keep_and_restore(client, before):
    change = client.apply(routes=[route(metric=77)], metric=500)
    client.ok("keep", change=change)
    time.sleep(KEEP_SECONDS + 3)
    require("metric 77" in run("ip", "route", "show", FAR_NET) and not journal().exists(), "The change was not kept.")
    kept = saved_settings()
    step("a kept change stays")

    change = client.ok("restoreOriginal")["pending"]["id"]
    require(saved_settings() == before, "The original was not restored.")
    client.ok("revert", change=change)
    wait(lambda: saved_settings() == kept and not journal().exists(), 10, "Reverting the restore")
    print(run(SERVICE, "restore-host-network").strip())
    original_is_back(before, 5, "restore-host-network")
    step("the original is restored from the app and from a root terminal")

    kept_change = client.apply(routes=[route(metric=77)])
    client.ok("keep", change=kept_change)
    run("systemctl", "stop", "mastervpn")
    run(SERVICE, "restore-host-network")
    run("systemctl", "start", "mastervpn")
    controller_is_back()
    require(saved_settings() == before and reachable(), "The original was not restored without a controller.")
    step("and with no controller running")


def check_logs(since):
    text = run("journalctl", "-u", "mastervpn", "--since", f"@{since}", "-o", "cat")
    for word in ("Applied", "Kept", "Reverted", "Restored"):
        require(f"{word} " in text, f"The log misses {word}.")
    lines = [line for line in text.splitlines() if "host-network" in line]
    for value in (NAME, FAR, "198.51.100", DEAD, "203.0.113.53", "example.com"):
        require(not any(value in line for line in lines), f"The log repeats {value}.")
    step("the log names connections by UUID and changes by kind only")


def run_all():
    since = int(time.time())
    prepare()
    others, before = other_connections(), saved_settings()
    client = check_authorization()
    check_validation(client)
    check_changes(client, before)
    check_memory(client, before)
    client = check_cut(client, before)
    check_session(client, before)
    check_keep_and_restore(client, before)
    check_logs(since)
    require(other_connections() == others, "Another connection of this VM changed.")
    step("no other connection changed")
    clean()


def keep_one_change():
    prepare()
    RULE.write_text(RULE_TEXT)
    RULE.chmod(0o644)
    time.sleep(2)
    before = saved_settings()
    client = at_terminal(USERS[0], 7)
    client.ok("unlock")
    client.ok("keep", change=client.apply(metric=500))
    return client, before, saved_settings()


def arm_reboot():
    client, before, kept = keep_one_change()
    SAVED.write_text(json.dumps({"before": before, "kept": kept, "others": other_connections()}))
    run("sync")
    client.apply(routes=[route(DEAD)])
    require(journal().exists() and not reachable(), "No change is waiting.")
    print("Resetting the VM. Then: host-network-smoke.py after-reboot", flush=True)
    # Without stopping services: only the journal can revert.
    run("systemctl", "reboot", "--force", "--force")


def purge(archive):
    archive = Path(archive).resolve(strict=True)
    package = run("dpkg-query", "--search", SERVICE).split(":")[0]
    client, before, kept = keep_one_change()
    others = other_connections()
    client.apply(routes=[route(DEAD)])
    waiting = journal().read_text()
    run("systemctl", "stop", "mastervpn")
    require(saved_settings() == kept and not journal().exists(), "Stopping the controller did not revert the change.")
    # As a controller that crashed would leave it.
    run("nmcli", "connection", "modify", UUID, "ipv4.routes", f"{FAR_NET} {DEAD}")
    run("nmcli", "connection", "up", UUID)
    journal().write_text(waiting)
    journal().chmod(0o600)
    require(not reachable(), "The change did not cut the test link.")

    print(run("dpkg", "--remove", package, timeout=180).strip())
    wait(lambda: saved_settings() == kept and reachable() and not journal().exists(), 5, "The revert by the removal")
    step("removal reverts the change nobody kept and leaves the kept one")
    said = run("dpkg", "--purge", package, timeout=180)
    require([str(STATE) in line and "install MasterVPN again" in line for line in said.splitlines()].count(True) == 1,
            f"Purge did not say once where the originals are: {said}")
    require(saved_settings() == kept and reachable(), "Purge changed the kept edit.")
    require(list(STATE.parent.iterdir()) == [STATE] and [path.name for path in STATE.iterdir()] == [ORIGINAL.name],
            "Purge did not leave the originals alone.")
    private(STATE, 0o700)
    private(ORIGINAL, 0o600)
    step("purge leaves the kept edit and its originals, and says where they are")

    run("dpkg", "--install", str(archive), timeout=180)
    controller_is_back()
    require(saved_settings() == kept, "Installing the package changed the kept edit.")
    print(run(SERVICE, "restore-host-network").strip())
    original_is_back(before, 5, "restore-host-network")
    step("a new installation undoes the edit from them")
    said = run("dpkg", "--purge", package, timeout=180)
    left = sorted(map(str, STATE.parent.rglob("*")))
    require(str(STATE) not in said and not STATE.parent.exists(), f"The second purge left {left}: {said}")
    require(saved_settings() == before, "The second purge changed the connection.")
    require(other_connections() == others, "Another connection of this VM changed.")
    step("a purge with nothing to undo leaves nothing")
    clean()


def after_reboot():
    saved = json.loads(SAVED.read_text())
    controller_is_back()
    wait(lambda: not journal().exists() and saved_settings() == saved["kept"] and reachable(), 60,
         "The revert after the reset")
    step("the reset reverted the waiting change and left the kept one")
    said = run(SERVICE, "restore-host-network").strip()
    print(said)
    original_is_back(saved["before"], 5, "restore-host-network")
    # Connections that NetworkManager made up before the reset are gone, but nobody edited them.
    require("Not restored" not in said and not ORIGINAL.exists(), "A connection nobody edited keeps the originals.")
    require(other_connections() == saved["others"], "Another connection of this VM changed.")
    step("the original is restored after the reset")
    clean()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("phase", choices=("run", "arm-reboot", "after-reboot", "purge", "clean", "client"))
    parser.add_argument("path", nargs="?", metavar="DEB", help="the package that `purge` installs again")
    options = parser.parse_args()
    if options.phase == "client":
        serve_client(options.path)
        return
    lab_machine.require_vm(__file__)
    if options.phase == "purge":
        if not options.path:
            parser.error("purge needs the package to install again")
        purge(options.path)
        print("done")
    else:
        phases = {"run": run_all, "arm-reboot": arm_reboot, "after-reboot": after_reboot, "clean": clean}
        phases[options.phase]()
        print("done")


if __name__ == "__main__":
    main()
