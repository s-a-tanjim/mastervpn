"""AnyConnect on Windows, for remote-access-smoke.py; `lab` holds that runner's names.

What only this protocol has: the bundled helper, a service under an account of its own
(MasterVPNOpenConnect), and what a server can ask, push or force. The servers are those of
remote-access-peer.sh: ocserv, and anyconnect-sso-peer.py for a password without a network device, for
refusals, for the browser sign-in and for compression nobody asked for. Traffic, routing, DNS and
recovery are the runner's cases for every protocol. GlobalProtect and Fortinet have no free server.

The case `confinement` runs reach.c with a copy of the running helper's own token, restrictions
included, from its own path and from the path of the helper's program. It proves what Windows does with
that account and that path, not with the helper's process: its job and mitigations are not in it."""
import contextlib
import functools
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import threading
import time

import browser
import reach
import sign_in_cases
import tokens
import wfp

PROTOCOLS = {"anyconnect", "anyconnect-cert"}
# As in ../linux/openconnect_cases.py and anyconnect-sso-peer.py.
MAIN, CERTIFICATE, SPLIT, HOSTILE, OTHER_NAME, GROUPS = 4440, 4442, 4443, 4444, 4445, 4446
SSO, REFUSING, PASSWORDS = 4447, 4450, 4452
PASSWORDS_INSIDE, PASSWORDS_NETWORK = "10.207.10.1", "10.207.10.0/24"
LOGIN, LOGIN_ADDRESS = "login.lab.test", "203.0.113.10"
SHARED = "/var/tmp/ra-peer/sso"
HELPER, PROGRAM, ADAPTER = "MasterVPNOpenConnect", "openconnect-helper.exe", "MasterVPN OpenConnect"
HELPER_SID = "S-1-5-80-1166542482-2928118301-2801507826-695346266-3300422865"
# WRITE RESTRICTED, among the accounts one of which must be allowed for a write.
WRITE_RESTRICTED = "S-1-5-33"
PRIVILEGE, UNWANTED = "SeChangeNotifyPrivilege", "SeImpersonatePrivilege"
BLOCK, PERMIT = "MasterVPN block all else of a VPN helper's account", "MasterVPN permit VPN server"
LAYERS = {f"FWPM_LAYER_ALE_AUTH_{kind}_{family}" for kind in ("CONNECT", "RECV_ACCEPT") for family in ("V4", "V6")}
LOG = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN", "service.log")
MOST_MTU, LEAST_MTU, IP_AND_ICMP = 1400, 1280, 28
# The helper finds a server dead 60 to 75 s after its last packet; or Windows gives the silent connection up first, some
# 20 s after a probe, and a new one 21 s later. With some room.
SILENCE_LIMIT = 90
# A port of the server where a program sends every datagram back.
ECHO_PORT = 5399
ECHO = ("import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        f"s.bind(('172.31.1.2', {ECHO_PORT})); all(s.sendto(*s.recvfrom(512)) for _ in iter(int, 1))")
# WINDOWS-BUILD.md's table: (group, property) -> whether it is ON.
MITIGATIONS = {("DynamicCode", "BlockDynamicCode"): True, ("ImageLoad", "BlockRemoteImageLoads"): True,
               ("ImageLoad", "BlockLowLabelImageLoads"): True, ("ImageLoad", "PreferSystem32"): True,
               ("ExtensionPoint", "DisableExtensionPoints"): True, ("ChildProcess", "DisallowChildProcessCreation"): False}


def anyconnect(lab, port=MAIN, sign_in="password", mtu=None, **more):
    """The server by the name in its certificate; it trusts the lab's CA unless told otherwise."""
    section = {"port": port, "signIn": sign_in, "caCertificates": [lab.pem("ca.pem")], **more}
    return lab.profile("AnyConnect", server=lab.NAME, mtu=mtu, openconnect={name: value for name, value in section.items() if value})


def certificate(lab):
    return anyconnect(lab, CERTIFICATE, "certificate", clientCertificate=lab.pem("client.pem"), clientKey=lab.pem("client.key"))


def lacks(status):
    """Why the installed service cannot connect AnyConnect, or None."""
    if "AnyConnect" in status["supportedProtocols"]:
        return None
    reasons = [entry["reason"] for entry in status.get("unavailableProtocols", []) if entry["protocol"] == "AnyConnect"]
    return f"the installed service does not offer AnyConnect ({json.dumps(reasons[0]) if reasons else 'no reason given'})"


# What the evidence says.

def service_state(text):
    """(state, process id) in the output of `sc queryex`; ("MISSING", 0) without such a service."""
    if re.search(r"\b1060\b", text):
        return "MISSING", 0
    state, pid = re.search(r"STATE\s*:\s*\d+\s+(\w+)", text), re.search(r"PID\s*:\s*(\d+)", text)
    if not state:
        raise ValueError(f"the answer of sc is not understood: {text.strip()[:200]!r}")
    return state[1], int(pid[1]) if pid else 0


def privileges(text):
    """The privileges in the output of `sc qprivs`."""
    return re.findall(r"\bSe\w+Privilege\b", text)


def mitigation_faults(text):
    """What differs from MITIGATIONS in lines of `GROUP.PROPERTY=VALUE`."""
    values = {tuple(name.split(".", 1)): value.strip().upper() for name, _, value in
              (line.strip().partition("=") for line in text.splitlines()) if name.count(".") == 1}
    faults = []
    for key, wanted in MITIGATIONS.items():
        if key not in values:
            faults.append(f"{'.'.join(key)} is not listed (of {key[0]}: {sorted(name for group, name in values if group == key[0])})")
        elif (values[key] == "ON") != wanted:
            faults.append(f"{'.'.join(key)} is {values[key]}, expected {'ON' if wanted else 'not ON'}")
    return faults


def to_the_server(packets, server):
    """(protocol, port) of what Capture saw go to the server, without the harness's own SSH."""
    return {(protocol, port) for address, protocol, port in packets if address == server} - {("tcp", 22)}


# The lab.

def submissions(lab):
    """What the forms of the servers on REFUSING and PASSWORDS brought them since the last look."""
    text = lab.server(f"sudo sh -c 'cat {SHARED}/submitted 2>/dev/null; rm -f {SHARED}/submitted'")
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def expect_one(lab, what, most=1, **fields):
    """The server got the sign-in once (or, where openconnect repeats a request that got no answer, `most` times)."""
    given = submissions(lab)
    lab.expect(1 <= len(given) <= most, f"{what}: the server saw {len(given)} sign-ins, expected {'1' if most == 1 else f'1 to {most}'}")
    for one in given:
        lab.expect(all(one["fields"].get(name) == value for name, value in fields.items()), f"{what}: the server was sent {one['fields']}")
    print(f"    {what}: {len(given)} sign-in(s) at the server", flush=True)


def log_size():
    return LOG.stat().st_size if LOG.exists() else 0


def log_since(size):
    """What the service has logged since then; all of it if the file was begun anew meanwhile."""
    data = LOG.read_bytes()
    return data[size if len(data) >= size else 0:].decode("utf-8", "replace")


def helper(lab):
    return service_state(lab.run("sc", "queryex", HELPER))


def running_helper(lab):
    state, pid = helper(lab)
    lab.expect(state == "RUNNING" and pid, f"the service {HELPER} is {state} during a session")
    return pid


def alive(lab, pid):
    return PROGRAM in lab.run("tasklist", "/FI", f"PID eq {pid}", "/NH").lower()


def leftovers(lab):
    """What a session with the helper must have removed; the adapter is among the runner's own."""
    state, pid = helper(lab)
    return [] if state in ("STOPPED", "MISSING") else [f"the service {HELPER} is {state}, process {pid}"]


def pings(lab, address, size=32, whole=False):
    """Whether one ping of `size` bytes is answered; `whole`: it may not be cut in pieces."""
    code, text = lab.run_status("ping", "-n", "1", "-w", "2000", "-l", str(size), *(["-f"] if whole else []), address)
    return code == 0 and "TTL=" in text


def ping_until(lab, address, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if pings(lab, address):
            return True
        time.sleep(1)
    return False


def tries(lab, token, targets, program=None):
    """{target: reached} by reach.c, or the copy of it at `program`, under this token; None is this process's own."""
    program = program or reach.program()
    if token is None:
        status = lab.run_status(str(program), *targets, timeout=60)[0]
    else:
        status = tokens.run(token, [str(program), *targets], program.parent, 60)
    result = reach.outcome(status, targets)
    lab.expect(result is not None, f"{program.name} did not run as that account, so nothing is proven: "
                                   f"{'no end after 60 s' if status is None else f'status {status:#x}'}")
    return result


@contextlib.contextmanager
def loopback():
    """A TCP and a UDP target on this computer, which every account must reach."""
    def answer():
        while True:
            try:
                echo.sendto(*echo.recvfrom(512))
            except ConnectionResetError:  # The one who asked is gone.
                continue
            except OSError:
                return

    with socket.create_server(("127.0.0.1", 0)) as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo:
        echo.bind(("127.0.0.1", 0))
        threading.Thread(target=answer, daemon=True).start()
        yield [f"tcp:127.0.0.1:{listener.getsockname()[1]}", f"udp:127.0.0.1:{echo.getsockname()[1]}"]


@contextlib.contextmanager
def helper_token(lab):
    """A copy of the running helper's token, once it is seen to be the confined account's."""
    with tokens.process_token(running_helper(lab)) as token:
        account = tokens.identity(token)
        lab.expect(account.user == HELPER_SID, f"the helper runs as {account.user}, expected {HELPER_SID}")
        lab.expect({HELPER_SID, WRITE_RESTRICTED} <= set(account.restricting), f"the helper's token is not write-restricted: {account}")
        yield token


@contextlib.contextmanager
def in_place_of(installed, program):
    """A copy of `program` at the path `installed`, by which the guard knows the helper's program. Windows lets a running
    program be renamed, and the service looks at the file only when it starts the helper."""
    kept, copy = installed.with_suffix(".kept"), installed.with_suffix(".probe")
    restore = f'move /y "{kept}" "{installed}"'
    if kept.exists():
        raise RuntimeError(f"an earlier run left the helper's program renamed; restore it: {restore}")
    try:
        shutil.copyfile(program, copy)
        os.replace(installed, kept)
        try:
            os.replace(copy, installed)
            yield installed
        finally:
            # Windows may hold a program for a moment after its end.
            deadline = time.monotonic() + 10
            while kept.exists():
                try:
                    os.replace(kept, installed)
                except OSError as error:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"the helper's program was not put back ({error}); restore it: {restore}") from error
                    time.sleep(0.2)
    finally:
        copy.unlink(missing_ok=True)


def works(lab):
    inside = lab.fetch(lab.INSIDE)
    lab.expect(inside == "hello through remote access", f"inside page: {inside}")


def done(lab):
    final = lab.disconnect()
    lab.expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(2)
    left = lab.leftovers()
    lab.expect(not left, f"left behind: {left}")


# The cases. The names are those of ../linux/openconnect_cases.py where it has the case.

def case_helper(lab, case):
    """During a session the helper runs under its own account with the mitigations it sets itself, and four filters keep
    that account to its server; after Disconnect its service is stopped and the adapter gone."""
    lab.connected(case, ["10.200.0.0/24"])
    works(lab)
    pid = running_helper(lab)
    with helper_token(lab):
        print(f"    process {pid} runs as {HELPER_SID}")
    filters = lab.filters()
    blocks, permits = wfp.named(filters, BLOCK), wfp.named(filters, PERMIT)
    found = sorted((one.layer, one.action) for one in blocks)
    lab.expect(found == [(layer, "FWP_ACTION_BLOCK") for layer in sorted(LAYERS)], f"expected four filters {BLOCK!r}, found {found}")
    found = [(one.layer, one.action) for one in permits]
    lab.expect(found == [("FWPM_LAYER_ALE_AUTH_CONNECT_V4", "FWP_ACTION_PERMIT")], f"expected one permit for the server, found {found}")
    named = sum(HELPER_SID in one.conditions for one in blocks + permits)
    print(f"    four blocks and one permit; netsh shows the account's SID in {named} of the five")
    listed = lab.powershell(f"$m = Get-ProcessMitigation -Id {pid}; foreach ($g in 'DynamicCode','ImageLoad','ExtensionPoint','ChildProcess') "
                            "{ $m.$g.PSObject.Properties | ForEach-Object { \"$g.$($_.Name)=$($_.Value)\" } }")
    faults = mitigation_faults(listed)
    lab.expect(not faults, f"process mitigations: {faults}")
    print("    mitigations as in WINDOWS-BUILD.md")
    done(lab)
    lab.expect(helper(lab)[0] == "STOPPED" and not alive(lab, pid), f"after disconnect the helper is {helper(lab)}")
    print(f"    after disconnect: {HELPER} STOPPED, no adapter {ADAPTER!r}")


def case_confinement(lab, case):
    """In split routing a program with the helper's token reaches loopback alone: no other address, not the server's own
    port, nothing inside the tunnel, over TCP or UDP. From the path of the helper's program it also reaches the server's
    port, and still nothing else. An ordinary user reaches all of that but port 53."""
    other, own, echo, dns = "tcp:203.0.113.10:80", f"tcp:{lab.SERVER}:{MAIN}", f"udp:{lab.SERVER}:{ECHO_PORT}", f"udp:{lab.OWN_DNS}:53"
    inside = f"tcp:{lab.RESOLVER}:8080"
    with lab.lab_user() as password, tokens.owned(tokens.log_on(lab.LAB_USER, password)) as user, loopback() as here:
        lab.server(f"sudo systemctl stop ra-echo 2>/dev/null; sudo systemd-run --quiet --unit=ra-echo python3 -c \"{ECHO}\"")
        try:
            time.sleep(1)
            outside = [*here, other, own, echo, dns]
            before = tries(lab, None, outside)
            missed = [target for target, reached in before.items() if not reached]
            lab.expect(not missed, f"without a session LocalSystem does not reach {', '.join(missed)}, so nothing is proven")
            lab.connected(case, ["10.200.0.0/24"])
            works(lab)
            targets = [*outside, inside]
            ordinary = tries(lab, user, targets)
            lab.expect(all(reached for target, reached in ordinary.items() if target != dns),
                       f"during the session an ordinary user does not reach what is not protected: {ordinary}")
            with helper_token(lab) as token:
                print(f"    the helper's token: {HELPER_SID}, writes restricted to {', '.join(tokens.identity(token).restricting)}")
                confined = tries(lab, token, targets)
                installed = Path(lab.powershell(f"(Get-Process -Id {running_helper(lab)}).Path").strip())
                lab.expect(installed.name.lower() == PROGRAM, f"the helper's program is {installed}, expected {PROGRAM}")
                with in_place_of(installed, reach.program()) as program:
                    permitted = tries(lab, token, targets, program)
            for found, what, allowed in ((confined, "from its own path", here), (permitted, "from the path of the helper's program", [*here, own])):
                missed = [target for target in allowed if not found[target]]
                lab.expect(not missed, f"{what} the helper's account does not reach {missed}, so a failure elsewhere proves nothing")
                free = [target for target in targets if found[target] and target not in allowed]
                lab.expect(not free, f"{what} the helper's account reached {free}")
                print(f"    as {HELPER} {what}: {', '.join(allowed)}; blocked: {', '.join(target for target in targets if target not in allowed)}")
            print(f"    as {lab.LAB_USER}: all of them" + ("" if ordinary[dns] else "; port 53 is blocked for every program"))
        finally:
            lab.server("sudo systemctl stop ra-echo", check=False)
    done(lab)


def case_mtu(lab, case):
    """The largest packet that fits the adapter passes whole, one byte more does not; the adapter has the pushed DNS
    server alone; and a profile's smaller MTU is the adapter's."""
    for mtu in (None, 1300):
        lab.connected(case, ["10.200.0.0/24"], source=anyconnect(lab, mtu=mtu))
        text = lab.powershell(f"(Get-NetIPInterface -InterfaceAlias '{ADAPTER}' -AddressFamily IPv4).NlMtu").strip()
        lab.expect(text.isdigit(), f"no MTU of {ADAPTER!r}: {text[:200]}")
        size = int(text)
        lab.expect(LEAST_MTU <= size <= (mtu or MOST_MTU), f"the adapter's MTU is {size}, expected {LEAST_MTU} to {mtu or MOST_MTU}")
        most = size - IP_AND_ICMP
        lab.expect(pings(lab, lab.RESOLVER, most, True), f"MTU {size}: a ping of {most} bytes got no answer")
        lab.expect(not pings(lab, lab.RESOLVER, most + 1, True), f"MTU {size}: a ping of {most + 1} bytes passed whole")
        servers = lab.powershell(f"(Get-DnsClientServerAddress -InterfaceAlias '{ADAPTER}' -AddressFamily IPv4).ServerAddresses").split()
        lab.expect(servers == [lab.RESOLVER], f"the adapter's DNS servers: {servers}, expected {lab.RESOLVER} alone")
        print(f"    profile's MTU {mtu}: adapter {size}, ping -f -l {most} passes, {most + 1} does not; DNS {servers[0]}")
        done(lab)


def case_group(lab, case):
    """The profile's group is the one the server uses, and one the user is not in is refused."""
    lab.connected(case, ["10.200.0.0/24"], source=anyconnect(lab, GROUPS, authGroup="staff"))
    address = lab.powershell(f"(Get-NetIPAddress -InterfaceAlias '{ADAPTER}' -AddressFamily IPv4).IPAddress").strip()
    lab.expect(address.startswith("10.207.8."), f"not the group's network: {address[:200]}")
    works(lab)
    done(lab)
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, GROUPS, authGroup="admins"))


def case_tls_only(lab, case):
    """A session is TLS to the server's one port, whether the server offers DTLS on UDP 443 or on another port, and also
    when the profile allows DTLS, which the bundled helper does not use."""
    for port, dtls in ((MAIN, False), (SPLIT, False), (MAIN, True)):
        what = f"port {port}" + (", DTLS allowed" if dtls else "")
        with lab.Capture() as capture:
            lab.connected(case, lab.everything_but_lan(), source=anyconnect(lab, port, dtls=dtls), allow_lan=True)
            works(lab)
            page = lab.fetch(lab.INTERNET)
            lab.expect(page.startswith("exit=10.207."), f"{what}: the internet page {page!r} is not through the tunnel")
            time.sleep(3)
            seen = to_the_server(capture.stop(), lab.SERVER)
        lab.expect(seen == {("tcp", port)}, f"{what}: sent to the server: {sorted(seen)}, expected TCP {port} alone")
        print(f"    {what}: TCP {port} alone")
        done(lab)


def case_hostile_pushes(lab, case):
    """Hundreds of routes, everything, the server's own address left out, a name too long, and a banner: nothing changes
    but what the user selected."""
    size = log_size()
    lab.connected(case, ["10.200.0.0/24"], source=anyconnect(lab, HOSTILE))
    works(lab)
    lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the server's routes were applied")
    routes = lab.powershell("(Get-NetRoute -AddressFamily IPv4).DestinationPrefix").split()
    lab.expect(routes and not [route for route in routes if route.startswith("10.99.")], "the server's routes are in the routing table")
    lab.expect("hostile-banner" not in log_since(size), "the server's banner is in the log")
    done(lab)


def case_system_trust(lab, case):
    """Without a CA in the profile Windows' own trusted roots decide: the lab's CA is refused while it is not among them.
    A certificate for another name is refused even with the profile's CA."""
    lab.trust("off")
    try:
        lab.refused_with(case, "certificateRejected", source=anyconnect(lab, caCertificates=None))
    finally:
        lab.trust("on")
    lab.connected(case, ["10.200.0.0/24"], source=anyconnect(lab, caCertificates=None))
    works(lab)
    done(lab)
    lab.refused_with(case, "certificateRejected", source=anyconnect(lab, OTHER_NAME))


def case_refused_once(lab, case):
    """A wrong password reaches the server once, and so does a right one the server then refuses, whatever it says: words
    that stand for a lost connection, nothing at all, a closed connection. One silent straight after TLS is asked once."""
    submissions(lab)
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, PASSWORDS), password=lab.WRONG)
    expect_one(lab, "wrong password", password=lab.WRONG)
    # openconnect itself posts a form again whose connection closed without an answer.
    for path, most in (("cookie", 1), ("session", 1), ("unreachable", 1), ("tls", 1), ("silent", 1), ("dropped", 2)):
        lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, REFUSING, path=path))
        expect_one(lab, path, most, password=lab.PASSWORD)
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, REFUSING, path="mute"))
    expect_one(lab, "silent after TLS")


def reconnecting_after(lab, limit):
    """Seconds until the session is shown to reconnect, None if it is `connected` all the time. The helper does that
    by itself: the guard stays as it is and no attempt is counted."""
    began = time.monotonic()
    while (waited := time.monotonic() - began) <= limit:
        current = lab.status()
        lab.expect(current["protection"] == "enforcing" and current["retryCount"] == 0 and current["phase"] in ("connected", "reconnecting"),
                   f"after {waited:.0f} s: phase {current['phase']} failure {current['failure']} protection {current['protection']} "
                   f"retry {current['retryCount']}")
        if current["phase"] == "reconnecting":
            return waited
        time.sleep(1)
    return None


def case_server_silent(lab, case):
    """An idle session stays connected. Once its server is silent it is shown to reconnect in time, with the guard in
    force, and the same helper process comes back without a sign-in."""
    lab.connected(case, lab.everything_but_lan(), allow_lan=True)
    own = lab.TUNNEL_PREFIX[case]
    lab.expect(lab.fetch(lab.INTERNET).startswith(own), "not through the tunnel before the outage")
    pid = running_helper(lab)
    lab.expect(reconnecting_after(lab, SILENCE_LIMIT) is None, "an idle session was taken for a lost one")
    lab.outage(SILENCE_LIMIT)
    waited = reconnecting_after(lab, SILENCE_LIMIT)
    lab.expect(waited is not None, f"still connected {SILENCE_LIMIT} s after the server fell silent")
    print(f"    reconnecting {waited:.0f} s after the server fell silent")
    leak = lab.fetch(lab.INTERNET, 3)
    lab.expect(not leak.startswith("exit=") or leak.startswith(own), f"traffic left outside the tunnel: {leak}")
    current = lab.wait({"connected", "failed"}, 180)
    lab.expect(current["phase"] == "connected" and current["retryCount"] == 0,
               f"no reconnect: {current['phase']} {current['failure']} retry {current['retryCount']}")
    lab.expect(running_helper(lab) == pid, "another helper process carries the session")
    lab.expect(lab.fetch(lab.INTERNET).startswith(own), "not through the tunnel after the outage")
    done(lab)


def case_server_restart(lab, case):
    """The server closes the connection and takes the old cookie: the same helper process comes back without a sign-in.
    ocserv starts again and has forgotten the cookie: nothing leaks, and the password signs in again."""
    submissions(lab)
    lab.connected(case, [PASSWORDS_NETWORK], source=anyconnect(lab, PASSWORDS))
    lab.expect(ping_until(lab, PASSWORDS_INSIDE, 15), "no traffic before the server hung up")
    pid = running_helper(lab)
    lab.peer("hang-up")
    time.sleep(2)
    lab.expect(ping_until(lab, PASSWORDS_INSIDE, 60), f"no traffic after the server hung up: {lab.status()['phase']} {lab.status()['failure']}")
    lab.expect(running_helper(lab) == pid, "another helper process carries the session")
    expect_one(lab, f"process {pid} before and after")
    done(lab)

    lab.connected(case, lab.everything_but_lan(), allow_lan=True)
    own = lab.TUNNEL_PREFIX[case]
    lab.expect(lab.fetch(lab.INTERNET).startswith(own), "not through the tunnel before the restart")
    lab.peer("ocserv main restart")
    deadline, page = time.time() + 180, ""
    while not (page.startswith(own) and lab.status()["phase"] == "connected"):
        page, current = lab.fetch(lab.INTERNET, 3), lab.status()
        lab.expect(not page.startswith("exit=") or page.startswith(own), f"traffic left outside the tunnel: {page}")
        lab.expect(current["protection"] != "off", "the guard was dropped")
        lab.expect(current["phase"] != "failed" and time.time() < deadline, f"no session again: {current['phase']} {current['failure']}")
        time.sleep(1)
    done(lab)


def case_compression_forced(lab, case):
    """A server that switches on compression nobody offered ends the attempt, or the session when it does so at a
    reconnect, after one sign-in: over TLS, for DTLS, and later on."""
    source = anyconnect(lab, PASSWORDS)
    submissions(lab)
    try:
        for form in ("cstp", "dtls"):
            lab.peer(f"compression {form}")
            lab.refused_with(case, "unsupportedConfiguration", source=source)
            expect_one(lab, form)
        lab.peer("compression off")
        lab.connected(case, [PASSWORDS_NETWORK], source=source)
        lab.expect(ping_until(lab, PASSWORDS_INSIDE, 15), "no traffic before the reconnect")
        lab.peer("compression cstp")
        lab.peer("hang-up")
        current = lab.wait({"failed", "disconnected"}, 90)
        lab.expect(current["failure"] == "unsupportedConfiguration", f"at a reconnect: failure {current['failure']}, expected unsupportedConfiguration")
        expect_one(lab, "reconnect")
    finally:
        lab.peer("compression off")
    done(lab)


def case_helper_crash(lab, case):
    """The service is killed: the helper goes with it at once, and the guard, the helper's own filters included, stays
    until Disconnect."""
    lab.connected(case, lab.everything_but_lan(), allow_lan=True)
    lab.expect(lab.fetch(lab.INTERNET).startswith(lab.TUNNEL_PREFIX[case]), "not through the tunnel before the kill")
    pid, service = running_helper(lab), lab.service_pid()
    lab.expect(alive(lab, pid), f"tasklist does not show the helper {pid}, so its end would prove nothing")
    lab.run("taskkill", "/F", "/PID", str(service))
    killed = time.time()
    while alive(lab, pid):
        lab.expect(time.time() < killed + 3, "the helper still runs 3 s after the service was killed")
        time.sleep(0.1)
    print(f"    the helper was gone {time.time() - killed:.1f} s after the kill")
    page = lab.fetch(lab.INTERNET, 3)
    lab.expect(page.startswith("ERR"), f"the internet page is reachable after the kill: {page!r}")
    lab.expect(len(wfp.named(lab.filters(), BLOCK)) == 4, "the filters of the helper's account went with the service")
    deadline = time.time() + 90
    while lab.phase() is None:
        lab.expect(time.time() < deadline, "the service did not start again within 90 s")
        time.sleep(1)
    lab.expect(lab.service_pid() != service, "the service was not killed")
    lab.recovered(lab.status())
    page = lab.fetch(lab.INTERNET, 3)
    lab.expect(page.startswith("ERR"), f"the internet page is reachable once the service runs again: {page!r}")
    done(lab)
    lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the direct path did not return")


def case_altered_install(lab, case):
    """A helper's service that somebody gave another privilege is not started: the attempt ends as
    unsupportedConfiguration, and the log says why."""
    def give(*names):
        code, text = lab.run_status("sc", "privs", HELPER, "/".join(names))
        lab.expect(code == 0, f"sc privs {HELPER} {'/'.join(names)}: {text.strip()[:200]}")

    kept = privileges(lab.run("sc", "qprivs", HELPER))
    lab.expect(kept == [PRIVILEGE], f"before the case the helper has {kept}; restore it: sc privs {HELPER} {PRIVILEGE}")
    size = log_size()
    try:
        give(PRIVILEGE, UNWANTED)
        lab.refused_with(case, "unsupportedConfiguration")
        log = log_since(size)
        lab.expect("has other privileges" in log, f"the log does not name the privileges: {log[-600:]}")
        lab.expect(helper(lab)[0] == "STOPPED", "the altered helper was started")
    finally:
        give(PRIVILEGE)
    kept = privileges(lab.run("sc", "qprivs", HELPER))
    lab.expect(kept == [PRIVILEGE], f"the helper was left with {kept}; restore it: sc privs {HELPER} {PRIVILEGE}")
    lab.connected(case, ["10.200.0.0/24"])
    works(lab)
    done(lab)


def window(lab):
    """What of a sign-in window is there: filters that let the page through, and name rules."""
    rules = lab.powershell(f"Get-ChildItem '{sign_in_cases.NAME_RULES}' -ErrorAction SilentlyContinue | "
                           "ForEach-Object { ($_.GetValue('Name') -join ',') + '|' + $_.GetValue('GenericDNSServers') }")
    found = [f"name rule for {name}" for name in sorted(sign_in_cases.rules_for(rules, lab.FORWARDER))]
    if count := wfp.permits(lab.filters(), LOGIN_ADDRESS):
        found.append(f"{count} filters for {LOGIN_ADDRESS}")
    return found


def case_browser_sign_in(lab, case):
    """The page is out of reach until the user opens it. Then an ordinary user's browser signs in, while the helper's
    account still does not reach the page; the tunnel comes up, and the window is gone."""
    feature = sign_in_cases.FEATURE
    if feature not in lab.request({"type": "status"})["supportedFeatures"]:
        raise lab.Skip(f"the installed service does not report {feature} in supportedFeatures")
    if lab.server("python3 -c 'import cryptography' 2>/dev/null && echo yes", check=False).strip() != "yes":
        raise lab.Skip("the sign-in page needs python3-cryptography on the server")

    def browse(token, *arguments):
        program = Path(browser.__file__).resolve()
        status = tokens.run(token, [sys.executable, "-I", str(program), *arguments], program.parent, 30)
        return browser.OUTCOMES.get(status, "nothing" if status is None else f"status {status:#x}")

    accepted = "grep -c '^sign-in .* accepted' /var/tmp/ra-peer/sso-vpn.log || true"
    page = f"tcp:{LOGIN_ADDRESS}:443"
    with lab.lab_user() as password, tokens.owned(tokens.log_on(lab.LAB_USER, password)) as user:
        lab.own_dns(lab.OWN_DNS)
        try:
            lab.expect(tries(lab, user, [page])[page], "the page's server is not reachable even without a session")
            lab.expect((found := lab.lookup(LOGIN)) == LOGIN_ADDRESS, f"without a session {LOGIN} is {found!r}, expected {LOGIN_ADDRESS}")
            before = int(lab.server(accepted).strip())
            lab.connect(case, lab.everything_but_lan(), source=anyconnect(lab, SSO, "browser"), username="", password="", allow_lan=True)
            deadline = time.time() + 60
            while feature not in (current := lab.status()):
                lab.expect(current["phase"] != "failed" and time.time() < deadline, f"no page: {current['phase']} {current['failure']}")
                time.sleep(0.5)
            shown = current[feature]
            lab.expect(shown["host"] == LOGIN and not shown["open"] and current["protection"] == "blocking",
                       f"unexpected sign-in: {shown}, protection {current['protection']}")
            found = window(lab)
            lab.expect(not found and not tries(lab, user, [page])[page], f"the page was open before the user opened it: {found}")
            url = lab.request({"type": "openSignIn", "sessionId": current["session"]["id"], "host": LOGIN, "approve": True})["url"]
            # The window lets an address through once a lookup of the page's name has found it, as a browser's does.
            lab.expect((found := lab.lookup(LOGIN)) == LOGIN_ADDRESS, f"with the window open {LOGIN} is {found!r}, expected {LOGIN_ADDRESS}")
            lab.expect(tries(lab, user, [page])[page], f"an ordinary user does not reach the page of the open window: {window(lab)}")
            with helper_token(lab) as token, loopback() as here:
                confined = tries(lab, token, [*here, page])
            lab.expect(confined == {**dict.fromkeys(here, True), page: False}, f"with the window open the helper's account reached: {confined}")
            print("    window open: an ordinary user reaches the page, the helper's account does not")
            seen = browse(user, "--sign-in", url)
            lab.expect(seen == "loaded", f"the browser's sign-in: {seen}")
            current = lab.wait({"connected", "failed", "disconnected"}, 90)
            lab.expect(current["phase"] == "connected" and feature not in current,
                       f"after the sign-in: phase {current['phase']} failure {current['failure']}")
            found = window(lab)
            lab.expect(not found, f"the window outlived its sign-in: {found}")
            works(lab)
            count = int(lab.server(accepted).strip()) - before
            lab.expect(count == 1, f"the server accepted {count} sign-ins, expected 1")
            done(lab)
        finally:
            if lab.phase() not in ("disconnected", None):
                lab.disconnect()
            lab.own_dns()


def run(case, lab, protocol):
    print("    " + " ".join(case.__doc__.split()), flush=True)
    case(lab, protocol)


CASES = {name: functools.partial(run, case) for name, case in {
    "helper": case_helper, "confinement": case_confinement, "mtu": case_mtu, "group": case_group, "tls-only": case_tls_only,
    "hostile-pushes": case_hostile_pushes, "system-trust": case_system_trust, "refused-once": case_refused_once,
    "server-silent": case_server_silent, "server-restart": case_server_restart, "compression-forced": case_compression_forced, "helper-crash": case_helper_crash,
    "altered-install": case_altered_install, "browser-sign-in": case_browser_sign_in}.items()}
