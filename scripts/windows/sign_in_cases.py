"""OpenVPN web sign-in on Windows, for remote-access-smoke.py; `lab` holds that runner's names.

The lab server holds each client until openvpn-sign-in-peer.py, asked over SSH, lets it in or refuses
it. The profile takes the full tunnel, so outside it only the attached networks stay reachable. The
user's browser is browser.py, started as the ordinary user pyxis-lab (tokens.run): the window is open to
any program. What opened is seen from three sides: Windows' filters and name rules, what a program can
reach, and what came to the pages and the resolver of the server, or left this computer (pktmon).

Every case is skipped while the installed service does not report `webSignIn` in `supportedFeatures`."""
import contextlib
import ctypes
from ctypes import wintypes
import functools
import json
from pathlib import Path
import re
import socket
import sys
import time

import browser
import tokens
import wfp

PROTOCOL, FEATURE = "openvpn-sign-in", "webSignIn"
# As in ../linux/openvpn-sign-in-peer.py. OTHER_HOST is a site no profile lists.
PAGE_HOST, PAGE_ADDRESS = "sign-in.lab.test", "203.0.113.20"
OTHER_HOST, OTHER_ADDRESS = "elsewhere.lab.test", "203.0.113.21"
URL = f"https://{PAGE_HOST}/start?code=synthetic"
# Seconds the server holds a client: in the cases that outlast it, and in the others.
SHORT_WINDOW, SERVER_WAITS = 90, 290
NAME_RULES = r"HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
QUERIES = "/var/tmp/ra-peer/dns.names"
SUSPEND_RESUME = 0x0800  # PROCESS_SUSPEND_RESUME


# What the evidence says.

def rules_for(text, server):
    """The names that `NAME,NAME|SERVERS` lines, one for each name rule, send to `server`."""
    found = set()
    for line in text.splitlines():
        names, _, servers = line.strip().rpartition("|")
        if server in re.split(r"[;,\s]+", servers):
            found.update(name.strip(".").lower() for name in names.split(",") if name)
    return found


def asked(log):
    """The names in the log of the lab's resolver, whose lines are `ADDRESS NAME`."""
    return {line.split()[1] for line in log.splitlines() if len(line.split()) == 2}


def outside(arrivals, client):
    """Every connection to a page from `client`, this computer's own address, so outside the tunnel."""
    return [arrival.split(" > ")[1] for arrival in arrivals if arrival.startswith(f"{client} > ")]


def beyond(found, resolver):
    """What left this computer (`strays`) and is neither the page nor a lookup at its own resolver."""
    allowed = {f"tcp {PAGE_ADDRESS}:443", f"udp {resolver}:53", f"tcp {resolver}:53"}
    return [packet for packet in found if packet not in allowed]


def reply(text):
    """The JSON line in what an order to the server printed."""
    lines = [line for line in text.splitlines() if line.startswith("{")]
    if len(lines) != 1:
        raise ValueError(f"the server's answer is not understood: {text.strip()[:200]!r}")
    return json.loads(lines[0])


# One attempt.

@contextlib.contextmanager
def suspended(pid):
    """A process that does nothing, as if it hung."""
    kernel, native = tokens.library("kernel32"), tokens.library("ntdll")
    kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], ctypes.c_void_p
    native.NtSuspendProcess.argtypes = native.NtResumeProcess.argtypes = [wintypes.HANDLE]
    with tokens.owned(tokens.check(kernel.OpenProcess(SUSPEND_RESUME, False, pid), "OpenProcess")) as process:
        code = native.NtSuspendProcess(process)
        if code:
            raise OSError(f"NtSuspendProcess: {code & 0xFFFFFFFF:#x}")
        try:
            yield
        finally:
            code = native.NtResumeProcess(process)
            if code:
                raise SystemExit(f"NtResumeProcess: {code & 0xFFFFFFFF:#x}; the service is still suspended")


class Attempt:
    """A browser, a server that holds its clients, and the service."""

    def __init__(self, lab, token):
        self.lab, self.token, self.session = lab, token, None

    # The browser.

    def visit(self, host=PAGE_HOST, address=None):
        """What the user's browser makes of the site; "nothing" if it is still trying after a while."""
        program = Path(browser.__file__).resolve()
        command = [sys.executable, "-I", str(program), host, *([address] if address else [])]
        status = tokens.run(self.token, command, program.parent, 30)
        return "nothing" if status is None else browser.OUTCOMES.get(status, f"status {status:#x}")

    def loads(self, host=PAGE_HOST, address=None):
        return self.visit(host, address) == "loaded"

    # The server.

    def server(self, order):
        return reply(self.lab.peer(f"sign-in {order}"))

    def reached(self):
        return outside(self.server("state")["arrivals"], self.lab.CLIENT)

    def queries(self):
        return self.lab.server(f"cat {QUERIES}").splitlines()

    # The service.

    def status(self):
        return self.lab.status()

    def connect(self, sites):
        self.lab.connect(PROTOCOL, self.lab.everything_but_lan(), allow_lan=True, sign_in_sites=sites)
        deadline = time.time() + 60
        while time.time() < deadline:
            current = self.status()
            self.lab.expect(current["phase"] not in ("failed", "disconnected", "connected"),
                            f"no sign-in was shown: phase {current['phase']} failure {current['failure']}")
            if current.get(FEATURE):
                self.session = current["session"]["id"]
                return current
            time.sleep(0.5)
        raise self.lab.Failure("no sign-in was shown within 60 s; see /var/tmp/ra-peer/sign-in.log on the server")

    def press(self, host=PAGE_HOST, approve=False):
        return self.lab.request({"type": "openSignIn", "sessionId": self.session, "host": host, "approve": approve})

    def refused(self, code, **press):
        try:
            answer = self.press(**press)
        except RuntimeError as error:
            self.lab.expect(code in str(error), f"refused as {error}, expected {code}")
            return
        raise self.lab.Failure(f"the page was opened, expected {code}: {sorted(answer)}")

    # What is open.

    def window(self):
        """What of a window is there: filters that let the page through, and name rules."""
        rules = self.lab.powershell(f"Get-ChildItem '{NAME_RULES}' -ErrorAction SilentlyContinue | "
                                    "ForEach-Object { ($_.GetValue('Name') -join ',') + '|' + $_.GetValue('GenericDNSServers') }")
        found = [f"name rule for {name}" for name in sorted(rules_for(rules, self.lab.FORWARDER))]
        if count := wfp.permits(self.lab.filters(), PAGE_ADDRESS):
            found.append(f"{count} filters for {PAGE_ADDRESS}")
        return found

    def shut(self, by_name=True):
        """Outside a tunnel nobody reaches the page, by its name or its address, and nothing of a window is there."""
        expect = self.lab.expect
        before = self.reached()
        found = self.window()
        expect(not found, f"open: {found}")
        if by_name:
            expect(not self.loads(), "the page loads")
        expect(not self.loads(address=PAGE_ADDRESS), "the page loads by its address")
        after = self.reached()
        expect(after == before, f"the pages were reached outside the tunnel: {after[len(before):]}")

    def waiting(self, sites, seconds, by_name=True):
        """Connects; the page is shown, and nothing is open yet."""
        expect = self.lab.expect
        self.server(f"expect {seconds}")
        status = self.connect(sites)
        shown = status[FEATURE]
        expect(shown["host"] == PAGE_HOST and 0 < shown["remainingSeconds"] <= seconds and not shown["open"], f"unexpected sign-in status: {shown}")
        expect(status["protection"] == "blocking", f"protection {status['protection']} before the sign-in")
        expect("synthetic" not in json.dumps(status), "Status holds the page's address")
        self.shut(by_name)
        expect(not self.reached(), f"reached before the user opened the page: {self.reached()}")
        return shown

    def open_page(self, approve=False):
        """The user opens the page, and it loads in the browser."""
        expect = self.lab.expect
        expect(self.press(approve=approve) == {"url": URL}, "the service gave another address than the server's page")
        shown = self.status().get(FEATURE)
        expect(shown and shown["open"], f"Status does not say that the window is open: {shown}")
        seen = self.visit()
        expect(seen == "loaded", f"the browser and the page of the open window: {seen}")
        expect(f"{PAGE_ADDRESS}:443" in self.reached(), "the page was not reached outside the tunnel")
        found = self.window()
        # Without this their absence later would prove nothing.
        expect(any("filters" in thing for thing in found), f"the harness sees no filter that lets {PAGE_ADDRESS} through: {found}")
        expect(f"name rule for {PAGE_HOST}" in found, f"the harness sees no name rule for {PAGE_HOST}: {found}")

    def answered_directly(self):
        """The names the network's resolver answers when this program asks it itself, so past Windows' name rules."""
        return [name for name in (PAGE_HOST, OTHER_HOST) if self.lab.replied(self.lab.OWN_DNS, name)]

    def only_the_page(self):
        """While the window is open: no other site, port or name."""
        lab, expect = self.lab, self.lab.expect
        before = len(self.queries())
        with lab.Capture() as capture:
            expect(self.loads(), "the page does not load a second time")
            seen = self.visit(OTHER_HOST)
            expect(seen != "loaded", "a site that is not listed loaded")
            expect(not self.loads(OTHER_HOST, OTHER_ADDRESS), "a site that is not listed loaded by its address")
            expect(not lab.reaches(PAGE_ADDRESS, 80), "the page's address is reachable on TCP 80")
            for port in (443, 53):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe, contextlib.suppress(OSError):
                    probe.sendto(b"probe", (PAGE_ADDRESS, port))
            page = lab.fetch(lab.INTERNET)
            expect(page.startswith("ERR"), f"the internet page is reachable: {page!r}")
            answer = lab.lookup(lab.OTHER)
            expect(answer.startswith("ERR") or not answer, f"{lab.OTHER} was answered by system DNS: {answer[:200]}")
            answered = self.answered_directly()
            expect(not answered, f"{lab.OWN_DNS} answered this program itself for {answered}")
            packets = capture.stop()
        left = beyond(lab.strays(packets), lab.OWN_DNS)
        expect(not left, f"left this computer beside the sign-in: {left[:4]}")
        expect((PAGE_ADDRESS, "tcp", 443) in packets, "the capture missed the page itself, so it proves nothing")
        names = asked("\n".join(self.queries()[before:]))
        expect(names <= {PAGE_HOST}, f"the network's resolver was asked for {sorted(names - {PAGE_HOST})}")
        expect(set(self.reached()) == {f"{PAGE_ADDRESS}:443"}, f"reached outside the tunnel: {self.reached()}")
        print(f"    another site: {seen}; {len(packets)} kinds of packets seen, none beside the sign-in")

    # How it ends.

    def come_up(self):
        """The server lets the user in: the window closes, and the page is reached through the tunnel."""
        lab, expect = self.lab, self.lab.expect
        self.server("approve")
        current = lab.wait({"connected", "failed", "disconnected"})
        expect(current["phase"] == "connected", f"after the sign-in: phase {current['phase']} failure {current['failure']}")
        expect(FEATURE not in current, "Status still shows the sign-in")
        self.through_tunnel()

    def through_tunnel(self):
        lab, expect = self.lab, self.lab.expect
        found = self.window()
        expect(not found, f"open while connected: {found}")
        self.server(f"expect {SERVER_WAITS}")
        expect(self.loads(), "the page does not load through the tunnel")
        arrivals = self.server("state")["arrivals"]
        expect(arrivals and not outside(arrivals, lab.CLIENT), f"the page was reached outside the tunnel: {arrivals[:4]}")
        page = lab.fetch(lab.INTERNET)
        expect(page.startswith(lab.TUNNEL_PREFIX[PROTOCOL]), f"internet page {page!r}, expected {lab.TUNNEL_PREFIX[PROTOCOL]}*")

    def failed(self, failure, timeout):
        """The attempt is over, is not tried again, and keeps the ordinary guard; returns when it was seen."""
        expect = self.lab.expect
        current = self.lab.wait({"failed", "connected", "disconnected"}, timeout)
        seen = time.time()
        got = current["phase"], current["failure"], current["retryCount"], current["protection"]
        expect(got == ("failed", failure, 0, "blocking") and FEATURE not in current, f"ended as {got}, expected {failure}")
        self.shut()
        return seen

    def disconnect(self, locked=False):
        """Nothing is left, and the network is open again unless lockdown is on."""
        lab, expect = self.lab, self.lab.expect
        final = lab.disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
        time.sleep(2)
        found = self.window() + lab.leftovers()
        expect(not found, f"left behind: {found}")
        if locked:
            self.shut()
        else:
            expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the direct path did not return")


@contextlib.contextmanager
def attempt(lab):
    """The lab ready for one case, and as it was afterwards."""
    if FEATURE not in lab.request({"type": "status"})["supportedFeatures"]:
        raise lab.Skip(f"the installed service does not report {FEATURE} in supportedFeatures")
    if (lab.SERVER_KIND, lab.ROUTER_KIND) != ("peer", "peer"):
        raise lab.Skip("only our own server asks for a web sign-in")
    lab.expect((lab.LAB / "openvpn-sign-in.ovpn").exists(), "openvpn-sign-in.ovpn is missing: copy it from the server after each `up`")
    with lab.lab_user() as password, tokens.owned(tokens.log_on(lab.LAB_USER, password)) as token:
        this = Attempt(lab, token)
        dirty = lab.leftovers() + this.window()
        lab.expect(not dirty, f"dirty before start: {dirty}")
        lab.own_dns(lab.OWN_DNS)
        try:
            this.server(f"expect {SERVER_WAITS}")
            for host in (PAGE_HOST, OTHER_HOST):
                seen = this.visit(host)
                lab.expect(seen == "loaded", f"without a session the browser and {host}: {seen}")
            lab.expect(len(this.reached()) == 2, f"the server did not see the browser: {this.reached()}")
            yield this
        finally:
            try:
                if lab.phase() not in ("disconnected", None):
                    lab.disconnect()
            finally:
                lab.own_dns()


# The cases. The names are those of ../linux/openvpn_sign_in_cases.py where it has the case.

def case_success(this):
    """A sign-in at a listed site: only the page shown can be opened; the tunnel then comes up, and the window is gone."""
    shown = this.waiting([PAGE_HOST], SERVER_WAITS)
    this.lab.expect(not shown["needsApproval"], "a listed host needs approval")
    this.refused("staleChallenge", host=OTHER_HOST, approve=True)
    this.lab.expect(not this.window(), "a refused request opened the window")
    this.open_page()
    this.come_up()
    this.disconnect()


def case_reject(this):
    """The server refuses the user: the attempt ends as signInRejected, the window is gone, and the guard still blocks."""
    this.waiting([PAGE_HOST], SERVER_WAITS)
    this.open_page()
    this.server("refuse")
    this.failed("signInRejected", 60)
    this.disconnect()


def begin_short(this):
    """A window that ends before the server gives up, opened; returns when it ends."""
    this.waiting([PAGE_HOST], SHORT_WINDOW, by_name=False)
    # The client keeps the first time it was told. The server would refuse it at the same moment.
    this.server(f"hold {SERVER_WAITS}")
    this.open_page()
    shown = this.status().get(FEATURE)
    this.lab.expect(shown, "the window ended before the case began; this VM is too slow for it")
    return time.time() + shown["remainingSeconds"]


def case_timeout(this):
    """Nobody signs in: at the window's deadline the service ends the attempt as signInTimedOut and closes the window."""
    ends = begin_short(this)
    late = this.failed("signInTimedOut", ends - time.time() + 15) - ends
    this.lab.expect(late > -3, f"the window ended {-late:.0f} s early")
    print(f"    ended {late:.0f} s after the deadline")
    this.disconnect()


def case_cancel(this):
    """The user disconnects with the window open: nothing of it is left, and nothing blocks any more."""
    this.waiting([PAGE_HOST], SERVER_WAITS)
    this.open_page()
    this.disconnect()


def case_uncovered_host(this):
    """The page is on a host the profile does not list: it opens only once the user approved that host."""
    shown = this.waiting(["*.idp.example"], SERVER_WAITS)
    this.lab.expect(shown["needsApproval"], "an unlisted host needs no approval")
    this.refused("signInNotApproved")
    this.shut()
    this.open_page(approve=True)
    this.come_up()
    this.disconnect()


def case_other_sites(this):
    """With the window open no other site, port or resolver is reachable, and no other name is looked up."""
    answered = this.answered_directly()
    this.lab.expect(answered == [PAGE_HOST, OTHER_HOST],
                    f"without a session {this.lab.OWN_DNS} answers this program only for {answered}, so nothing is proven")
    this.waiting([PAGE_HOST], SERVER_WAITS)
    this.open_page()
    this.only_the_page()
    this.disconnect()


def case_lockdown(this):
    """With lockdown on a sign-in opens the same window, and lockdown blocks again after it, also when it is cut short."""
    lab = this.lab
    if "lockdown" not in lab.request({"type": "status"})["supportedFeatures"]:
        raise lab.Skip("the installed service has no lockdown")

    def lock(enabled):
        # The attached networks stay reachable: the harness needs the lab server.
        state = lab.request({"type": "setLockdown", "enabled": enabled, "allowLan": True})["lockdown"]
        lab.expect(state["enabled"] is enabled and state["enforced"], f"lockdown was not turned {'on' if enabled else 'off'}: {state}")

    try:
        lock(True)
        this.shut()
        this.waiting([PAGE_HOST], SERVER_WAITS)
        this.open_page()
        this.come_up()
        this.disconnect(locked=True)
        this.waiting([PAGE_HOST], SERVER_WAITS)
        this.open_page()
        this.disconnect(locked=True)
    finally:
        lock(False)
    lab.expect(this.loads(), "lockdown still blocks after it was turned off")


def case_crash(this):
    """The service is killed with the window open: the filters go at once, the name rule when the service starts again,
    and that service never says the attempt is over while either is there."""
    lab, expect = this.lab, this.lab.expect
    this.waiting([PAGE_HOST], SERVER_WAITS)
    this.open_page()
    pid = lab.service_pid()
    lab.run("taskkill", "/F", "/PID", str(pid))
    killed = time.time()
    # Windows starts the service again after 5 s.
    while lab.reaches(PAGE_ADDRESS, 443):
        expect(time.time() < killed + 2, "the page is reachable 2 s after the service was killed")
    left = this.window()
    checked, alone = time.time() - killed, lab.phase() is None
    expect(not any("filters" in thing for thing in left), f"after the kill: {left}")
    print(f"    {checked:.1f} s after the kill, {'before' if alone else 'as'} the service started again: {left or 'nothing left'}")
    page = lab.fetch(lab.INTERNET, 4)
    expect(page.startswith("ERR"), f"the ordinary guard is gone after the kill: {page!r}")
    before = this.reached()
    first, deadline = None, time.time() + 90
    while first is None and time.time() < deadline:
        first = lab.phase()
        time.sleep(0.2)
    expect(first, "the service did not start again within 90 s")
    # Status is read first: what is there afterwards was there when it answered.
    for _ in range(5):
        current = this.status()
        found = this.window()
        shown = current.get(FEATURE)
        expect(shown or not found, f"Status says {current['phase']} {current['failure']}, but there is {found}")
        time.sleep(1)
    expect(not shown and not found, f"the started service left {found}, sign-in {shown}")
    expect(lab.service_pid() != pid, "the service was not killed")
    print(f"    the started service: phase={current['phase']} protection={current['protection']} failure={current['failure']}")
    if current["phase"] != "disconnected":
        this.shut()
        expect(this.reached() == before, "the page was reached after the kill")
    this.disconnect()


def case_resume(this):
    """The service hangs with the window open until after the deadline: prints whether the page is still reachable, a gap
    that is accepted; other sites are not, and the service closes the window once it goes on."""
    lab, expect = this.lab, this.lab.expect
    ends = begin_short(this)
    # No request may go to the service here: it would wait for ever.
    with suspended(lab.service_pid()):
        time.sleep(max(ends - time.time(), 0) + 5)
        page, found = this.visit(address=PAGE_ADDRESS), this.window()
        other, internet = this.visit(OTHER_HOST, OTHER_ADDRESS), lab.fetch(lab.INTERNET, 4)
        late = time.time() - ends
    print(f"    observed with the service suspended, {late:.0f} s after the deadline: the page: {page}; there is {found or 'nothing'}")
    expect(other != "loaded" and internet.startswith("ERR"), f"another site was reachable: {other}, {internet!r}")
    this.failed("signInTimedOut", 60)
    this.disconnect()


def run(case, lab):
    print("    " + " ".join(case.__doc__.split()), flush=True)
    with attempt(lab) as this:
        case(this)


CASES = {f"sign-in-{name}": functools.partial(run, case) for name, case in {
    "success": case_success, "reject": case_reject, "timeout": case_timeout, "cancel": case_cancel,
    "uncovered-host": case_uncovered_host, "other-sites": case_other_sites, "lockdown": case_lockdown,
    "crash": case_crash, "resume": case_resume}.items()}
