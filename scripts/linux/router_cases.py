"""A server behind a NAT router, changing uplinks and interrupted computers, for remote-access-smoke.py.

`lab` is that runner's module. With the router of remote-access-peer.sh on, the client has a real
default route, two uplinks to choose from and a server on a far network. Throughout each case a
program keeps asking the "internet" pages, and everything that leaves either uplink is captured:
only the VPN's own packets may."""
import contextlib
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

import lab_capture

UPLINKS = ("ru0", "rv0")
FREEZE_SECONDS, LONG_FREEZE_SECONDS, CLOCK_JUMP = 20, 75, 8 * 3600
# What a check may report only after something really changed the guard, routes or DNS.
FALSE_ALARMS = {"protectionLost", "policyVerificationFailed", "cleanupIncomplete", "otherVpnChanged"}
ROUTER_SECONDS = 60
CHARON_SOCKETS = Path("/run/mastervpn/remote-access")
CGROUP = Path("/sys/fs/cgroup/system.slice/mastervpn.service/cgroup.events")


@contextlib.contextmanager
def router(lab, case, family="dual"):
    """The client behind the router, on uplink a."""
    lab.peer("router", "on")
    try:
        lab.peer("uplink", "a", family)
        if case == "pptp" and lab.ROUTER_KIND == "peer" and (lab.PEER / "router-no-pptp").exists():
            raise lab.Skip("the kernel has no nf_nat_pptp, so the router cannot pass GRE")
        path_ready(lab)
        with lab.resolved(lab.FAR_SERVER) if case in lab.BY_NAME else contextlib.nullcontext():
            yield
    finally:
        lab.peer("router", "off")


def path_ready(lab):
    """Waits until the "internet" sees the router: the links are new, and OpenWrt finds its neighbours again."""
    deadline = time.monotonic() + ROUTER_SECONDS
    while (page := lab.fetch(lab.INTERNET, 3)) != lab.ROUTED_EXIT:
        lab.expect(time.monotonic() < deadline, f"no way through the router within {ROUTER_SECONDS} s: "
                                                f"the internet page is {page!r}, expected {lab.ROUTED_EXIT}")
        time.sleep(0.5)


@contextlib.contextmanager
def full_tunnel(lab, case, server=None):
    """A full tunnel to the far server. Nothing else leaves until it is disconnected, and the
    program only ever sees the tunnel's exits. Yields the traffic it makes."""
    server = server or lab.FAR_SERVER
    with lab.session(case, lab.everything(), source=lab.source_at(case, server)):
        failed = None
        with lab_capture.Uplinks([*UPLINKS, lab.VM_CARD]) as wire, lab.Traffic() as traffic:
            try:
                yield traffic
            except lab.Failure as error:
                failed = error
        left = lab_capture.strays(wire.packets, lab.carriers(case, server), [lab.VM_LAN])
        # An exit sees the client's uplink address both when a packet left there and when one went
        # through the tunnel with that source: only the capture tells the two apart.
        seen = (f"the program saw {sorted(traffic.exits) or 'no page'}; on the uplinks: "
                f"{[tuple(packet) for packet in left[:4]] or 'nothing but the VPN' if wire.packets else 'no packet at all'}")
        if failed:
            raise lab.Failure(f"{failed} ({seen})") from failed
        lab.expect(not left, f"traffic left on an uplink: {seen}")
        lab.expect(traffic.exits <= {lab.TUNNEL_EXIT, lab.TUNNEL_EXIT6}, f"an exit saw another address than the tunnel's: {seen}")
        lab.expect(traffic.exits and wire.packets, f"this proves nothing: {seen}")


def transitions(lab):
    return lab.status()["history"]["events"]


class Watch:
    """The session from now on: it may reconnect, but never drops its guard or blames it."""

    def __init__(self, lab):
        self.lab, self.last = lab, transitions(lab)[-1]["sequence"]

    def events(self):
        return [event for event in transitions(self.lab) if int(event["sequence"]) > int(self.last)]

    def check(self):
        for event in self.events():
            self.lab.expect(event["protection"] != "off", f"the guard was dropped: {event}")
            self.lab.expect(event["failure"] not in FALSE_ALARMS, f"a check blamed the session: {event['failure']}")

    def works(self, stays=False, may_fail=False, timeout=240):
        """Traffic flows through the tunnel again; with `stays`, the session never left `connected`.
        `may_fail`: the interruption can outlast the five retries, and then the session blocks."""
        started = time.time()
        while time.time() < started + timeout:
            self.check()
            phase = self.lab.status()["phase"]
            if phase == "failed":
                current = self.lab.status()
                self.lab.expect(may_fail, f"the session gave up: {current['failure']}")
                self.lab.expect(current["protection"] == "blocking", f"it failed with protection {current['protection']}")
                print(f"    out of retries, failed closed: {current['failure']}")
                return
            if phase == "connected" and self.lab.fetch(self.lab.INTERNET, 2) == self.lab.TUNNEL_EXIT:
                break
            time.sleep(0.5)
        else:
            raise self.lab.Failure(f"no traffic after {timeout} s, phase {phase}")
        # A loss that is only noticed later is one too.
        time.sleep(10)
        self.check()
        phases = [event["phase"] for event in self.events() if event["phase"] != "connected"]
        print(f"    traffic after {time.time() - started - 10:.0f} s, {'reconnected' if phases else 'the session stayed'}")
        self.lab.expect(not (stays and phases), f"the session should have stayed: {phases}")

    def stops(self, timeout=150):
        """The session notices that its server is out of reach, and blocks."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.check()
            current = self.lab.status()
            if current["phase"] != "connected":
                print(f"    noticed: phase={current['phase']} protection={current['protection']}")
                return
            time.sleep(0.5)
        raise self.lab.Failure("the session never noticed that its server is out of reach")


def router_full(lab, case, server):
    v6 = case in lab.IPV6
    with router(lab, case), full_tunnel(lab, case, server):
        page = lab.fetch(lab.INTERNET)
        lab.expect(page == lab.TUNNEL_EXIT, f"internet page {page!r}, expected {lab.TUNNEL_EXIT}")
        page6 = lab.fetch(lab.INTERNET6)
        lab.expect(page6 == lab.TUNNEL_EXIT6 if v6 else page6.startswith("ERR"), f"IPv6 internet page {page6!r}")
        if case in lab.SERVER_CONNECTION:
            lab.expect("espinudp" in lab.peer("spis"), "the server's SAs are not UDP-encapsulated behind the router")
        watch = Watch(lab)
        for address in ("10.200.0.2", *(["fdc0:200::2"] if v6 else [])):
            large_packets(lab, address)
        watch.works(stays=True)
        if case.startswith("ikev2"):
            ike_leaves_by_the_uplink(lab)
        body = lab.download(lab.INSIDE_FILES + "big.bin")
        lab.expect(hashlib.sha256(body).hexdigest() == lab.fetch(lab.INSIDE_FILES + "big.sha256"), "the large download differs")
        if case in lab.SERVER_CONNECTION and lab.SERVER_KIND == "peer":
            before, watch = lab.peer("spis").strip(), Watch(lab)
            lab.peer("rekey", lab.SERVER_CONNECTION[case])
            time.sleep(5)
            lab.expect(lab.peer("spis").strip() != before, "the server's SAs did not change: no rekey happened")
            watch.works(stays=True)


def ike_leaves_by_the_uplink(lab):
    """charon still holds its IKE_SA, from an address of an uplink and not of the tunnel."""
    sockets = list(CHARON_SOCKETS.glob("s*/charon.vici"))
    lab.expect(len(sockets) == 1, f"one charon expected, found {len(sockets)}")
    listing = lab.sh("swanctl", "--list-sas", "--uri", f"unix://{sockets[0]}", check=True)
    states = re.findall(r"^\S+: #\d+, (\w+), IKEv2", listing, re.M)
    local = re.findall(r"^\s+local\s+'.*' @ (\S+?)\[\d+\]", listing, re.M)
    lab.expect(states == ["ESTABLISHED"] and len(local) == 1, f"charon's IKE_SAs: {listing.strip()[:400] or 'none'}")
    links = json.loads(lab.sh("ip", "-j", "addr", "show", check=True))
    owners = [link["ifname"] for link in links for info in link["addr_info"] if info["local"] == local[0]]
    lab.expect(owners and not any(name.startswith("mvp") for name in owners),
               f"charon talks to the server from {local[0]}, an address of {owners or 'no link'}")


def large_packets(lab, address):
    """The largest packet the tunnel takes crosses it whole, one byte more is refused here instead
    of vanishing, and a far larger one arrives in fragments. That size is the link's MTU, or what
    the engine answers to a packet of it: OpenVPN's names the size that fits its own packets."""
    route = json.loads(lab.sh("ip", "-j", "route", "get", address, check=True))[0]
    link = json.loads(lab.sh("ip", "-j", "link", "show", "dev", route["dev"], check=True))[0]
    headers, largest = 48 if ":" in address else 28, link["mtu"]
    ping = lambda size, *options: lab.sh("ping", "-c", "2", "-W", "2", "-s", str(size), *options, address)  # noqa: E731
    answer = ping(largest - headers, "-M", "do")
    if " 0% packet loss" not in answer:
        smaller = re.search(r"mtu ?= ?(\d+)", answer)
        lab.expect(smaller, f"a packet of the link's MTU {link['mtu']} vanished on the way to {address}: {answer.strip()[-160:]}")
        largest = int(smaller[1])
        lab.expect(1280 <= largest < link["mtu"], f"the way to {address} names an MTU of {largest}, the link {link['mtu']}")
        lab.expect(" 0% packet loss" in ping(largest - headers, "-M", "do"), f"a packet of the named MTU {largest} is lost on the way to {address}")
    refused = ping(largest - headers + 1, "-M", "do")
    lab.expect("too long" in refused, f"a packet over the MTU was not refused at once: {refused.strip()[-160:]}")
    lab.expect(" 0% packet loss" in ping(4000, "-M", "dont"), f"a fragmented packet is lost on the way to {address}")
    print(f"    {route['dev']} MTU {link['mtu']}, packets up to {largest}: whole and fragmented ones reach {address}")


def case_router_full(lab, case):
    """Everything, IPv6 too, through a tunnel to a server behind a NAT router: only the carrier
    leaves the uplink, large packets arrive, and a rekey does not interrupt."""
    router_full(lab, case, lab.FAR_SERVER)


def case_router_full_v6(lab, case):
    """The same with the server reached over IPv6."""
    router_full(lab, case, lab.FAR_SERVER6)


def roam(lab, case, *steps, server=None):
    """Takes each step (what, its commands, whether the kernel tells the controller) and waits for
    traffic. WireGuard has no session to lose before 45 s of silence; the others may reconnect."""
    with router(lab, case), full_tunnel(lab, case, server):
        for what, change, told in steps:
            print(f"    {what}")
            watch, changes = Watch(lab), lab.controller()["networkChanges"]
            change()
            watch.works(stays=case == "wireguard")
            if case.startswith("ikev2"):
                ike_leaves_by_the_uplink(lab)
            # The desktop reads its trusted networks again when this number changes.
            lab.expect(not told or lab.controller()["networkChanges"] != changes, "the controller did not count the network change")


def case_roam_uplink(lab, case):
    """The default route moves to another uplink, from IPv4 alone to both families, and back."""
    roam(lab, case,
         ("a: IPv4 only", lambda: lab.peer("uplink", "a", "v4"), True),
         ("b: both families", lambda: lab.peer("uplink", "b", "dual"), True),
         ("a: both families", lambda: lab.peer("uplink", "a", "dual"), True))


def case_roam_same_link(lab, case):
    """Another router answers on the same link, then the computer gets another address there."""
    def other_router():
        lab.sh("ip", "-n", "rarouter", "link", "set", "ru1", "address", "02:00:00:00:05:02", check=True)
        lab.sh("ip", "neigh", "flush", "dev", "ru0", check=True)

    def other_address():
        lab.peer("uplink", "a", "dual", "9")

    roam(lab, case, ("the gateway's hardware address changes", other_router, False),
         ("the lease gives another address", other_address, True))


def case_roam_to_v6(lab, case):
    """A server reached over IPv6: the uplink changes from both families to IPv6 alone."""
    roam(lab, case, ("b: IPv6 only", lambda: lab.peer("uplink", "b", "v6"), True), server=lab.FAR_SERVER6)


def case_roam_out_of_reach(lab, case):
    """An IPv4 server and an uplink with IPv6 alone: the pinned address is out of reach, so the
    session blocks both families, and reconnects if IPv4 is back before its retries run out."""
    with router(lab, case), full_tunnel(lab, case):
        watch = Watch(lab)
        lab.peer("uplink", "b", "v6")
        watch.stops()
        time.sleep(5)
        watch.check()
        lab.peer("uplink", "a", "dual")
        watch.works(may_fail=True)


def link_down(lab, case, seconds, stays, may_fail=False, timeout=240):
    with router(lab, case), full_tunnel(lab, case):
        watch = Watch(lab)
        lab.peer("uplink", "a", "none")
        time.sleep(seconds)
        watch.check()
        lab.peer("uplink", "a", "dual")
        watch.works(stays, may_fail, timeout)


def case_link_down_3s(lab, case):
    """The uplink is gone for 3 s, less than any protocol waits: the session stays. OpenVPN and
    charon may give up a socket or path at once, and pptp ends at the first packet it cannot send:
    they may reconnect. Traffic is back within a minute either way, and `full_tunnel` proves that
    nothing but the VPN left an uplink meanwhile."""
    link_down(lab, case, 3, stays=case in {"wireguard", "l2tp"} | lab.BY_NAME, timeout=60)


def case_link_down_30s(lab, case):
    """For 30 s: WireGuard stays, the others may reconnect, or fail closed when out of retries."""
    link_down(lab, case, 30, stays=case == "wireguard", may_fail=True)


def case_link_down_75s(lab, case):
    """For 75 s, longer than any protocol waits: the session reconnects or fails closed."""
    link_down(lab, case, 75, stays=False, may_fail=case != "wireguard")


# Interrupted computers. The controller hears of no sleep on Linux: it finds out what changed at its
# next check, within 5 s. A frozen controller stands in for one that slept, and only that: the
# kernel, its timers and its clocks go on, unlike in a real sleep.

@contextlib.contextmanager
def frozen(lab):
    """The controller and its helpers stand still."""
    if not CGROUP.exists():
        raise lab.Skip("mastervpn.service has no cgroup of its own to freeze")
    lab.sh("systemctl", "freeze", "mastervpn", check=True)
    try:
        lab.expect("frozen 1" in CGROUP.read_text(), "the controller did not freeze")
        yield
    finally:
        lab.sh("systemctl", "thaw", "mastervpn", check=True)


def lockdown(lab, enabled):
    # The attached networks stay reachable, or this VM would lose its own.
    lab.send({"type": "setLockdown", "enabled": enabled, "allowLan": True})


def case_resume(lab, case):
    """The controller stands still for 20 s with nothing else changed: the session goes on."""
    with router(lab, case), full_tunnel(lab, case):
        watch = Watch(lab)
        with frozen(lab):
            time.sleep(FREEZE_SECONDS)
        watch.works(stays=case in ("wireguard", "l2tp", "pptp"))


def case_resume_changed(lab, case):
    """The tunnel's link goes down while the controller stands still: it finds out within 5 s of
    going on, and until then and after the guard holds."""
    with router(lab, case), full_tunnel(lab, case):
        links = json.loads(lab.sh("ip", "-j", "link", "show", check=True))
        tunnel = next(link["ifname"] for link in links if link["ifname"].startswith("mvp"))
        last = transitions(lab)[-1]["sequence"]
        with frozen(lab):
            lab.sh("ip", "link", "set", tunnel, "down", check=True)
            time.sleep(FREEZE_SECONDS)
        # 5 s for the check, and some for a busy VM.
        deadline = time.time() + 8
        while time.time() < deadline and lab.status()["phase"] == "connected":
            time.sleep(0.2)
        events = [event for event in transitions(lab) if int(event["sequence"]) > int(last)]
        lab.expect(any(event["phase"] != "connected" for event in events), "no check noticed that the tunnel is down")
        lab.expect(all(event["protection"] != "off" for event in events), "the guard was dropped")
        print(f"    noticed: {[(event['phase'], event['failure']) for event in events][:3]}")


def case_resume_lockdown(lab, case):
    """With lockdown on, the controller stands still for 75 s without an uplink, longer than any
    protocol waits: the session reconnects or fails closed, and lockdown holds after Disconnect."""
    with router(lab, case):
        lockdown(lab, True)
        try:
            with full_tunnel(lab, case):
                watch = Watch(lab)
                with frozen(lab):
                    lab.peer("uplink", "a", "none")
                    time.sleep(LONG_FREEZE_SECONDS)
                lab.peer("uplink", "a", "dual")
                watch.works(may_fail=True)
                lab.expect(lab.controller()["lockdown"]["enforced"], "lockdown is not enforced after the resume")
            with lab_capture.Uplinks([*UPLINKS, lab.VM_CARD]) as wire:
                for page in (lab.INTERNET, lab.INTERNET6):
                    lab.expect(lab.fetch(page, 3).startswith("ERR"), f"{page} is reachable without a session")
                lab.expect(lab.controller()["lockdown"]["enforced"], "lockdown ended with the session")
            left = lab_capture.strays(wire.packets, set(), [lab.VM_LAN])
            lab.expect(not left, f"left the uplinks under lockdown: {left[:4]}")
        finally:
            lockdown(lab, False)
        lab.expect(lab.fetch(lab.INTERNET) == lab.ROUTED_EXIT, "the direct path did not return after lockdown")


def case_clock_jump(lab, case):
    """The system clock jumps 8 h ahead, as after a night's sleep. The controller counts by a clock
    that never steps, so the session goes on; OpenVPN's engine counts by the system clock and may reconnect."""
    was_synchronized = lab.sh("timedatectl", "show", "-p", "NTP", "--value").strip() == "yes"
    lab.sh("timedatectl", "set-ntp", "false", check=True)
    offset = time.time() - time.monotonic()
    try:
        with router(lab, case), full_tunnel(lab, case):
            # The kernel first looks at an IPsec SA's age 1 s after it was made, by the system clock:
            # a jump within that second ends the SA. From then on only its rekey can be due early.
            time.sleep(3)
            watch = Watch(lab)
            time.clock_settime(time.CLOCK_REALTIME, time.time() + CLOCK_JUMP)
            watch.works(stays=case != "openvpn")
    finally:
        time.clock_settime(time.CLOCK_REALTIME, time.monotonic() + offset)
        if was_synchronized:
            lab.sh("timedatectl", "set-ntp", "true")
        if (lab.PEER / "wg-client.pub").exists():
            lab.peer("wg-peer")


def wake_up(state=Path("/sys/power")):
    """Why this VM might not wake from suspend to idle by its clock's alarm; None if it does. The
    kernel's own test suspends everything but the last step and comes back after 5 s whatever
    happens; an alarm due meanwhile must have arrived as a wake-up interrupt."""
    try:
        if not shutil.which("rtcwake") or "freeze" not in (state / "state").read_text().split():
            return "this VM cannot suspend to idle"
        test = state / "pm_test"
        if "platform" not in test.read_text().split():
            return "this kernel has no suspend test, so nothing proves that the VM would wake"
        test.write_text("platform")
        try:
            tried = subprocess.run(["rtcwake", "-m", "freeze", "-s", "4"], capture_output=True, text=True, timeout=60)
        finally:
            test.write_text("none")
    except (OSError, subprocess.SubprocessError) as error:
        return f"the suspend test failed: {error}"
    if tried.returncode:
        return f"the suspend test failed: {tried.stderr.strip()[-160:]}"
    try:
        number = (state / "pm_wakeup_irq").read_text().strip()
    except OSError:  # ENODATA: nothing woke it.
        return "the clock's alarm did not wake the VM in the suspend test"
    print(f"    interrupt {number} wakes this VM")
    return None


def case_suspend(lab, case):
    """The whole VM sleeps for a minute."""
    if not lab.SUSPEND:
        raise lab.Skip("needs --suspend")
    if reason := wake_up():
        raise lab.Skip(reason)
    with router(lab, case), full_tunnel(lab, case):
        watch = Watch(lab)
        slept = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()
        done = subprocess.run(["rtcwake", "-m", "freeze", "-s", "60"], capture_output=True, text=True)
        slept = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic() - slept
        if done.returncode or slept < 30:
            raise lab.Skip(f"the VM slept for {slept:.0f} s: {done.stderr.strip()[:160]}")
        watch.works()


CASES = {
    "router-full": case_router_full,
    "router-full-v6": case_router_full_v6,
    "roam-uplink": case_roam_uplink,
    "roam-same-link": case_roam_same_link,
    "roam-to-v6": case_roam_to_v6,
    "roam-out-of-reach": case_roam_out_of_reach,
    "link-down-3s": case_link_down_3s,
    "link-down-30s": case_link_down_30s,
    "link-down-75s": case_link_down_75s,
    "resume": case_resume,
    "resume-changed": case_resume_changed,
    "resume-lockdown": case_resume_lockdown,
    "clock-jump": case_clock_jump,
    "suspend": case_suspend,
}
