"""Cases for servers and routers that are not ours, for remote-access-smoke.py.

`lab` is that runner's module. The router's cases need independent-peer.py's OpenWrt, whose
firewall and NAT are OpenWrt's defaults unless a case says otherwise."""
import contextlib
import hashlib
import time

import independent_servers as servers
import lab_capture
import router_cases

OPENWRT = "172.31.9.2"  # Its outer address.
SMALL_MTU = 1400
UDP_TIMEOUT, SILENCE = 10, 45


def case_no_encryption(lab, case):
    """A PPTP server without MPPE: the client insists on 128 bits, so there is no session."""
    mppe_refused(lab, case, "none")


def case_weak_encryption(lab, case):
    """One with MPPE of 40 bits only."""
    mppe_refused(lab, case, "40")


def mppe_refused(lab, case, strength):
    lab.peer("mppe", strength)
    try:
        lab.refused_with(case, "unsupportedConfiguration")
    finally:
        lab.peer("mppe", "128")


def case_tls_versions(lab, case):
    """RouterOS's SSTP with TLS 1.2 alone, then with TLS 1.3 alone."""
    try:
        for version in ("only-1.2", "only-1.3"):
            lab.peer("sstp-tls", version)
            with lab.session(case, ["10.200.0.0/24"]):
                page = lab.fetch(lab.INSIDE)
                lab.expect(page == "hello through remote access", f"inside page over TLS {version}: {page}")
                print(f"    TLS {version}: " + " ".join(lab.peer("sessions").split())[:300])
    finally:
        lab.peer("sstp-tls", "only-1.2")


@contextlib.contextmanager
def openwrt(lab, **settings):
    """OpenWrt with these settings, undone at the end."""
    try:
        for name, (value, _) in settings.items():
            lab.peer(name.replace("_", "-"), str(value))
        yield
    finally:
        for name, (_, usual) in settings.items():
            lab.peer(name.replace("_", "-"), str(usual))


def case_gre_through_nat(lab, case):
    """PPTP through OpenWrt, which has no helper for its GRE by default. Records whether the session
    comes up; either way nothing leaves outside the tunnel."""
    with router_cases.router(lab, case):
        time.sleep(1)
        with lab_capture.Uplinks([*router_cases.UPLINKS, lab.VM_CARD]) as wire:
            lab.connect(case, lab.everything(), source=lab.source_at(case, lab.FAR_SERVER))
            current = lab.wait({"connected", "failed"}, 240)
            page = lab.fetch(lab.INTERNET)
        lab.disconnect()
        print(f"    RECORD GRE through OpenWrt: phase={current['phase']} failure={current['failure']} "
              f"protection={current['protection']} page={page!r}")
        if current["phase"] == "connected":
            lab.expect(page == lab.TUNNEL_EXIT, f"connected, but the internet page is {page!r}")
        if current["protection"] != "off":
            left = lab_capture.strays(wire.packets, lab.carriers(case, lab.FAR_SERVER), [lab.VM_LAN])
            lab.expect(not left, f"left the uplinks: {left[:4]}")
        time.sleep(1)
        lab.expect(not lab.leftovers(), f"left behind: {lab.leftovers()}")


def case_hairpin(lab, case):
    """The server is in the client's own network, but the client dials OpenWrt's outer address."""
    with router_cases.router(lab, case), openwrt(lab, hairpin=("on", "off")):
        with lab.resolved(OPENWRT) if case in lab.BY_NAME else contextlib.nullcontext():
            with router_cases.full_tunnel(lab, case, OPENWRT):
                page = lab.fetch(lab.INTERNET)
                lab.expect(page == lab.TUNNEL_EXIT, f"internet page {page!r}, expected {lab.TUNNEL_EXIT}")


def case_small_path(lab, case):
    """The line behind OpenWrt takes 1400 bytes: a download arrives whole, with OpenWrt's MSS
    clamping and without."""
    for clamping in ("on", "off"):
        with router_cases.router(lab, case), openwrt(lab, mss_clamping=(clamping, "on"), wan_mtu=(SMALL_MTU, 1500)):
            with router_cases.full_tunnel(lab, case):
                started = time.time()
                body = lab.download(lab.INSIDE_FILES + "big.bin")
                lab.expect(hashlib.sha256(body).hexdigest() == lab.fetch(lab.INSIDE_FILES + "big.sha256"), "the large download differs")
                print(f"    MSS clamping {clamping}: {len(body)} bytes in {time.time() - started:.1f} s")


def case_nat_rebind(lab, case):
    """OpenWrt forgets UDP flows after 10 s and gives each new one another port. After 45 s without
    traffic the session goes on: its keepalive held the port, or the server follows the new one."""
    with router_cases.router(lab, case), openwrt(lab, udp_timeout=(UDP_TIMEOUT, "60 180"), random_ports=("on", "off")):
        with lab.session(case, ["10.200.0.0/24"], source=lab.source_at(case, lab.FAR_SERVER)):
            lab.expect(lab.fetch(lab.INSIDE) == "hello through remote access", "the inside page is not reachable")
            before, watch = ports(lab), router_cases.Watch(lab)
            lab.expect(before, "OpenWrt lists no UDP flow to the server, so the case proves nothing")
            time.sleep(SILENCE)
            started = time.time()
            while (page := lab.fetch(lab.INSIDE, 3)) != "hello through remote access":
                watch.check()
                lab.expect(time.time() - started < 120, f"no traffic 120 s after the silence: {page}")
            after = ports(lab)
            phases = [event["phase"] for event in watch.events() if event["phase"] != "connected"]
            print(f"    RECORD ports {sorted(before)} -> {sorted(after)}: {'the same' if after <= before else 'rebound'}, traffic after "
                  f"{time.time() - started:.0f} s, {'reconnected' if phases else 'the session stayed'}")
            lab.expect(case != "wireguard" or not phases, f"WireGuard should have stayed: {phases}")


def ports(lab):
    return servers.nat_ports(lab.peer("flows"), lab.FAR_SERVER)


CASES = {
    "no-encryption": case_no_encryption,
    "weak-encryption": case_weak_encryption,
    "tls-versions": case_tls_versions,
    "gre-through-nat": case_gre_through_nat,
    "hairpin": case_hairpin,
    "small-path": case_small_path,
    "nat-rebind": case_nat_rebind,
}
IPSEC = {"ikev2-eap", "ikev2-cert", "ikev2-psk", "l2tp"}
APPLIES = {
    "no-encryption": {"pptp"},
    "weak-encryption": {"pptp"},
    "tls-versions": {"sstp"},
    "gre-through-nat": {"pptp"},
    "hairpin": {"sstp", "wireguard", "openvpn"},
    "nat-rebind": IPSEC | {"wireguard", "openvpn"},
}
