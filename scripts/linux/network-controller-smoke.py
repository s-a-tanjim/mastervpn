#!/usr/bin/env python3
"""Authenticated native lifecycle checks, called only by wireguard-smoke.sh."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid
from ipc_client import request
from dns_counters import read_counts as dns_counts

SOCKET = Path("/run/mastervpn/control.sock")
JOURNAL = Path("/run/mastervpn-wireguard-lab/device.json")
OWNER = 65534
OTHER = 65533
PROFILE = str(uuid.uuid4())


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def accepted(command):
    output = request(OWNER, command)
    require("Ok" in output.get("response", {}), "Authorized IPC request failed.")
    return output["response"]["Ok"]["connection"]


def rejected(command, code):
    require(request(OWNER, command).get("response") == {"Err": code}, "Unexpected controller rejection.")


def wait_phase(process, expected, minimum_retry=0):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        require(process.poll() is None, "Controller exited during a session.")
        snapshot = accepted({"type": "status"})
        if snapshot["phase"] == expected and snapshot["retryCount"] >= minimum_retry:
            return snapshot
        require(snapshot["phase"] != "failed", "Session failed before the requested state.")
        if snapshot["phase"] == "authenticating":
            # Cause both peers/families to exchange traffic while verification waits.
            for address in ("10.200.0.2", "fdc0:200::2"):
                subprocess.run(["ping", "-c", "1", "-W", "1", address],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        time.sleep(0.05)
    raise RuntimeError("Controller did not reach the requested state.")


def check_statistics(process, connected):
    history = connected["history"]["events"]
    require(0 < len(history) <= 32 and history[-1]["phase"] == "connected",
            "Verified connection omitted its state history.")
    require(all(set(event) == {"sequence", "elapsedMillis", "unixMillis", "phase", "protection", "cleanupRequired", "retryCount", "failure"}
                for event in history), "Unexpected data in redacted state history.")
    initial = connected["statistics"]
    require(initial is not None and initial["current"], "Verified connection omitted measurements.")
    for address in ("10.200.0.2", "fdc0:200::2"):
        result = subprocess.run(["ping", "-c", "2", "-W", "1", address],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        require(result.returncode == 0, "Statistics fixture traffic failed.")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(process.poll() is None, "Controller exited during statistics measurement.")
        snapshot = accepted({"type": "status"})
        require(snapshot["phase"] == "connected", "Connection lost during measurement.")
        sample = snapshot["statistics"]
        require(sample is not None, "Connected statistics disappeared.")
        for field in ("sequence", "receivedBytes", "sentBytes", "elapsedMillis", "connectedMillis"):
            require(isinstance(sample[field], str) and sample[field].isdigit(), "Non-decimal counter.")
            require(int(sample[field]) >= int(initial[field]), "Session accounting regressed.")
        if (sample["current"] and sample["downloadBytesPerSecond"] is not None
                and sample["uploadBytesPerSecond"] is not None
                and int(sample["receivedBytes"]) > int(initial["receivedBytes"])
                and int(sample["sentBytes"]) > int(initial["sentBytes"])):
            require(sample["totalsComplete"], "Fresh session unexpectedly lost counter continuity.")
            handshake = sample["handshake"]
            require(handshake["handshakenPeers"] == handshake["peerCount"]
                    and handshake["peerCount"] > 0 and int(handshake["latestUnixSeconds"]) > 0,
                    "Missing established-peer measurement.")
            return
        time.sleep(0.1)
    raise RuntimeError("Observed traffic did not reach the controller statistics.")


def start(binary):
    process = subprocess.Popen([binary, "serve-lab", "--allow-uid", str(OWNER)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        require(process.poll() is None, "Lab controller exited before listening.")
        if SOCKET.is_socket() and "Ok" in request(OWNER, {"type": "status"}).get("response", {}):
            return process
        time.sleep(0.02)
    process.terminate()
    process.wait(timeout=30)
    raise RuntimeError("Lab controller did not listen.")


def stop(process, hard=False):
    process.send_signal(signal.SIGKILL if hard else signal.SIGTERM)
    process.wait(timeout=30)
    if hard:
        # Deliberate administrator action after reaping this exact process.
        # The service itself never replaces an existing listener path.
        require(SOCKET.is_socket(), "Crash did not leave the expected socket.")
        SOCKET.unlink()
    else:
        require(process.returncode == 0, "Controller failed during graceful shutdown.")
        require(not SOCKET.exists(), "Graceful shutdown left a socket.")


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)


def check_no_resources(snapshot):
    require(snapshot["protection"] == "off" and not snapshot["cleanupRequired"]
            and not JOURNAL.exists(), "Failed bootstrap left networking resources.")
    rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"], timeout=5))
    require(not any(item["table"]["name"].startswith("mvpn_") for item in rules["nftables"] if "table" in item),
            "Failed bootstrap installed a traffic guard.")
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
    require(not any(link.get("ifalias", "").startswith("mastervpn:") for link in links),
            "Failed bootstrap left a VPN link.")


def underlay_dns_packets():
    # wireguard-smoke.sh counts DNS on lan0 after the guard's postrouting hook.
    document = json.loads(subprocess.check_output(
        ["nft", "-j", "list", "counter", "inet", "mastervpn_observer", "dns"], timeout=5))
    records = [item["counter"] for item in document["nftables"] if "counter" in item]
    require(len(records) == 1, "Missing underlay DNS observer.")
    return records[0]["packets"]


def check_dns_blocked():
    before = underlay_dns_packets()
    fixture = str(Path(__file__).with_name("dns-fixture.py"))
    for server in ("192.0.2.2", "2001:db8:0::2"):
        for extra in ([], ["--tcp"]):
            try:
                run(sys.executable, fixture, "query", server, "--blocked", *extra)
            except subprocess.CalledProcessError:
                # Full routing reaches this underlay address through the tunnel, where
                # the peer may answer. Only DNS observed on the underlay has escaped.
                pass
    require(underlay_dns_packets() == before, "Off-tunnel DNS escaped onto the underlay.")


def check_retry_policy(before, after):
    require(after["deviceId"] == before["deviceId"] and after["guard"] == before["guard"],
            "Retry changed the pinned endpoint or retained protection policy.")
    require(after.get("interfaceId") != before.get("interfaceId"), "Retry reused its old interface generation.")


def routing_scope(snapshot):
    """The session's routing summary without its DNS activity, which changes as names resolve."""
    routing = dict(snapshot.get("routing") or {})
    dns = routing.pop("dns", None)
    if dns is not None:
        require([server["address"] for server in dns["tunnel"]] == ["10.200.0.2", "fdc0:200::2"],
                "Controller reported DNS servers other than the profile's.")
    return routing


def check_selected_policy(snapshot, record, destinations):
    require(routing_scope(snapshot) == {"mode": "split", "destinationCount": len(destinations),
                                       "localNetworksExcluded": False, "incomingAllowed": False},
            "Controller did not report the selected session scope.")
    require(record["routing"] is True and record["guard"]["destinations"] == destinations,
            "Selected destinations did not reach the owned routing and guard policy.")


def bootstrap_sessions(process, connect, counts_path):
    """Uses only this harness's private lan0, bus, resolver and fixed DNS fixtures."""
    numeric = "Endpoint = 192.0.2.2:51820"
    require(connect["source"].count(numeric) == 1, "Unexpected endpoint fixture.")
    named = {**connect, "source": connect["source"].replace(numeric, "Endpoint = endpoint.mastervpn.test:51820")}
    tables = []
    try:
        run("resolvectl", "dns", "lan0", "192.0.2.2")
        run("resolvectl", "default-route", "lan0", "yes")
        before = dns_counts(counts_path)
        for extra in ({}, {"allowBootstrapDns": False}):
            time.sleep(0.55)
            rejected({**named, **extra}, "invalidProfile")
        idle = accepted({"type": "status"})
        require(idle["session"] is None, "Unapproved lookup created a session.")
        check_no_resources(idle)
        require(dns_counts(counts_path)["endpoint"] == before["endpoint"],
                "An endpoint name was queried without approval.")

        # A real NXDOMAIN must fail before setup, with no raw resolver error in status.
        time.sleep(0.55)
        accepted({**named, "allowBootstrapDns": True,
                  "source": named["source"].replace("endpoint.mastervpn.test", "missing.mastervpn.test")})
        failed = wait_phase(process, "failed")
        require(failed["failure"] == "endpointResolutionFailed" and failed["statistics"] is None,
                "DNS failure did not retain its sanitized preflight cause.")
        check_no_resources(failed)
        require(dns_counts(counts_path)["other"] > before["other"], "The resolver never queried the synthetic DNS peer.")
        accepted({"type": "disconnect", "sessionId": failed["session"]["id"]})
        wait_phase(process, "disconnected")

        previous = None
        for retry in (True, False):
            time.sleep(0.55)
            before = dns_counts(counts_path)
            connecting = accepted({**named, "allowBootstrapDns": True})
            session = connecting["session"]["id"]
            require(session != previous, "A fresh DNS approval reused the old session.")
            connected = wait_phase(process, "connected")
            require(connected["protection"] == "enforcing", "Hostname session connected without protection.")
            resolved = dns_counts(counts_path)
            require(resolved["endpoint"] > before["endpoint"], "Fresh session did not resolve its endpoint.")
            record = json.loads(JOURNAL.read_text())
            require(record["guard"]["endpoints"] in (["192.0.2.2:51820"], ["[2001:db8::2]:51820"]),
                    "Endpoint resolution did not pin a numeric fixture address and original port.")
            tables.append("mvpn_" + uuid.UUID(record["deviceId"]).hex)
            check_dns_blocked()
            if retry:
                links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
                expected = "mastervpn:" + (record.get("interfaceId") or record["deviceId"])
                owned = [link for link in links if link["ifindex"] == record["interfaceIndex"] and link.get("ifalias") == expected]
                require(len(owned) == 1, "Cannot identify the exact owned interface for retry testing.")
                run("ip", "link", "del", owned[0]["ifname"])
                check_dns_blocked()
                connected = wait_phase(process, "connected", minimum_retry=1)
                require(connected["protection"] == "enforcing", "Retry did not restore verified protection.")
                check_retry_policy(record, json.loads(JOURNAL.read_text()))
            require(dns_counts(counts_path)["endpoint"] == resolved["endpoint"],
                    "A protected session repeated endpoint DNS lookup.")
            accepted({"type": "disconnect", "sessionId": session})
            disconnected = wait_phase(process, "disconnected")
            check_no_resources(disconnected)
            require(disconnected["session"] is None, "Explicit disconnect retained session ownership.")
            previous = session
        # Approval is per connection, even after two successful named sessions.
        time.sleep(0.55)
        rejected(named, "invalidProfile")
        require(dns_counts(counts_path)["endpoint"] == resolved["endpoint"], "Prior approval was silently reused.")
        return previous, tables
    finally:
        run("resolvectl", "revert", "lan0")


def isolated_test(binary, profile_path, counts_path):
    require(os.geteuid() == 0, "Run only through the root VM harness.")
    for namespace in ("net", "mnt"):
        require(os.readlink(f"/proc/self/ns/{namespace}") != os.readlink(f"/proc/1/ns/{namespace}"),
                "Refusing to test outside isolated namespaces.")
    require(not JOURNAL.exists() and not SOCKET.exists(), "A previous lab session remains.")
    source = Path(profile_path).read_text()
    require(len(source.encode()) <= 256 * 1024, "Profile exceeds limit.")
    connect = {"type": "connect", "profileId": PROFILE, "profileRevision": 1, "source": source}
    process = start(binary)
    previous_session = None
    tables = []
    try:
        require("MTU = 1420" in source, "Unexpected fixture MTU.")
        invalid = {**connect, "source": source.replace("MTU = 1420", "MTU = 1200")}
        accepted(invalid)
        failed = wait_phase(process, "failed")
        require(failed["statistics"] is None, "Preflight failure invented statistics.")
        require(failed["failure"] == "unsupportedConfiguration" and failed["protection"] == "off"
                and not failed["cleanupRequired"], "Clean preflight failure was reported as incomplete cleanup.")
        require(not JOURNAL.exists(), "Preflight rejection created a resource journal.")
        rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"]))
        require(not any(item["table"]["name"].startswith("mvpn_") for item in rules["nftables"] if "table" in item),
                "Preflight rejection installed a guard.")
        previous_session = failed["session"]["id"]
        accepted({"type": "disconnect", "sessionId": previous_session})
        wait_phase(process, "disconnected")
        previous_session, named_tables = bootstrap_sessions(process, connect, counts_path)
        tables.extend(named_tables)
        time.sleep(0.55)
        selected = ["10.200.0.2/32", "fdc0:200::2/128"]
        require("AllowedIPs = 0.0.0.0/0, ::/0" in source, "Expected full peer authorization fixture.")
        for hard, destinations in ((False, None), (True, None), (False, selected)):
            connection = {**connect, "destinations": destinations}
            if destinations:
                # Establish a reachable ordinary path before testing retained protection.
                for address in ("10.200.0.2", "fdc0:200::2"):
                    route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", address], timeout=5))
                    require(len(route) == 1 and route[0]["dev"] == "lan0", "Missing ordinary protected-destination path.")
                    run("ping", "-c", "1", "-W", "1", address)
            for uid in (0, OTHER):
                require(request(uid, connection).get("closed"), "Unauthorized Connect was accepted.")
            connecting = accepted(connection)
            session = connecting["session"]["id"]
            require(session != previous_session, "Reused session identity.")
            connected = wait_phase(process, "connected")
            require(connected["protection"] == "enforcing", "Connected without verified protection.")
            check_statistics(process, connected)
            record = json.loads(JOURNAL.read_text())
            if destinations:
                check_selected_policy(connected, record, destinations)
                links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
                interface = next(link["ifname"] for link in links if link["ifindex"] == record["interfaceIndex"])
                for family, protected, bypass in (("-4", "10.200.0.2", "203.0.113.9"),
                                                   ("-6", "fdc0:200::2", "2001:db8:200::9")):
                    for address, device in ((protected, interface), (bypass, "lan0")):
                        route = json.loads(subprocess.check_output(["ip", "-j", family, "route", "get", address], timeout=5))
                        require(len(route) == 1 and route[0]["dev"] == device, "Unexpected selected/bypassed route.")
                check_dns_blocked()
            else:
                require(routing_scope(connected) == {"mode": "full", "destinationCount": 2,
                                                     "localNetworksExcluded": False, "incomingAllowed": False},
                        "Controller omitted the full-session routing summary.")
            require(record["version"] == 6, "Missing session ownership journal.")
            require(record["session"] == {"uid": OWNER, "sessionId": session,
                    "profileId": PROFILE, "profileRevision": 1}, "Incorrect saved session identity.")
            tables.append("mvpn_" + uuid.UUID(record["deviceId"]).hex)
            for uid in (0, OTHER):
                require(request(uid, {"type": "disconnect", "sessionId": session}).get("closed"),
                        "Unauthorized Disconnect was accepted.")
            stop(process, hard)
            process = None
            require(JOURNAL.exists(), "Controller exit erased recovery intent.")
            if not hard:
                protected = ("10.200.0.2", "fdc0:200::2") if destinations else ("203.0.113.9", "2001:db8:200::9")
                for address in protected:
                    if destinations:
                        route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", address], timeout=5))
                        require(len(route) == 1 and route[0]["dev"] == "lan0", "Cleanup did not restore the ordinary route.")
                    result = subprocess.run(["ping", "-c", "1", "-W", "1", address],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
                    require(result.returncode != 0, "Graceful exit released retained protection.")
                if destinations:
                    for address in ("203.0.113.9", "2001:db8:200::9"):
                        run("ping", "-c", "1", "-W", "1", address)
            saved = JOURNAL.read_bytes()
            wrong = subprocess.run([binary, "serve-lab", "--allow-uid", str(OTHER)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            require(wrong.returncode != 0 and JOURNAL.read_bytes() == saved,
                    "Another configured user claimed the saved session.")
            process = start(binary)
            recovered = accepted({"type": "status"})
            require(len(recovered["history"]["events"]) == 1
                    and recovered["history"]["events"][0]["phase"] == "failed",
                    "Restart invented past transitions or omitted recovery state.")
            require(recovered["statistics"] is None, "Recovery invented historical counters.")
            require(recovered.get("routing") is None, "Recovery invented a verified session routing scope.")
            require(recovered["phase"] == "failed" and recovered["protection"] == "degraded"
                    and recovered["cleanupRequired"] and recovered["session"]["id"] == session,
                    "Restart claimed a verified or ownerless connection.")
            rejected(connect, "recoveryRequired")
            if previous_session:
                rejected({"type": "disconnect", "sessionId": previous_session}, "staleSession")
            accepted({"type": "disconnect", "sessionId": session})
            disconnected = wait_phase(process, "disconnected")
            require(disconnected["statistics"] is None, "Disconnected session retained live measurements.")
            require(disconnected.get("routing") is None, "Disconnected session retained a routing scope.")
            require(disconnected["protection"] == "off" and not disconnected["cleanupRequired"]
                    and disconnected["session"] is None and not JOURNAL.exists(), "Incomplete recovery.")
            accepted({"type": "disconnect", "sessionId": session})
            previous_session = session
            # Connect is limited independently of Disconnect, including rejected attempts.
            time.sleep(0.55)
        rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"]))
        names = {item["table"]["name"] for item in rules["nftables"] if "table" in item}
        require("unrelated_mastervpn_test" in names and not names.intersection(tables), "Incorrect guard cleanup.")
        links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
        require(not any(link.get("ifalias", "").startswith("mastervpn:") for link in links), "Owned link remains.")
        print("PASS: approved hostname bootstrap, observed DNS blocking, pinned-address retry, fresh approval, clean preflight failure, authenticated ownership, graceful retention, and SIGKILL recovery.")
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    require(len(sys.argv) == 4, "Invoke through wireguard-smoke.sh with binary, profile and DNS counter paths.")
    isolated_test(sys.argv[1], sys.argv[2], sys.argv[3])
