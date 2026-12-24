#!/usr/bin/env python3
"""Qualify the Windows MSI: install, upgrade, refusal while connected, uninstall while connected.

Run as LocalSystem in the disposable Windows VM of remote-access-smoke.py, with its lab server
up and its lab files in place, and two MSIs of different versions:

    python installer-smoke.py --old mastervpn-0.2.0-windows-x64.msi --new mastervpn-0.2.1-windows-x64.msi

Every installed MasterVPN is uninstalled first. The steps run in order and stop at the first
failure; the run ends with --new installed. A third package, --new with a higher version and its
own product and package codes, stands in for the next release. Prints one PASS or FAIL per step.
"""
import argparse
import importlib.util
import os
import shutil
import sys
import time
import uuid
import winreg
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICE = "MasterVPN"
PRODUCT = "MasterVPN"
REFUSAL = "Disconnect MasterVPN before installing or updating it."
NEXT_VERSION = "0.2.99"
LOGS = Path(r"C:\py\msi-logs")


def load_smoke():
    for name in ("remote-access-smoke.py", "smoke.py"):
        path = HERE / name
        if path.exists():
            spec = importlib.util.spec_from_file_location("smoke", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    sys.exit("remote-access-smoke.py is not beside this script")


smoke = load_smoke()
expect, Failure = smoke.expect, smoke.Failure


def products():
    """(product code, version) of every installed MasterVPN."""
    found = []
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                                  0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                code = winreg.EnumKey(root, index)
                with winreg.OpenKey(root, code) as key:
                    try:
                        name = winreg.QueryValueEx(key, "DisplayName")[0]
                        version = winreg.QueryValueEx(key, "DisplayVersion")[0]
                    except OSError:
                        continue
                if name == PRODUCT and (code, version) not in found:
                    found.append((code, version))
    return found


def session_flag():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\MasterVPN\Runtime", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            winreg.QueryValueEx(key, "SessionActive")
            return True
    except OSError:
        return False


def event_source():
    """The message file of the service's Event Log source; None when it is not registered."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\EventLog\Application\MasterVPN") as key:
            return winreg.QueryValueEx(key, "EventMessageFile")[0]
    except OSError:
        return None


def started_event():
    """The text of the newest event in which the service says it started."""
    return smoke.powershell("Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MasterVPN'; Id=100} "
                            "-ErrorAction SilentlyContinue | Where-Object Message -like '*Starting version*' | "
                            "Select-Object -First 1 -ExpandProperty Message").strip()


def msiexec(action, target, label):
    """Runs Windows Installer silently; returns its exit code and verbose log."""
    LOGS.mkdir(parents=True, exist_ok=True)
    log = LOGS / f"{label}.log"
    log.unlink(missing_ok=True)
    code, text = smoke.run_status("msiexec", action, str(target), "/qn", "/norestart", "/l*v", str(log), timeout=900)
    data = log.read_bytes() if log.exists() else b""
    body = data.decode("utf-16", errors="replace") if data[:2] == b"\xff\xfe" else data.decode("latin-1")
    print(f"    msiexec {action} {Path(str(target)).name}: exit {code}", flush=True)
    return code, body + text


def install(msi, label):
    code, log = msiexec("/i", msi, label)
    expect(code in (0, 3010), f"install of {msi.name} failed with {code}: {tail(log)}")


def uninstall(label):
    for code, version in products():
        exit_code, log = msiexec("/x", code, f"{label}-{version}")
        expect(exit_code in (0, 3010), f"uninstall of {version} failed with {exit_code}: {tail(log)}")


def tail(log):
    lines = [line for line in log.splitlines() if "error" in line.lower() or "return value 3" in line.lower()]
    return " | ".join(lines[-4:])[:400]


def service():
    """The service's state, start type, command line and failure actions; None when absent."""
    query = smoke.run("sc", "queryex", SERVICE)
    if "1060" in query:
        return None
    config, failure = smoke.run("sc", "qc", SERVICE), smoke.run("sc", "qfailure", SERVICE)
    return {"running": "RUNNING" in query, "auto": "AUTO_START" in config,
            "path": next((line.split(":", 1)[1].strip() for line in config.splitlines() if "BINARY_PATH_NAME" in line), ""),
            "restarts": failure.count("RESTART")}


def answering(timeout=60):
    """Waits for the service to answer on its pipe; an older protocol's refusal is an answer too."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            return smoke.request({"type": "status"})
        except RuntimeError as error:
            if "unsupportedVersion" in str(error):
                return None
        except OSError:
            pass
        time.sleep(2)
    raise Failure("the service does not answer on its pipe")


def installed_as(version):
    """Exactly one MasterVPN of `version`, its service running as installed."""
    found = products()
    expect([v for _, v in found] == [version], f"installed: {found}, expected {version} alone")
    state = service()
    expect(state and state["running"], f"service: {state}")
    expect(state["auto"] and "windows-service" in state["path"], f"service configuration: {state}")
    expect(state["restarts"] >= 3, f"failure actions: {state['restarts']} restarts")
    return found[0][0]


def removed():
    """Nothing of MasterVPN is left, and the network is as before."""
    expect(not products(), f"still installed: {products()}")
    expect(service() is None, f"the service remains: {service()}")
    expect(not session_flag(), "SessionActive remains")
    expect(event_source() is None, "the Event Log source remains")
    left = smoke.leftovers()
    adapter = smoke.powershell("Get-NetAdapter -IncludeHidden -Name 'MasterVPN' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }").strip()
    if adapter:
        left.append(f"adapter: {adapter}")
    expect(not left, f"left behind: {left}")
    expect(smoke.fetch(smoke.INTERNET) == smoke.DIRECT_EXIT, "the direct path did not return")
    data = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN")
    if data.exists():
        print(f"    kept: {sorted(path.name for path in data.iterdir())}")


def msi_version(msi):
    return smoke.powershell(f"""$i = New-Object -ComObject WindowsInstaller.Installer
$d = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @('{msi}', 0))
$v = $d.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $d, @("SELECT Value FROM Property WHERE Property='ProductVersion'"))
$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)
$r = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null)
$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, @(1))""").strip()


def next_release(msi, out):
    """A copy of `msi` as a later release: higher version, new product and package codes."""
    shutil.copyfile(msi, out)
    product, package = f"{{{str(uuid.uuid4()).upper()}}}", f"{{{str(uuid.uuid4()).upper()}}}"
    script = f"""$ErrorActionPreference = 'Stop'
$i = New-Object -ComObject WindowsInstaller.Installer
$d = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @('{out}', 1))
foreach ($q in @("UPDATE Property SET Value='{product}' WHERE Property='ProductCode'",
                 "UPDATE Property SET Value='{NEXT_VERSION}' WHERE Property='ProductVersion'")) {{
  $v = $d.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $d, @($q))
  $v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)
  $v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null)
}}
$s = $d.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $d, @(4))
$s.GetType().InvokeMember('Property', 'SetProperty', $null, $s, @(9, '{package}'))
$s.GetType().InvokeMember('Persist', 'InvokeMethod', $null, $s, $null)
$d.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $d, $null)
'ok'"""
    result = smoke.powershell(script, 120)
    expect(result.strip().endswith("ok") and msi_version(out) == NEXT_VERSION, f"could not make the next release: {result[:300]}")


def connected_full(protocol):
    smoke.connected(protocol, smoke.everything_but_lan(), allow_lan=True)
    page = smoke.fetch(smoke.INTERNET)
    expect(page.startswith(smoke.TUNNEL_PREFIX[protocol]), f"not through the tunnel: {page!r}")
    expect(session_flag(), "connected, but SessionActive is not set")


def main():
    parser = argparse.ArgumentParser()
    smoke.lab_arguments(parser)
    parser.add_argument("--old", required=True, type=Path, help="an earlier release's MSI")
    parser.add_argument("--new", required=True, type=Path, help="the MSI under test")
    args = parser.parse_args()
    smoke.require_vm(__file__)
    old, new = args.old.resolve(), args.new.resolve()
    later = LOGS.parent / "mastervpn-next-windows-x64.msi"
    old_version, new_version = msi_version(old), msi_version(new)
    expect(old_version != new_version, f"both packages are {old_version}")
    print(f"old {old_version}, new {new_version}, next {NEXT_VERSION}")
    smoke.prepare(args)

    def clean_start():
        try:
            if smoke.phase() not in (None, "disconnected"):
                smoke.disconnect()
        except RuntimeError as error:
            print(f"    the installed service did not disconnect: {error}")
        uninstall("clean-start")
        removed()

    def fresh_install():
        install(old, "install-old")
        installed_as(old_version)
        answering()

    def upgrade_idle():
        before = products()[0][0]
        install(new, "upgrade")
        code = installed_as(new_version)
        expect(code != before, "the upgrade kept the old product code")
        status = answering()
        expect(status is not None, "the upgraded service speaks an older protocol")
        source = event_source()
        expect(source and source.lower().endswith(r"\eventcreate.exe"), f"Event Log source: {source}")
        event = started_event()
        expect(event.startswith("service: Starting version"), f"no start event in the Event Log: {event!r}")
        protocols = status.get("supportedProtocols", [])
        expect(len(protocols) == 5, f"offered protocols: {protocols}")

    def refused_while_connected():
        next_release(new, later)
        connected_full("wireguard")
        code, log = msiexec("/i", later, "refused-while-connected")
        expect(code not in (0, 3010), "the next release installed while a session was active")
        expect(REFUSAL in log, f"refused for another reason ({code}): {tail(log)}")
        installed_as(new_version)
        expect(smoke.status()["phase"] == "connected", "the refused install disturbed the session")
        expect(smoke.fetch(smoke.INTERNET).startswith(smoke.TUNNEL_PREFIX["wireguard"]), "traffic left the tunnel")
        final = smoke.disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
        expect(not session_flag(), "disconnected, but SessionActive remains")

    def upgrade_after_disconnect():
        install(later, "upgrade-next")
        installed_as(NEXT_VERSION)
        expect(answering() is not None, "the upgraded service does not answer")

    def uninstall_while_connected(protocol):
        def step():
            if not products():
                install(new, f"install-{protocol}")
                installed_as(new_version)
                answering()
            connected_full(protocol)
            uninstall(f"uninstall-{protocol}")
            removed()
        return step

    def final_install():
        install(new, "final")
        installed_as(new_version)
        expect(answering() is not None, "the service does not answer")

    steps = [("clean-start", clean_start), ("install", fresh_install), ("upgrade", upgrade_idle),
             ("refused-while-connected", refused_while_connected), ("upgrade-after-disconnect", upgrade_after_disconnect),
             ("uninstall-connected-wireguard", uninstall_while_connected("wireguard")),
             ("uninstall-connected-ikev2", uninstall_while_connected("ikev2-eap")),
             ("final-install", final_install)]
    failed = None
    for label, step in steps:
        print(f"== {label}", flush=True)
        try:
            step()
            print(f"PASS {label}", flush=True)
        except (Failure, RuntimeError, OSError, KeyError, ValueError) as error:
            print(f"FAIL {label}: {error}", flush=True)
            failed = label
            break
    smoke.trust("off")
    print("0 failure(s)" if failed is None else f"stopped at {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
