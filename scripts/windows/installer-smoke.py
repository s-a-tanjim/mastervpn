#!/usr/bin/env python3
"""Qualify the Windows MSI: its place, install, upgrade, refusal while connected, uninstall while connected.

Run as LocalSystem in the disposable Windows VM of remote-access-smoke.py, with its lab server
up and its lab files in place, and two MSIs of different versions:

    python installer-smoke.py --old mastervpn-0.2.0-windows-x64.msi --new mastervpn-0.2.1-windows-x64.msi

Every installed MasterVPN is uninstalled first. The steps run in order and stop at the first
failure; the run ends with --new installed. A third package, --new with a higher version and its
own product and package codes, stands in for the next release. Prints one PASS or FAIL per step.
Whether an uninstall removes the OpenConnect helper's user profile shows only in clean-start of a run
right after a restart of Windows, with --new still installed: this script does not restart it.
Needs remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import contextlib
import ctypes
import importlib.util
import os
import re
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
FOR_ALL_USERS = "MasterVPN can only be installed for all users of this computer."
NEXT_VERSION = "0.2.99"
LOGS = Path(r"C:\py\msi-logs")
RECORD = r"SOFTWARE\MasterVPN Service"
# Where every package has to install, whatever the user says.
PROGRAMS = Path(os.environ.get("ProgramFiles", r"C:\Program Files"), PRODUCT)
# Where the lab tries to send it: every user may write there.
STEERED = LOGS.parent / "steered"
# An upgrade leaves this one of a release that a user's directory held; the file format's first 20 bytes.
OLD_SHORTCUT = "Uninstall MasterVPN.lnk"
SHELL_LINK = bytes.fromhex("4c0000000114020000000000c000000000000046")
EVERY_USER = "*S-1-5-32-545"
UNSAFE = "No connection is possible"


def load_smoke():
    for name in ("remote-access-smoke.py", "smoke.py"):
        path = HERE / name
        if path.exists():
            spec = importlib.util.spec_from_file_location("smoke", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    sys.exit(f"{HERE} lacks remote-access-smoke.py: copy it with every file that its --files lists")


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


def service_record():
    """What the service remembers beside its data directory: the names of the facts that hold."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RECORD, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return sorted(winreg.EnumValue(key, index)[0] for index in range(winreg.QueryInfoKey(key)[1]))
    except FileNotFoundError:
        return []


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


def msiexec(action, target, label, *properties):
    """Runs Windows Installer silently, with NAME=value properties; returns its exit code and verbose log."""
    LOGS.mkdir(parents=True, exist_ok=True)
    log = LOGS / f"{label}.log"
    log.unlink(missing_ok=True)
    code, text = smoke.run_status("msiexec", action, str(target), "/qn", "/norestart", "/l*v", str(log), *properties, timeout=900)
    print(f"    msiexec {action} {Path(str(target)).name}: exit {code}", flush=True)
    return code, log_text(log) + text


def log_text(log):
    data = log.read_bytes() if log.exists() else b""
    return data.decode("utf-16", errors="replace") if data[:2] == b"\xff\xfe" else data.decode("latin-1")


def installer_script(msi, action, log, result, properties):
    """A batch file that runs Windows Installer and then writes its exit code to `result`. `properties` is as typed: only
    NAME="" clears one."""
    return (f'@echo off\r\nstart "" /wait msiexec {action} "{msi}" /qn /norestart /l*v "{log}" {properties}\r\n'
            f'>"{result}" echo %errorlevel%\r\n')


def msiexec_as(password, action, msi, label, properties=""):
    """msiexec, by the lab's administrator with their rights in force and their profile loaded: LocalSystem, as which this
    script runs, has no per-user installs of its own."""
    LOGS.mkdir(parents=True, exist_ok=True)
    log, result, script = (LOGS / f"{label}{suffix}" for suffix in (".log", ".exit", ".cmd"))
    for path in (log, result):
        path.unlink(missing_ok=True)
    script.write_bytes(installer_script(msi, action, log, result, properties).encode())
    code, text = smoke.run_status("schtasks", "/create", "/f", "/tn", LAB_ADMINISTRATOR, "/ru", LAB_ADMINISTRATOR, "/rp", password,
                                  "/rl", "HIGHEST", "/sc", "ONCE", "/st", "00:00", "/tr", str(script))
    expect(code == 0, f"could not add the administrator's task: {text.strip()[:200]}")
    try:
        code, text = smoke.run_status("schtasks", "/run", "/tn", LAB_ADMINISTRATOR)
        expect(code == 0, f"could not run the administrator's task: {text.strip()[:200]}")
        deadline = time.time() + 600
        while not (result.exists() and (said := result.read_text().strip())):
            expect(time.time() < deadline, f"{label}: Windows Installer did not end")
            time.sleep(1)
    finally:
        smoke.run("schtasks", "/delete", "/f", "/tn", LAB_ADMINISTRATOR)
    print(f"    msiexec {action} {msi.name} {properties}: exit {said}", flush=True)
    return int(said), log_text(log)


def registered():
    """The product codes of MasterVPN in Windows Installer's own records, of an install for one user too."""
    text = smoke.powershell(r"""Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\*\Products\*\InstallProperties' """
                            r"""-ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object DisplayName -eq 'MasterVPN' | """
                            r"""ForEach-Object { "$($_.PSParentPath)" }""")
    return text.split()


def install(msi, label, *properties):
    code, log = msiexec("/i", msi, label, *properties)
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


def service_directory():
    return Path(service()["path"].split(".exe")[0].strip('" ')).parent


def files_in(directory):
    return sorted(str(path) for path in directory.rglob("*") if not path.is_dir())


def strays_in(directory, left=()):
    """The files in `directory` but for those of `left`, each of which must be a shell link."""
    allowed = {str(directory / name) for name in left}
    return [path for path in files_in(directory) if path not in allowed or not Path(path).read_bytes().startswith(SHELL_LINK)]


def check_place(left=()):
    """Everything is in Program Files, where only administrators can change it, and nothing but `left` where the lab tried to send it."""
    expect(service_directory() == PROGRAMS / "service", f"the service runs from {service_directory()}")
    for path in (PROGRAMS, *sorted(PROGRAMS.rglob("*"))):
        writers = other_writers(smoke.powershell(f"(Get-Acl -LiteralPath '{path}').Sddl"))
        expect(not writers, f"{path} can be changed by {writers}")
    strays = strays_in(STEERED, left)
    expect(not strays, f"installed where a user said: {strays}")


def grant(path, rights):
    code, text = smoke.run_status("icacls", str(path), "/grant", f"{EVERY_USER}:{rights}")
    expect(code == 0, f"could not let users into {path}: {text.strip()[:200]}")


@contextlib.contextmanager
def steered_directory():
    shutil.rmtree(STEERED, ignore_errors=True)
    STEERED.mkdir(parents=True)
    grant(STEERED, "(OI)(CI)M")
    try:
        yield
    finally:
        shutil.rmtree(STEERED, ignore_errors=True)


@contextlib.contextmanager
def steered_by_registry(msi):
    """The value from which Tauri's own template takes the directory, for the user who installs: this one."""
    path = rf"Software\{msi_property(msi, 'Manufacturer')}\{PRODUCT}"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path) as key:
        winreg.SetValueEx(key, "InstallDir", 0, winreg.REG_SZ, f"{STEERED}\\")
    try:
        yield
    finally:
        # An uninstall may have removed the value, and the key with it.
        with contextlib.suppress(FileNotFoundError), winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "InstallDir")


def restart_service():
    smoke.run("sc", "stop", SERVICE)
    deadline = time.time() + 60
    while "STOPPED" not in smoke.run("sc", "query", SERVICE):
        expect(time.time() < deadline, "the service does not stop")
        time.sleep(0.5)
    code, text = smoke.run_status("sc", "start", SERVICE)
    expect(code == 0, f"the service does not start: {text.strip()[:200]}")
    return answering()


@contextlib.contextmanager
def open_to_users(path):
    grant(path, "M")
    try:
        yield
    finally:
        smoke.run("icacls", str(path), "/remove:g", EVERY_USER)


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
    """Nothing of MasterVPN is left, and the network is as before. Returns a note on what Windows itself keeps, or None."""
    expect(not products(), f"still installed: {products()}")
    expect(service() is None, f"the service remains: {service()}")
    expect(not session_flag(), "SessionActive remains")
    expect(event_source() is None, "the Event Log source remains")
    expect(not service_record(), f"the service's record remains: {service_record()}")
    left = smoke.leftovers() + openconnect_left()
    adapter = smoke.powershell("Get-NetAdapter -IncludeHidden -Name 'MasterVPN' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }").strip()
    if adapter:
        left.append(f"adapter: {adapter}")
    expect(not left, f"left behind: {left}")
    expect(smoke.fetch(smoke.INTERNET) == smoke.DIRECT_EXIT, "the direct path did not return")
    data = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN")
    if data.exists():
        print(f"    kept: {sorted(path.name for path in data.iterdir())}")
    return "helper's profile left: loaded until restart" if helper_profile() else None


# What every build offers, and what one with the OpenConnect helper adds.
OFFERED = {"WireGuard", "OpenVPN", "IKEv2", "L2TP", "PPTP", "SSTP"}
HELPED = {"AnyConnect", "GlobalProtect", "Fortinet"}

# The OpenConnect helper, which only some packages carry: packaging/windows/openconnect-fragment.wxs.

HELPER, HELPER_SID = smoke.anyconnect_cases.HELPER, smoke.anyconnect_cases.HELPER_SID
# How long a start of the helper may take: a connection attempt's limit (windows/remote.rs). Windows checks files that are new to it.
HELPER_START = 45
NEVER_STARTED = 1077
LAB_ADMINISTRATOR = "mvpn-lab-admin"
# LocalSystem has every right to the service; administrators read, and nobody else is listed.
HELPER_ACCESS = {"SY": set("CC DC LC SW RP WP DT LO CR SD RC WD WO".split()), "BA": set("CC LC SW RC".split())}
QUERY_CONFIG, CHANGE_CONFIG, QUERY_STATUS, START, STOP, WRITE_DAC = 0x1, 0x2, 0x4, 0x10, 0x20, 0x40000
# SYSTEM, Administrators, TrustedInstaller.
WRITERS = {"SY", "BA", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
# Who may write to the user profile of the helper's account.
PROFILE_WRITERS = {"SY", "BA", HELPER_SID}
# The rights to a file or directory that change nothing: read data, extended attributes, attributes and permissions,
# run or traverse, SYNCHRONIZE, generic read and execute.
READING = 0x1 | 0x8 | 0x80 | 0x20000 | 0x20 | 0x100000 | 0x80000000 | 0x20000000


def allowed(sddl):
    """(trustee, inheritance flags, rights) of each entry of a DACL; an entry that is not a plain "allow" fails."""
    found = re.search(r"D:[A-Z]*((?:\([^)]*\))+)", sddl)
    expect(found, f"no access list in {sddl.strip()[:200]!r}")
    entries = [entry.split(";") for entry in re.findall(r"\(([^)]*)\)", found.group(1))]
    expect(all(len(entry) == 6 and entry[0] == "A" for entry in entries), f"unexpected entries: {found.group(1)}")
    return [(entry[5], entry[1], entry[2]) for entry in entries]


def service_access(sddl):
    """{trustee: set of two-letter rights} of a service's DACL."""
    return {trustee: set(re.findall("..", rights)) for trustee, _, rights in allowed(sddl)}


def only_reads(rights):
    """Whether an entry's rights, a mask or two-letter names, let nobody do more than read and run a file or directory."""
    if re.fullmatch("0x[0-9a-fA-F]+", rights):
        return int(rights, 16) & ~READING == 0
    return re.fullmatch("(FR|FX|GR|GX)+", rights) is not None


def other_writers(sddl, writers=WRITERS):
    """Trustees that may do more than read and run a file or directory, without `writers`. CREATOR OWNER counts only for
    what is made inside."""
    return sorted({trustee for trustee, flags, rights in allowed(sddl) if trustee not in writers and not only_reads(rights)
                   and not (trustee == "CO" and "IO" in flags)})


def helper_profile():
    """Whether Windows keeps a user profile of the helper's account."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{HELPER_SID}",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return True
    except OSError:
        return False


def profile_fault(state):
    """What is wrong with a helper's profile that an uninstall left, or None. `state`: whether it is loaded, then its
    folder's SDDL. Once the helper has run, Windows keeps the profile loaded, and so in place, until it restarts."""
    loaded, _, sddl = state.strip().partition("\n")
    if loaded.strip() != "True":
        return "its account's user profile, which is not loaded"
    writers = other_writers(sddl, PROFILE_WRITERS)
    return f"its account's user profile, which can be changed by {writers}" if writers else None


def helper_directory():
    return service_directory() / "openconnect"


def first_run(text):
    """How the helper's first run since its service was created ended, in the output of `sc query`: its exit code, or None
    while there is none. Windows keeps 1077, ERROR_SERVICE_NEVER_STARTED, as the exit code of a service until it is started."""
    code = re.search(r"WIN32_EXIT_CODE\s*:\s*(\d+)", text)
    expect(code, f"the answer of sc is not understood: {text.strip()[:200]!r}")
    return int(code[1]) if "STOPPED" in text and int(code[1]) != NEVER_STARTED else None


def await_first_run():
    """The installer starts the helper once and does not wait for it."""
    deadline = time.time() + HELPER_START
    while (code := first_run(smoke.run("sc", "query", HELPER))) is None:
        expect(time.time() < deadline, f"{HELPER_START} s after the install the helper has not run and stopped: "
                                       f"{smoke.run('sc', 'queryex', HELPER)}")
        time.sleep(0.5)
    print("    the installer ran the helper once" + (f", which ended with error {code}" if code else ""))


def service_right(token, name, right):
    """What Windows answers a caller with this token that opens a service for `right`: 0, or an error code."""
    import tokens
    advapi = tokens.library("advapi32")
    advapi.OpenSCManagerW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    advapi.OpenServiceW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    advapi.OpenSCManagerW.restype = advapi.OpenServiceW.restype = ctypes.c_void_p
    advapi.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    with tokens.acting_as(token):
        manager = tokens.check(advapi.OpenSCManagerW(None, None, 1), "OpenSCManager")  # SC_MANAGER_CONNECT
        handle = advapi.OpenServiceW(manager, name, right)
        error = 0 if handle else ctypes.get_last_error()
        if handle:
            advapi.CloseServiceHandle(handle)
        advapi.CloseServiceHandle(manager)
    return error


@contextlib.contextmanager
def lab_administrator_account():
    """A new administrator of this computer; yields the password. A profile that a program of theirs got goes with them."""
    password = f"Lab-{uuid.uuid4().hex[:6]}Aa1"
    smoke.run("net", "user", LAB_ADMINISTRATOR, "/delete")
    code, text = smoke.run_status("net", "user", LAB_ADMINISTRATOR, password, "/add")
    expect(code == 0, f"could not add {LAB_ADMINISTRATOR}: {text.strip()[:200]}")
    try:
        text = smoke.powershell(f"Add-LocalGroupMember -SID S-1-5-32-544 -Member {LAB_ADMINISTRATOR}")
        expect(not text.strip(), f"could not make {LAB_ADMINISTRATOR} an administrator: {text.strip()[:200]}")
        yield password
    finally:
        smoke.powershell(f"Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*\\{LAB_ADMINISTRATOR}*' | Remove-CimInstance")
        smoke.run("net", "user", LAB_ADMINISTRATOR, "/delete")


@contextlib.contextmanager
def lab_administrator():
    """The token of a new administrator of this computer, with the administrator's rights in force."""
    import tokens
    with lab_administrator_account() as password, \
            tokens.owned(tokens.log_on(LAB_ADMINISTRATOR, password, tokens.NETWORK)) as token:
        yield token


def check_openconnect():
    """The helper's service, files and access rights, in a package that carries it."""
    query = smoke.run("sc", "query", HELPER)
    directory = helper_directory()
    if "1060" in query:
        expect(not directory.exists(), f"{directory} without the service {HELPER}")
        print("    this package carries no OpenConnect helper")
        return
    await_first_run()
    config = smoke.run("sc", "qc", HELPER)
    expect(rf"NT SERVICE\{HELPER}".lower() in config.lower(), f"the helper's account: {config}")
    expect("DEMAND_START" in config and "WIN32_OWN_PROCESS" in config, f"the helper's configuration: {config}")
    expect(str(directory / "openconnect-helper.exe").lower() in config.lower(), f"the helper's program: {config}")
    privileges = re.findall(r"Se\w+Privilege", smoke.run("sc", "qprivs", HELPER))
    expect(privileges == ["SeChangeNotifyPrivilege"], f"the helper's privileges: {privileges}")
    sid_type = smoke.run("sc", "qsidtype", HELPER)
    expect(re.search(r"SERVICE_SID_TYPE:\s*RESTRICTED", sid_type), f"the helper's SID type: {sid_type}")
    failure = smoke.run("sc", "qfailure", HELPER)
    expect("RESET_PERIOD" in failure and "FAILURE_ACTIONS" not in failure, f"the helper's failure actions: {failure}")
    access = service_access(smoke.run("sc", "sdshow", HELPER))
    expect(access == HELPER_ACCESS, f"who may use the helper's service: {access}")
    for path in (directory, *sorted(directory.iterdir())):
        writers = other_writers(smoke.powershell(f"(Get-Acl -LiteralPath '{path}').Sddl"))
        expect(not writers, f"{path} can be changed by {writers}")
    with lab_administrator() as token:
        expect(service_right(token, SERVICE, START) == 0, "the test's administrator has no administrator's rights")
        for right in (QUERY_CONFIG, QUERY_STATUS):
            expect(service_right(token, HELPER, right) == 0, f"an administrator cannot query the helper ({right:#x})")
        for right in (START, STOP, CHANGE_CONFIG, WRITE_DAC):
            code = service_right(token, HELPER, right)
            expect(code == 5, f"an administrator gets {code}, not \"access denied\", for right {right:#x} to the helper")
    # LocalSystem may start it. Without a pipe to open it ends at once: the account can log on and the DLL loads.
    started = time.time()
    code, text = smoke.run_status("sc", "start", HELPER, timeout=HELPER_START)
    print(f"    the helper's start took {time.time() - started:.1f} s")
    expect(code == 0, f"LocalSystem cannot start the helper: {text.strip()[:300]}")
    deadline = time.time() + 15
    while "STOPPED" not in (state := smoke.run("sc", "query", HELPER)) and time.time() < deadline:
        time.sleep(0.5)
    expect(re.search(r"STOPPED[\s\S]*WIN32_EXIT_CODE\s*:\s*0\b", state), f"the helper did not end by itself: {state}")
    print("    the OpenConnect helper is confined as intended")


def offer_fault(status, helper):
    """What the service offers beyond or short of what its package is for, or None. `helper`: the
    package carries the OpenConnect helper."""
    meant, offered = OFFERED | (HELPED if helper else set()), set(status.get("supportedProtocols", []))
    if offered == meant:
        return None
    reasons = {entry["protocol"]: entry["reason"] for entry in status.get("unavailableProtocols", [])}
    missing = [f"{name} ({reasons.get(name, 'no reason given')})" for name in sorted(meant - offered)]
    return (f"the service of a package {'with' if helper else 'without'} the OpenConnect helper lacks {', '.join(missing) or 'nothing'}, "
            f"and offers besides {', '.join(sorted(offered - meant)) or 'nothing'}")


def check_offer(status):
    fault = offer_fault(status, "1060" not in smoke.run("sc", "query", HELPER))
    expect(not fault, fault)


def openconnect_left():
    """What an uninstall left of the helper."""
    left = [] if "1060" in smoke.run("sc", "query", HELPER) else [f"the service {HELPER}"]
    if helper_profile():
        fault = profile_fault(smoke.powershell(f"""$p = Get-CimInstance Win32_UserProfile -Filter "SID='{HELPER_SID}'"
"$($p.Loaded)"
(Get-Acl -LiteralPath $p.LocalPath).Sddl"""))
        left += [fault] if fault else []
    files = PROGRAMS / "service" / "openconnect"
    return left + ([str(files)] if files.exists() else [])


def msi_property(msi, name):
    return smoke.powershell(f"""$i = New-Object -ComObject WindowsInstaller.Installer
$d = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @('{msi}', 0))
$v = $d.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $d, @("SELECT Value FROM Property WHERE Property='{name}'"))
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
    expect(result.strip().endswith("ok") and msi_property(out, "ProductVersion") == NEXT_VERSION, f"could not make the next release: {result[:300]}")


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
    old_version, new_version = msi_property(old, "ProductVersion"), msi_property(new, "ProductVersion")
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
        return removed()

    def steered(how):
        """A user says where to install a fresh --new: in the registry or on the command line."""
        def step():
            with steered_directory():
                if how == "registry":
                    with steered_by_registry(new):
                        install(new, "steered-registry")
                else:
                    install(new, "steered-command-line", f"INSTALLDIR={STEERED}\\")
                installed_as(new_version)
                answering()
                check_place()
                uninstall(f"steered-{how}")
                return removed()
        return step

    def refused_for_one_user(label, properties):
        """An administrator asks for an install for themselves alone, which would put the service into their own directory."""
        def step():
            with lab_administrator_account() as password:
                code, log = msiexec_as(password, "/i", new, label, properties)
                if code in (0, 3010):
                    place = (service() or {}).get("path")
                    msiexec_as(password, "/x", new, f"{label}-undo")
                    raise Failure(f"installed with {properties}, the service as {place}")
                expect(FOR_ALL_USERS in log, f"refused for another reason ({code}): {tail(log)}")
                expect(not registered(), f"registered: {registered()}")
                expect(not files_in(PROGRAMS), f"installed: {files_in(PROGRAMS)}")
                return removed()
        return step

    def upgrade_from_elsewhere():
        """An earlier release in a user's directory: the upgrade ends in Program Files and leaves only its uninstall shortcut there."""
        with steered_directory():
            install(old, "elsewhere-old", f"INSTALLDIR={STEERED}\\")
            installed_as(old_version)
            answering()
            honoured = STEERED in service_directory().parents
            install(new, "elsewhere-upgrade")
            installed_as(new_version)
            answering()
            check_place([OLD_SHORTCUT] if honoured else [])
            uninstall("elsewhere")
            return removed() or (None if honoured else f"{old_version} ignores the directory too")

    def unsafe_directory():
        """The service offers nothing that it would have to load from files that users can change."""
        everything = set(answering()["supportedProtocols"])
        log = Path(os.environ.get("ProgramData", r"C:\ProgramData"), PRODUCT, "service.log")
        cases = [(service_directory(), set())]
        if HELPED <= everything:
            cases.append((helper_directory() / "libopenconnect-5.dll", everything - HELPED))
        for path, left in cases:
            with open_to_users(path):
                before = log.read_text(errors="replace").count(UNSAFE)
                offered = set(restart_service()["supportedProtocols"])
                expect(offered == left, f"with {path} open to users the service offers {sorted(offered)}")
                logged = log.read_text(errors="replace").count(UNSAFE) - before
                expect(logged == (0 if left else 1), f"with {path} open to users {logged} lines say {UNSAFE!r}")
                if not left:
                    try:
                        smoke.connect("wireguard", ["10.200.0.0/24"])
                    except RuntimeError as error:
                        print(f"    Connect: {error}")
                    else:
                        raise Failure("the service accepted a Connect")
        expect(set(restart_service()["supportedProtocols"]) == everything, "closed again, the service does not offer everything")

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
        check_offer(status)
        check_openconnect()
        check_place()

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
        status = answering()
        expect(status is not None, "the upgraded service does not answer")
        check_offer(status)
        check_openconnect()
        check_place()

    def uninstall_while_connected(protocol):
        def step():
            if not products():
                install(new, f"install-{protocol}")
                installed_as(new_version)
                answering()
            connected_full(protocol)
            uninstall(f"uninstall-{protocol}")
            return removed()
        return step

    def final_install():
        install(new, "final")
        installed_as(new_version)
        status = answering()
        expect(status is not None, "the service does not answer")
        check_offer(status)
        check_openconnect()
        check_place()

    steps = [("clean-start", clean_start), ("steered-by-registry", steered("registry")),
             ("steered-by-command-line", steered("command-line")),
             ("refused-per-user", refused_for_one_user("refused-per-user", "ALLUSERS=2 MSIINSTALLPERUSER=1")),
             ("refused-without-all-users", refused_for_one_user("refused-without-all-users", 'ALLUSERS=""')),
             ("upgrade-from-elsewhere", upgrade_from_elsewhere),
             ("install", fresh_install), ("upgrade", upgrade_idle), ("unsafe-directory", unsafe_directory),
             ("refused-while-connected", refused_while_connected), ("upgrade-after-disconnect", upgrade_after_disconnect),
             ("uninstall-connected-wireguard", uninstall_while_connected("wireguard")),
             ("uninstall-connected-ikev2", uninstall_while_connected("ikev2-eap")),
             ("final-install", final_install)]
    failed = None
    for label, step in steps:
        print(f"== {label}", flush=True)
        try:
            note = step()
            print(f"PASS {label}" + (f" ({note})" if note else ""), flush=True)
        except (Failure, RuntimeError, OSError, KeyError, ValueError) as error:
            print(f"FAIL {label}: {error}", flush=True)
            failed = label
            break
    smoke.trust("off")
    print("0 failure(s)" if failed is None else f"stopped at {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
