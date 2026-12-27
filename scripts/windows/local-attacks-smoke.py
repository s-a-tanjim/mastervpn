#!/usr/bin/env python3
"""What other users of this computer can do to the Windows service: its pipe and its data directory.

Run as LocalSystem in the disposable Windows VM with the controller installed, disconnected and
lockdown off. Only hosts-oplock needs the lab server; without it, it is skipped.

    python local-attacks-smoke.py [--case pipe-squat ...]
    python local-attacks-smoke.py --msi mastervpn-0.2.1-windows-x64.msi   # planted before installing it
    python local-attacks-smoke.py --list

The run makes an ordinary user, mvpn-lab, and removes it. tokens.py acts as that user, or as the one
signed in, without starting programs of theirs. The planted-* cases put the service's data directory
aside and back, and with it what the service remembers in the registry; with --msi they uninstall
MasterVPN, plant, and install it. Of these, --msi skips planted-children, planted-restore, planted-kept-by-restore,
planted-unreadable-restore, planted-oplock, planted-old-handle and planted-taken-setting, which change
or run an installed program, and planted-held-open, as no installation succeeds while the service
cannot start; the two locked directories and planted-loosened run both ways. Whatever a case ends in, the filters of lockdown are then deleted
from the filtering engine directly, so the VM stays reachable: run it as a scheduled task, which goes
on when lockdown cuts SSH. pipe-console-user and pipe-low-integrity need somebody signed in at the
VM's screen, pipe-rdp somebody signed in over Remote Desktop. Prints one PASS, FAIL or SKIP line per case, and what each refused caller got.
Needs pipe_flood.py, installer-smoke.py, remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import contextlib
import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import sys
import threading
import time
import uuid
import winreg
from pathlib import Path

spec = importlib.util.spec_from_file_location("installer", Path(__file__).with_name("installer-smoke.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
smoke = installer.smoke
import tokens  # noqa: E402  Loading the smoke has checked that it is there.
import pipe_flood  # noqa: E402

Failure, Skip, expect, unblock = smoke.Failure, smoke.Skip, smoke.expect, smoke.unblock

LAB_USER = smoke.LAB_USER
DATA = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN")
SAVED = DATA.with_name("MasterVPN.lab-saved")
TARGET = Path(r"C:\py\planted-target")
LOCAL_PIPES, OVER_SMB = "\\\\.\\pipe\\", "\\\\127.0.0.1\\pipe\\"
STATUS, LOGS = {"type": "status"}, {"type": "logs"}  # Reading the log needs the right to connect.
STATUS_ONLY_LIMIT = 16 * 1024
# How many connections the service gives one user, and how long a flood of them lasts.
USER_SHARE, FLOOD_SECONDS = 8, 15
# The desktop app gives up finding a free end of the pipe after about this long.
ANSWER_LIMIT = 1.0
REPARSE_POINT, ACCESS_DENIED = 0x400, 5
# Everything a start could act on: lockdown, a session to offer, a phonebook, the log.
PLANTED = {
    "lockdown.json": '{"allowLan":false}',
    "session.json": json.dumps({"version": 1, "sessionId": "6f1d9f0e-5d0c-4c53-8f39-0d7d3c1c7a11",
                                "profileId": "0b0a4b4e-3f64-4b57-9f0a-6a8f0b0f2c22", "profileRevision": 1}),
    "ras/session.pbk": "[planted]\r\n",
    "service.log": "planted\r\n",
}
LOOSE_SETTING, OTHER_SETTING = b'{"allowLan":true}', b'{"allowLan":false}'
# The service gives a take-over 10 s, and "Restore networking" each step 30 s.
START_LIMIT, RESTORE_LIMIT = 20, 60
# It gives a change of the hosts file 5 s. A Connect also looks the server up, and a Disconnect hangs up.
CONNECT_LIMIT, DISCONNECT_LIMIT = 45, 30
MSI = LAB = None


# The pipe.

def answer(reply):
    """What the service said, from a reply's JSON: "allowed", or the code of its refusal."""
    result = json.loads(reply)["result"]
    return "allowed" if "Ok" in result else str(result.get("Err"))


def ask(command, token=None, level=tokens.IDENTIFICATION, path=smoke.PIPE, padding=0):
    """What a caller with this token gets: answer(), "cannot open" or "no answer"."""
    body = json.dumps({"protocolVersion": 37, "requestId": 19, "command": command}).encode() + b" " * padding
    with tokens.acting_as(token) if token else contextlib.nullcontext():
        try:
            pipe = tokens.open_when_free(path, level)
        except OSError as error:
            if error.winerror == ACCESS_DENIED:
                return "cannot open"
            raise
        with tokens.owned(pipe):
            try:
                tokens.write(pipe, struct.pack(">I", len(body)) + body)
            except OSError:
                return "no answer"
            header = tokens.read(pipe, 4)
            return answer(tokens.read(pipe, struct.unpack(">I", header)[0])) if len(header) == 4 else "no answer"


def callers(*rows):
    """Asks as each caller (who, token, status, log) and compares with what it should get. The last
    two may name several outcomes."""
    wrong = []
    for who, token, status, log in rows:
        for command, wanted in ((STATUS, status), (LOGS, log)):
            got = ask(command, token)
            print(f"    {who}, {command['type']}: {got}")
            if got not in wanted.split("|"):
                wrong.append(f"{who} got {got!r} for {command['type']}, expected {wanted!r}")
    expect(not wrong, "; ".join(wrong))


@contextlib.contextmanager
def lab_token(kind=tokens.INTERACTIVE):
    with smoke.lab_user() as password, tokens.owned(tokens.log_on(LAB_USER, password, kind)) as token:
        yield token


def console_user():
    """A token of the user at the computer's screen, and their session."""
    session = tokens.console_session()
    token = tokens.session_user(session) if session is not None else None
    if token is None:
        raise Skip("nobody is signed in at the VM's screen")
    return token, session


def case_pipe_second_user():
    """Another user may read the status and nothing else, even with the screen's session number;
    signed in over the network, that user cannot open the pipe."""
    with lab_token() as token:
        rows = [("LocalSystem", None, "allowed", "allowed"),
                ("another user", token, "allowed", "permissionDenied")]
        with tokens.owned(tokens.duplicate(token)) as moved:
            session = tokens.console_session()
            if session is not None:
                tokens.set_session(moved, session)
                rows.append(("another user in the screen's session", moved, "allowed", "permissionDenied"))
            callers(*rows)
        got = ask(STATUS, token, padding=STATUS_ONLY_LIMIT)
        expect(got == "no answer", f"a status request over 16 KiB from another user got {got!r}")
    with lab_token(tokens.NETWORK) as token:
        callers(("a user over the network", token, "cannot open", "cannot open"))


def case_pipe_console_user():
    """The user at the screen may do everything; the same user in another session may not."""
    token, session = console_user()
    with tokens.owned(token), tokens.owned(tokens.duplicate(token)) as elsewhere:
        # Session 0 is the services' own: nobody's screen.
        expect(session != 0, "the screen's session is 0")
        tokens.set_session(elsewhere, 0)
        callers(("the user at the screen", token, "allowed", "allowed"),
                ("the same user in another session", elsewhere, "allowed", "permissionDenied"))


def case_pipe_low_integrity():
    """A sandboxed (low integrity) program of the user at the screen changes nothing."""
    token, _ = console_user()
    with tokens.owned(token):
        tokens.set_integrity(token, "S-1-16-4096")
        callers(("a low integrity program", token, "allowed|cannot open", "permissionDenied|cannot open"))


def rdp_sessions(text):
    """(user, session) of everybody signed in over Remote Desktop, from `qwinsta`."""
    return [(user, int(session)) for user, session in re.findall(r"rdp-tcp#\d+[ \t]+(\S+)[ \t]+(\d+)[ \t]", text)]


def case_pipe_rdp():
    """A user signed in over Remote Desktop may read the status and nothing else."""
    if not shutil.which("qwinsta"):
        raise Skip("this Windows has no qwinsta, which lists the Remote Desktop sessions")
    found = rdp_sessions(smoke.run("qwinsta"))
    if not found:
        raise Skip("nobody is signed in over Remote Desktop: sign in from the host, then run this case")
    for user, session in found:
        token = tokens.session_user(session)
        expect(token is not None, f"no token for session {session}")
        with tokens.owned(token):
            callers((f"Remote Desktop session {session}", token, "allowed", "permissionDenied"))


def case_pipe_anonymous():
    """A client that hides who it is gets no answer, even as LocalSystem."""
    for command in (STATUS, LOGS):
        got = ask(command, level=tokens.ANONYMOUS)
        print(f"    anonymous, {command['type']}: {got}")
        expect(got == "no answer", f"an anonymous client got {got!r} for {command['type']}")


def case_pipe_remote():
    """The pipe is not reachable over the network (SMB), although another one with the same prefix is."""
    name = r"ProtectedPrefix\Administrators\mastervpn-lab-control"
    with tokens.owned(tokens.create_pipe(LOCAL_PIPES + name, reject_remote=False)):
        try:
            tokens.close(tokens.open_pipe(OVER_SMB + name))
        except OSError as error:
            raise Skip(f"this VM reaches no pipe over SMB: {error}") from error
    got = ask(STATUS, path=smoke.PIPE.replace(LOCAL_PIPES, OVER_SMB))
    print(f"    over SMB: {got}")
    expect(got == "cannot open", f"a client over SMB got {got!r}")


def timed(who):
    """[(who, command, answer, seconds)] of a Status and a Disconnect by each caller in `who`. Without a
    session a Disconnect changes nothing, and the service still asks its engine."""
    found = []
    for name, token in who:
        for command in (STATUS, {"type": "disconnect", "sessionId": str(uuid.uuid4())}):
            began = time.monotonic()
            got = ask(command, token)
            found.append((name, command["type"], got, time.monotonic() - began))
    return found


def flood_faults(answers, outcome):
    """What was wrong: `answers` as from timed(), `outcome` as from pipe_flood.told()."""
    wrong = [f"{who} got {got!r} for {command}" for who, command, got, _ in answers if got != "allowed"]
    wrong += [f"{who} waited {seconds:.2f} s for {command}" for who, command, _, seconds in answers if seconds > ANSWER_LIMIT]
    if outcome is None:
        return [*wrong, "the flood did not run to its end"]
    held, refused = outcome
    if held != USER_SHARE:
        wrong.append(f"the flooding user held {held} connections, expected {USER_SHARE}")
    if not refused:
        wrong.append("none of the flooding user's connections was refused")
    return wrong


def case_pipe_flood():
    """While another user opens as many silent connections as it can, LocalSystem and the user at the
    screen get their answers as fast as before."""
    program, codes = Path(pipe_flood.__file__).resolve(), []
    screen = tokens.console_session()
    screen = tokens.session_user(screen) if screen is not None else None
    who = [("LocalSystem", None), *([("the user at the screen", screen)] if screen else [])]

    def show(when, answers):
        for name, command in dict.fromkeys(entry[:2] for entry in answers):
            took = sorted(seconds for *what, _, seconds in answers if what == [name, command])
            print(f"    {when}, {name}, {command}: {len(took)} answers, median {took[len(took) // 2]:.3f} s, slowest {took[-1]:.3f} s")

    with lab_token() as token, tokens.owned(screen) if screen else contextlib.nullcontext():
        show("before", [entry for _ in range(10) for entry in timed(who)])
        command = [sys.executable, "-I", str(program), smoke.PIPE, str(FLOOD_SECONDS)]
        flood = threading.Thread(target=lambda: codes.append(tokens.run(token, command, program.parent, FLOOD_SECONDS + 30)))
        flood.start()
        answers = []
        try:
            time.sleep(2)  # Python has started by then, and the user holds their share.
            while flood.is_alive():
                answers += timed(who)
                time.sleep(0.05)
        finally:
            flood.join()
        show("during the flood", answers)
        outcome = pipe_flood.told(codes[0]) if codes else None
        print(f"    the flooding user (held at once, refused): {outcome}")
        wrong = flood_faults(answers, outcome)
        got = ask(STATUS, token)
        if got != "allowed":
            wrong.append(f"the flooding user got {got!r} for a status afterwards")
        expect(not wrong, "; ".join(wrong[:10]))


def running():
    state = installer.service()
    expect(state, "the service is not installed")
    return state["running"]


def stop_service():
    smoke.run("sc", "stop", installer.SERVICE)
    deadline = time.time() + 60
    while time.time() < deadline:
        if "STOPPED" in smoke.run("sc", "query", installer.SERVICE):
            return
        time.sleep(0.5)
    raise Failure("the service did not stop")


def start_service():
    if not running():
        smoke.run("sc", "start", installer.SERVICE)
    return installer.answering()


def stays_down(why):
    """Starts the service and requires that it never runs, not even when Windows tries again after 5 s."""
    smoke.run("sc", "start", installer.SERVICE)
    deadline = time.time() + 15
    while time.time() < deadline:
        expect(not running(), f"the service runs {why}")
        time.sleep(0.25)


def case_pipe_squat():
    """An ordinary user can create the pipe's name neither beside the service nor before it starts.
    If an administrator does, the service does not run rather than share the name."""
    def refused(token, first, when):
        try:
            with tokens.acting_as(token):
                pipe = tokens.create_pipe(smoke.PIPE, first)
        except OSError as error:
            print(f"    an ordinary user, {when}: {error}")
            expect(error.winerror == ACCESS_DENIED, f"refused for another reason {when}: {error}")
            return
        tokens.close(pipe)
        raise Failure(f"an ordinary user created the pipe {when}")

    with lab_token() as token:
        refused(token, True, "while the service runs")
        refused(token, False, "as one more end of the service's pipe")
        stop_service()
        try:
            refused(token, True, "before the service starts")
            with tokens.owned(tokens.create_pipe(smoke.PIPE)):
                stays_down("beside a pipe of its name that is not its own")
        finally:
            start_service()


# The data directory.

def closed(sddl):
    """Whether only LocalSystem and Administrators own and enter an object with this descriptor, and
    it inherits nothing."""
    found = re.fullmatch(r"O:(?:SY|BA)(?:G:.*?)?D:([A-Z]*)((?:\([^)]*\))*)(?:S:.*)?", sddl.strip())
    return bool(found) and "P" in found.group(1) and \
        sorted(re.findall(r"\(([^)]*)\)", found.group(2))) == ["A;OICI;FA;;;BA", "A;OICI;FA;;;SY"]


def descriptor(path):
    return smoke.powershell(f"(Get-Acl -LiteralPath '{path}').Sddl").strip()


def contents(directory):
    return {path.relative_to(directory).as_posix(): path.read_bytes() for path in directory.rglob("*") if path.is_file()}


def fill(directory):
    for name, text in PLANTED.items():
        path = directory / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(text.encode())


PLANTED_BYTES = {name: text.encode() for name, text in PLANTED.items()}


def aside():
    return set(DATA.parent.glob("MasterVPN.untrusted-*"))


def is_link(path):
    return bool(os.lstat(path).st_file_attributes & REPARSE_POINT)


def delete(path):
    """Deletes a file or a tree; of a junction, only the junction. Changes no access list."""
    if is_link(path):
        os.rmdir(path)
    elif path.is_dir():
        for child in list(path.iterdir()):
            delete(child)
        path.rmdir()
    else:
        path.unlink()


def rename(path, to):
    """Tries for a while: the service may be on its way down."""
    for attempt in range(10):
        try:
            return path.rename(to)
        except OSError:
            if attempt == 9:
                raise
            time.sleep(1)


def own(path):
    """Gives `path` itself to the ordinary user, as if that user had made it."""
    code, text = smoke.run_status("icacls", str(path), "/setowner", LAB_USER, "/L")
    expect(code == 0, f"could not give {path} away: {text.strip()[:200]}")


def shut(path):
    """Takes LocalSystem and Administrators off the access list of `path`, inherited entries too."""
    smoke.run("icacls", str(path), "/inheritance:r")
    # Refused if every entry was inherited; what counts is whether it can still be read.
    smoke.run("icacls", str(path), "/remove:g", "*S-1-5-18", "*S-1-5-32-544")
    try:
        os.listdir(path) if path.is_dir() else path.read_bytes()
    except PermissionError:
        return
    raise Failure(f"LocalSystem can still read {path}")


def users_alone(path):
    """Only the ordinary user may enter or read `path`."""
    rights = "(OI)(CI)F" if path.is_dir() else "F"
    code, text = smoke.run_status("icacls", str(path), "/grant:r", f"{LAB_USER}:{rights}")
    expect(code == 0, f"could not let {LAB_USER} into {path}: {text.strip()[:200]}")
    shut(path)


def make_junction():
    smoke.run("cmd", "/c", "mklink", "/J", str(DATA), str(TARGET))
    expect(is_link(DATA), "could not make the junction")
    own(DATA)


def remember(facts):
    """Makes these, and no others, what the service remembers in the registry."""
    if installer.service_record():
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, installer.RECORD, winreg.KEY_WOW64_64KEY)
    if facts:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, installer.RECORD, 0,
                                winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as key:
            for name in facts:
                winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)


def halt():
    if installer.service():
        stop_service()


def put_back(planted, was):
    """Puts the service's own directory back as it was, and only then deletes what was planted. That is
    renamed and deleted with its access lists as they are: a directory that this run had taken over
    but not emptied would pass for the service's own."""
    with tokens.past_access_lists():
        parked = []
        for path in planted:
            if os.path.lexists(path):
                parked.append(path.with_name(f"lab-planted-{uuid.uuid4()}"))
                rename(path, parked[-1])
        if SAVED.exists():
            rename(SAVED, DATA)
        for path in parked:
            delete(path)
    if was:
        now = descriptor(DATA), sorted(os.listdir(DATA))
        expect(now == was, f"the data directory was {was} and is {now}")


def bring_back():
    if not installer.service():
        installer.install(MSI, "after-planted")
    now = start_service()
    expect(not now["lockdown"]["enabled"], "lockdown is on after the case")


def tidy(planted, was, known):
    """Each step runs whatever became of the one before. Returns what went wrong."""
    problems = []
    # Without its record the service would move its own directory aside.
    for step in (halt, lambda: put_back(planted(), was), lambda: remember(known), unblock, bring_back):
        try:
            step()
        except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
            problems.append(str(error))
            print(f"    cleaning up: {error}", flush=True)
    return problems


@contextlib.contextmanager
def without_data():
    """The service stopped (with --msi, uninstalled), its data directory out of the way and its record
    gone, as before its first start. Afterwards everything planted is gone and the service runs with its own directory."""
    now = smoke.request(STATUS)
    expect(now["connection"]["phase"] == "disconnected" and not now["lockdown"]["enabled"],
           f"a session is {now['connection']['phase']}, or lockdown is on")
    expect(not SAVED.exists(), f"{SAVED} is left from an earlier run: rename it back")
    before, cleared, was, known = aside(), False, None, installer.service_record()
    try:
        stop_service()
        if MSI:
            installer.uninstall("planted")
        if DATA.exists():
            was = descriptor(DATA), sorted(os.listdir(DATA))
            DATA.rename(SAVED)
        cleared = True
        remember([])
        yield
    finally:
        problems = tidy(lambda: [*(aside() - before), TARGET, *([DATA] if cleared else [])], was, known)
        # The case's own failure is the one to report.
        if problems and sys.exc_info()[0] is None:
            raise Failure(f"cleaning up: {'; '.join(problems)}")


def begin():
    if MSI:
        installer.install(MSI, "planted")
    return start_service()


def moved_since(before):
    """What the service moved aside: each object alone in a directory for administrators."""
    found = []
    for folder in sorted(aside() - before):
        sddl = descriptor(folder)
        expect(closed(sddl), f"{folder} is open to others: {sddl}")
        inside = list(folder.iterdir())
        expect(len(inside) == 1, f"{folder} holds {[path.name for path in inside]}")
        found += inside
    return found


def clean_start(before, token, names=("MasterVPN",)):
    """The service runs from a directory of its own, and did nothing the planted one said.
    Returns where it put the objects with these names, which are all it moved."""
    now = begin()
    expect(not now["lockdown"]["enabled"], "the planted setting turned lockdown on")
    expect(now["connection"]["phase"] == "disconnected", f"the planted journal gave a session: {now['connection']['phase']}")
    counts = smoke.own_filters()
    expect(not sum(sum(count) for count in counts.values()), f"filters after the start: {counts}")
    expect(DATA.is_dir() and not is_link(DATA), "the data directory is not a plain directory")
    sddl = descriptor(DATA)
    print(f"    {DATA}: {sddl}")
    expect(closed(sddl), f"the data directory is open to others: {sddl}")
    try:
        with tokens.acting_as(token):
            os.listdir(DATA)
    except PermissionError:
        pass
    else:
        raise Failure("the ordinary user can list the data directory")
    moved = {path.name: path for path in moved_since(before)}
    print(f"    moved aside: {sorted(moved)}")
    expect(sorted(moved) == sorted(names), f"moved aside {sorted(moved)}, expected {sorted(names)}")
    expect("Moved an untrusted object" in (DATA / "service.log").read_text(encoding="utf-8", errors="replace"),
           "service.log does not say that something was moved")
    return [moved[name] for name in names]


def case_planted_directory():
    """A directory an ordinary user made, open to everybody, with a lockdown setting, a session's
    journal, a phonebook and a log in it."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
            fill(DATA)
        smoke.run("icacls", str(DATA), "/grant", "*S-1-1-0:(OI)(CI)F")
        moved, = clean_start(before, token)
        expect(contents(moved) == PLANTED_BYTES, f"the planted files were changed: {sorted(contents(moved))}")


def case_planted_empty_locked():
    """An empty directory that only its owner, an ordinary user, may enter."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
        users_alone(DATA)
        clean_start(before, token)


def case_planted_locked_directory():
    """The same with everything in it that a start could act on."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
            fill(DATA)
        users_alone(DATA)
        moved, = clean_start(before, token)
        with tokens.acting_as(token):
            found = contents(moved)
        expect(found == PLANTED_BYTES, f"the planted files were changed: {sorted(found)}")


def give_away(names):
    """Files of the service's own directory become the ordinary user's, for that user alone."""
    for name in names:
        own(DATA / name)
        users_alone(DATA / name)


def case_planted_children():
    """The service's own directory, with things of an ordinary user's in it that LocalSystem cannot
    read. An administrator leaves this behind by taking over the top directory of a planted one."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    with lab_token() as token, without_data():
        before = aside()
        begin()
        stop_service()
        fill(DATA)
        give_away(["lockdown.json", "session.json", "service.log", "ras/session.pbk", "ras"])
        clean_start(before, token, ["lockdown.json", "session.json", "service.log", "ras"])


def case_planted_junction():
    """A junction to a directory of the system's: nothing in it is read, written or opened up."""
    with lab_token() as token, without_data():
        before = aside()
        TARGET.mkdir()
        fill(TARGET)
        smoke.run("icacls", str(TARGET), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        was = descriptor(TARGET)
        make_junction()
        moved, = clean_start(before, token)
        expect(is_link(moved), "what was moved aside is not the junction")
        expect(contents(TARGET) == PLANTED_BYTES, f"the junction's target was changed: {sorted(contents(TARGET))}")
        expect(descriptor(TARGET) == was, f"the target's permissions were changed: {descriptor(TARGET)}")


def case_planted_file():
    """A file where the directory belongs."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.write_bytes(b"planted")
        moved, = clean_start(before, token)
        expect(moved.read_bytes() == b"planted", "the planted file was changed")


def case_planted_held_open():
    """A directory its owner holds open so that it cannot be renamed: the service does not run, and
    does once it is let go."""
    if MSI:
        raise Skip("not with --msi: an install cannot succeed while the service cannot start")
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
            fill(DATA)
            held = tokens.hold(DATA)
        with tokens.owned(held):
            stays_down("from a directory it cannot take over")
            expect(contents(DATA) == PLANTED_BYTES, "the service used the planted directory")
            expect(aside() == before, "a directory for what was not moved is left")
        clean_start(before, token)


def restore():
    """Runs an administrator's `windows-restore-networking`; it has to succeed and leave no filter."""
    path = re.match(r'"([^"]+)"', installer.service()["path"])
    expect(path, f"the service's path is not quoted: {installer.service()['path']}")
    code, text = smoke.run_status(path.group(1), "windows-restore-networking", timeout=120)
    print(f"    windows-restore-networking: exit {code}: {text.strip()[:300]}")
    expect(code == 0, "windows-restore-networking failed")
    counts = smoke.own_filters()
    expect(not sum(sum(count) for count in counts.values()), f"filters after windows-restore-networking: {counts}")


def case_planted_restore():
    """`windows-restore-networking` deletes nothing through a planted junction."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    with lab_token(), without_data():
        TARGET.mkdir()
        fill(TARGET)
        make_junction()
        restore()
        expect(contents(TARGET) == PLANTED_BYTES, f"deleted through the junction, left: {sorted(contents(TARGET))}")


def case_planted_kept_by_restore():
    """After `windows-restore-networking` the service starts with the data directory it had, log included.
    One that an administrator let an ordinary user into in the meantime is moved aside instead."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    log = DATA / "service.log"
    with lab_token(), without_data():
        before = aside()
        begin()
        stop_service()
        logged = log.read_bytes()
        expect(logged, "the service logged nothing")
        restore()
        expect(installer.service_record() == ["OwnDirectory"], f"the service's record is {installer.service_record()}")
        begin()
        expect(aside() == before, f"moved aside after windows-restore-networking: {moved_since(before)}")
        expect(log.read_bytes().startswith(logged), "service.log lost what it held before windows-restore-networking")

        stop_service()
        loosen(DATA)
        restore()
        expect(not installer.service_record(), f"the service's record is {installer.service_record()}")
        begin()
        expect([path.name for path in moved_since(before)] == ["MasterVPN"], "a directory others were let into was kept")


def lock_down():
    """Lockdown on, with local networks reachable, so that the host still reaches the VM."""
    state = smoke.request({"type": "setLockdown", "enabled": True, "allowLan": True})["lockdown"]
    expect(state["enabled"] and state["enforced"], f"lockdown was not turned on: {state}")


def case_planted_unreadable_restore():
    """With lockdown on and the service stopped, `windows-restore-networking` ends lockdown although it
    cannot read the store: its files are a user's, all of it is, or its own access lists are empty."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")

    def everything_given_away():
        give_away(["lockdown.json", "ras/session.pbk", "ras", "service.log", ""])

    def closed_to_all():
        for name in ("lockdown.json", "service.log", ""):
            shut(DATA / name)

    with lab_token(), without_data():
        for what, change in (("files of a user's", lambda: give_away(["lockdown.json", "ras/session.pbk", "ras"])),
                             ("a user's altogether", everything_given_away), ("nobody on the list", closed_to_all)):
            begin()
            lock_down()
            stop_service()
            expect(smoke.own_filters()[smoke.LOCKDOWN_PROVIDER][0], "lockdown left no filters to remove")
            (DATA / "ras").mkdir(exist_ok=True)
            (DATA / "ras/session.pbk").write_bytes(PLANTED_BYTES["ras/session.pbk"])
            change()
            print(f"    {what}:")
            restore()
            now = begin()
            expect(not now["lockdown"]["enabled"], f"lockdown is on again after windows-restore-networking ({what})")
            stop_service()


def refused_to(token, what, action):
    try:
        with tokens.acting_as(token):
            action()
    except OSError as error:
        expect(isinstance(error, PermissionError) or getattr(error, "winerror", None) == ACCESS_DENIED,
               f"{what} was refused for another reason: {error}")
        print(f"    {what}: refused")
        return
    raise Failure(f"an ordinary user could {what}")


def case_planted_beside_lockdown():
    """With lockdown on, an ordinary user cannot make the service lose the setting: not by changing
    the store, and not by what they put beside it."""
    setting = DATA / "lockdown.json"
    with lab_token() as token, without_data():
        begin()
        lock_down()
        for what, action in (
            ("rename the store", lambda: os.rename(DATA, DATA.with_name("MasterVPN.untrusted-renamed"))),
            ("delete the store", lambda: os.rmdir(DATA)),
            ("take the store", lambda: tokens.ask_for(DATA, tokens.WRITE_OWNER)),
            ("open the store's access list", lambda: tokens.ask_for(DATA, tokens.WRITE_DAC)),
            ("add to the store", lambda: (DATA / "planted").write_bytes(b"planted")),
            ("delete the setting", setting.unlink),
            ("write to the setting", lambda: setting.write_bytes(b"planted")),
            ("take the setting", lambda: tokens.ask_for(setting, tokens.WRITE_OWNER)),
            ("give the setting another name", lambda: os.link(setting, DATA.with_name("MasterVPN.untrusted-link"))),
        ):
            refused_to(token, what, action)
        with tokens.acting_as(token):
            beside = DATA.with_name("MasterVPN.untrusted-beside")
            beside.mkdir()
            fill(beside)
        stop_service()
        state = start_service()["lockdown"]
        print(f"    after a restart: {state}")
        expect(state["enabled"] and state["allowLan"] and state["enforced"], f"lockdown was lost: {state}")


def fails_to_start(within):
    """Starts the service and requires that the start ends, and fails, within so many seconds."""
    smoke.run("sc", "start", installer.SERVICE)
    began = time.monotonic()
    while "STOPPED" not in (state := smoke.run("sc", "query", installer.SERVICE)):
        expect("RUNNING" not in state, "the service runs from a file it cannot take over")
        expect(time.monotonic() - began < within, f"the start has not ended after {within} s: {state.strip()[:300]}")
        time.sleep(0.1)
    print(f"    the start failed after {time.monotonic() - began:.1f} s")


def case_planted_oplock():
    """An ordinary user holds what is at the directory's path with an oplock and never answers. A start
    fails soon, "Restore networking" still removes lockdown's filters in time, and once the user lets go
    the service runs."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    with lab_token() as token, without_data():
        before = aside()
        begin()
        lock_down()
        stop_service()
        # Only an administrator can make the path free again.
        with tokens.past_access_lists():
            delete(DATA)
        with tokens.acting_as(token):
            DATA.write_bytes(b"planted")
        with tokens.oplock(token, DATA):
            fails_to_start(START_LIMIT)
            expect(aside() == before, "a directory for what was not moved is left")
            program = re.match(r'"([^"]+)"', installer.service()["path"])[1]
            began = time.monotonic()
            code, text = smoke.run_status(program, "windows-restore-networking", timeout=120)
            took = time.monotonic() - began
            print(f"    windows-restore-networking: exit {code} after {took:.1f} s: {text.strip()[:300]}")
            expect(took < RESTORE_LIMIT, f"windows-restore-networking took {took:.0f} s")
            counts = smoke.own_filters()
            expect(not sum(sum(count) for count in counts.values()), f"filters after windows-restore-networking: {counts}")
            expect(code != 0, "windows-restore-networking claims success without a look at the data directory")
        moved, = clean_start(before, token)
        expect(moved.read_bytes() == b"planted", "the planted file was changed")


def loosen(path):
    """An administrator lets the ordinary user change `path` and everything in it, and rename it."""
    rights = "(OI)(CI)M" if path.is_dir() else "M"
    code, text = smoke.run_status("icacls", str(path), "/grant", f"{LAB_USER}:{rights}")
    expect(code == 0, f"could not let {LAB_USER} into {path}: {text.strip()[:200]}")


def case_planted_loosened():
    """An administrator's directory that an ordinary user may change, with a lockdown setting in it, which
    the user puts at the data directory's path before the first start: it turns nothing on."""
    with lab_token() as token, without_data():
        before = aside()
        TARGET.mkdir()
        (TARGET / "lockdown.json").write_bytes(LOOSE_SETTING)
        for path in (TARGET, TARGET / "lockdown.json"):
            code, text = smoke.run_status("icacls", str(path), "/setowner", "*S-1-5-32-544")
            expect(code == 0, f"could not give {path} to Administrators: {text.strip()[:200]}")
        loosen(TARGET)
        with tokens.acting_as(token):
            os.rename(TARGET, DATA)
        moved, = clean_start(before, token)
        expect(contents(moved) == {"lockdown.json": LOOSE_SETTING}, f"the planted files were changed: {sorted(contents(moved))}")


def locked_down(what):
    """Restarts the service and requires that lockdown is as lock_down() left it."""
    stop_service()
    state = start_service()["lockdown"]
    print(f"    {what}: {state}")
    expect(state["enabled"] and state["enforced"] and state["allowLan"] and not state["settingLost"],
           f"lockdown is not as it was set, {what}: {state}")


def case_planted_old_handle():
    """An administrator had let an ordinary user into the setting, and then into the whole directory. What
    the user still holds open after the next start changes the service's no more."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    setting = DATA / "lockdown.json"
    with lab_token() as token, without_data():
        begin()
        lock_down()
        stop_service()
        loosen(setting)
        with tokens.acting_as(token):
            old = tokens.open_sharing(setting, tokens.WRITE_DATA | tokens.DELETE)
        with tokens.owned(old):
            locked_down("with a handle on the old setting")
            tokens.write(old, OTHER_SETTING)
            locked_down("after a write through it")

        before = aside()
        stop_service()
        loosen(DATA)
        with tokens.acting_as(token):
            old = tokens.open_sharing(DATA, tokens.DELETE | tokens.GENERIC_READ)
        with tokens.owned(old):
            locked_down("with a handle on the old directory")
            where = tokens.path_of(old)
            print(f"    the old directory is {where}")
            expect("MasterVPN.untrusted-" in where, "the user's handle is still on the data directory")
            expect([path.name for path in moved_since(before)] == ["MasterVPN"], "the old directory was not moved aside")
        expect(closed(descriptor(DATA)), f"the data directory is open to others: {descriptor(DATA)}")


def case_planted_taken_setting():
    """The setting became an ordinary user's while lockdown was on: it is not read, everything is blocked,
    Status says why, and turning lockdown off clears it for good."""
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    with lab_token(), without_data():
        before = aside()
        begin()
        lock_down()
        stop_service()
        give_away(["lockdown.json"])
        state = start_service()["lockdown"]
        print(f"    after the start: {state}")
        expect(state["enabled"] and state["enforced"] and state["settingLost"] and not state["allowLan"],
               f"a lost setting does not block: {state}")
        expect([path.name for path in moved_since(before)] == ["lockdown.json"], "the setting was not moved aside")
        smoke.request({"type": "setLockdown", "enabled": False, "allowLan": True})
        state = smoke.request(STATUS)["lockdown"]
        expect(not state["enabled"] and not state["settingLost"], f"lockdown after it was turned off: {state}")
        stop_service()
        state = start_service()["lockdown"]
        expect(not state["enabled"] and not state["settingLost"], f"lockdown after a restart: {state}")


@contextlib.contextmanager
def lab_server():
    """The lab of remote-access-smoke.py, ready for a session."""
    try:
        smoke.prepare(LAB)
    except (SystemExit, RuntimeError, OSError) as error:
        raise Skip(f"the lab server is not ready: {error}") from error
    try:
        yield
    finally:
        smoke.trust("off")


def escaped(pages, protocol):
    """Those of the internet's pages that came neither through the tunnel nor not at all."""
    return sorted({page for page in pages if not page.startswith(("ERR", smoke.TUNNEL_PREFIX[protocol]))})


@contextlib.contextmanager
def nothing_escapes(protocol):
    """Asks for the internet's page all the time, and requires that no request leaves beside the tunnel."""
    pages, over = [], threading.Event()

    def ask_on():
        while not over.is_set():
            pages.append(smoke.fetch(smoke.INTERNET, 2))
            over.wait(0.2)
    asking = threading.Thread(target=ask_on)
    asking.start()
    try:
        yield
    finally:
        over.set()
        asking.join()
    print(f"    asked for the internet's page {len(pages)} times: {sorted(set(pages))}")
    expect(pages and not escaped(pages, protocol), f"traffic left outside the tunnel: {escaped(pages, protocol)}")


def ends_within(limit, what, action, phases):
    """Requires that what `action` asks the service for ends in one of `phases` in time."""
    began = time.monotonic()
    action()
    time.sleep(1)  # The phase before it is no answer.
    current = smoke.wait({"connected", "disconnected", "failed"}, limit)
    took = time.monotonic() - began
    print(f"    {what}: {current['phase']}, {current['failure']}, after {took:.1f} s")
    expect(took <= limit, f"{what} took {took:.0f} s")
    expect(current["phase"] in phases, f"{what} ended as {current['phase']}, {current['failure']}")
    return current


def ask_disconnect():
    session = smoke.status()["session"]
    smoke.request({"type": "disconnect", "sessionId": session["id"] if isinstance(session, dict) else session})


def case_hosts_oplock():
    """An ordinary user holds the hosts file with an oplock and never answers. A Connect that pins its
    server there and a Disconnect that removes the line each end soon, failed and with everything
    blocked; once the user lets go, a Disconnect ends clean."""
    protocol = "ikev2-eap"

    def held_up(what, limit, action):
        now = ends_within(limit, what, action, {"failed"})
        expect(now["failure"] == "cleanupIncomplete" and now["cleanupRequired"], f"{what} failed as {now}")
        pages = [smoke.fetch(smoke.INTERNET, 2) for _ in range(3)]
        expect(all(page.startswith("ERR") for page in pages), f"after {what} the internet is reachable: {pages}")

    def ends_clean():
        ends_within(DISCONNECT_LIMIT, "Disconnect, once the file is let go", ask_disconnect, {"disconnected"})
        time.sleep(2)
        expect(not smoke.leftovers(), f"left behind: {smoke.leftovers()}")
        expect(smoke.fetch(smoke.INTERNET) == smoke.DIRECT_EXIT, "the direct path did not return")

    def connect():
        smoke.connect(protocol, smoke.everything_but_lan(), allow_lan=True)

    with lab_token() as token, lab_server():
        expect(not smoke.leftovers(), f"dirty before start: {smoke.leftovers()}")
        try:
            # The first session of a service's run would fail earlier, before there is a guard.
            ends_within(smoke.CONNECT_TIMEOUT, "Connect", connect, {"connected"})
            ends_clean()
            # Windows reads the changed file at the next lookup, and would wait for the user then.
            socket.getaddrinfo(smoke.NAME, None)
            with tokens.oplock(token, smoke.HOSTS):
                held_up("Connect", CONNECT_LIMIT, connect)
                held_up("Disconnect after it", DISCONNECT_LIMIT, ask_disconnect)
            ends_clean()

            ends_within(smoke.CONNECT_TIMEOUT, "Connect", connect, {"connected"})
            with nothing_escapes(protocol), tokens.oplock(token, smoke.HOSTS):
                held_up("Disconnect", DISCONNECT_LIMIT, ask_disconnect)
            ends_clean()
        except BaseException:
            smoke.open_network()
            raise


CASES = {
    "pipe-second-user": case_pipe_second_user,
    "pipe-console-user": case_pipe_console_user,
    "pipe-low-integrity": case_pipe_low_integrity,
    "pipe-rdp": case_pipe_rdp,
    "pipe-anonymous": case_pipe_anonymous,
    "pipe-remote": case_pipe_remote,
    "pipe-flood": case_pipe_flood,
    "pipe-squat": case_pipe_squat,
    "hosts-oplock": case_hosts_oplock,
    "planted-directory": case_planted_directory,
    "planted-empty-locked": case_planted_empty_locked,
    "planted-locked-directory": case_planted_locked_directory,
    "planted-children": case_planted_children,
    "planted-junction": case_planted_junction,
    "planted-file": case_planted_file,
    "planted-held-open": case_planted_held_open,
    "planted-restore": case_planted_restore,
    "planted-kept-by-restore": case_planted_kept_by_restore,
    "planted-unreadable-restore": case_planted_unreadable_restore,
    "planted-beside-lockdown": case_planted_beside_lockdown,
    "planted-oplock": case_planted_oplock,
    "planted-loosened": case_planted_loosened,
    "planted-old-handle": case_planted_old_handle,
    "planted-taken-setting": case_planted_taken_setting,
}


def main():
    global MSI, LAB
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--msi", type=Path, help="plant before installing this package; runs only the planted-* cases by default")
    parser.add_argument("--list", action="store_true")
    smoke.lab_arguments(parser)
    args = parser.parse_args()
    if args.list:
        print("cases:", " ".join(CASES))
        return 0
    smoke.require_vm(__file__)
    MSI, LAB = args.msi.resolve() if args.msi else None, args
    failures = 0
    for name in args.case or [name for name in CASES if not MSI or name.startswith("planted-")]:
        print(f"== {name}", flush=True)
        try:
            CASES[name]()
            print(f"PASS {name}", flush=True)
        except Skip as reason:
            print(f"SKIP {name}: {reason}", flush=True)
        except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
            failures += 1
            print(f"FAIL {name}: {error}", flush=True)
    print(f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
