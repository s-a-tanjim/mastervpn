#!/usr/bin/env python3
"""What other users of this computer can do to the Windows service: its pipe and its data directory.

Run as LocalSystem in the disposable Windows VM with the controller installed, disconnected and
lockdown off. No lab server is needed.

    python local-attacks-smoke.py [--case pipe-squat ...]
    python local-attacks-smoke.py --msi mastervpn-0.2.1-windows-x64.msi   # planted before installing it
    python local-attacks-smoke.py --list

The run makes an ordinary user, mvpn-lab, and removes it. tokens.py acts as that user, or as the one
signed in, without starting programs of theirs. The planted-* cases put the service's data directory
aside and back; with --msi they uninstall MasterVPN, plant, and install it. pipe-console-user and
pipe-low-integrity need somebody signed in at the VM's screen, pipe-rdp somebody signed in over
Remote Desktop. Prints one PASS, FAIL or SKIP line per case, and what each refused caller got.
"""
import argparse
import contextlib
import importlib.util
import json
import os
import re
import shutil
import struct
import sys
import time
import uuid
from pathlib import Path

import tokens

spec = importlib.util.spec_from_file_location("installer", Path(__file__).with_name("installer-smoke.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
smoke = installer.smoke
Failure, Skip, expect = smoke.Failure, smoke.Skip, smoke.expect

LAB_USER = "mvpn-lab"
DATA = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN")
SAVED = DATA.with_name("MasterVPN.lab-saved")
TARGET = Path(r"C:\py\planted-target")
LOCAL_PIPES, OVER_SMB = "\\\\.\\pipe\\", "\\\\127.0.0.1\\pipe\\"
STATUS, LOGS = {"type": "status"}, {"type": "logs"}  # Reading the log needs the right to connect.
STATUS_ONLY_LIMIT = 16 * 1024
REPARSE_POINT, ACCESS_DENIED, PIPE_BUSY = 0x400, 5, 231
# Everything a start could act on: lockdown, a session to offer, a phonebook, the log.
PLANTED = {
    "lockdown.json": '{"allowLan":false}',
    "session.json": json.dumps({"version": 1, "sessionId": "6f1d9f0e-5d0c-4c53-8f39-0d7d3c1c7a11",
                                "profileId": "0b0a4b4e-3f64-4b57-9f0a-6a8f0b0f2c22", "profileRevision": 1}),
    "ras/session.pbk": "[planted]\r\n",
    "service.log": "planted\r\n",
}
MSI = None


# The pipe.

def answer(reply):
    """What the service said, from a reply's JSON: "allowed", or the code of its refusal."""
    result = json.loads(reply)["result"]
    return "allowed" if "Ok" in result else str(result.get("Err"))


def ask(command, token=None, level=tokens.IDENTIFICATION, path=smoke.PIPE, padding=0):
    """What a caller with this token gets: answer(), "cannot open" or "no answer"."""
    body = json.dumps({"protocolVersion": 36, "requestId": 19, "command": command}).encode() + b" " * padding
    with tokens.acting_as(token) if token else contextlib.nullcontext():
        for _ in range(20):
            try:
                pipe = tokens.open_pipe(path, level)
                break
            except OSError as error:
                if error.winerror == ACCESS_DENIED:
                    return "cannot open"
                if error.winerror != PIPE_BUSY:
                    raise
                time.sleep(0.1)
        else:
            raise Failure("the pipe stayed busy")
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
def lab_user():
    """An ordinary user of this computer; yields its password."""
    password = f"Lab-{uuid.uuid4().hex[:6]}Aa1"
    smoke.run("net", "user", LAB_USER, "/delete")
    code, text = smoke.run_status("net", "user", LAB_USER, password, "/add")
    expect(code == 0, f"could not add the user {LAB_USER}: {text.strip()[:200]}")
    try:
        yield password
    finally:
        smoke.run("net", "user", LAB_USER, "/delete")


@contextlib.contextmanager
def lab_token(kind=tokens.INTERACTIVE):
    with lab_user() as password, tokens.owned(tokens.log_on(LAB_USER, password, kind)) as token:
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


def remove(path):
    """Deletes what a case planted; of a junction, only the junction."""
    if not os.path.lexists(path):
        return
    if is_link(path):
        os.rmdir(path)
        return
    smoke.run("takeown", "/F", str(path), "/A")
    smoke.run("icacls", str(path), "/reset")
    if path.is_dir():
        smoke.run("icacls", str(path), "/reset", "/T", "/C")
        shutil.rmtree(path)
    else:
        path.unlink()


def own(path):
    """Gives `path` itself to the ordinary user, as if that user had made it."""
    code, text = smoke.run_status("icacls", str(path), "/setowner", LAB_USER, "/L")
    expect(code == 0, f"could not give {path} away: {text.strip()[:200]}")


def make_junction():
    smoke.run("cmd", "/c", "mklink", "/J", str(DATA), str(TARGET))
    expect(is_link(DATA), "could not make the junction")
    own(DATA)


@contextlib.contextmanager
def without_data():
    """The service stopped (with --msi, uninstalled) and its data directory out of the way.
    Afterwards everything planted is gone and the service runs with its own directory."""
    now = smoke.request(STATUS)
    expect(now["connection"]["phase"] == "disconnected" and not now["lockdown"]["enabled"],
           f"a session is {now['connection']['phase']}, or lockdown is on")
    expect(not SAVED.exists(), f"{SAVED} is left from an earlier run: rename it back")
    before, cleared = aside(), False
    stop_service()
    try:
        if MSI:
            installer.uninstall("planted")
        if DATA.exists():
            DATA.rename(SAVED)
        cleared = True
        yield
    finally:
        if installer.service():
            stop_service()
        for path in (aside() - before) | ({DATA} if cleared else set()):
            remove(path)
        remove(TARGET)
        if SAVED.exists():
            SAVED.rename(DATA)
        if not installer.service():
            installer.install(MSI, "after-planted")
        start_service()


def begin():
    if MSI:
        installer.install(MSI, "planted")
    return start_service()


def clean_start(before, token):
    """The service runs from a directory of its own, and did nothing the planted one said.
    Returns where it put that one."""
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
    moved = aside() - before
    expect(len(moved) == 1, f"moved aside: {sorted(path.name for path in moved)}")
    expect("Moved an untrusted object" in (DATA / "service.log").read_text(encoding="utf-8", errors="replace"),
           "service.log does not say that something was moved")
    return moved.pop()


def case_planted_directory():
    """A directory an ordinary user made, open to everybody, with a lockdown setting, a session's
    journal, a phonebook and a log in it."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
            fill(DATA)
        smoke.run("icacls", str(DATA), "/grant", "*S-1-1-0:(OI)(CI)F")
        moved = clean_start(before, token)
        expect(contents(moved) == PLANTED_BYTES, f"the planted files were changed: {sorted(contents(moved))}")


def case_planted_locked_directory():
    """The same, but only that user may enter it: LocalSystem is not on its list."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.mkdir()
            fill(DATA)
        smoke.run("icacls", str(DATA), "/inheritance:r", "/grant:r", f"{LAB_USER}:(OI)(CI)F")
        expect("SY)" not in descriptor(DATA), "LocalSystem is still on the planted directory's list")
        clean_start(before, token)


def case_planted_junction():
    """A junction to a directory of the system's: nothing in it is read, written or opened up."""
    with lab_token() as token, without_data():
        before = aside()
        TARGET.mkdir()
        fill(TARGET)
        smoke.run("icacls", str(TARGET), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        was = descriptor(TARGET)
        make_junction()
        moved = clean_start(before, token)
        expect(is_link(moved), "what was moved aside is not the junction")
        expect(contents(TARGET) == PLANTED_BYTES, f"the junction's target was changed: {sorted(contents(TARGET))}")
        expect(descriptor(TARGET) == was, f"the target's permissions were changed: {descriptor(TARGET)}")


def case_planted_file():
    """A file where the directory belongs."""
    with lab_token() as token, without_data():
        before = aside()
        with tokens.acting_as(token):
            DATA.write_bytes(b"planted")
        moved = clean_start(before, token)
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
        clean_start(before, token)


def case_planted_restore():
    """The uninstaller's `windows-restore-networking` deletes nothing through a planted junction."""
    path = re.match(r'"([^"]+)"', installer.service()["path"])
    expect(path, f"the service's path is not quoted: {installer.service()['path']}")
    if MSI:
        raise Skip("not with --msi: it needs the installed program")
    with lab_token(), without_data():
        TARGET.mkdir()
        fill(TARGET)
        make_junction()
        code, text = smoke.run_status(path.group(1), "windows-restore-networking", timeout=120)
        expect(code == 0, f"windows-restore-networking failed with {code}: {text.strip()[:200]}")
        expect(contents(TARGET) == PLANTED_BYTES, f"deleted through the junction, left: {sorted(contents(TARGET))}")


CASES = {
    "pipe-second-user": case_pipe_second_user,
    "pipe-console-user": case_pipe_console_user,
    "pipe-low-integrity": case_pipe_low_integrity,
    "pipe-rdp": case_pipe_rdp,
    "pipe-anonymous": case_pipe_anonymous,
    "pipe-remote": case_pipe_remote,
    "pipe-squat": case_pipe_squat,
    "planted-directory": case_planted_directory,
    "planted-locked-directory": case_planted_locked_directory,
    "planted-junction": case_planted_junction,
    "planted-file": case_planted_file,
    "planted-held-open": case_planted_held_open,
    "planted-restore": case_planted_restore,
}


def main():
    global MSI
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--msi", type=Path, help="plant before installing this package; runs only the planted-* cases by default")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    if args.list:
        print("cases:", " ".join(CASES))
        return 0
    smoke.require_vm(__file__)
    MSI = args.msi.resolve() if args.msi else None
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
