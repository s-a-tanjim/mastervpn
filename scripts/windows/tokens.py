"""Acting as another user from a LocalSystem process, for local-attacks-smoke.py, sign_in_cases.py and
anyconnect_cases.py.

`acting_as` lets the calling thread impersonate a token: Windows checks files and pipes against it, a
file made under it belongs to that user, and a pipe server that identifies its client sees it. No
process of that user is started. `run` starts one, for what only a program of theirs shows. ctypes
finds the Windows libraries only when a function is called."""
import collections
import contextlib
import ctypes
from ctypes import wintypes
import subprocess
import time

INTERACTIVE, NETWORK = 2, 3  # LOGON32_LOGON_*
MAXIMUM_ALLOWED, IMPERSONATION = 0x02000000, 2
PRIMARY_TOKEN, IMPERSONATION_TOKEN = 1, 2  # TOKEN_TYPE
WAIT_OBJECT, WAIT_TIMEOUT = 0, 0x102
TOKEN_USER, TOKEN_GROUPS, RESTRICTED_SIDS, SESSION_ID, ELEVATION, INTEGRITY_LEVEL = 1, 2, 11, 12, 20, 25  # TOKEN_INFORMATION_CLASS
QUERY_LIMITED_INFORMATION, TOKEN_DUPLICATE, TOKEN_QUERY = 0x1000, 0x2, 0x8
ADJUST_PRIVILEGES, PRIVILEGE_ENABLED = 0x20, 0x2
CREATE_SUSPENDED, DETACHED_PROCESS = 0x4, 0x8
# Windows takes no other length for these classes, and tells that of the others.
FIXED_SIZES, INSUFFICIENT_BUFFER = {SESSION_ID: 4, ELEVATION: 4}, 122
GROUP_ENABLED, SE_GROUP_INTEGRITY = 0x4, 0x20
SYSTEM_ACCOUNTS, ADMINISTRATORS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}, "S-1-5-32-544"
GENERIC_READ, WRITE_DATA, WRITE_ATTRIBUTES, OPEN_EXISTING = 0x80000000, 0x2, 0x100, 3
SQOS_PRESENT = 0x00100000
# What a client lets a server do with its identity: SECURITY_IMPERSONATION_LEVEL << 16.
ANONYMOUS, IDENTIFICATION = 0, 1 << 16
DUPLEX, FIRST_INSTANCE, REJECT_REMOTE = 3, 0x00080000, 8
SHARE_READ_WRITE, SHARE_DELETE, BACKUP_SEMANTICS = 3, 4, 0x02000000
DELETE, WRITE_DAC, WRITE_OWNER = 0x10000, 0x40000, 0x80000
INVALID_HANDLE = ctypes.c_void_p(-1).value
NO_SESSION = 0xFFFFFFFF
PIPE_BUSY = 231
OVERLAPPED_IO, REQUEST_BATCH_OPLOCK, IO_PENDING = 0x40000000, 0x90008, 997  # FSCTL_REQUEST_BATCH_OPLOCK
PIPE_INSTANCES = 22  # As the service's own: every end of a pipe must name the same number.


class Busy(RuntimeError):
    """Every end of a pipe stayed in use. Not an OSError: a server is there, and it has refused nothing."""


# What an access check, such as that of a filter for an account, looks at in a token: the account, its
# groups with their attributes, and the accounts one of which must be allowed too.
Identity = collections.namedtuple("Identity", "user groups restricting")


class Label(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]


class Privilege(ctypes.Structure):
    """TOKEN_PRIVILEGES with its one entry."""
    _pack_ = 4
    _fields_ = [("count", wintypes.DWORD), ("luid", ctypes.c_int64), ("attributes", wintypes.DWORD)]


class Overlapped(ctypes.Structure):
    _fields_ = [("internal", ctypes.c_void_p), ("internal_high", ctypes.c_void_p), ("offset", ctypes.c_uint64), ("event", wintypes.HANDLE)]


class StartupInfo(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("reserved", wintypes.LPWSTR), ("desktop", wintypes.LPWSTR), ("title", wintypes.LPWSTR),
                *((name, wintypes.DWORD) for name in ("x", "y", "width", "height", "columns", "rows", "fill", "flags")),
                ("show", wintypes.WORD), ("more_size", wintypes.WORD), ("more", ctypes.c_void_p),
                ("input", wintypes.HANDLE), ("output", wintypes.HANDLE), ("error", wintypes.HANDLE)]


class ProcessInformation(ctypes.Structure):
    _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE), ("process_id", wintypes.DWORD), ("thread_id", wintypes.DWORD)]


def library(name):
    return ctypes.WinDLL(name, use_last_error=True)


def check(result, what):
    if not result:
        code = ctypes.get_last_error()
        raise OSError(None, f"{what}: {ctypes.FormatError(code).strip()}", None, code)
    return result


def close(handle):
    kernel = library("kernel32")
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle(handle)


@contextlib.contextmanager
def owned(handle):
    try:
        yield handle
    finally:
        close(handle)


def duplicate(token, kind=IMPERSONATION_TOKEN):
    """A token like `token`, which may then be changed."""
    advapi, copy = library("advapi32"), wintypes.HANDLE()
    advapi.DuplicateTokenEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                        ctypes.POINTER(wintypes.HANDLE)]
    check(advapi.DuplicateTokenEx(token, MAXIMUM_ALLOWED, None, IMPERSONATION, kind, ctypes.byref(copy)), "DuplicateTokenEx")
    return copy


def log_on(user, password, kind=INTERACTIVE):
    """A token of a local user, in this process's session."""
    advapi, token = library("advapi32"), wintypes.HANDLE()
    advapi.LogonUserW.argtypes = [wintypes.LPCWSTR] * 3 + [wintypes.DWORD] * 2 + [ctypes.POINTER(wintypes.HANDLE)]
    check(advapi.LogonUserW(user, ".", password, kind, 0, ctypes.byref(token)), f"LogonUser {user}")
    with owned(token):
        return duplicate(token)


def console_session():
    """The session at the computer's own screen, or None."""
    kernel = library("kernel32")
    kernel.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
    session = kernel.WTSGetActiveConsoleSessionId()
    return None if session == NO_SESSION else session


def session_user(session):
    """The token of the user signed in to a session, or None."""
    wts, token = library("wtsapi32"), wintypes.HANDLE()
    wts.WTSQueryUserToken.argtypes = [wintypes.ULONG, ctypes.POINTER(wintypes.HANDLE)]
    if not wts.WTSQueryUserToken(session, ctypes.byref(token)):
        return None
    with owned(token):
        return duplicate(token)


@contextlib.contextmanager
def token_of(process):
    """A token like the one an open process runs with, its restrictions included."""
    advapi, token = library("advapi32"), wintypes.HANDLE()
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    check(advapi.OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, ctypes.byref(token)), "OpenProcessToken")
    with owned(token), owned(duplicate(token, PRIMARY_TOKEN)) as copy:
        yield copy


@contextlib.contextmanager
def process_token(pid):
    kernel = library("kernel32")
    kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], ctypes.c_void_p
    with owned(check(kernel.OpenProcess(QUERY_LIMITED_INFORMATION, False, pid), f"OpenProcess {pid}")) as process, token_of(process) as token:
        yield token


def sid_text(sid):
    advapi, kernel, text = library("advapi32"), library("kernel32"), ctypes.c_void_p()
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    check(advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)), "ConvertSidToStringSid")
    try:
        return ctypes.wstring_at(text)
    finally:
        kernel.LocalFree(text)


def information(token, kind):
    """A buffer with what Windows says of a token; the SIDs in it are pointers into the buffer."""
    advapi, size = library("advapi32"), wintypes.DWORD(FIXED_SIZES.get(kind, 0))
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    if kind not in FIXED_SIZES:
        done = advapi.GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
        check(not done and ctypes.get_last_error() == INSUFFICIENT_BUFFER and size.value, f"the length of GetTokenInformation {kind}")
    buffer = ctypes.create_string_buffer(size.value)
    check(advapi.GetTokenInformation(token, kind, buffer, len(buffer), ctypes.byref(size)), f"GetTokenInformation {kind}")
    return buffer


def number(token, kind):
    """What a class of 32 bits says."""
    return ctypes.c_uint32.from_buffer(information(token, kind)).value


def user_sid(token):
    """The account of a token, as text."""
    buffer = information(token, TOKEN_USER)
    return sid_text(Label.from_buffer(buffer).sid)


def identity(token):
    def listed(kind):
        buffer = information(token, kind)
        # TOKEN_GROUPS: a count, then the entries, if any, at the alignment of a pointer.
        count = ctypes.c_uint32.from_buffer(buffer).value
        entries = (Label * count).from_buffer(buffer, ctypes.sizeof(ctypes.c_void_p)) if count else []
        return sorted((sid_text(entry.sid), entry.attributes) for entry in entries)

    # The integrity level is listed among the groups. No access check compares it with an account.
    groups = [(sid, attributes) for sid, attributes in listed(TOKEN_GROUPS) if not attributes & SE_GROUP_INTEGRITY]
    return Identity(user_sid(token), groups, [sid for sid, _ in listed(RESTRICTED_SIDS)])


def set_information(token, kind, value, size):
    advapi = library("advapi32")
    advapi.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    check(advapi.SetTokenInformation(token, kind, ctypes.byref(value), size), "SetTokenInformation")


def set_session(token, session):
    value = wintypes.DWORD(session)
    set_information(token, SESSION_ID, value, ctypes.sizeof(value))


def set_integrity(token, sid):
    """`sid` is the label's text, such as S-1-16-4096 for low."""
    advapi, label = library("advapi32"), Label(None, SE_GROUP_INTEGRITY)
    advapi.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    parsed = ctypes.c_void_p()
    check(advapi.ConvertStringSidToSidW(sid, ctypes.byref(parsed)), "ConvertStringSidToSid")
    label.sid = parsed.value
    advapi.GetLengthSid.argtypes = [ctypes.c_void_p]
    set_information(token, INTEGRITY_LEVEL, label, ctypes.sizeof(label) + advapi.GetLengthSid(parsed))


@contextlib.contextmanager
def acting_as(token):
    advapi = library("advapi32")
    advapi.ImpersonateLoggedOnUser.argtypes = [wintypes.HANDLE]
    check(advapi.ImpersonateLoggedOnUser(token), "ImpersonateLoggedOnUser")
    try:
        yield
    finally:
        # Going on as the other user would make every later result wrong.
        if not advapi.RevertToSelf():
            raise SystemExit("RevertToSelf failed")


@contextlib.contextmanager
def past_access_lists():
    """The calling thread may list, rename and delete files whatever their access lists say. Programs
    started meanwhile do not get this."""
    advapi, kernel, token = library("advapi32"), library("kernel32"), wintypes.HANDLE()
    kernel.GetCurrentThread.restype = wintypes.HANDLE
    advapi.OpenThreadToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(wintypes.HANDLE)]
    advapi.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
    advapi.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(Privilege), wintypes.DWORD,
                                             ctypes.c_void_p, ctypes.c_void_p]
    check(advapi.ImpersonateSelf(IMPERSONATION), "ImpersonateSelf")
    try:
        check(advapi.OpenThreadToken(kernel.GetCurrentThread(), ADJUST_PRIVILEGES | TOKEN_QUERY, True, ctypes.byref(token)),
              "OpenThreadToken")
        with owned(token):
            for name in ("SeBackupPrivilege", "SeRestorePrivilege"):
                luid = ctypes.c_int64()
                check(advapi.LookupPrivilegeValueW(None, name, ctypes.byref(luid)), name)
                wanted = Privilege(1, luid.value, PRIVILEGE_ENABLED)
                done = advapi.AdjustTokenPrivileges(token, False, ctypes.byref(wanted), 0, None, None)
                # It succeeds without a privilege the token lacks, and says so in the last error.
                check(done and not ctypes.get_last_error(), name)
        yield
    finally:
        if not advapi.RevertToSelf():
            raise SystemExit("RevertToSelf failed")


def privileged(account, elevated):
    """Why what a program of this identity reaches says nothing of an ordinary user or a confined service, or None."""
    if account.user in SYSTEM_ACCOUNTS:
        return f"it runs as {account.user}"
    if any(sid == ADMINISTRATORS and attributes & GROUP_ENABLED for sid, attributes in account.groups):
        return "it is one of the administrators"
    return "it is elevated" if elevated else None


def check_identity(process, token, name):
    """The process has the identity of `token`, and that is nobody privileged."""
    with token_of(process) as own:
        found, wanted = identity(own), identity(token)
        elevated = bool(number(own, ELEVATION))
    if found != wanted:
        raise RuntimeError(f"{name} got another identity: {found}, not {wanted}")
    if why := privileged(found, elevated):
        raise RuntimeError(f"{name} was to run without privileges, but {why}")


def run(token, command, directory, timeout):
    """Runs a program as `token`'s user in this session; its exit status, or None if it was stopped
    after `timeout` seconds. It gets no console, which that user could not use, and a desktop of the
    user's own that nobody sees. It runs only once its process is seen to have the token's identity and
    no privileges."""
    advapi, kernel = library("advapi32"), library("kernel32")
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.ResumeThread.argtypes, kernel.ResumeThread.restype = [wintypes.HANDLE], ctypes.c_int32
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    advapi.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                            wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                                            ctypes.POINTER(StartupInfo), ctypes.POINTER(ProcessInformation)]
    # An empty name, unlike none, is not this process's desktop: LocalSystem's, closed to others. Python's
    # ssl and ctypes load user32, which must open one.
    startup, started = StartupInfo(size=ctypes.sizeof(StartupInfo), desktop=""), ProcessInformation()
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
    with owned(duplicate(token, PRIMARY_TOKEN)) as primary:
        check(advapi.CreateProcessAsUserW(primary, None, line, None, None, False, DETACHED_PROCESS | CREATE_SUSPENDED, None,
                                          str(directory), ctypes.byref(startup), ctypes.byref(started)),
              f"starting {command[0]} as another user")
    with owned(started.process) as process, owned(started.thread) as thread:
        try:
            check_identity(process, token, command[0])
            check(kernel.ResumeThread(thread) >= 0, "ResumeThread")
        except BaseException:
            kernel.TerminateProcess(process, 1)
            raise
        ended = kernel.WaitForSingleObject(process, int(timeout * 1000))
        if ended == WAIT_TIMEOUT:
            check(kernel.TerminateProcess(process, 1), "TerminateProcess")
            return None
        check(ended == WAIT_OBJECT, "WaitForSingleObject")
        status = wintypes.DWORD()
        check(kernel.GetExitCodeProcess(process, ctypes.byref(status)), "GetExitCodeProcess")
        return status.value


def open_file(path, access, share, flags):
    kernel = library("kernel32")
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                   wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = ctypes.c_void_p
    handle = kernel.CreateFileW(str(path), access, share, None, OPEN_EXISTING, flags, None)
    check(handle != INVALID_HANDLE, f"opening {path}")
    return handle


def ask_for(path, access):
    """Opens a file or directory for these rights alone, and closes it."""
    close(open_sharing(path, access))


def open_pipe(path, level=IDENTIFICATION):
    """A client end of a pipe, with the rights its DACL gives ordinary users."""
    return open_file(path, GENERIC_READ | WRITE_DATA | WRITE_ATTRIBUTES, 0, SQOS_PRESENT | level)


def open_when_free(path, level=IDENTIFICATION, patience=10):
    """open_pipe, once an end is free: the service listens on a few at a time, which other programs that
    ask at the same moment may have. Python's own open() says only "[Errno 22]" then."""
    deadline = time.monotonic() + patience
    while True:
        try:
            return open_pipe(path, level)
        except OSError as error:
            if error.winerror != PIPE_BUSY:
                raise
        if time.monotonic() >= deadline:
            raise Busy(f"{path} was busy for {patience} s: every end of it is in use, and nothing was refused")
        time.sleep(0.05)


def hold(directory):
    """Keeps a directory open in a way that lets nobody rename or delete it."""
    return open_file(directory, GENERIC_READ, SHARE_READ_WRITE, BACKUP_SEMANTICS)


def open_sharing(path, access):
    """A handle on a file or directory that hinders nobody else."""
    return open_file(path, access, SHARE_READ_WRITE | SHARE_DELETE, BACKUP_SEMANTICS)


@contextlib.contextmanager
def oplock(token, path):
    """`token`'s user holds a file with a batch oplock and never answers for it: whoever opens it to change or delete it
    waits, unless they ask not to. This process must not open the file meanwhile."""
    kernel, request = library("kernel32"), Overlapped()
    kernel.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                       wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(Overlapped)]
    kernel.GetOverlappedResult.argtypes = [wintypes.HANDLE, ctypes.POINTER(Overlapped), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    kernel.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(Overlapped)]
    with acting_as(token):
        handle = open_file(path, GENERIC_READ, SHARE_READ_WRITE | SHARE_DELETE, OVERLAPPED_IO)
    with owned(handle):
        done = kernel.DeviceIoControl(handle, REQUEST_BATCH_OPLOCK, None, 0, None, 0, None, ctypes.byref(request))
        check(not done and ctypes.get_last_error() == IO_PENDING, f"an oplock on {path}")
        try:
            yield
        finally:
            # Windows writes to `request` until the request has ended.
            kernel.CancelIoEx(handle, ctypes.byref(request))
            kernel.GetOverlappedResult(handle, ctypes.byref(request), ctypes.byref(wintypes.DWORD()), True)


def path_of(handle):
    """Where the open object is by now."""
    kernel, text = library("kernel32"), ctypes.create_unicode_buffer(1024)
    kernel.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    check(kernel.GetFinalPathNameByHandleW(handle, text, len(text), 0), "GetFinalPathNameByHandle")
    return text.value


def create_pipe(path, first=True, reject_remote=True):
    """A server end of a pipe with this name; raises OSError if Windows refuses it."""
    kernel = library("kernel32")
    kernel.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR] + [wintypes.DWORD] * 6 + [ctypes.c_void_p]
    kernel.CreateNamedPipeW.restype = ctypes.c_void_p
    handle = kernel.CreateNamedPipeW(path, DUPLEX | (FIRST_INSTANCE if first else 0), REJECT_REMOTE if reject_remote else 0,
                                     PIPE_INSTANCES, 4096, 4096, 0, None)
    check(handle != INVALID_HANDLE, f"creating {path}")
    return handle


def write(handle, data):
    kernel, done = library("kernel32"), wintypes.DWORD()
    kernel.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    check(kernel.WriteFile(handle, data, len(data), ctypes.byref(done), None) and done.value == len(data), "writing")


def read(handle, size):
    """`size` bytes, or fewer when the server closes."""
    kernel, data = library("kernel32"), b""
    kernel.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    while len(data) < size:
        chunk, done = ctypes.create_string_buffer(size - len(data)), wintypes.DWORD()
        if not kernel.ReadFile(handle, chunk, len(chunk), ctypes.byref(done), None) or not done.value:
            break
        data += chunk.raw[:done.value]
    return data
