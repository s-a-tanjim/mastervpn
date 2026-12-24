//! Caller identity for one pipe connection.
//!
//! The Linux controller reads kernel peer credentials before reading a
//! message. Windows cannot impersonate a pipe client until the client has
//! written something (`ImpersonateNamedPipeClient` fails with
//! `ERROR_CANNOT_IMPERSONATE` otherwise), so the pipe server reads only the
//! four-byte length header, then calls [`identify`], and decides before it
//! reads the body.
//!
//! Until then a connection counts for the user of the process that opened it
//! ([`connecting_user`]), which Windows tells at once. That decides only whose
//! share it takes, never what it may do: the process ID could be another
//! process' by now, and a service can open the pipe while it impersonates.
//!
//! The authoritative identity is the client's **impersonation token**, which
//! the kernel binds to the client end of this pipe instance. The client PID
//! from `GetNamedPipeClientProcessId` is otherwise recorded for logs and for
//! [`crate::Peer::pid`] only; a PID is not an identity on Windows either.
//!
//! Clients must open the pipe with at least `SECURITY_IDENTIFICATION`
//! (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`). An anonymous client
//! yields no token and is refused.

use super::authorization::{CallerFacts, ConsoleFacts};
use std::{ffi::c_void, io, os::windows::io::AsRawHandle, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetLengthSid, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, PSID, RevertToSelf, TOKEN_MANDATORY_LABEL,
        TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenIsAppContainer, TokenSessionId,
        TokenUser,
    },
    System::{
        Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient},
        RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
        Threading::{
            GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

/// No session is attached to the physical console (`0xFFFFFFFF`).
const NO_CONSOLE_SESSION: u32 = u32::MAX;

pub struct Caller {
    pub facts: CallerFacts,
    pub sid: crate::Sid,
    pub pid: u32,
    /// Last sub-authority of the user SID. Used only as a log label in
    /// [`crate::Peer::uid`]; it is not unique across domains.
    pub rid: u32,
}

/// Owned kernel handle.
pub(super) struct Handle(pub(super) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by the OS and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Reverts the current thread to the service's own token when dropped. If
/// that fails the thread keeps the client's identity: abort rather than run
/// further service code as the client, as Microsoft's guidance requires.
pub(super) struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: plain Win32 call on the current thread.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Identify the client of a connected pipe instance. Must be called on the
/// thread that will not be preempted by other tasks between impersonation and
/// revert: this function is synchronous and does both before returning.
pub fn identify(pipe: &impl AsRawHandle) -> io::Result<Caller> {
    let pid = client_process(pipe)?;
    let pipe = pipe.as_raw_handle() as HANDLE;
    let token = {
        // SAFETY: `pipe` is a connected server end from which a header was read.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Impersonation;
        let mut token: HANDLE = ptr::null_mut();
        // OpenAsSelf = TRUE: open with the service's access check, not the client's.
        // SAFETY: out-pointer is valid; the thread is impersonating.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Handle(token)
    };
    let user = token_user(&token)?;
    let facts = CallerFacts {
        user_sid: user.text,
        session_id: token_u32(&token, TokenSessionId)?,
        integrity_rid: integrity_rid(&token)?,
        app_container: token_u32(&token, TokenIsAppContainer)? != 0,
    };
    Ok(Caller {
        facts,
        sid: user.sid,
        pid,
        rid: user.rid,
    })
}

/// The process that opened the client end.
fn client_process(pipe: &impl AsRawHandle) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: a live server handle borrowed for this call; the out-pointer is valid.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// The user SID, as text, of the process that opened the client end. Works
/// before the client has written anything. Local calls that wait for nothing.
pub fn connecting_user(pipe: &impl AsRawHandle) -> io::Result<String> {
    let pid = client_process(pipe)?;
    // SAFETY: plain Win32 call; the result is checked.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Handle(process);
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: a live process handle; the out-pointer is valid.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(token_user(&Handle(token))?.text)
}

/// The user at the active console session. Requires `SE_TCB_NAME`, which
/// LocalSystem holds. `None` when no user is signed in at the console.
pub fn console() -> Option<ConsoleFacts> {
    // SAFETY: plain Win32 call.
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == NO_CONSOLE_SESSION {
        return None;
    }
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: out-pointer is valid.
    if unsafe { WTSQueryUserToken(session_id, &mut token) } == 0 {
        return None;
    }
    let token = Handle(token);
    let user = token_user(&token).ok()?;
    Some(ConsoleFacts {
        session_id,
        user_sid: user.text,
    })
}

/// A token information block, 8-byte aligned for the structures it holds.
fn token_information(token: &Handle, class: i32) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer.
    unsafe { GetTokenInformation(token.0, class, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token.0,
            class,
            buffer.as_mut_ptr().cast::<c_void>(),
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

fn token_u32(token: &Handle, class: i32) -> io::Result<u32> {
    let mut value = 0u32;
    let mut returned = 0u32;
    // SAFETY: the out-pointer holds four bytes, the size of both classes used.
    if unsafe {
        GetTokenInformation(
            token.0,
            class,
            (&mut value as *mut u32).cast::<c_void>(),
            4,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

/// A token's user: the whole SID, as text too, and its last sub-authority.
struct User {
    sid: crate::Sid,
    text: String,
    rid: u32,
}

fn token_user(token: &Handle) -> io::Result<User> {
    let buffer = token_information(token, TokenUser)?;
    // SAFETY: GetTokenInformation(TokenUser) wrote a TOKEN_USER at the start.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` is a valid SID of that length inside `buffer`.
    let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) };
    Ok(User {
        sid: crate::Sid::new(bytes).ok_or(io::ErrorKind::InvalidData)?,
        text: sid_string(sid)?,
        rid: last_sub_authority(sid),
    })
}

fn integrity_rid(token: &Handle) -> io::Result<u32> {
    let buffer = token_information(token, TokenIntegrityLevel)?;
    // SAFETY: GetTokenInformation(TokenIntegrityLevel) wrote a TOKEN_MANDATORY_LABEL.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
    Ok(last_sub_authority(sid))
}

fn last_sub_authority(sid: PSID) -> u32 {
    // SAFETY: `sid` points into a live token buffer; a valid SID has at least
    // one sub-authority for user and label SIDs.
    unsafe {
        let count = *GetSidSubAuthorityCount(sid);
        if count == 0 {
            return 0;
        }
        *GetSidSubAuthority(sid, u32::from(count) - 1)
    }
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid; the OS allocates `text` with LocalAlloc.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is a NUL-terminated UTF-16 string owned by us.
    let result = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(text.cast()) };
    Ok(result)
}
