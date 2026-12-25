//! Who may change networking on macOS. UNVERIFIED on a real Mac.
//!
//! Any local user who can open the socket may read Status. Connect,
//! Disconnect and prompt answers are allowed to:
//!
//! - root (the CLI under `sudo`, the installer);
//! - a process in the login session on the screen: the caller's audit session
//!   must be the one the system lists as on console, for the same user.
//!
//! The caller is identified by the audit token the kernel attaches to the
//! socket, never by a request field or a process ID that could be reused.
//! An SSH login gets an audit session of its own and is refused, as Windows
//! refuses Remote Desktop. That is policy, not a boundary against the same
//! user, who can start a process inside their screen session from SSH.
//!
//! A build with `MASTERVPN_MACOS_CLIENT_REQUIREMENT` set to a code requirement
//! (for a release, the one in `docs/macos.md`) also requires every caller but
//! root to satisfy it, which keeps programs of other signers out, and to run
//! with the hardened runtime and without a debugger's access, which keeps other
//! code out of the client. A requirement that names no team does not build.
use super::dynamic_store::{self, Value};
use crate::Peer;
use core_foundation::{
    base::{CFType, TCFType},
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryRef},
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement,
};
use std::{ffi::c_void, future::Future, io, os::fd::AsRawFd, pin::Pin};

const CONSOLE_USER: &str = "State:/Users/ConsoleUser";
const CLIENT_REQUIREMENT: Option<&str> = match option_env!("MASTERVPN_MACOS_CLIENT_REQUIREMENT") {
    Some(text) => {
        assert!(
            demands_a_team(text),
            "MASTERVPN_MACOS_CLIENT_REQUIREMENT must hold `anchor apple generic` and `certificate leaf[subject.OU] = \"<team ID>\"`, joined by `and` alone, without parentheses, `!` or comments"
        );
        Some(text)
    }
    None => None,
};

/// Whether only programs signed with a certificate that Apple issued to one
/// team can satisfy the requirement `text`. Every part must hold: what could
/// make one optional (`or`, `!`, parentheses) or not count (a comment) is
/// refused.
const fn demands_a_team(text: &str) -> bool {
    const TEAM: &str = "certificate leaf[subject.OU] = ";
    if find(text, "anchor apple generic").is_none() {
        return false;
    }
    let mut other = 0;
    while other < NOT_PLAIN.len() {
        if find(text, NOT_PLAIN[other]).is_some() {
            return false;
        }
        other += 1;
    }
    match find(text, TEAM) {
        Some(at) => starts_with_team_id(text.as_bytes(), at + TEAM.len()),
        None => false,
    }
}

const NOT_PLAIN: [&str; 9] = [" or ", "!", "(", ")", "/", "#", "\t", "\n", "\r"];

/// Whether a team ID, ten capital letters and digits, stands at `at`, quoted or
/// not, and nothing is attached to it.
const fn starts_with_team_id(text: &[u8], at: usize) -> bool {
    const LENGTH: usize = 10;
    let quoted = at < text.len() && text[at] == b'"';
    let start = if quoted { at + 1 } else { at };
    let end = start + LENGTH;
    if end > text.len() {
        return false;
    }
    let mut position = start;
    while position < end {
        if !(text[position].is_ascii_uppercase() || text[position].is_ascii_digit()) {
            return false;
        }
        position += 1;
    }
    if quoted {
        end < text.len() && text[end] == b'"'
    } else {
        end == text.len() || text[end] == b' '
    }
}

/// [`str::find`], which a constant cannot call.
const fn find(text: &str, part: &str) -> Option<usize> {
    let (text, part) = (text.as_bytes(), part.as_bytes());
    let mut start = 0;
    while start + part.len() <= text.len() {
        let mut matched = 0;
        while matched < part.len() && text[start + matched] == part[matched] {
            matched += 1;
        }
        if matched == part.len() {
            return Some(start);
        }
        start += 1;
    }
    None
}

/// The kernel's flags of a running process's signature, from `cs_blobs.h`.
mod signature {
    pub const VALID: u32 = 0x0000_0001;
    pub const AD_HOC: u32 = 0x0000_0002;
    /// Any process of the user may take the program over.
    pub const GET_TASK_ALLOW: u32 = 0x0000_0004;
    /// The hardened runtime.
    pub const RUNTIME: u32 = 0x0001_0000;
    /// An ad hoc signature that the linker made, which does not carry
    /// [`AD_HOC`].
    pub const LINKER_SIGNED: u32 = 0x0002_0000;
    /// It was debugged and may run code that is not signed.
    pub const DEBUGGED: u32 = 0x1000_0000;
}

/// `kSecCSDynamicInformation` of `SecCode.h`.
const DYNAMIC_INFORMATION: u32 = 1 << 3;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecCodeInfoStatus: CFStringRef;
    /// Takes a `SecCodeRef` as well as the `SecStaticCodeRef` it declares.
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
}

tokio::task_local! {
    /// This connection's decision, made before its request is read.
    static ALLOWED: bool;
}

/// `audit_token_t`: eight 32-bit words, of which this uses the effective UID
/// (1) and the audit session ID (6).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AuditToken([u32; 8]);

impl AuditToken {
    pub(super) fn of(socket: &impl AsRawFd) -> io::Result<Self> {
        let mut token = Self::default();
        let mut length = size_of::<Self>() as libc::socklen_t;
        // SAFETY: `token` is a writable buffer of exactly `length` bytes.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                (&raw mut token).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize != size_of::<Self>() {
            return Err(io::Error::other("The kernel returned a short audit token."));
        }
        Ok(token)
    }

    fn euid(&self) -> u32 {
        self.0[1]
    }

    fn audit_session(&self) -> u32 {
        self.0[6]
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ConsoleSession {
    pub uid: u32,
    pub audit_session: u32,
}

/// The `SessionInfo` entries of `State:/Users/ConsoleUser` marked on console.
/// With fast user switching, only the session on the screen qualifies.
pub(super) fn on_console(console_user: &Value) -> Vec<ConsoleSession> {
    let Some(sessions) = console_user.get("SessionInfo") else {
        return Vec::new();
    };
    sessions
        .items()
        .iter()
        .filter(|session| session.get("kCGSSessionOnConsoleKey") == Some(&Value::Bool(true)))
        .filter_map(|session| {
            let number = |key| match session.get(key) {
                Some(Value::Number(number)) => u32::try_from(*number).ok(),
                _ => None,
            };
            Some(ConsoleSession {
                uid: number("kCGSSessionUserIDKey")?,
                audit_session: number("kCGSSessionAuditIDKey")?,
            })
        })
        .collect()
}

/// At the login window the console belongs to root, which grants no one.
pub(super) fn decide(euid: u32, audit_session: u32, console: &[ConsoleSession]) -> bool {
    euid == 0
        || console.iter().any(|session| {
            session.uid != 0 && session.uid == euid && session.audit_session == audit_session
        })
}

fn console_sessions() -> Vec<ConsoleSession> {
    match dynamic_store::get(CONSOLE_USER) {
        Ok(Some(value)) => on_console(&value),
        _ => Vec::new(),
    }
}

/// Whether nobody but the program's signer decides what a process with these
/// flags runs. Who that is, only the requirement says.
fn keeps_others_out(status: u32) -> bool {
    use signature::*;
    status & (VALID | RUNTIME) == VALID | RUNTIME
        && status & (AD_HOC | LINKER_SIGNED | GET_TASK_ALLOW | DEBUGGED) == 0
}

/// The flags of a running process, as the kernel has them.
fn signature_status(code: &SecCode) -> Option<u32> {
    let mut information: CFDictionaryRef = std::ptr::null();
    // SAFETY: a live code object and a pointer the call writes a dictionary to.
    let result = unsafe {
        SecCodeCopySigningInformation(code.as_CFTypeRef(), DYNAMIC_INFORMATION, &mut information)
    };
    if result != 0 || information.is_null() {
        return None;
    }
    // SAFETY: a "copy" function's dictionary, whose keys are strings, is the
    // caller's to release, and the key is a constant of the framework.
    let (information, status) = unsafe {
        (
            CFDictionary::<CFString, CFType>::wrap_under_create_rule(information),
            CFString::wrap_under_get_rule(kSecCodeInfoStatus),
        )
    };
    let status = information
        .find(&status)?
        .downcast::<CFNumber>()?
        .to_i64()?;
    // The 32 bits, whichever sign the number was given.
    Some(status as u32)
}

fn signed_as_required(token: &AuditToken) -> bool {
    let Some(text) = CLIENT_REQUIREMENT else {
        return true;
    };
    let Ok(requirement) = text.parse::<SecRequirement>() else {
        return false;
    };
    let data = CFData::from_buffer(&token.bytes());
    let mut attributes = GuestAttributes::new();
    attributes.set_audit_token(data.as_concrete_TypeRef());
    SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE).is_ok_and(|code| {
        code.check_validity(Flags::NONE, &requirement).is_ok()
            && signature_status(&code).is_some_and(keeps_others_out)
    })
}

/// Whether this caller may change networking. Blocking: it asks `configd`
/// and the code-signing service, so run it off the async thread.
pub(super) fn may_control(peer_uid: u32, token: &AuditToken) -> bool {
    if token.euid() != peer_uid {
        return false;
    }
    token.euid() == 0
        || (decide(token.euid(), token.audit_session(), &console_sessions())
            && signed_as_required(token))
}

/// One startup line on how callers are checked.
pub(super) fn log_policy() {
    match CLIENT_REQUIREMENT {
        Some(text) if text.parse::<SecRequirement>().is_err() => crate::log_error!(
            "authorization",
            "The built-in client requirement does not parse; only root may change networking."
        ),
        Some(_) => crate::log_info!(
            "authorization",
            "Callers other than root must be in the console session and satisfy the built-in code requirement with the hardened runtime."
        ),
        None => crate::log_warn!(
            "authorization",
            "No client code requirement was built in; the console session alone decides."
        ),
    }
}

/// Runs `work` with this connection's decision available to [`authorize`].
pub(super) async fn scoped<F: Future>(allowed: bool, work: F) -> F::Output {
    ALLOWED.scope(allowed, work).await
}

pub(super) fn authorize(_peer: Peer) -> Pin<Box<dyn Future<Output = bool> + Send>> {
    let allowed = ALLOWED.try_with(|allowed| *allowed).unwrap_or(false);
    Box::pin(async move { allowed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn session(uid: i64, audit: i64, on_console: bool) -> Value {
        Value::Map(BTreeMap::from([
            ("kCGSSessionUserIDKey".into(), Value::Number(uid)),
            ("kCGSSessionAuditIDKey".into(), Value::Number(audit)),
            ("kCGSSessionOnConsoleKey".into(), Value::Bool(on_console)),
        ]))
    }

    #[test]
    fn only_the_session_on_the_screen_is_read() {
        let value = Value::Map(BTreeMap::from([(
            "SessionInfo".into(),
            Value::List(vec![
                session(501, 100_008, true),
                session(502, 100_020, false),
            ]),
        )]));
        assert_eq!(
            on_console(&value),
            [ConsoleSession {
                uid: 501,
                audit_session: 100_008
            }]
        );
        assert!(on_console(&Value::Map(BTreeMap::new())).is_empty());
    }

    #[test]
    fn root_and_the_console_session_may_control_networking() {
        let console = [ConsoleSession {
            uid: 501,
            audit_session: 100_008,
        }];
        assert!(decide(0, 7, &[]));
        assert!(decide(501, 100_008, &console));
        // The same user from SSH has another audit session.
        assert!(!decide(501, 100_100, &console));
        assert!(!decide(502, 100_008, &console));
        // At the login window the console session belongs to root.
        let login_window = [ConsoleSession {
            uid: 0,
            audit_session: 100_000,
        }];
        assert!(!decide(501, 100_000, &login_window));
    }

    #[test]
    fn only_a_hardened_signed_and_never_debugged_client_counts() {
        use signature::*;
        // With flags that say nothing here: HARD, KILL, ENFORCEMENT.
        let release = VALID | RUNTIME | 0x1300;
        assert!(keeps_others_out(release));
        for missing in [VALID, RUNTIME] {
            assert!(!keeps_others_out(release & !missing));
        }
        for refused in [AD_HOC, LINKER_SIGNED, GET_TASK_ALLOW, DEBUGGED] {
            assert!(!keeps_others_out(release | refused));
        }
    }

    #[test]
    fn a_requirement_must_name_apples_anchor_and_a_team_and_leave_neither_open() {
        // The one in docs/macos.md.
        let release = "anchor apple generic and identifier \"app.mastervpn.desktop\" \
             and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
             and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
             and certificate leaf[subject.OU] = \"ABCDE12345\"";
        assert!(release.parse::<SecRequirement>().is_ok());
        assert!(demands_a_team(release));
        assert!(demands_a_team(
            &release.replace("\"ABCDE12345\"", "ABCDE12345")
        ));
        for refused in [
            String::new(),
            "identifier \"app.mastervpn.desktop\"".into(),
            release.replace("anchor apple generic and ", ""),
            release.replace("ABCDE12345", "<TEAMID>"),
            release.replace("ABCDE12345", ""),
            release.replace("ABCDE12345", "ABCDE123456"),
            release.replace("\"ABCDE12345\"", "ABCDE12345*"),
            release.replace(
                "and certificate leaf[subject",
                "or certificate leaf[subject",
            ),
            release.replace("certificate leaf[subject", "!certificate leaf[subject"),
            release.replace("exists", "/* exists */"),
            format!("({release})"),
        ] {
            assert!(!demands_a_team(&refused), "{refused}");
        }
    }

    #[test]
    fn the_kernels_flags_of_a_running_process_are_read() {
        // This test: on Apple silicon signed by the linker, so valid, and
        // nothing of a release.
        let own = SecCode::for_self(Flags::NONE).unwrap();
        let status = signature_status(&own).unwrap();
        if cfg!(target_arch = "aarch64") {
            let linked = signature::VALID | signature::LINKER_SIGNED;
            assert_eq!(status & linked, linked, "{status:#x}");
        }
        assert_eq!(status & signature::RUNTIME, 0, "{status:#x}");
        assert!(!keeps_others_out(status), "{status:#x}");
    }

    #[tokio::test]
    async fn the_connection_decision_reaches_authorize() {
        let peer = || Peer {
            uid: 501,
            pid: None,
        };
        assert!(!authorize(peer()).await);
        // The controller calls `authorize` while handling the request, inside the scope.
        assert!(scoped(true, async { authorize(peer()).await }).await);
        assert!(!scoped(false, async { authorize(peer()).await }).await);
    }
}
