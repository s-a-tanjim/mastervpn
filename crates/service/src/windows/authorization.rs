//! Who may change networking on Windows. UNVERIFIED: see the module root.
//!
//! This is the Windows reading of the Linux polkit rule
//! `app.mastervpn.network-control` with `allow_active=yes`
//! (`docs/linux-controller.md`, "Shared access through polkit"):
//!
//! - any local interactive user who can open the pipe may read Status;
//! - the user signed in at the **active console session** may Connect,
//!   Disconnect and answer prompts;
//! - LocalSystem is always allowed (the Linux rule always allows root);
//! - everyone else, including Remote Desktop sessions, disconnected Fast User
//!   Switching sessions, AppContainer processes and processes below Medium
//!   integrity, is refused. The service never prompts for elevation.
//!
//! Sessions belong to the shared principal ([`crate::SHARED_OWNER`]), so any
//! authorized user can disconnect them, as on Linux.
//!
//! The decision is pure so its rules can be tested without Windows. The facts
//! it consumes are gathered by `identity.rs` from the client's impersonation
//! token and from `WTSQueryUserToken` for the console session.

/// `S-1-5-18`.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// `SECURITY_MANDATORY_MEDIUM_RID`.
pub const MEDIUM_INTEGRITY_RID: u32 = 0x2000;

/// Facts about the process at the client end of one pipe connection, taken
/// from its token. Never from the request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerFacts {
    /// String form of the token's user SID.
    pub user_sid: String,
    /// `TokenSessionId`.
    pub session_id: u32,
    /// The last sub-authority of the token's mandatory label.
    pub integrity_rid: u32,
    /// `TokenIsAppContainer`.
    pub app_container: bool,
}

/// The user signed in at the physical console, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleFacts {
    /// `WTSGetActiveConsoleSessionId`.
    pub session_id: u32,
    /// The user SID of `WTSQueryUserToken(session_id)`.
    pub user_sid: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Status only. Every networking command answers `permissionDenied`.
    StatusOnly,
    /// Status and networking commands.
    Control,
}

pub fn decide(caller: &CallerFacts, console: Option<&ConsoleFacts>) -> Decision {
    if caller.app_container || caller.integrity_rid < MEDIUM_INTEGRITY_RID {
        return Decision::StatusOnly;
    }
    if caller.user_sid == LOCAL_SYSTEM_SID {
        return Decision::Control;
    }
    match console {
        // Both must match: the same user may also have an RDP session, and a
        // different user may own the console session ID after a switch.
        Some(console)
            if console.session_id == caller.session_id
                && console.user_sid.eq_ignore_ascii_case(&caller.user_sid) =>
        {
            Decision::Control
        }
        _ => Decision::StatusOnly,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(sid: &str, session: u32) -> CallerFacts {
        CallerFacts {
            user_sid: sid.into(),
            session_id: session,
            integrity_rid: MEDIUM_INTEGRITY_RID,
            app_container: false,
        }
    }

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const BOB: &str = "S-1-5-21-1-2-3-1002";

    #[test]
    fn only_the_console_user_or_system_may_change_networking() {
        let console = ConsoleFacts {
            session_id: 1,
            user_sid: ALICE.into(),
        };
        assert_eq!(decide(&caller(ALICE, 1), Some(&console)), Decision::Control);
        // Same user over Remote Desktop.
        assert_eq!(
            decide(&caller(ALICE, 2), Some(&console)),
            Decision::StatusOnly
        );
        // Another user in the console session ID (should not happen, but refuse).
        assert_eq!(
            decide(&caller(BOB, 1), Some(&console)),
            Decision::StatusOnly
        );
        // No one at the console.
        assert_eq!(decide(&caller(ALICE, 1), None), Decision::StatusOnly);
        // LocalSystem in session 0.
        assert_eq!(
            decide(&caller(LOCAL_SYSTEM_SID, 0), None),
            Decision::Control
        );
    }

    #[test]
    fn sandboxed_callers_never_control_networking() {
        let console = ConsoleFacts {
            session_id: 1,
            user_sid: ALICE.into(),
        };
        let mut low = caller(ALICE, 1);
        low.integrity_rid = 0x1000;
        assert_eq!(decide(&low, Some(&console)), Decision::StatusOnly);
        let mut packaged = caller(ALICE, 1);
        packaged.app_container = true;
        assert_eq!(decide(&packaged, Some(&console)), Decision::StatusOnly);
        let mut system_low = caller(LOCAL_SYSTEM_SID, 0);
        system_low.integrity_rid = 0x1000;
        assert_eq!(decide(&system_low, None), Decision::StatusOnly);
    }

    #[test]
    fn sid_comparison_ignores_ascii_case_only() {
        let console = ConsoleFacts {
            session_id: 1,
            user_sid: "s-1-5-21-1-2-3-1001".into(),
        };
        assert_eq!(decide(&caller(ALICE, 1), Some(&console)), Decision::Control);
    }
}
